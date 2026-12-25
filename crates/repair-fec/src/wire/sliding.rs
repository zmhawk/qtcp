//! Online classical GF8 elimination over overlapping authenticated wire
//! frames. Uses the same GF8 backend and actual packet payloads, not a
//! count-only oracle. Caller owns transport authentication and live range
//! admission. A corrupt/inconsistent optional equation drops the whole
//! optional state; ordinary TCP never depends on it for progress.
use super::{Frame, Geometry, Recovered, Source, WireError, crc32, parse};
use crate::Gf8Codec;
use fec_classic::FieldOps;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::mpsc;
use std::sync::{Arc, atomic::{AtomicBool, AtomicUsize, Ordering}};

#[derive(Debug)]
struct Group {
    geometry: Geometry,
    first_seen: u64,
    parity_fingerprints: Vec<Option<u32>>,
    peel_parity: Option<Vec<Option<Vec<u8>>>>,
    peel_job: Option<u64>,
    joint_stamp: Option<u64>,
    joint_changed: u64,
    joint_checked: bool,
    joint_retry_at: u64,
}
struct JointInput {
    groups:Vec<(u64,Geometry,Vec<Option<Vec<u8>>>)>,
    known:BTreeMap<Source,Vec<u8>>,
}
struct PeelJob {
    id:u64, nonce:u64, geometry:Geometry, missing:Vec<usize>, shards:Vec<Option<Vec<u8>>>, enqueued:std::time::Instant,
    joint:Option<JointInput>,
}
struct PeelResult { id:u64, nonce:u64, joint_ids:Vec<u64>, solved:Result<Vec<(Source,Vec<u8>)>,WireError>, enqueued:std::time::Instant, begin:std::time::Instant, finished:std::time::Instant }
#[derive(Default)]
struct CodecProfiles { profiles:BTreeMap<(usize,usize,usize),Gf8Codec> }
impl std::fmt::Debug for CodecProfiles {fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result{f.debug_struct("CodecProfiles").field("len",&self.profiles.len()).finish()}}
impl CodecProfiles {
    fn get(&mut self,k:usize,r:usize,width:usize)->Result<&Gf8Codec,WireError>{
        let key=(k,r,width);
        if !self.profiles.contains_key(&key){
            if self.profiles.len()>=32{self.profiles.pop_first();}
            self.profiles.insert(key,Gf8Codec::new(k,r,width)?);
        }
        Ok(&self.profiles[&key])
    }
}
fn solve_joint(input:JointInput,profiles:&mut CodecProfiles)->Result<Vec<(Source,Vec<u8>)>,WireError>{
    // Temporary, bounded exact solver for one connected component. All
    // coefficients are from the same classical systematic RS matrices;
    // no virtual row credit and no independent-erasure approximation.
    let mut rx=OnlineReceiver::new(Limits{max_groups:1,max_sources:2,ttl_ticks:1,max_frame:65535});
    let initial:BTreeSet<_>=input.known.keys().cloned().collect();rx.known=input.known;
    let mut rows=BTreeMap::<(usize,usize),Vec<Vec<u8>>>::new();
    for (_,geometry,parity) in input.groups {
        let k=geometry.sources.len();let r=usize::from(geometry.r);
        if !rows.contains_key(&(k,r)){
            let codec=profiles.get(k,r,1)?;
            rows.insert((k,r),(0..r).map(|i|codec.parity_coefficients(i).unwrap().to_vec()).collect());
        }
        for (index,payload) in parity.into_iter().enumerate(){
            let Some(payload)=payload else{continue;};
            let mut row=Row{coeff:BTreeMap::new(),rhs:payload};
            for (source,&c) in geometry.sources.iter().zip(&rows[&(k,r)][index]) {
                if c==0{continue;}
                if let Some(bytes)=rx.known.get(source){rx.field.mul_add(c,bytes,&mut row.rhs[..bytes.len()])?;}
                else{row.coeff.insert(source.clone(),c);}
            }
            rx.eliminate(row)?;
        }
    }
    Ok(rx.known.into_iter().filter(|(source,_)|!initial.contains(source)).collect())
}
fn solve_peel(mut job:PeelJob,profiles:&mut CodecProfiles) -> PeelResult {
    let begin=std::time::Instant::now();
    let mut joint_ids=vec![];
    let result=if let Some(joint)=job.joint.take(){
        joint_ids=joint.groups.iter().map(|(id,_,_)|*id).collect();solve_joint(joint,profiles)
    } else {(|| {
        let k=job.geometry.sources.len(); let r=usize::from(job.geometry.r); let width=usize::from(job.geometry.width);
        profiles.get(k,r,width)?.recover_data(&mut job.shards)?;
        let mut solved=Vec::with_capacity(job.missing.len());
        for i in job.missing {
            let source=job.geometry.sources[i].clone();
            let data=job.shards[i].take().ok_or(WireError::Integrity)?;
            let n=usize::from(source.len);
            if data.len()!=width || data[n..].iter().any(|&b|b!=0) || !source.matches(&data[..n]) {return Err(WireError::Integrity);}
            solved.push((source,data[..n].to_vec()));
        }
        Ok(solved)
    })()};
    PeelResult{id:job.id,nonce:job.nonce,joint_ids,solved:result,enqueued:job.enqueued,begin,finished:std::time::Instant::now()}
}
#[derive(Debug)]
struct PeelWorker {
    submit:mpsc::SyncSender<PeelJob>, complete:mpsc::Receiver<PeelResult>,
    cancel:Arc<AtomicBool>, ready:Arc<AtomicUsize>, limit:usize, inflight:usize, nonce:u64,
    // submitted, completed, full, stale result, peak in flight;
    // queue, solve, completion-to-drain sum/max ns
    stats:[u64;11],
    turnaround:[u64;6],
}
impl PeelWorker {
    fn new(limit:usize)->Option<Self>{
        if limit==0{return None;}
        let (submit,rx)=mpsc::sync_channel::<PeelJob>(limit);
        let (tx,complete)=mpsc::channel();
        let cancel=Arc::new(AtomicBool::new(false));let stop=cancel.clone();
        let ready=Arc::new(AtomicUsize::new(0));let signal=ready.clone();
        std::thread::Builder::new().name("qtcp-fec-decode".into()).spawn(move||{
            let mut profiles=CodecProfiles::default();
            while let Ok(job)=rx.recv(){
                if stop.load(Ordering::Acquire){break;}
                let result=solve_peel(job,&mut profiles);
                if stop.load(Ordering::Acquire){break;}
                signal.fetch_add(1,Ordering::Release);
                if tx.send(result).is_err(){signal.fetch_sub(1,Ordering::AcqRel);break;}
            }
        }).ok()?;
        Some(Self{submit,complete,cancel,ready,limit,inflight:0,nonce:0,stats:[0;11],turnaround:[0;6]})
    }
    fn room(&self)->bool{ self.inflight<self.limit }
    fn try_submit(&mut self,mut job:PeelJob)->Option<u64>{
        if !self.room(){self.stats[2]+=1;return None;}
        let nonce=self.nonce.checked_add(1)?;job.nonce=nonce;
        if self.submit.try_send(job).is_err(){self.stats[2]+=1;return None;}
        self.nonce=nonce;self.inflight+=1;self.stats[0]+=1;self.stats[4]=self.stats[4].max(self.inflight as u64);Some(nonce)
    }
    fn try_complete(&mut self)->Option<PeelResult>{
        let r=self.complete.try_recv().ok()?;self.ready.fetch_sub(1,Ordering::AcqRel);self.inflight=self.inflight.saturating_sub(1);self.stats[1]+=1;
        let now=std::time::Instant::now();
        for (i,d) in [r.begin.duration_since(r.enqueued),r.finished.duration_since(r.begin),now.duration_since(r.finished)].into_iter().enumerate(){
            let ns=d.as_nanos().min(u128::from(u64::MAX)) as u64;self.stats[5+2*i]=self.stats[5+2*i].saturating_add(ns);self.stats[6+2*i]=self.stats[6+2*i].max(ns);
        }
        let us=now.duration_since(r.enqueued).as_micros();let b=[100,250,500,1000,5000].iter().position(|&t|us<=t).unwrap_or(5);self.turnaround[b]+=1;
        Some(r)
    }
}
impl Drop for PeelWorker {fn drop(&mut self){self.cancel.store(true,Ordering::Release);}}

#[derive(Debug, Default)]
struct Row {
    coeff: BTreeMap<Source, u8>,
    rhs: Vec<u8>,
}
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub max_groups: usize,
    pub max_sources: usize,
    pub ttl_ticks: u64,
    pub max_frame: usize,
}
/// Only an observed, unadmitted transport gap may be cached. Other misses
/// (e.g. cold storage) can change without a receive admission.
pub enum SourceLookup {
    Available(Vec<u8>),
    Gap,
    Retryable,
}
impl SourceLookup {
    fn from_option(value: Option<Vec<u8>>) -> Self {
        value.map_or(Self::Retryable, Self::Available)
    }
    fn into_option(self) -> Option<Vec<u8>> {
        match self { Self::Available(bytes) => Some(bytes), _ => None }
    }
}

/// Bounded per-connection state. Known source data is retained only for
/// descriptors in retained groups, never for arbitrary application traffic.
#[derive(Debug)]
pub struct OnlineReceiver {
    limits: Limits,
    field: FieldOps,
    groups: BTreeMap<u64, Group>,
    // Exact range checksum/refcount for all live descriptors. Keep the
    // index incrementally; rescanning every retained geometry on each new
    // group becomes quadratic when the reordering horizon is enlarged.
    source_refs: BTreeMap<(u64, u16), (u32, usize)>,
    expiry: BTreeSet<(u64, u64)>,
    known: BTreeMap<Source, Vec<u8>>,
    // Only live descriptors with an explicitly confirmed transport gap.
    confirmed_gaps: BTreeSet<Source>,
    gap_skips: u64,
    basis: BTreeMap<Source, Row>,
    // Inverted sparse matrix index: source -> pivots of equations that
    // contain it. New data and parity cannot require scanning an entire
    // retained reordering horizon in the socket reactor.
    by_source: BTreeMap<Source, BTreeSet<Source>>,
    max_source_len: u64,
    // Experimental group-at-a-time GF8 fast path. Recovered sources are
    // propagated to overlapping groups; unlike exact global elimination it
    // cannot solve two individually underdetermined windows jointly.
    peeling: bool,
    peel_groups: BTreeMap<Source,BTreeSet<u64>>,
    peel_pending: usize,
    peel_worker: Option<PeelWorker>,
    peel_waiting: BTreeSet<u64>,
    // Optional immutable ordinary-job tickets. Lifetime is bounded by the
    // worker's in-flight limit, not the retained row/source cache.
    retain_evicted_peel: bool,
    ordinary_tickets: BTreeMap<u64,(u64,u64)>, // nonce -> (group, first_seen)
    evicted_peel_stats: [u64;2], // accepted completed jobs, emitted sources
    joint_limit: usize,
    joint_grace_ticks: u64,
    joint_coalesce: bool,
    joint_partial: bool,
    joint_quiet: bool,
    joint_search_stats: [u64; 4], // searches, visited groups, duplicate queued edges, coalesced seeds
    joint_waiting: BTreeSet<u64>,
    sync_profiles: CodecProfiles,
    joint_stats:[u64;4], // submitted/completed/recovered sources/oversize skipped
    highest_group: Option<u64>,
    // RS row coefficients depend on K/R, not payload width or group ID.
    row_cache: BTreeMap<(usize, usize), Vec<Vec<u8>>>,
    // fresh rows, duplicate, stale, limit reject, expired groups,
    // evicted groups, removed basis rows, optional-state resets
    stats: [u64; 8],
    trace: Option<fn(char, u64, usize, usize)>,
}
impl OnlineReceiver {
    pub fn new(limits: Limits) -> Self {
        Self {
            limits,
            field: FieldOps::default(),
            groups: BTreeMap::new(),
            source_refs: BTreeMap::new(),
            expiry: BTreeSet::new(),
            known: BTreeMap::new(),
            confirmed_gaps: BTreeSet::new(),
            gap_skips: 0,
            basis: BTreeMap::new(),
            by_source: BTreeMap::new(),
            max_source_len: 0,
            peeling: false,
            peel_groups: BTreeMap::new(),
            peel_pending: 0,
            peel_worker: None,
            peel_waiting: BTreeSet::new(),
            retain_evicted_peel:false,
            ordinary_tickets:BTreeMap::new(),
            evicted_peel_stats:[0;2],
            joint_limit:0,
            joint_grace_ticks:0,
            joint_coalesce:false,
            joint_partial:false,
            joint_quiet:false,
            joint_search_stats:[0;4],
            joint_waiting:BTreeSet::new(),
            sync_profiles:CodecProfiles::default(),
            joint_stats:[0;4],
            highest_group: None,
            row_cache: BTreeMap::new(),
            stats: [0; 8],
            trace: None,
        }
    }
    /// Metadata-only optional observer: W=missing/rows, X=dropped group
    /// missing/rows, B=busy component, J=search unknown/rows, L=clipped,
    /// S/s=peel/joint submit, D/d=peel/joint completion, Z=retired.
    pub fn set_trace(&mut self, trace: fn(char,u64,usize,usize)) {
        self.trace = Some(trace);
    }
    fn trace(&self, kind:char, id:u64, a:usize, b:usize) {
        if let Some(trace)=self.trace {trace(kind,id,a,b);}
    }
    pub fn stats(&self) -> [u64; 8] { self.stats }
    pub fn gap_cache_stats(&self) -> (u64, usize) { (self.gap_skips, self.confirmed_gaps.len()) }
    /// Call after any actual receive admission, including recovered data.
    /// A partially filled source must be checked again, not assumed complete.
    pub fn invalidate_gap_range(&mut self, admitted: std::ops::Range<u64>) {
        if admitted.start >= admitted.end || self.confirmed_gaps.is_empty() { return; }
        let lo = Source { offset: admitted.start.saturating_sub(self.max_source_len), len: 0, checksum: 0 };
        let hi = Source { offset: admitted.end, len: 0, checksum: 0 };
        let invalidated: Vec<_> = self.confirmed_gaps.range(lo..hi)
            .filter(|s| s.end().is_some_and(|end| end > admitted.start)).cloned().collect();
        for source in invalidated { self.confirmed_gaps.remove(&source); }
    }
    pub fn enable_peeling(&mut self) -> bool {
        if !self.groups.is_empty() {return false;}
        self.peeling=true; true
    }
    pub fn enable_async_peeling(&mut self,limit:usize)->bool{
        if !self.groups.is_empty()||!self.peeling{return false;}
        self.peel_worker=PeelWorker::new(limit);self.peel_worker.is_some()
    }
    pub fn retain_evicted_peel_results(&mut self)->bool {
        if !self.groups.is_empty()||self.peel_worker.is_none(){return false;}
        self.retain_evicted_peel=true;true
    }
    pub fn evicted_peel_stats(&self)->[u64;2]{self.evicted_peel_stats}
    pub fn async_result_ready(&self)->bool{self.peel_worker.as_ref().is_some_and(|w|w.ready.load(Ordering::Acquire)!=0)}
    pub fn enable_joint_rescue(&mut self,limit:usize)->bool {
        if !self.groups.is_empty()||self.peel_worker.is_none()||limit<2{return false;}
        self.joint_limit=limit;true
    }
    /// Let ordinary rows and cheap group solves settle before optional
    /// cross-window graph discovery. Measured in the caller's tick domain.
    pub fn set_joint_grace(&mut self,ticks:u64)->bool {
        if !self.groups.is_empty() || self.joint_limit==0{return false;}
        self.joint_grace_ticks=ticks;true
    }
    pub fn set_joint_coalesce(&mut self,enabled:bool)->bool {
        if !self.groups.is_empty() || self.joint_limit==0{return false;}
        self.joint_coalesce=enabled;true
    }
    /// A rank-deficient component may still uniquely determine some sources.
    /// Optional exact-solve experiment; the existing component bound, worker
    /// budget, checksum verification and generation checks remain unchanged.
    pub fn set_joint_partial(&mut self,enabled:bool)->bool {
        if !self.groups.is_empty() || self.joint_limit==0{return false;}
        self.joint_partial=enabled;true
    }
    /// Coalesce complete components and wait for the configured grace since
    /// the last actual row/source change, not since the first parity row.
    /// Unchanged complete components do not requeue after a zero-result job.
    pub fn set_joint_quiet(&mut self,enabled:bool)->bool {
        if !self.groups.is_empty() || self.joint_limit==0{return false;}
        self.joint_quiet=enabled;
        if enabled {self.joint_coalesce=true;}
        true
    }
    fn joint_due(&self,id:u64,now:u64)->bool {
        self.groups.get(&id).is_none_or(|g|now.saturating_sub(
            if self.joint_quiet {g.joint_changed}else{g.first_seen}
        )>=self.joint_grace_ticks && (!self.joint_quiet || now>=g.joint_retry_at))
    }
    pub fn joint_search_stats(&self)->[u64;4]{self.joint_search_stats}
    pub fn joint_stats(&self)->[u64;4]{self.joint_stats}
    pub fn async_pending(&self)->bool{self.peel_worker.as_ref().is_some_and(|w|w.inflight!=0||!self.peel_waiting.is_empty()||!self.joint_waiting.is_empty())}
    pub fn async_stats(&self)->Option<([u64;11],[u64;6],usize,usize)>{let w=self.peel_worker.as_ref()?;Some((w.stats,w.turnaround,w.inflight,self.peel_waiting.len()))}
    pub fn pending_rows(&self) -> usize {
        if self.peeling { self.peel_pending } else { self.basis.len() }
    }
    pub fn known_sources(&self) -> usize {
        self.known.len()
    }
    pub fn retained_groups(&self) -> usize {
        self.groups.len()
    }
    fn remove_group(&mut self, id: u64) -> bool {
        let Some(g) = self.groups.remove(&id) else { return false; };
        if self.trace.is_some() && let Some(rows)=g.peel_parity.as_ref() {
            let missing=g.geometry.sources.iter().filter(|s|!self.known.contains_key(*s)).count();
            self.trace('X',id,missing,rows.iter().flatten().count());
        }
        self.expiry.remove(&(g.first_seen, id));
        self.peel_waiting.remove(&id);
        self.joint_waiting.remove(&id);
        if g.peel_parity.is_some() {self.peel_pending-=1;}
        let mut lost_source = false;
        for s in &g.geometry.sources {
            if self.peeling && let Some(ids)=self.peel_groups.get_mut(s) {
                ids.remove(&id); if ids.is_empty(){self.peel_groups.remove(s);}
            }
            let key = (s.offset, s.len);
            let entry = self.source_refs.get_mut(&key).expect("live group source reference");
            debug_assert_eq!(entry.0, s.checksum);
            entry.1 -= 1;
            if entry.1 == 0 {
                self.source_refs.remove(&key);
                self.known.remove(s);
                self.confirmed_gaps.remove(s);
                lost_source = true;
            }
        }
        lost_source
    }
    fn remove_row(&mut self, pivot: &Source) -> Option<Row> {
        let row = self.basis.remove(pivot)?;
        for source in row.coeff.keys() {
            let pivots = self.by_source.get_mut(source).expect("basis source index");
            pivots.remove(pivot);
            if pivots.is_empty() { self.by_source.remove(source); }
        }
        Some(row)
    }
    fn insert_row(&mut self, pivot: Source, row: Row) {
        debug_assert!(!self.basis.contains_key(&pivot));
        for source in row.coeff.keys() {
            self.by_source.entry(source.clone()).or_default().insert(pivot.clone());
        }
        self.basis.insert(pivot,row);
    }
    fn trim_sources(&mut self) {
        let refs = &self.source_refs;
        let active = |s: &Source| refs.get(&(s.offset,s.len)).is_some_and(|&(crc,_)| crc == s.checksum);
        // A pruned unknown may appear in existing equations. Discard such
        // equations, never delete its coefficient and invent new information.
        let stale: Vec<_> = self.basis.iter().filter(|(s,row)| !active(s) || !row.coeff.keys().all(active)).map(|(s,_)|s.clone()).collect();
        self.stats[6] += stale.len() as u64;
        for s in stale { self.remove_row(&s); }
    }
    pub fn expire(&mut self, now: u64) {
        let mut trimmed = false;
        while let Some(&(at,id)) = self.expiry.first() {
            if now.saturating_sub(at) < self.limits.ttl_ticks { break; }
            trimmed |= self.remove_group(id);
            self.stats[4] += 1;
        }
        if trimmed { self.trim_sources(); }
    }
    fn discard_optional_state(&mut self) {
        self.stats[7] += 1;
        self.groups.clear();
        self.source_refs.clear();
        self.expiry.clear();
        self.known.clear();
        self.confirmed_gaps.clear();
        self.basis.clear();
        self.by_source.clear();
        self.peel_groups.clear();
        self.peel_pending=0;
        self.peel_waiting.clear();
        self.ordinary_tickets.clear();
        self.joint_waiting.clear();
        self.max_source_len = 0;
        // Preserve highest group for bounded stale/replay filtering.
    }
    fn register(&mut self, now: u64, frame: &Frame<'_>) -> Result<bool, WireError> {
        if self.limits.max_groups == 0
            || self.limits.ttl_ticks == 0
            || frame.geometry.sources.len() > self.limits.max_sources
        {
            self.stats[3] += 1;
            return Ok(false);
        }
        let id = frame.geometry.group;
        let high = self.highest_group.map_or(id, |h| h.max(id));
        if high.saturating_sub(id) >= self.limits.max_groups as u64 {
            self.stats[2] += 1;
            return Ok(false);
        }
        let fingerprint = crc32(frame.payload);
        if let Some(group) = self.groups.get_mut(&id) {
            if group.geometry != frame.geometry {
                return Err(WireError::Conflict);
            }
            if let Some(old) = group.parity_fingerprints[frame.index] {
                return if old == fingerprint {
                    self.stats[1] += 1;
                    Ok(false)
                } else {
                    Err(WireError::Conflict)
                };
            }
            group.parity_fingerprints[frame.index] = Some(fingerprint);
            self.stats[0] += 1;
            return Ok(true);
        }
        self.highest_group = Some(high);
        // A source is identified by exact byte range and checksum. Different
        // checksum for the same range is not a new independent equation.
        for s in &frame.geometry.sources {
            if self.source_refs.get(&(s.offset,s.len)).is_some_and(|&(crc,_)| crc != s.checksum) {
                return Err(WireError::Conflict);
            }
        }
        let mut parity_fingerprints = vec![None; usize::from(frame.geometry.r)];
        parity_fingerprints[frame.index] = Some(fingerprint);
        for source in &frame.geometry.sources {
            self.max_source_len = self.max_source_len.max(u64::from(source.len));
            self.source_refs.entry((source.offset,source.len)).or_insert((source.checksum,0)).1 += 1;
            if self.peeling {self.peel_groups.entry(source.clone()).or_default().insert(id);}
        }
        if self.peeling {self.peel_pending+=1;}
        self.expiry.insert((now,id));
        self.groups.insert(
            id,
            Group {
                geometry: frame.geometry.clone(),
                first_seen: now,
                parity_fingerprints,
                peel_parity: self.peeling.then(||vec![None;usize::from(frame.geometry.r)]),
                peel_job: None,
                joint_stamp: None,
                joint_changed: now,
                joint_checked: false,
                joint_retry_at: 0,
            },
        );
        let mut trimmed = false;
        while let Some((&old,_)) = self.groups.first_key_value() {
            if high.saturating_sub(old) < self.limits.max_groups as u64
                && self.groups.len() <= self.limits.max_groups
                && self.source_refs.len() <= self.limits.max_sources { break; }
            trimmed |= self.remove_group(old);
            self.stats[5] += 1;
        }
        if trimmed { self.trim_sources(); }
        let accepted = self.groups.contains_key(&id);
        self.stats[if accepted {0} else {3}] += 1;
        Ok(accepted)
    }
    fn subtract(&self, target: &mut Row, other: &Row, scale: u8) -> Result<(), WireError> {
        for (s, &w) in &other.coeff {
            let v = target.coeff.get(s).copied().unwrap_or(0) ^ self.field.multiply(scale, w);
            if v == 0 {
                target.coeff.remove(s);
            } else {
                target.coeff.insert(s.clone(), v);
            }
        }
        if target.rhs.len() < other.rhs.len() {
            target.rhs.resize(other.rhs.len(), 0);
        }
        self.field
            .mul_add(scale, &other.rhs, &mut target.rhs[..other.rhs.len()])?;
        Ok(())
    }
    fn eliminate(&mut self, mut row: Row) -> Result<Vec<Recovered>, WireError> {
        // Rows are in reduced echelon form; existing pivot rows contain
        // no other existing pivots. Iterate the incoming sparse row, not
        // every retained equation. The loop is conservative even if a
        // future implementation introduces a pivot during subtraction.
        while let Some((source,c)) = row.coeff.iter().find_map(|(s,&c)| self.basis.contains_key(s).then(||(s.clone(),c))) {
            self.subtract(&mut row, &self.basis[&source], c)?;
        }
        let Some((s, &lead)) = row.coeff.first_key_value() else {
            if row.rhs.iter().any(|&x| x != 0) {
                return Err(WireError::Integrity);
            }
            return Ok(vec![]);
        };
        let pivot = s.clone();
        let scale = self.field.inverse(lead).ok_or(WireError::Integrity)?;
        if scale != 1 {
            for v in row.coeff.values_mut() {
                *v = self.field.multiply(scale, *v);
            }
            let mut rhs = vec![0; row.rhs.len()];
            self.field.scale(scale, &row.rhs, &mut rhs)?;
            row.rhs = rhs;
        }
        // Existing pivots don't occur in the new row. Eliminate the new pivot
        // from all old rows using exactly the same full-payload GF8 operation.
        let affected = self.by_source.get(&pivot).cloned().unwrap_or_default();
        let mut solved = Vec::new();
        for old in affected {
            let mut existing = self.remove_row(&old).expect("coefficient index references live row");
            let c = existing.coeff[&pivot];
            self.subtract(&mut existing, &row, c)?;
            if existing.coeff.len() == 1 { solved.push(old.clone()); }
            self.insert_row(old, existing);
        }
        if row.coeff.len() == 1 { solved.push(pivot.clone()); }
        self.insert_row(pivot, row);
        // Preserve the previous deterministic sorted recovery order.
        solved.sort_unstable();
        // Validate every solved candidate before returning ANY to the socket.
        let mut out = vec![];
        for s in solved {
            let row = self.remove_row(&s).unwrap();
            let n = usize::from(s.len);
            if row.rhs.len() < n
                || row.rhs[n..].iter().any(|&b| b != 0)
                || !s.matches(&row.rhs[..n])
            {
                return Err(WireError::Integrity);
            }
            let bytes = row.rhs[..n].to_vec();
            if let Some(old) = self.known.get(&s) {
                if old != &bytes {
                    return Err(WireError::Integrity);
                }
            } else {
                self.known.insert(s.clone(), bytes.clone());
                out.push(Recovered {
                    offset: s.offset,
                    bytes,
                });
            }
        }
        Ok(out)
    }
    fn peel_mark_known(&mut self, now:u64, source: Source, bytes: Vec<u8>, work: &mut BTreeSet<u64>) {
        self.confirmed_gaps.remove(&source);
        if self.known.contains_key(&source) {return;}
        if let Some(ids)=self.peel_groups.get(&source) {
            work.extend(ids.iter().copied());
            if self.joint_quiet {
                for id in ids {
                    if let Some(g)=self.groups.get_mut(id) {
                        g.joint_changed=now;
                        g.joint_checked=false;
                        g.joint_retry_at=0;
                    }
                }
            }
        }
        self.known.insert(source,bytes);
    }
    fn peel_done(&mut self,id:u64) {
        self.joint_waiting.remove(&id);
        if let Some(g)=self.groups.get_mut(&id) && g.peel_parity.take().is_some(){self.peel_pending-=1;self.trace('Z',id,0,0);}
    }
    fn merge_peel(&mut self,now:u64,id:u64,solved:Vec<(Source,Vec<u8>)>,work:&mut BTreeSet<u64>,out:&mut Vec<Recovered>)->Result<(),WireError>{
        // Worker candidates are immutable, verified-by-CRC data. Recheck
        // against any newly admitted source before publishing any result.
        for (source,data) in &solved {
            if !source.matches(data)||self.known.get(source).is_some_and(|old|old!=data){return Err(WireError::Integrity);}
        }
        self.peel_done(id);
        for (source,data) in solved {
            if !self.known.contains_key(&source){out.push(Recovered{offset:source.offset,bytes:data.clone()});self.peel_mark_known(now,source,data,work);}
        }
        Ok(())
    }
    fn merge_evicted_peel(&mut self,now:u64,solved:Vec<(Source,Vec<u8>)>,work:&mut BTreeSet<u64>,out:&mut Vec<Recovered>)->Result<(),WireError>{
        // A job owns its authenticated geometry, parity and known shards.
        // Capacity eviction removes cache references, not those immutable
        // inputs. A reset or expired ticket cannot reach this path. Verify
        // against any *current* geometry before returning a candidate to
        // the caller's real absolute-range admission.
        for (source,data) in &solved {
            if !source.matches(data)||self.known.get(source).is_some_and(|old|old!=data)
                || self.source_refs.get(&(source.offset,source.len)).is_some_and(|&(crc,_)|crc!=source.checksum) {
                return Err(WireError::Integrity);
            }
        }
        self.evicted_peel_stats[0]+=1;
        for (source,data) in solved {
            if self.known.contains_key(&source){continue;}
            self.evicted_peel_stats[1]+=1;
            // No orphan known entries: only retain data associated with
            // currently live descriptors. A candidate with no live group
            // is still useful to the transport if its gap remains valid.
            if self.source_refs.contains_key(&(source.offset,source.len)){
                out.push(Recovered{offset:source.offset,bytes:data.clone()});
                self.peel_mark_known(now,source,data,work);
            }else{
                out.push(Recovered{offset:source.offset,bytes:data});
            }
        }
        Ok(())
    }
    fn try_joint_rescue(&mut self,now:u64,seed:u64) {
        if self.joint_limit==0||self.peel_worker.as_ref().is_none_or(|w|!w.room()){return;}
        self.joint_search_stats[0]+=1;
        let mut queue=std::collections::VecDeque::from([seed]);
        let mut queued=BTreeSet::from([seed]);
        let mut seen=BTreeSet::new();let mut ids=BTreeSet::new();let mut unknown=BTreeSet::new();let mut all_sources=BTreeSet::new();let mut rows=0usize;
        let mut clipped=false;
        while let Some(id)=queue.pop_front(){
            if !seen.insert(id){self.joint_search_stats[2]+=1;continue;}
            self.joint_search_stats[1]+=1;
            let Some(g)=self.groups.get(&id) else{continue;};let Some(parity)=g.peel_parity.as_ref()else{continue;};
            // Leave components with an ordinary fast solve already in flight
            // to that job. Do not enqueue duplicate work on the same sources.
            if g.peel_job.is_some(){self.trace('B',seed,id as usize,0);return;}
            let missing:Vec<_>=g.geometry.sources.iter().filter(|s|!self.known.contains_key(*s)).cloned().collect();
            if missing.is_empty(){continue;}
            if ids.len()>=self.joint_limit||all_sources.len()+g.geometry.sources.iter().filter(|s|!all_sources.contains(*s)).count()>self.joint_limit {
                clipped=true;
                self.joint_stats[3]+=1;continue;
            }
            let n=parity.iter().flatten().count();if n==0{continue;}
            ids.insert(id);rows+=n;all_sources.extend(g.geometry.sources.iter().cloned());
            for s in missing {
                if unknown.insert(s.clone()) {
                    if let Some(groups)=self.peel_groups.get(&s){
                        if self.joint_coalesce {
                            for &next in groups {
                                if queued.insert(next){queue.push_back(next);}
                                else{self.joint_search_stats[2]+=1;}
                            }
                        }else{queue.extend(groups.iter().copied());}
                    }
                }
            }
        }
        if self.joint_quiet && !clipped {
            let due=ids.iter().filter_map(|id|self.groups.get(id))
                .map(|g|g.joint_changed.saturating_add(self.joint_grace_ticks))
                .max().unwrap_or(now);
            if now<due {
                // Defer all current members, keeping their candidate IDs
                // so a real head can still trigger the next search. A new
                // row/source clears its own retry deadline.
                for id in &ids {
                    if let Some(g)=self.groups.get_mut(id){g.joint_retry_at=due;}
                }
                self.joint_waiting.insert(seed);
                return;
            }
            for id in &ids {
                if let Some(g)=self.groups.get_mut(id){g.joint_checked=true;}
            }
        }
        // With a complete component, every pending member observes the
        // same equations. One search suffices until a new row/source is
        // admitted. Never suppress a neighboring seed after a clipped search:
        // its bounded component may be different. Future changes requeue
        // touched groups via peel_solve/peel_mark_known.
        if self.joint_coalesce && !clipped {
            for id in &ids {
                if self.joint_waiting.remove(id){self.joint_search_stats[3]+=1;}
            }
        }
        self.trace('J',seed,unknown.len(),rows);
        if clipped {self.trace('L',seed,all_sources.len(),ids.len());}
        if ids.len()<2||(!self.joint_partial && rows<unknown.len()){return;}
        // Stable component signature regardless of which member was the
        // trigger; an unsuccessful rank attempt is not repeated without
        // a changed group, new parity, or newly known source.
        let mut stamp=0x9e3779b97f4a7c15u64;
        for &id in &ids {
            let g=&self.groups[&id];let n=g.peel_parity.as_ref().unwrap().iter().flatten().count();
            let missing=g.geometry.sources.iter().filter(|s|!self.known.contains_key(*s)).count();
            stamp=stamp.wrapping_mul(0x100000001b3)^id.wrapping_mul(131).wrapping_add(n as u64).wrapping_add((missing as u64)<<32);
        }
        if ids.iter().all(|id|self.groups[id].joint_stamp==Some(stamp)){return;}
        let mut groups=vec![];let mut known=BTreeMap::new();
        for &id in &ids {
            let g=&self.groups[&id];let parity=g.peel_parity.as_ref().unwrap().clone();
            for s in &g.geometry.sources {if let Some(bytes)=self.known.get(s){known.entry(s.clone()).or_insert_with(||bytes.clone());}}
            groups.push((id,g.geometry.clone(),parity));
        }
        let geometry=groups[0].1.clone();
        let job=PeelJob{id:seed,nonce:0,geometry,missing:vec![],shards:vec![],enqueued:std::time::Instant::now(),joint:Some(JointInput{groups,known})};
        if let Some(nonce)=self.peel_worker.as_mut().unwrap().try_submit(job){
            self.joint_stats[0]+=1;
            for id in ids {
                self.trace('s',id,nonce as usize,unknown.len());
                let g=self.groups.get_mut(&id).unwrap();g.peel_job=Some(nonce);g.joint_stamp=Some(stamp);
                if self.joint_coalesce && self.joint_waiting.remove(&id){self.joint_search_stats[3]+=1;}
            }
        }
    }
    fn peel_solve(&mut self,now:u64,mut work:BTreeSet<u64>) -> Result<Vec<Recovered>,WireError> {
        let mut out=vec![];let mut joint_candidates=BTreeSet::new();
        while let Some(id)=work.pop_first() {
            let Some(g)=self.groups.get(&id) else {continue;};
            let Some(parity)=g.peel_parity.as_ref() else {continue;};
            if g.peel_job.is_some(){
                if self.joint_coalesce{self.joint_waiting.remove(&id);}
                continue;
            }
            let missing:Vec<_>=g.geometry.sources.iter().enumerate().filter_map(|(i,s)|(!self.known.contains_key(s)).then_some(i)).collect();
            if self.trace.is_some(){self.trace('W',id,missing.len(),parity.iter().flatten().count());}
            if missing.is_empty(){self.peel_done(id);self.peel_waiting.remove(&id);continue;}
            if parity.iter().flatten().count()<missing.len(){if self.joint_limit!=0 && (!self.joint_quiet || !g.joint_checked){joint_candidates.insert(id);}continue;}
            if self.joint_coalesce{self.joint_waiting.remove(&id);}
            if self.peel_worker.as_ref().is_some_and(|w|!w.room()) {self.peel_waiting.insert(id);continue;}
            let width=usize::from(g.geometry.width);
            let mut shards:Vec<_>=g.geometry.sources.iter().map(|s|self.known.get(s).map(|b|{let mut b=b.clone();b.resize(width,0);b})).collect();
            shards.extend(parity.iter().cloned());
            let job=PeelJob{id,nonce:0,geometry:g.geometry.clone(),missing,shards,enqueued:std::time::Instant::now(),joint:None};
            if let Some(w)=self.peel_worker.as_mut(){
                if let Some(nonce)=w.try_submit(job){
                    if self.retain_evicted_peel{self.ordinary_tickets.insert(nonce,(id,self.groups[&id].first_seen));}
                    self.trace('S',id,nonce as usize,0);self.groups.get_mut(&id).unwrap().peel_job=Some(nonce);self.peel_waiting.remove(&id);
                }
                else{self.peel_waiting.insert(id);}
            }else{
                let solved=solve_peel(job,&mut self.sync_profiles).solved?;self.merge_peel(now,id,solved,&mut work,&mut out)?;
            }
        }
        self.joint_waiting.extend(joint_candidates);
        Ok(out)
    }
    pub fn service_async_peeling(&mut self,now:u64)->Result<Vec<Recovered>,WireError>{self.service_async_peeling_budget(now,200)}
    pub fn service_async_peeling_budget(&mut self,now:u64,budget_us:u64)->Result<Vec<Recovered>,WireError>{
        self.expire(now);
        if self.peel_worker.is_none(){return Ok(vec![]);}
        let result=(|| {
            let begin=std::time::Instant::now();
            let mut work=std::mem::take(&mut self.peel_waiting);let mut out=vec![];
            while let Some(result)=self.peel_worker.as_mut().unwrap().try_complete(){
                if result.joint_ids.is_empty(){
                    let current=self.groups.get(&result.id).is_some_and(|g|g.peel_job==Some(result.nonce)&&g.peel_parity.is_some());
                    let ticket=self.ordinary_tickets.remove(&result.nonce);
                    if current {self.trace('D',result.id,result.nonce as usize,result.solved.as_ref().map_or(0,Vec::len));self.groups.get_mut(&result.id).unwrap().peel_job=None;self.merge_peel(now,result.id,result.solved?,&mut work,&mut out)?;}
                    else if ticket.is_some_and(|(id,at)|id==result.id && now.saturating_sub(at)<self.limits.ttl_ticks) {
                        self.trace('e',result.id,result.nonce as usize,result.solved.as_ref().map_or(0,Vec::len));
                        self.merge_evicted_peel(now,result.solved?,&mut work,&mut out)?;
                    }else{self.peel_worker.as_mut().unwrap().stats[3]+=1;}
                }else{
                    let mut current=false;
                    for id in result.joint_ids {
                        self.trace('d',id,result.nonce as usize,result.solved.as_ref().map_or(0,Vec::len));
                        if let Some(g)=self.groups.get_mut(&id) && g.peel_job==Some(result.nonce){g.peel_job=None;current=true;work.insert(id);}
                    }
                    if current {
                        self.joint_stats[1]+=1;
                        let solved=result.solved?;
                        for (source,data) in &solved{if !source.matches(data)||self.known.get(source).is_some_and(|old|old!=data){return Err(WireError::Integrity);}}
                        for (source,data) in solved {
                            if self.source_refs.get(&(source.offset,source.len)).is_some_and(|&(crc,_)|crc==source.checksum)&&!self.known.contains_key(&source){
                                self.joint_stats[2]+=1;out.push(Recovered{offset:source.offset,bytes:data.clone()});self.peel_mark_known(now,source,data,&mut work);
                            }
                        }
                    }else{self.peel_worker.as_mut().unwrap().stats[3]+=1;}
                }
                if begin.elapsed().as_micros()>=u128::from(budget_us) {break;}
            }
            out.extend(self.peel_solve(now,work)?);
            // Graph discovery also stays out of the ordinary receive hot
            // path. Only the idle/egress service runs one bounded search.
            if budget_us>=200 {self.service_due_joint(now);}
            Ok(out)
        })();
        if result.is_err(){self.discard_optional_state();}
        result
    }
    /// Service one eligible joint graph without draining unrelated worker
    /// results. The expensive payload solve still runs asynchronously.
    /// A reactor may call this at a cooperative receive cadence so an active
    /// ingress stream cannot starve all cross-window graph discovery.
    pub fn service_due_joint(&mut self,now:u64)->bool {
        if self.peel_worker.as_ref().is_none_or(|w|!w.room()){return false;}
        let id=if self.joint_quiet {
            self.joint_waiting.iter().copied().find(|&id|self.joint_due(id,now))
        } else {
            self.joint_waiting.first().copied().filter(|&id|self.joint_due(id,now))
        };
        let Some(id)=id else{return false;};
        self.joint_waiting.remove(&id);
        self.try_joint_rescue(now,id);
        true
    }
    /// Prioritize a source that spans the actual contiguous receive frontier.
    /// Other pending components still use the ordinary idle service.
    pub fn service_due_joint_at(&mut self,now:u64,offset:u64)->bool {
        if self.joint_waiting.is_empty() || self.peel_worker.as_ref().is_none_or(|w|!w.room()){
            return false;
        }
        let lo=Source{offset:offset.saturating_sub(self.max_source_len),len:0,checksum:0};
        let hi=Source{offset,len:u16::MAX,checksum:u32::MAX};
        let mut selected=None;
        for (source,ids) in self.peel_groups.range(lo..=hi) {
            if !source.end().is_some_and(|end|end>offset)||self.known.contains_key(source){continue;}
            for &id in ids {
                if self.joint_waiting.contains(&id)&&self.joint_due(id,now)
                {
                    selected=Some(selected.map_or(id,|old:u64|old.min(id)));
                }
            }
        }
        let Some(id)=selected else{return false;};
        self.joint_waiting.remove(&id);
        self.try_joint_rescue(now,id);
        true
    }
    fn peel_refresh(&mut self, now:u64, active:impl IntoIterator<Item=Source>,mut lookup:impl FnMut(&Source)->SourceLookup,mut work:BTreeSet<u64>)->Result<Vec<Recovered>,WireError>{
        for s in active {
            if self.known.contains_key(&s){continue;}
            if self.confirmed_gaps.contains(&s){self.gap_skips=self.gap_skips.saturating_add(1);continue;}
            match lookup(&s) {
                SourceLookup::Available(bytes) if s.matches(&bytes) => self.peel_mark_known(now,s,bytes,&mut work),
                SourceLookup::Gap => { self.confirmed_gaps.insert(s); }
                _ => {} // checksum mismatches and retryable misses never become cached gaps
            }
        }
        self.peel_solve(now,work)
    }
    fn refresh_inner(
        &mut self,
        active: impl IntoIterator<Item = Source>,
        mut lookup: impl FnMut(&Source) -> Option<Vec<u8>>,
    ) -> Result<Vec<Recovered>, WireError> {
        let mut recovered = vec![];
        for s in active {
            if self.known.contains_key(&s) {
                continue;
            }
            let Some(bytes) = lookup(&s).filter(|b| s.matches(b)) else {
                continue;
            };
            self.known.insert(s.clone(), bytes.clone());
            // A newly admitted ordinary repair is a singleton equation. It
            // may unlock other rows but isn't itself reported as FEC repair.
            if self.by_source.contains_key(&s) {
                recovered.extend(self.eliminate(Row {
                    coeff: BTreeMap::from([(s, 1)]),
                    rhs: bytes,
                })?);
            }
        }
        Ok(recovered)
    }
    /// Retry after actual ordinary RX storage admission. Caller must still
    /// feed returned data through existing gap-only receive admission.
    pub fn refresh(
        &mut self,
        now: u64,
        lookup: impl FnMut(&Source) -> Option<Vec<u8>>,
    ) -> Result<Vec<Recovered>, WireError> {
        self.refresh_range(now, 0..u64::MAX, lookup)
    }

    /// Only a source intersecting newly admitted data can become complete
    /// through this admission. Cold SSD misses stay optional erasures.
    pub fn refresh_range(
        &mut self,
        now: u64,
        admitted: std::ops::Range<u64>,
        mut lookup: impl FnMut(&Source) -> Option<Vec<u8>>,
    ) -> Result<Vec<Recovered>, WireError> {
        self.refresh_range_classified(now, admitted, |source| SourceLookup::from_option(lookup(source)))
    }

    pub fn refresh_range_classified(
        &mut self, now: u64, admitted: std::ops::Range<u64>,
        mut lookup: impl FnMut(&Source) -> SourceLookup,
    ) -> Result<Vec<Recovered>, WireError> {
        self.expire(now);
        self.invalidate_gap_range(admitted.clone());
        let lo = Source { offset: admitted.start.saturating_sub(self.max_source_len), len: 0, checksum: 0 };
        let hi = Source { offset: admitted.end, len: 0, checksum: 0 };
        let active: Vec<_> = if admitted.start < admitted.end {
            if self.peeling {self.peel_groups.range(lo..hi).map(|(s,_)|s).filter(|s|s.end().is_some_and(|end|end>admitted.start)).cloned().collect()}
            else {self.by_source.range(lo..hi).map(|(s,_)| s).filter(|s| s.end().is_some_and(|end| end > admitted.start)).cloned().collect()}
        } else { vec![] };
        let result = if self.peeling {self.peel_refresh(now,active,lookup,BTreeSet::new())} else {self.refresh_inner(active, |source| lookup(source).into_option())};
        if result.is_err() {
            self.discard_optional_state();
        }
        result
    }
    /// Accept an authenticated parity frame. The frame's encoded absolute
    /// stream offsets must be authorised for the current connection.
    pub fn accept(
        &mut self,
        now: u64,
        buf: &[u8],
        admissible: impl Fn(&Source) -> bool,
        mut lookup: impl FnMut(&Source) -> Option<Vec<u8>>,
    ) -> Result<Vec<Recovered>, WireError> {
        self.accept_classified(now, buf, admissible, |source| SourceLookup::from_option(lookup(source)))
    }

    pub fn accept_classified(
        &mut self, now: u64, buf: &[u8], admissible: impl Fn(&Source) -> bool,
        mut lookup: impl FnMut(&Source) -> SourceLookup,
    ) -> Result<Vec<Recovered>, WireError> {
        self.expire(now);
        let frame = parse(buf, self.limits.max_frame)?;
        if !frame.geometry.sources.iter().all(admissible) {
            return Err(WireError::Geometry);
        }
        if !self.register(now, &frame)? {
            return Ok(vec![]);
        }
        if self.peeling {
            let id=frame.geometry.group;
            let Some(p)=self.groups.get_mut(&id).and_then(|g|g.peel_parity.as_mut()) else {return Ok(vec![]);};
            p[frame.index]=Some(frame.payload.to_vec());
            if self.joint_quiet {
                let g=self.groups.get_mut(&id).unwrap();
                g.joint_changed=now;
                g.joint_checked=false;
                g.joint_retry_at=0;
            }
            let result=self.peel_refresh(now,frame.geometry.sources.iter().cloned(),lookup,BTreeSet::from([id]));
            if result.is_err(){self.discard_optional_state();}
            return result;
        }
        let result = (|| {
            let g = &frame.geometry;
            // Ordinary ingress already refreshes older unresolved rows. Only
            // query this frame's relevant source ranges on parity ingress.
            let mut out = self.refresh_inner(g.sources.iter().cloned(), |source| lookup(source).into_option())?;
            let key = (g.sources.len(), usize::from(g.r));
            if !self.row_cache.contains_key(&key) {
                let codec = Gf8Codec::new(key.0, key.1, 1)?;
                let rows = (0..key.1)
                    .map(|i| codec.parity_coefficients(i).unwrap().to_vec())
                    .collect();
                if self.row_cache.len() >= self.limits.max_groups.max(1) {
                    self.row_cache.pop_first();
                }
                self.row_cache.insert(key, rows);
            }
            let coeff = &self.row_cache[&key][frame.index];
            let mut row = Row {
                coeff: BTreeMap::new(),
                rhs: frame.payload.to_vec(),
            };
            for (s, &c) in g.sources.iter().zip(coeff) {
                if c == 0 {
                    continue;
                }
                if let Some(bytes) = self.known.get(s) {
                    self.field.mul_add(c, bytes, &mut row.rhs[..bytes.len()])?;
                } else {
                    row.coeff.insert(s.clone(), c);
                }
            }
            out.extend(self.eliminate(row)?);
            Ok(out)
        })();
        if result.is_err() {
            self.discard_optional_state();
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::encode_group;
    fn fixture() -> Vec<Vec<u8>> {
        [960, 600, 720, 960, 1000]
            .into_iter()
            .enumerate()
            .map(|(i, n)| (0..n).map(|j| ((j * 71 + i * 37) % 251) as u8).collect())
            .collect()
    }
    fn refs<'a>(data: &'a [Vec<u8>], lo: usize, hi: usize) -> Vec<(u64, &'a [u8])> {
        (lo..hi)
            .map(|i| ((i * 1500) as u64, data[i].as_slice()))
            .collect()
    }
    fn limits() -> Limits {
        Limits {
            max_groups: 8,
            max_sources: 24,
            ttl_ticks: 100,
            max_frame: 1444,
        }
    }
    #[test]
    fn confirmed_gap_is_reused_across_parity_and_partial_admission() {
        let data=fixture();
        let frames=encode_group(10,&refs(&data,0,5),3,1444).unwrap();
        let other=encode_group(11,&refs(&data,1,5),1,1444).unwrap();
        let mut rx=OnlineReceiver::new(limits());
        assert!(rx.enable_peeling());
        // Four confirmed gaps keep the window underdetermined through 3 rows.
        let mut calls=[0;5];
        let mut lookup=|s:&Source| {
            let i=(s.offset/1500) as usize;calls[i]+=1;
            if i==0 {SourceLookup::Available(data[i].clone())} else {SourceLookup::Gap}
        };
        rx.accept_classified(1,&frames[0], |_|true,&mut lookup).unwrap();
        rx.accept_classified(2,&frames[1], |_|true,&mut lookup).unwrap();
        rx.accept_classified(3,&other[0], |_|true,&mut lookup).unwrap();
        assert_eq!(calls,[1;5]);
        assert_eq!(rx.gap_cache_stats(),(8,4));
        // Partial admission invalidates only the exact overlapping source;
        // if still incomplete it may be memoized again, never declared known.
        let mut calls=0;
        rx.refresh_range_classified(4,1500..1501, |_|{calls+=1;SourceLookup::Gap}).unwrap();
        assert_eq!(calls,1);
        // A later real admission makes the source available to all windows,
        // and lets the third row recover the remaining sources.
        rx.refresh_range_classified(5,1501..2100, |s|SourceLookup::Available(data[(s.offset/1500) as usize].clone())).unwrap();
        let out=rx.accept_classified(6,&frames[2], |_|true, |_|panic!("unmodified confirmed gaps should be skipped")).unwrap();
        assert_eq!(out.len(),3);
        for r in out {assert_eq!(r.bytes,data[(r.offset/1500) as usize]);}
        assert_eq!(rx.gap_cache_stats().1,0);
    }

    #[test]
    fn retryable_and_checksum_mismatch_are_not_gap_cached() {
        let data=fixture();
        let frames=encode_group(10,&refs(&data,0,5),2,1444).unwrap();
        let mut rx=OnlineReceiver::new(limits());assert!(rx.enable_peeling());
        rx.accept_classified(1,&frames[0], |_|true, |s| {
            if s.offset==0 {SourceLookup::Available(vec![0;usize::from(s.len)])}
            else {SourceLookup::Retryable}
        }).unwrap();
        assert_eq!(rx.gap_cache_stats(),(0,0));
        let mut calls=0;
        rx.accept_classified(2,&frames[1], |_|true, |s| {
            calls+=1;
            if s.offset<4500 {SourceLookup::Available(data[(s.offset/1500) as usize].clone())}
            else {SourceLookup::Retryable}
        }).unwrap();
        assert_eq!(calls,5);
        assert_eq!(rx.known_sources(),5);
    }

    #[test]
    fn confirmed_gap_lifetime_is_bound_to_live_descriptors() {
        let data=fixture();
        let a=encode_group(10,&refs(&data,0,3),1,1444).unwrap();
        let b=encode_group(11,&refs(&data,2,5),1,1444).unwrap();
        let mut rx=OnlineReceiver::new(Limits{max_groups:1,..limits()});assert!(rx.enable_peeling());
        rx.accept_classified(1,&a[0], |_|true, |_|SourceLookup::Gap).unwrap();
        assert_eq!(rx.gap_cache_stats(),(0,3));
        rx.accept_classified(2,&b[0], |_|true, |_|SourceLookup::Gap).unwrap();
        assert_eq!(rx.gap_cache_stats().1,3);
        assert!(rx.confirmed_gaps.iter().all(|source|source.offset>=3000));
        rx.invalidate_gap_range(3100..3200); // partial recovered admission
        assert_eq!(rx.gap_cache_stats().1,2);
        rx.expire(103);assert_eq!(rx.gap_cache_stats().1,0);
        let c=encode_group(12,&refs(&data,0,3),1,1444).unwrap();
        let mut calls=0;
        rx.accept_classified(104,&c[0], |_|true, |_|{calls+=1;SourceLookup::Gap}).unwrap();
        assert_eq!(calls,3);
        rx.discard_optional_state();assert_eq!(rx.gap_cache_stats().1,0);
    }

    #[test]
    fn source_reference_index_matches_live_groups_after_reordering_and_expiry() {
        let data = fixture();
        let mut rx = OnlineReceiver::new(Limits{ max_groups: 4, max_sources: 4, ..limits() });
        let check = |r: &OnlineReceiver| {
            let mut expected = BTreeMap::new();
            let mut expiry = BTreeSet::new();
            for (&id,g) in &r.groups {
                expiry.insert((g.first_seen,id));
                for s in &g.geometry.sources {
                    expected.entry((s.offset,s.len)).or_insert((s.checksum,0)).1 += 1;
                }
            }
            assert_eq!(r.source_refs,expected);
            assert_eq!(r.expiry,expiry);
            assert!(r.known.keys().all(|s|r.source_refs.contains_key(&(s.offset,s.len))));
            assert!(r.basis.values().all(|row|row.coeff.keys().all(|s|r.source_refs.contains_key(&(s.offset,s.len)))));
            let mut inverted = BTreeMap::<Source,BTreeSet<Source>>::new();
            for (pivot,row) in &r.basis {
                for source in row.coeff.keys() { inverted.entry(source.clone()).or_default().insert(pivot.clone()); }
            }
            assert_eq!(r.by_source,inverted);
        };
        for (at,id,lo,hi) in [(1,10,0,3),(2,12,2,5),(3,11,0,3),(5,13,1,5)] {
            let frame=encode_group(id,&refs(&data,lo,hi),1,1444).unwrap();
            rx.accept(at,&frame[0], |_|true, |d| (d.offset % 3000 != 0).then(|| data[(d.offset/1500) as usize].clone())).unwrap();
            check(&rx);
        }
        rx.expire(102); check(&rx);
        rx.expire(200); check(&rx); assert!(rx.source_refs.is_empty());
    }
    #[test]
    fn asynchronous_joint_rescue_solves_individually_underdetermined_windows() {
        let data=fixture();
        let a=encode_group(10,&refs(&data,0,4),3,1444).unwrap();
        let b=encode_group(11,&refs(&data,1,5),3,1444).unwrap();
        let ca=Gf8Codec::new(4,3,960).unwrap();let cb=Gf8Codec::new(4,3,1000).unwrap();let f=FieldOps::default();
        let (i,j)=(0..3).flat_map(|i|(0..3).map(move|j|(i,j))).find(|&(i,j)|{let x=ca.parity_coefficients(i).unwrap();let y=cb.parity_coefficients(j).unwrap();f.multiply(x[1],y[1])^f.multiply(x[2],y[0])!=0}).unwrap();
        let lookup=|s:&Source|{let i=(s.offset/1500) as usize;(![1,2].contains(&i)).then(||data[i].clone())};
        for (grace,coalesce) in [(0,false),(10,false),(0,true),(10,true)] {
            let mut rx=OnlineReceiver::new(limits()); assert!(rx.enable_peeling());assert!(rx.enable_async_peeling(2));assert!(rx.enable_joint_rescue(16));assert!(rx.set_joint_grace(grace));assert!(rx.set_joint_coalesce(coalesce));
            assert!(rx.accept(1,&a[i], |_|true,lookup).unwrap().is_empty());assert!(rx.accept(2,&b[j], |_|true,lookup).unwrap().is_empty());
            if grace>0 {
                assert!(rx.service_async_peeling(10).unwrap().is_empty());
                assert_eq!(rx.joint_stats()[0],0);
                assert!(rx.async_pending());
            }
            let deadline=std::time::Instant::now()+std::time::Duration::from_secs(2);let mut out=vec![];
            while rx.async_pending(){out.extend(rx.service_async_peeling(3+grace).unwrap());assert!(std::time::Instant::now()<deadline);std::thread::yield_now();}
            out.sort_by_key(|r|r.offset);assert_eq!(out,vec![Recovered{offset:1500,bytes:data[1].clone()},Recovered{offset:3000,bytes:data[2].clone()}]);
            assert_eq!(rx.joint_stats()[0],1);assert_eq!(rx.joint_stats()[1],1);assert_eq!(rx.joint_stats()[2],2);
        }
    }
    #[test]
    fn underdetermined_component_can_still_uniquely_recover_a_source() {
        let data=fixture();
        // k=3 row0 is XOR. A: known0 + x + y. B: x + y + z.
        // Subtract the two equations to recover z, despite rank 2 < 3 unknowns.
        let a=encode_group(10,&refs(&data,0,3),1,1444).unwrap();
        let b=encode_group(11,&refs(&data,1,4),1,1444).unwrap();
        let lookup=|s:&Source|(s.offset==0).then(||data[0].clone());
        for partial in [false,true] {
            let mut rx=OnlineReceiver::new(limits());assert!(rx.enable_peeling());
            assert!(rx.enable_async_peeling(2));assert!(rx.enable_joint_rescue(16));
            assert!(rx.set_joint_partial(partial));assert!(rx.set_joint_grace(5));
            assert!(rx.accept(1,&a[0], |_|true,lookup).unwrap().is_empty());
            assert!(rx.accept(2,&b[0], |_|true,lookup).unwrap().is_empty());
            assert!(!rx.service_due_joint(5));
            assert!(!rx.service_due_joint_at(7,6000)); // no source at frontier
            if partial {
                assert!(rx.service_due_joint_at(7,4500)); // actual missing z
            } else {
                assert!(rx.service_due_joint(6)); // works without an egress poll
            }
            let deadline=std::time::Instant::now()+std::time::Duration::from_secs(2);
            let mut out=vec![];
            while rx.async_pending(){
                out.extend(rx.service_async_peeling(7).unwrap());
                assert!(std::time::Instant::now()<deadline);
                std::thread::yield_now();
            }
            if partial {assert_eq!(out,vec![Recovered{offset:4500,bytes:data[3].clone()}]);}
            else {assert!(out.is_empty());}
        }
    }
    #[test]
    fn quiet_joint_waits_for_last_actual_change_and_skips_unchanged_component() {
        let data=fixture();
        let a=encode_group(10,&refs(&data,0,4),3,1444).unwrap();
        let b=encode_group(11,&refs(&data,1,5),3,1444).unwrap();
        let lookup=|s:&Source|{let i=(s.offset/1500) as usize;(![1,2,3].contains(&i)).then(||data[i].clone())};
        let mut rx=OnlineReceiver::new(limits());assert!(rx.enable_peeling());
        assert!(rx.enable_async_peeling(2));assert!(rx.enable_joint_rescue(16));
        assert!(rx.set_joint_grace(5));assert!(rx.set_joint_quiet(true));
        rx.accept(1,&a[0], |_|true,lookup).unwrap();
        rx.accept(4,&b[0], |_|true,lookup).unwrap();
        // Group10 has aged, but neighbor changed at tick 4. Keep both
        // pending so head service can still choose group11.
        assert!(rx.service_due_joint(6));
        assert_eq!(rx.joint_waiting, BTreeSet::from([10,11]));
        assert!(!rx.service_due_joint_at(8,3000));
        assert!(rx.service_due_joint_at(9,3000));
        assert!(rx.joint_waiting.is_empty());
        assert_eq!(rx.joint_stats()[0],0); // two rows, three unknowns
        rx.peel_solve(10,BTreeSet::from([10,11])).unwrap();
        assert!(rx.joint_waiting.is_empty()); // no mutation, no requeue
        // A genuinely new equation invalidates the checked state.
        rx.accept(11,&a[1], |_|true,lookup).unwrap();
        assert!(rx.joint_waiting.contains(&10));
        assert!(!rx.service_due_joint(15));
        assert!(rx.service_due_joint(16));
        let deadline=std::time::Instant::now()+std::time::Duration::from_secs(2);
        while rx.async_pending(){
            rx.service_async_peeling(21).unwrap();
            assert!(std::time::Instant::now()<deadline);
            std::thread::yield_now();
        }
        assert_eq!(rx.joint_stats()[0],1);
    }
    #[test]
    fn quiet_joint_new_neighbor_reopens_a_checked_component() {
        let data=fixture();
        let a=encode_group(10,&refs(&data,0,4),3,1444).unwrap();
        let b=encode_group(11,&refs(&data,1,5),3,1444).unwrap();
        let codec=Gf8Codec::new(4,3,960).unwrap();
        let cb=Gf8Codec::new(4,3,1000).unwrap();
        let f=FieldOps::default();
        let (i,j)=(0..3).flat_map(|i|(0..3).map(move|j|(i,j))).find(|&(i,j)|{
            let x=codec.parity_coefficients(i).unwrap();let y=cb.parity_coefficients(j).unwrap();
            f.multiply(x[1],y[1])^f.multiply(x[2],y[0])!=0
        }).unwrap();
        let lookup=|s:&Source|{let i=(s.offset/1500) as usize;(![1,2].contains(&i)).then(||data[i].clone())};
        let mut rx=OnlineReceiver::new(limits());assert!(rx.enable_peeling());
        assert!(rx.enable_async_peeling(2));assert!(rx.enable_joint_rescue(16));
        assert!(rx.set_joint_grace(5));assert!(rx.set_joint_quiet(true));
        rx.accept(1,&a[i], |_|true,lookup).unwrap();
        assert!(rx.service_due_joint(6));assert!(rx.groups[&10].joint_checked);
        assert!(rx.joint_waiting.is_empty());
        rx.accept(7,&b[j], |_|true,lookup).unwrap();
        assert!(!rx.service_due_joint(11));
        assert!(rx.service_due_joint(12));
        let deadline=std::time::Instant::now()+std::time::Duration::from_secs(2);
        let mut out=vec![];
        while rx.async_pending(){
            out.extend(rx.service_async_peeling(13).unwrap());
            assert!(std::time::Instant::now()<deadline);
            std::thread::yield_now();
        }
        out.sort_by_key(|r|r.offset);
        assert_eq!(out,vec![Recovered{offset:1500,bytes:data[1].clone()},Recovered{offset:3000,bytes:data[2].clone()}]);
        assert_eq!(rx.joint_stats()[0],1);
    }
    #[test]
    fn coalesced_deficient_component_requeues_on_new_row() {
        let data=fixture();
        let a=encode_group(10,&refs(&data,0,4),3,1444).unwrap();
        let b=encode_group(11,&refs(&data,1,5),3,1444).unwrap();
        let codec=Gf8Codec::new(4,3,960).unwrap();
        let f=FieldOps::default();
        let x=codec.parity_coefficients(0).unwrap();
        let y=codec.parity_coefficients(1).unwrap();
        let j=(0..3).find(|&j|{
            let z=codec.parity_coefficients(j).unwrap();
            let det=f.multiply(x[1],f.multiply(y[2],z[2])^f.multiply(y[3],z[1]))
                ^f.multiply(x[2],f.multiply(y[1],z[2])^f.multiply(y[3],z[0]))
                ^f.multiply(x[3],f.multiply(y[1],z[1])^f.multiply(y[2],z[0]));
            det!=0
        }).unwrap();
        let lookup=|s:&Source|{let i=(s.offset/1500) as usize;(![1,2,3].contains(&i)).then(||data[i].clone())};
        let mut rx=OnlineReceiver::new(limits());assert!(rx.enable_peeling());assert!(rx.enable_async_peeling(2));assert!(rx.enable_joint_rescue(16));assert!(rx.set_joint_coalesce(true));
        assert!(rx.accept(1,&a[0], |_|true,lookup).unwrap().is_empty());
        assert!(rx.accept(2,&b[j], |_|true,lookup).unwrap().is_empty());
        assert_eq!(rx.joint_waiting.len(),2);
        assert!(rx.service_async_peeling(3).unwrap().is_empty());
        assert!(rx.joint_waiting.is_empty());
        assert_eq!(rx.joint_stats()[0],0);
        assert_eq!(rx.joint_search_stats()[3],1);
        assert!(rx.accept(4,&a[1], |_|true,lookup).unwrap().is_empty());
        let deadline=std::time::Instant::now()+std::time::Duration::from_secs(2);let mut out=vec![];
        while rx.async_pending(){out.extend(rx.service_async_peeling(5).unwrap());assert!(std::time::Instant::now()<deadline);std::thread::yield_now();}
        out.sort_by_key(|r|r.offset);
        assert_eq!(out,vec![Recovered{offset:1500,bytes:data[1].clone()},Recovered{offset:3000,bytes:data[2].clone()},Recovered{offset:4500,bytes:data[3].clone()}]);
        assert_eq!(rx.joint_stats()[0],1);
    }
    #[test]
    fn evicted_ordinary_job_is_salvaged_only_with_live_ticket() {
        let data=fixture();
        let a=encode_group(10,&refs(&data,0,2),1,1444).unwrap();
        let b=encode_group(11,&refs(&data,2,4),1,1444).unwrap();
        for (enabled,clear,expired) in [(false,false,false),(true,false,false),(true,true,false),(true,false,true)] {
            let mut rx=OnlineReceiver::new(Limits{max_groups:1,..limits()});
            assert!(rx.enable_peeling());assert!(rx.enable_async_peeling(1));
            if enabled {assert!(rx.retain_evicted_peel_results());}
            let lookup=|s:&Source| (s.offset==0).then(||data[0].clone());
            assert!(rx.accept(1,&a[0], |_|true,lookup).unwrap().is_empty());
            assert!(rx.accept(2,&b[0], |_|true, |_|None).unwrap().is_empty());
            assert!(!rx.groups.contains_key(&10));
            if clear {rx.discard_optional_state();}
            let until=std::time::Instant::now()+std::time::Duration::from_secs(2);
            let mut out=vec![];
            while rx.async_pending(){out.extend(rx.service_async_peeling(if expired{1000}else{3}).unwrap());assert!(std::time::Instant::now()<until);std::thread::yield_now();}
            if enabled&&!clear&&!expired {
                assert_eq!(out,vec![Recovered{offset:1500,bytes:data[1].clone()}]);
                assert_eq!(rx.evicted_peel_stats(),[1,1]);
            } else {assert!(out.is_empty());}
            assert!(rx.ordinary_tickets.is_empty());
            assert!(rx.known.keys().all(|s|rx.source_refs.contains_key(&(s.offset,s.len))));
        }
    }
    #[test]
    fn async_peeling_propagates_decoding_without_blocking_parity_accept() {
        let data=fixture();
        let a=encode_group(10,&refs(&data,0,3),2,1444).unwrap();
        let b=encode_group(11,&refs(&data,1,4),1,1444).unwrap();
        let mut rx=OnlineReceiver::new(limits());assert!(rx.enable_peeling());assert!(rx.enable_async_peeling(1));
        let lookup=|s:&Source| {let i=(s.offset/1500) as usize;(i==0).then(||data[i].clone())};
        assert!(rx.accept(1,&b[0], |_|true,lookup).unwrap().is_empty());
        assert!(rx.accept(2,&a[0], |_|true,lookup).unwrap().is_empty());
        assert!(rx.accept(3,&a[1], |_|true,lookup).unwrap().is_empty());
        assert!(rx.async_pending());
        let deadline=std::time::Instant::now()+std::time::Duration::from_secs(2);let mut got=vec![];
        while rx.async_pending(){got.extend(rx.service_async_peeling(4).unwrap());assert!(std::time::Instant::now()<deadline);std::thread::yield_now();}
        got.sort_by_key(|r|r.offset);
        assert_eq!(got,vec![Recovered{offset:1500,bytes:data[1].clone()},Recovered{offset:3000,bytes:data[2].clone()},Recovered{offset:4500,bytes:data[3].clone()}]);
        assert_eq!(rx.pending_rows(),0);let (stats,turnaround,inflight,waiting)=rx.async_stats().unwrap();assert_eq!(turnaround.iter().sum::<u64>(),2);assert_eq!(stats[0],2);assert_eq!(stats[1],2);assert_eq!(inflight,0);assert_eq!(waiting,0);
    }
    #[test]
    fn peeling_group_decodes_and_propagates_into_overlapping_group() {
        let data=fixture();
        let a=encode_group(10,&refs(&data,0,3),2,1444).unwrap();
        let b=encode_group(11,&refs(&data,1,4),1,1444).unwrap();
        let mut rx=OnlineReceiver::new(limits());assert!(rx.enable_peeling());
        let lookup=|s:&Source| {let i=(s.offset/1500) as usize;(i==0).then(||data[i].clone())};
        assert!(rx.accept(1,&b[0], |_|true,lookup).unwrap().is_empty());
        assert!(rx.accept(2,&a[0], |_|true,lookup).unwrap().is_empty());
        let mut got=rx.accept(3,&a[1], |_|true,lookup).unwrap();got.sort_by_key(|r|r.offset);
        assert_eq!(got,vec![Recovered{offset:1500,bytes:data[1].clone()},Recovered{offset:3000,bytes:data[2].clone()},Recovered{offset:4500,bytes:data[3].clone()}]);
        assert_eq!(rx.pending_rows(),0);
        rx.expire(1000);assert!(rx.peel_groups.is_empty());assert!(rx.source_refs.is_empty());
    }
    #[test]
    fn real_variable_width_overlapping_groups_jointly_decode() {
        let data = fixture();
        let a = encode_group(10, &refs(&data, 0, 4), 3, 1444).unwrap();
        let b = encode_group(11, &refs(&data, 1, 5), 3, 1444).unwrap();
        let ca = Gf8Codec::new(4, 3, 960).unwrap();
        let cb = Gf8Codec::new(4, 3, 1000).unwrap();
        let f = FieldOps::default();
        let (i, j) = (0..3)
            .flat_map(|i| (0..3).map(move |j| (i, j)))
            .find(|&(i, j)| {
                let x = ca.parity_coefficients(i).unwrap();
                let y = cb.parity_coefficients(j).unwrap();
                f.multiply(x[1], y[1]) ^ f.multiply(x[2], y[0]) != 0
            })
            .unwrap();
        for reverse in [false, true] {
            let mut rx = OnlineReceiver::new(limits());
            let lookup = |s: &Source| {
                let i = (s.offset / 1500) as usize;
                (![1, 2].contains(&i)).then(|| data[i].clone())
            };
            let (first, second) = if reverse {
                (&b[j], &a[i])
            } else {
                (&a[i], &b[j])
            };
            assert!(rx.accept(1, first, |_| true, lookup).unwrap().is_empty());
            assert_eq!(rx.pending_rows(), 1);
            assert!(rx.accept(2, first, |_| true, lookup).unwrap().is_empty()); // duplicate
            let mut recovered = rx.accept(3, second, |_| true, lookup).unwrap();
            recovered.sort_by_key(|r| r.offset);
            assert_eq!(
                recovered,
                vec![
                    Recovered {
                        offset: 1500,
                        bytes: data[1].clone()
                    },
                    Recovered {
                        offset: 3000,
                        bytes: data[2].clone()
                    }
                ]
            );
            assert_eq!(rx.pending_rows(), 0);
            assert_eq!(rx.known_sources(), 5);
        }
    }
    #[test]
    fn late_ordinary_repair_unlocks_equations_without_redelivering_it() {
        let data = fixture();
        let a = encode_group(10, &refs(&data, 0, 4), 1, 1444).unwrap();
        let mut rx = OnlineReceiver::new(limits());
        let lookup = |s: &Source| {
            let i = (s.offset / 1500) as usize;
            (![1, 2].contains(&i)).then(|| data[i].clone())
        };
        assert!(rx.accept(1, &a[0], |_| true, lookup).unwrap().is_empty());
        assert!(
            rx.refresh_range(2, 0..1500, |_| panic!("unrelated lookup"))
                .unwrap()
                .is_empty()
        );
        let got = rx
            .refresh_range(2, 1500..1501, |s| {
                assert_eq!(s.offset, 1500);
                let i = (s.offset / 1500) as usize;
                (i != 2).then(|| data[i].clone())
            })
            .unwrap();
        assert_eq!(
            got,
            vec![Recovered {
                offset: 3000,
                bytes: data[2].clone()
            }]
        );
        assert!(rx.refresh(3, |_| None).unwrap().is_empty());
    }
    #[test]
    fn corruption_and_bounds_abandon_optional_state_not_bytes() {
        let data = fixture();
        let mut a = encode_group(10, &refs(&data, 0, 4), 1, 1444).unwrap();
        *a[0].last_mut().unwrap() ^= 1;
        let mut rx = OnlineReceiver::new(limits());
        let lookup = |s: &Source| {
            let i = (s.offset / 1500) as usize;
            (i != 2).then(|| data[i].clone())
        };
        assert_eq!(
            rx.accept(0, &a[0], |_| true, lookup),
            Err(WireError::Integrity)
        );
        assert_eq!(rx.pending_rows(), 0);
        assert_eq!(rx.known_sources(), 0);
        let mut rx = OnlineReceiver::new(Limits {
            max_groups: 2,
            max_sources: 5,
            ..limits()
        });
        for id in [11, 12, 13] {
            let b = encode_group(id, &refs(&data, 1, 5), 1, 1444).unwrap();
            rx.accept(id, &b[0], |_| true, |_| None).unwrap();
        }
        assert_eq!(rx.retained_groups(), 2);
        assert!(rx.pending_rows() <= 2);
        let old = encode_group(11, &refs(&data, 0, 4), 1, 1444).unwrap();
        assert!(
            rx.accept(14, &old[0], |_| true, |_| None)
                .unwrap()
                .is_empty()
        );
        assert_eq!(rx.retained_groups(), 2);
        rx.expire(114);
        assert_eq!(rx.retained_groups(), 0);
        assert_eq!(rx.pending_rows(), 0);
    }
}
