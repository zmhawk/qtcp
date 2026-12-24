//! Online classical GF8 elimination over overlapping authenticated wire
//! frames. Uses the same GF8 backend and actual packet payloads, not a
//! count-only oracle. Caller owns transport authentication and live range
//! admission. A corrupt/inconsistent optional equation drops the whole
//! optional state; ordinary TCP never depends on it for progress.
use super::{Frame, Geometry, Recovered, Source, WireError, crc32, parse};
use crate::Gf8Codec;
use fec_classic::FieldOps;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug)]
struct Group {
    geometry: Geometry,
    first_seen: u64,
    parity_fingerprints: Vec<Option<u32>>,
    peel_parity: Option<Vec<Option<Vec<u8>>>>,
}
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
    highest_group: Option<u64>,
    // RS row coefficients depend on K/R, not payload width or group ID.
    row_cache: BTreeMap<(usize, usize), Vec<Vec<u8>>>,
    // fresh rows, duplicate, stale, limit reject, expired groups,
    // evicted groups, removed basis rows, optional-state resets
    stats: [u64; 8],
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
            basis: BTreeMap::new(),
            by_source: BTreeMap::new(),
            max_source_len: 0,
            peeling: false,
            peel_groups: BTreeMap::new(),
            peel_pending: 0,
            highest_group: None,
            row_cache: BTreeMap::new(),
            stats: [0; 8],
        }
    }
    pub fn stats(&self) -> [u64; 8] { self.stats }
    pub fn enable_peeling(&mut self) -> bool {
        if !self.groups.is_empty() {return false;}
        self.peeling=true; true
    }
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
        self.expiry.remove(&(g.first_seen, id));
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
        self.basis.clear();
        self.by_source.clear();
        self.peel_groups.clear();
        self.peel_pending=0;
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
    fn peel_mark_known(&mut self, source: Source, bytes: Vec<u8>, work: &mut BTreeSet<u64>) {
        if self.known.contains_key(&source) {return;}
        if let Some(ids)=self.peel_groups.get(&source) {work.extend(ids.iter().copied());}
        self.known.insert(source,bytes);
    }
    fn peel_done(&mut self,id:u64) {
        if let Some(g)=self.groups.get_mut(&id) && g.peel_parity.take().is_some(){self.peel_pending-=1;}
    }
    fn peel_solve(&mut self,mut work:BTreeSet<u64>) -> Result<Vec<Recovered>,WireError> {
        let mut out=vec![];
        while let Some(id)=work.pop_first() {
            let Some(g)=self.groups.get(&id) else {continue;};
            let Some(parity)=g.peel_parity.as_ref() else {continue;};
            let missing:Vec<_>=g.geometry.sources.iter().enumerate().filter_map(|(i,s)|(!self.known.contains_key(s)).then_some(i)).collect();
            if missing.is_empty(){self.peel_done(id);continue;}
            if parity.iter().flatten().count()<missing.len(){continue;}
            let k=g.geometry.sources.len(); let r=usize::from(g.geometry.r); let width=usize::from(g.geometry.width);
            // The optimized classic GF8 decoder solves all missing data in
            // one batch; every candidate is checked before propagating.
            let mut shards:Vec<_>=g.geometry.sources.iter().map(|s|self.known.get(s).map(|b|{let mut b=b.clone();b.resize(width,0);b})).collect();
            shards.extend(parity.iter().cloned());
            Gf8Codec::new(k,r,width)?.recover_data(&mut shards)?;
            let mut solved=Vec::with_capacity(missing.len());
            for i in missing {
                let source=g.geometry.sources[i].clone();
                let data=shards[i].take().ok_or(WireError::Integrity)?;
                let n=usize::from(source.len);
                if data.len()!=width || data[n..].iter().any(|&b|b!=0) || !source.matches(&data[..n]) {return Err(WireError::Integrity);}
                solved.push((source,data[..n].to_vec()));
            }
            self.peel_done(id);
            for (source,data) in solved {
                if !self.known.contains_key(&source) {
                    out.push(Recovered{offset:source.offset,bytes:data.clone()});
                    self.peel_mark_known(source,data,&mut work);
                }
            }
        }
        Ok(out)
    }
    fn peel_refresh(&mut self, active:impl IntoIterator<Item=Source>,mut lookup:impl FnMut(&Source)->Option<Vec<u8>>,mut work:BTreeSet<u64>)->Result<Vec<Recovered>,WireError>{
        for s in active {
            if self.known.contains_key(&s){continue;}
            if let Some(bytes)=lookup(&s).filter(|b|s.matches(b)){self.peel_mark_known(s,bytes,&mut work);}
        }
        self.peel_solve(work)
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
        lookup: impl FnMut(&Source) -> Option<Vec<u8>>,
    ) -> Result<Vec<Recovered>, WireError> {
        self.expire(now);
        let lo = Source { offset: admitted.start.saturating_sub(self.max_source_len), len: 0, checksum: 0 };
        let hi = Source { offset: admitted.end, len: 0, checksum: 0 };
        let active: Vec<_> = if admitted.start < admitted.end {
            if self.peeling {self.peel_groups.range(lo..hi).map(|(s,_)|s).filter(|s|s.end().is_some_and(|end|end>admitted.start)).cloned().collect()}
            else {self.by_source.range(lo..hi).map(|(s,_)| s).filter(|s| s.end().is_some_and(|end| end > admitted.start)).cloned().collect()}
        } else { vec![] };
        let result = if self.peeling {self.peel_refresh(active,lookup,BTreeSet::new())} else {self.refresh_inner(active, lookup)};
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
        lookup: impl FnMut(&Source) -> Option<Vec<u8>>,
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
            let result=self.peel_refresh(frame.geometry.sources.iter().cloned(),lookup,BTreeSet::from([id]));
            if result.is_err(){self.discard_optional_state();}
            return result;
        }
        let result = (|| {
            let g = &frame.geometry;
            // Ordinary ingress already refreshes older unresolved rows. Only
            // query this frame's relevant source ranges on parity ingress.
            let mut out = self.refresh_inner(g.sources.iter().cloned(), lookup)?;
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
