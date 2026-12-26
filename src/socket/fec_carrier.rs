//! Explicit, PSK-authenticated laboratory carrier for the repair FEC branch.
//! The wire marker does not consume TCP sequence space or carry an ACK.
//! A production key must come from the authenticated tunnel/session, not an
//! implicit default PSK. The lab key is supplied by the caller.
use super::*;
use alloc::{boxed::Box, collections::{BTreeMap, BinaryHeap, VecDeque}, vec::Vec};
use qtcp_repair_fec_experiment::{
    Budget,
    sender::{
        Extra,
        sliding::{Prepared, SlidingConfig},
    },
    wire::{fragments,sliding::{Limits, OnlineReceiver, SourceLookup}},
};
use ring::hmac;
use core::cmp::Reverse;
const TAG: usize = 32;
/// Validate full absolute stream range before converting to wrapping TCP
/// sequence. A stale asynchronous result must never alias a later epoch.
fn recovered_range_current(consumed:u64,capacity:usize,offset:u64,len:usize)->bool {
    if len==0{return false;}
    let capacity=capacity as u64;
    offset>=consumed.saturating_sub(capacity)
        && offset.checked_add(len as u64).is_some_and(|end|end>consumed && consumed.checked_add(capacity).is_some_and(|limit|end<=limit))
}

#[derive(Debug)]
pub(super) struct Pending {
    extra: Extra,
    index: Option<u8>,
    generation: u64,
    prepared_at: Instant,
    part_offset: usize,
    mtu: usize,
}
#[derive(Clone, Copy)]
enum Retry {
    Pacer(Instant),
    Credit { bytes: usize, until: Instant },
    Idle(Instant),
}

impl Retry {
    // An ACK can replenish ordinary flight credit well before optional
    // flight expires. A fresh batch supersedes a blocked idle-tail plan.
    fn deadline(self, credit: impl FnOnce() -> usize, fresh: bool) -> Option<Instant> {
        match self {
            Self::Pacer(t) => Some(t),
            Self::Credit { bytes, until } => (credit() < bytes).then_some(until),
            Self::Idle(t) => (!fresh).then_some(t),
        }
    }
}

/// Opt-in RX cache of *admitted gap fills* only. Offsets are the live
/// absolute stream coordinate, not wrapping TCP sequence numbers. Never
/// cache an overlapping or unadmitted byte from the incoming packet.
struct RecentGapCache {
    limit: usize,
    age_us: u64,
    min_gap_age_us: u64,
    high: u64,
    mature_high: u64,
    high_age: VecDeque<(u64, u64)>,
    bytes: usize,
    entries: BTreeMap<u64, Vec<u8>>,
    order: VecDeque<(u64, u64)>,
    // inserted bytes, peak bytes, consumed hits, cold hits, removed bytes
    stats: [u64; 5],
}
impl RecentGapCache {
    fn new(limit: usize, age_us: u64, min_gap_age_us: u64) -> Self {
        Self { limit, age_us, min_gap_age_us, high: 0, mature_high: 0, high_age: VecDeque::new(), bytes: 0, entries: BTreeMap::new(), order: VecDeque::new(), stats: [0; 5] }
    }
    fn clear(&mut self) { *self = Self::new(self.limit, self.age_us, self.min_gap_age_us); }
    fn evict_one(&mut self) {
        if let Some((_, offset)) = self.order.pop_front() {
            if let Some(bytes) = self.entries.remove(&offset) {
                self.bytes -= bytes.len();
                self.stats[4] += bytes.len() as u64;
            }
        }
    }
    fn expire(&mut self, now: u64) {
        while self.order.front().is_some_and(|&(t, _)| now.saturating_sub(t) > self.age_us) { self.evict_one(); }
    }
    fn note(&mut self, now: u64, start: u64, payload_offset: usize, payload: &[u8], holes: &[(usize, usize)]) {
        self.expire(now);
        let Some(end) = start.checked_add(payload.len() as u64) else { return; };
        // Only bytes filling an earlier hole are candidates; the usual
        // forward-growing stream is still written/consumed normally.
        // A delayed high-water mark filters ordinary short-term reordering.
        // Coalesce frontier updates within a millisecond using the latest
        // timestamp (conservative: never mature a younger frontier early).
        while self.high_age.front().is_some_and(|&(t, _)| now.saturating_sub(t) >= self.min_gap_age_us) {
            let (_, high) = self.high_age.pop_front().unwrap();
            self.mature_high = self.mature_high.max(high);
        }
        let previous_high = if self.min_gap_age_us == 0 { self.high } else { self.mature_high };
        if end > self.high {
            self.high = end;
            if self.min_gap_age_us != 0 {
                if self.high_age.back().is_some_and(|&(t, _)| t / 1000 == now / 1000) {
                    *self.high_age.back_mut().unwrap() = (now, end);
                } else { self.high_age.push_back((now, end)); }
            }
        }
        for &(lo, hi) in holes {
            let Some(offset) = start.checked_add((lo - payload_offset) as u64) else { continue; };
            let len = (hi - lo).min(previous_high.saturating_sub(offset) as usize);
            if len == 0 || len > self.limit { continue; }
            let end = offset + len as u64;
            if self.entries.range(..end).next_back().is_some_and(|(&k, v)| k + v.len() as u64 > offset) { continue; }
            while self.bytes > self.limit - len { self.evict_one(); }
            let data = payload[lo-payload_offset..lo-payload_offset+len].to_vec();
            self.entries.insert(offset, data);
            self.order.push_back((now, offset));
            self.bytes += len;
            self.stats[0] += len as u64;
            self.stats[1] = self.stats[1].max(self.bytes as u64);
        }
    }
    fn lookup(&mut self, now: u64, offset: u64, len: usize, consumed: bool) -> Option<Vec<u8>> {
        self.expire(now);
        let end = offset.checked_add(len as u64)?;
        let mut at = offset;
        let mut out = Vec::with_capacity(len);
        while at < end {
            let (&base, bytes) = self.entries.range(..=at).next_back()?;
            let lo = usize::try_from(at - base).ok()?;
            if lo >= bytes.len() { return None; }
            let n = (bytes.len()-lo).min((end-at) as usize);
            out.extend_from_slice(&bytes[lo..lo+n]);
            at += n as u64;
        }
        self.stats[if consumed { 2 } else { 3 }] += 1;
        Some(out)
    }
}

struct DeferredRx {
    delay: Duration,
    age: Duration,
    budget: usize,
    work_us: u64,
    queued: VecDeque<(Instant, Vec<u8>)>,
    bytes: usize,
    last_service: Option<Instant>,
    // queued, full, expired, processed, peak bytes, peak batch, peak work us
    stats: [u64; 7],
}
impl DeferredRx {
    fn new(delay: Duration, age: Duration, budget: usize, work_us:u64) -> Self {
        Self { delay, age, budget, work_us, queued: VecDeque::new(), bytes: 0, last_service: None, stats:[0;7] }
    }
    fn reset(&mut self) { *self = Self::new(self.delay,self.age,self.budget,self.work_us); }
    fn expire(&mut self, now: Instant) {
        while self.queued.front().is_some_and(|(t,_)| now >= *t + self.age) {
            let (_,v)=self.queued.pop_front().unwrap(); self.bytes-=v.len(); self.stats[2]+=1;
        }
    }
    fn enqueue(&mut self, now: Instant, frame: &[u8]) {
        self.expire(now);
        if frame.len() > self.budget.saturating_sub(self.bytes) { self.stats[1]+=1; return; }
        self.bytes+=frame.len(); self.stats[0]+=1; self.stats[4]=self.stats[4].max(self.bytes as u64);
        self.queued.push_back((now,frame.to_vec()));
    }
    fn deadline(&self) -> Option<Instant> {
        let t=self.queued.front()?.0 + self.delay;
        Some(self.last_service.map_or(t,|last|t.max(last+Duration::from_micros(1))))
    }
    fn take_due(&mut self, now: Instant, first: bool) -> Option<Vec<u8>> {
        self.expire(now);
        if first { if self.deadline()? > now {return None;} }
        else if self.queued.front()?.0+self.delay > now { return None; }
        let (_,v)=self.queued.pop_front()?; self.bytes-=v.len(); self.last_service=Some(now); self.stats[3]+=1; Some(v)
    }
}

/// FEC uses resolved ORIGINAL transmissions, not FEC-assisted retry success.
/// Refresh on the feedback window's 500 ms cadence; rounding upward to 0.1
/// percentage points prevents tiny estimation changes from churning plans.
#[derive(Debug)]
struct AutoFecLoss {
    ppm: u32,
    learned: bool,
    refreshed: Option<i64>,
}
impl Default for AutoFecLoss {
    fn default() -> Self { Self { ppm: 100_000, learned: false, refreshed: None } }
}
impl AutoFecLoss {
    fn due(&self, now: Instant) -> bool {
        let tick=now.total_micros().div_euclid(500_000);
        self.refreshed.is_none_or(|old| tick>old)
    }
    fn refresh(&mut self, now: Instant, estimate: Option<u32>) {
        if !self.due(now) { return; }
        self.refreshed=Some(now.total_micros().div_euclid(500_000));
        // Insufficient/expired samples are not proof of a lossless path.
        // Retain the last qualified estimate, or the cold-start prior.
        if let Some(ppm)=estimate {
            self.ppm=ppm.min(1_000_000).div_ceil(1000)*1000;
            self.learned=true;
        }
    }
}

pub(super) struct Carrier {
    key: hmac::Key,
    reuse_auth: bool,
    auth_scratch: Vec<u8>,
    loss: f64,
    auto_loss: Option<AutoFecLoss>,
    origin: Option<(TcpSeqNumber, TcpSeqNumber)>,
    rx_read: u64,
    rx: OnlineReceiver,
    rx_limits: Limits,
    fragments: Option<fragments::Reassembly>,
    peeling_rx: bool,
    cache_confirmed_gaps: bool,
    async_rx_jobs: Option<usize>,
    retain_evicted_peel: bool,
    joint_rx_limit: Option<usize>,
    joint_rx_grace_us: u64,
    joint_rx_coalesce: bool,
    joint_rx_partial: bool,
    joint_rx_quiet: bool,
    joint_rx_ingress_us: Option<u64>,
    joint_rx_head_only: bool,
    joint_rx_next_service_us: u64,
    deferred_rx: Option<DeferredRx>,
    pending: VecDeque<Pending>,
    // Most deadlines arrive in order (constant RTT). Keep that O(1) FIFO
    // path. A falling RTT can give a newer packet an earlier deadline;
    // retain those uncommon entries separately, in expiry order.
    flight: VecDeque<(Instant, usize)>,
    flight_out_of_order: BinaryHeap<Reverse<(Instant, usize)>>,
    pub(super) flight_bytes: usize,
    last_flight_deadline: Option<Instant>,
    flight_inversions: u64,
    retry: Option<Retry>,
    stats: [u64; 5],
    // Dispatch observations, not exclusive wall-clock measurements. The
    // interval to the next dispatch is attributed to the last observed gate.
    scheduling_counts: [u64; 9],
    scheduling_us: [u64; 9],
    last_scheduling: Option<(Instant, usize)>,
    schedule_trace_ms: Option<u64>,
    // Attempt counts, repeated lookups can reference the same source.
    // available, consumed, missing gap, known nonresident, invalid
    source_lookups: [u64; 5],
    recent_gaps: Option<RecentGapCache>,
    // emitted packets, plan-to-emit sum/max us, parity rows not credited
    // because the geometry changed before wire dispatch
    pending_stats: [u64; 4],
    // Completed logical parity rows, descriptor/header bytes, CRC32 bytes,
    // coded payload bytes. Excludes outer TCP/IP/HMAC/fragment headers.
    row_wire_stats: [u64; 4],
    // auth rejection, geometry, MTU, malformed, conflict, integrity, codec
    rx_errors: [u64; 7],
    storage_idle: bool,
    interleave: bool,
    audit: bool,
    repair_since_optional: bool,
}
impl core::fmt::Debug for Carrier {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("FecCarrier")
            .field("active", &self.origin.is_some())
            .field("stats", &self.stats)
            .finish_non_exhaustive()
    }
}
impl Carrier {
    fn default_receiver_limits() -> Limits {
        Limits {
            max_groups: 32,
            max_sources: 128,
            ttl_ticks: 1_000_000,
            max_frame: 65535,
        }
    }
    fn receiver(limits: Limits) -> OnlineReceiver {
        let mut rx=OnlineReceiver::new(limits);
        if std::env::var("QTCP_LAB_FEC_DECODE_TRACE").as_deref()==Ok("1") {
            rx.set_trace(crate::rx_trace::fec_decode);
        }
        rx
    }
    fn new(key: &[u8; 32], loss: f64) -> Self {
        Self {
            key: hmac::Key::new(hmac::HMAC_SHA256, key),
            reuse_auth: std::env::var("QTCP_LAB_FEC_AUTH_REUSE").as_deref()==Ok("1"),
            auth_scratch: Vec::new(),
            loss,
            auto_loss: None,
            origin: None,
            rx_read: 0,
            rx: Self::receiver(Self::default_receiver_limits()),
            rx_limits: Self::default_receiver_limits(),
            fragments:None,
            peeling_rx: false,
            cache_confirmed_gaps: false,
            async_rx_jobs: None,
            retain_evicted_peel:false,
            joint_rx_limit: None,
            joint_rx_grace_us: 0,
            joint_rx_coalesce: false,
            joint_rx_partial: false,
            joint_rx_quiet: false,
            joint_rx_ingress_us: None,
            joint_rx_head_only: false,
            joint_rx_next_service_us: 0,
            deferred_rx: None,
            pending: VecDeque::new(),
            flight: VecDeque::new(),
            flight_out_of_order: BinaryHeap::new(),
            flight_bytes: 0,
            last_flight_deadline: None,
            flight_inversions: 0,
            retry: None,
            stats: [0; 5],
            scheduling_counts: [0; 9],
            scheduling_us: [0; 9],
            last_scheduling: None,
            schedule_trace_ms: None,
            source_lookups: [0; 5],
            recent_gaps: None,
            pending_stats: [0; 4],
            row_wire_stats: [0; 4],
            rx_errors: [0; 7],
            storage_idle: false,
            interleave: false,
            audit: false,
            repair_since_optional: false,
        }
    }
    pub(super) fn note_repair(&mut self) { self.repair_since_optional = true; }
    pub(super) fn reset(&mut self) {
        if let Some(estimate)=&mut self.auto_loss { *estimate=AutoFecLoss::default(); }
        self.origin = None;
        self.rx_read = 0;
        self.joint_rx_next_service_us = 0;
        self.rx = Self::receiver(self.rx_limits);
        if self.peeling_rx {self.rx.enable_peeling();}
        if let Some(jobs)=self.async_rx_jobs{self.rx.enable_async_peeling(jobs);}
        if self.retain_evicted_peel {self.rx.retain_evicted_peel_results();}
        if let Some(limit)=self.joint_rx_limit{self.rx.enable_joint_rescue(limit);self.rx.set_joint_grace(self.joint_rx_grace_us);self.rx.set_joint_coalesce(self.joint_rx_coalesce);self.rx.set_joint_partial(self.joint_rx_partial);self.rx.set_joint_quiet(self.joint_rx_quiet);}
        if let Some(q)=&mut self.deferred_rx {q.reset();}
        self.pending.clear();
        if let Some(parts)=&mut self.fragments{parts.clear();}
        self.flight.clear();
        self.flight_out_of_order.clear();
        self.flight_bytes = 0;
        self.last_flight_deadline = None;
        self.flight_inversions = 0;
        self.retry = None;
        self.stats = [0; 5];
        self.scheduling_counts = [0; 9];
        self.scheduling_us = [0; 9];
        self.last_scheduling = None;
        self.schedule_trace_ms = None;
        self.source_lookups = [0; 5];
        self.pending_stats = [0; 4];
        self.row_wire_stats = [0; 4];
        self.rx_errors = [0; 7];
        self.repair_since_optional = false;
        if let Some(cache) = &mut self.recent_gaps { cache.clear(); }
    }
    pub(super) fn start(&mut self, tx: TcpSeqNumber, rx: TcpSeqNumber) {
        self.reset();
        self.origin = Some((tx, rx));
    }
    pub(super) fn read(&mut self, n: usize) {
        if let Some(v) = self.rx_read.checked_add(n as u64) {
            self.rx_read = v
        } else {
            self.reset();
        }
    }
    fn record_flight(&mut self, deadline: Instant, bytes: usize) {
        if self.last_flight_deadline.is_some_and(|prior| prior > deadline) {
            self.flight_inversions = self.flight_inversions.saturating_add(1);
        }
        self.last_flight_deadline = Some(deadline);
        if self.flight.back().is_none_or(|(last, _)| *last <= deadline) {
            self.flight.push_back((deadline, bytes));
        } else {
            self.flight_out_of_order.push(Reverse((deadline, bytes)));
        }
        self.flight_bytes += bytes;
    }

    fn next_flight_expiry(&self) -> Option<Instant> {
        self.flight.front().map(|(deadline, _)| *deadline)
            .into_iter()
            .chain(self.flight_out_of_order.peek().map(|Reverse((deadline, _))| *deadline))
            .min()
    }

    pub(super) fn expire_flight(&mut self, now: Instant) {
        while self.flight.front().is_some_and(|(t, _)| *t <= now) {
            let (_, n) = self.flight.pop_front().unwrap();
            self.flight_bytes = self.flight_bytes.saturating_sub(n);
        }
        while self.flight_out_of_order.peek().is_some_and(|Reverse((t, _))| *t <= now) {
            let Reverse((_, n)) = self.flight_out_of_order.pop().unwrap();
            self.flight_bytes = self.flight_bytes.saturating_sub(n);
        }
    }
    fn auth_input_into(message:&mut Vec<u8>,tx:TcpSeqNumber,rx:TcpSeqNumber,frame:&[u8]) {
        message.clear();
        message.extend_from_slice(b"qtcp-fec-lab-v1");
        message.extend_from_slice(&tx.0.to_be_bytes());
        message.extend_from_slice(&rx.0.to_be_bytes());
        message.extend_from_slice(frame);
    }
    fn auth_input(tx: TcpSeqNumber, rx: TcpSeqNumber, frame: &[u8]) -> Vec<u8> {
        let mut message = Vec::with_capacity(24 + frame.len());
        Self::auth_input_into(&mut message,tx,rx,frame);
        message
    }
    fn seal(&self, frame: &[u8]) -> Option<Vec<u8>> {
        let (tx, rx) = self.origin?;
        let tag = if self.reuse_auth {
            let mut ctx=hmac::Context::with_key(&self.key);
            ctx.update(b"qtcp-fec-lab-v1");
            ctx.update(&tx.0.to_be_bytes());
            ctx.update(&rx.0.to_be_bytes());
            ctx.update(frame);
            ctx.sign()
        } else { hmac::sign(&self.key, &Self::auth_input(tx, rx, frame)) };
        let mut bytes = if self.reuse_auth {
            let mut result=Vec::with_capacity(frame.len()+TAG);
            result.extend_from_slice(frame);result
        } else {frame.to_vec()};
        bytes.extend_from_slice(tag.as_ref());
        Some(bytes)
    }
    fn verify<'p>(&mut self, bytes: &'p [u8]) -> Option<&'p [u8]> {
        let (tx, rx) = self.origin?;
        let n = bytes.len().checked_sub(TAG)?;
        let (frame, tag) = bytes.split_at(n);
        if self.reuse_auth {
            // Same one-shot ring verifier (including constant-time check),
            // only reuse the input allocation. Never return scratch bytes.
            Self::auth_input_into(&mut self.auth_scratch,rx,tx,frame);
            hmac::verify(&self.key,&self.auth_scratch,tag).ok()?;
        } else { hmac::verify(&self.key, &Self::auth_input(rx, tx, frame), tag).ok()?; }
        Some(frame)
    }
    fn note_rx_error(&mut self, e: qtcp_repair_fec_experiment::wire::WireError) {
        use qtcp_repair_fec_experiment::wire::WireError::*;
        let i = match e { Geometry => 1, Mtu => 2, Malformed => 3, Conflict => 4, Integrity => 5, Codec(_) => 6 };
        self.rx_errors[i] += 1;
    }
    fn queue(&mut self, p: Prepared, now: Instant, mtu:usize) {
        for (extra, index) in p.packets.into_iter().zip(p.indices) {
            self.pending.push_back(Pending {
                extra,
                index,
                generation: p.generation,
                prepared_at: now,
                part_offset:0,mtu,
            });
        }
    }
}
#[derive(Debug)]
pub(super) struct Outgoing {
    pub(super) payload: Vec<u8>,
    pub(super) seq: TcpSeqNumber,
    pub(super) parity: bool,
    pub(super) wire_bytes: usize,
    next_part: Option<usize>,
}
impl Socket<'_> {
    /// Both lab endpoints must explicitly enable the same key. `loss` is a
    /// configured test estimate until an authenticated feedback mechanism
    /// has been validated. No existing default is changed.
    pub fn set_lab_fec_carrier(&mut self, config: SlidingConfig, key: [u8; 32], loss: f64) -> bool {
        if !loss.is_finite()
            || !(0.0..1.0).contains(&loss)
            || !self.set_lab_sliding_repair_fec_config(config)
        {
            return false;
        }
        self.fec_carrier = Some(Box::new(Carrier::new(&key, loss)));
        true
    }
    /// Production FEC uses the same resolved-original loss feedback as
    /// the mature recovery journal. No negotiated loss hint is needed.
    pub fn set_fec_carrier_auto(&mut self, config: SlidingConfig, key: [u8; 32]) -> bool {
        if self.lab_mature.is_none() || !self.set_lab_fec_carrier(config,key,0.1) { return false; }
        let m=self.lab_mature.as_mut().unwrap();
        if m.copy_loss_feedback.is_none() { m.copy_loss_feedback=Some(Box::default()); }
        self.fec_carrier.as_mut().unwrap().auto_loss=Some(AutoFecLoss::default());
        true
    }
    /// Automatic mode, qualified measurement available, planning loss ppm.
    pub fn lab_fec_loss_estimate(&self) -> Option<(bool,bool,u32)> {
        let c=self.fec_carrier.as_ref()?;
        Some(c.auto_loss.as_ref().map_or((false,false,(c.loss*1_000_000.).round() as u32),
            |a|(true,a.learned,a.ppm)))
    }
    pub(super) fn fec_refresh_loss(&mut self, now: Instant) {
        let Some(c)=self.fec_carrier.as_mut() else { return; };
        let Some(a)=c.auto_loss.as_mut() else { return; };
        if !a.due(now) || c.origin.is_none() { return; }
        let estimate=self.lab_mature.as_ref().and_then(|m|m.copy_loss_feedback.as_ref())
            .and_then(|f|f.original_cohort_loss(now));
        a.refresh(now,estimate);
    }
    /// The experiment uses normal TCP MSS; only optional parity frames
    /// are compressed and, if needed, split across authenticated packets.
    pub fn set_lab_fec_compact_rows(&mut self)->bool{
        if self.state!=State::Closed{return false;}
        let Some(c)=self.fec_carrier.as_mut()else{return false;};
        let Some(rolling)=self.fec_send.as_mut().and_then(|f|f.rolling.as_mut())else{return false;};
        if !rolling.enable_compact_rows(){return false;}
        c.fragments=Some(fragments::Reassembly::new(c.rx_limits.max_groups,c.rx_limits.ttl_ticks,c.rx_limits.max_frame));
        true
    }
    pub fn lab_fec_fragment_stats(&self)->Option<[u64;6]>{
        self.fec_carrier.as_ref()?.fragments.as_ref().map(|q|q.stats())
    }
    /// Order: not due, storage, pacing, ordinary repair, ACK/control,
    /// flight credit, idle backoff, no plan, ready to emit.
    pub fn lab_fec_scheduling_stats(&self) -> Option<([u64; 9], [u64; 9])> {
        self.fec_carrier.as_ref().map(|c| (c.scheduling_counts, c.scheduling_us))
    }
    pub(super) fn fec_schedule_observe(&mut self, now: Instant, gate: usize) {
        let credit = if crate::rx_trace::fec_schedule_enabled() { Some(self.cwnd_remaining()) } else { None };
        let Some(c) = self.fec_carrier.as_mut() else { return; };
        if c.origin.is_none() || self.state != State::Established { return; }
        let Some(f) = self.fec_send.as_ref() else { return; };
        let tick = now.total_micros().max(0) as u64;
        let due = !c.pending.is_empty() || f.batches.has_ready()
            || f.batches.deadline_us().is_some_and(|d| d <= tick)
            || (f.batches.pending_sources() == 0 && f.rolling.as_ref()
                .and_then(|r| r.idle_deadline_us()).is_some_and(|d| d <= tick));
        let reason = if !due && gate != 8 { 0 } else if gate == 7 {
            match c.retry {
                Some(Retry::Pacer(t)) if t > now => 2,
                Some(Retry::Credit { until, .. }) if until > now => 5,
                Some(Retry::Idle(t)) if t > now => 6,
                _ => 7,
            }
        } else { gate };
        if let Some((last, prior)) = c.last_scheduling {
            if now >= last {
                c.scheduling_us[prior] = c.scheduling_us[prior]
                    .saturating_add((now - last).total_micros() as u64);
            }
        }
        c.scheduling_counts[reason] = c.scheduling_counts[reason].saturating_add(1);
        c.last_scheduling = Some((now, reason));
        // Bound trace overhead to one sample per millisecond per connection.
        // This is a sampled gate, not a claim about the entire interval.
        if let Some(credit) = credit {
            let ms = tick / 1000;
            if c.schedule_trace_ms != Some(ms) {
                c.schedule_trace_ms = Some(ms);
                crate::rx_trace::fec_schedule(reason, f.batches.pending_sources(), c.pending.len(),
                    credit, c.flight_bytes);
            }
        }
    }
    /// Experimental only: optional repair may use a slot where cold
    /// ordinary payload is not available. No disk read is initiated by
    /// optional packets; all selectable resident recovery keeps priority.
    pub fn set_lab_fec_storage_idle(&mut self, enabled: bool) -> bool {
        if self.state != State::Closed { return false; }
        let Some(c) = self.fec_carrier.as_mut() else { return false; };
        c.storage_idle = enabled;
        true
    }
    pub(super) fn fec_storage_idle_enabled(&self) -> bool {
        self.fec_carrier.as_ref().is_some_and(|c| c.storage_idle)
    }
    /// Opt-in slot fairness experiment. At most one ready optional packet
    /// after an already accepted ordinary repair. The next ordinary repair
    /// never waits for batch formation; payer and flight credit unchanged.
    pub fn set_lab_fec_interleave(&mut self, enabled: bool) -> bool {
        if self.state != State::Closed { return false; }
        let Some(c) = self.fec_carrier.as_mut() else { return false; };
        c.interleave = enabled;
        true
    }
    pub(super) fn fec_interleave_due(&self) -> bool {
        self.fec_carrier.as_ref().is_some_and(|c| c.interleave && c.repair_since_optional)
    }
    pub fn set_lab_fec_peeling_receiver(&mut self, enabled:bool)->bool {
        if self.state!=State::Closed{return false;}
        let Some(c)=self.fec_carrier.as_mut() else{return false;};
        c.peeling_rx=enabled;c.rx=Carrier::receiver(c.rx_limits);
        if enabled {c.rx.enable_peeling()} else {true}
    }
    pub fn set_lab_fec_async_receiver(&mut self, jobs:usize)->bool {
        if self.state!=State::Closed{return false;}
        let Some(c)=self.fec_carrier.as_mut()else{return false;};
        if !c.peeling_rx || !c.rx.enable_async_peeling(jobs){return false;}
        c.async_rx_jobs=Some(jobs);true
    }
    pub fn set_lab_fec_retain_evicted_peel(&mut self)->bool {
        if self.state!=State::Closed{return false;}
        let Some(c)=self.fec_carrier.as_mut()else{return false;};
        if !c.rx.retain_evicted_peel_results(){return false;}
        c.retain_evicted_peel=true;true
    }
    pub fn lab_fec_evicted_peel_stats(&self)->Option<[u64;2]>{self.fec_carrier.as_ref().map(|c|c.rx.evicted_peel_stats())}
    pub fn set_lab_fec_joint_rescue(&mut self,limit:usize)->bool{
        if self.state!=State::Closed{return false;}
        let Some(c)=self.fec_carrier.as_mut()else{return false;};
        if !c.rx.enable_joint_rescue(limit){return false;}c.joint_rx_limit=Some(limit);true
    }
    pub fn set_lab_fec_joint_grace(&mut self,us:u64)->bool{
        if self.state!=State::Closed{return false;}
        let Some(c)=self.fec_carrier.as_mut()else{return false;};
        if !c.rx.set_joint_grace(us){return false;}c.joint_rx_grace_us=us;true
    }
    pub fn set_lab_fec_joint_coalesce(&mut self,enabled:bool)->bool{
        if self.state!=State::Closed{return false;}
        let Some(c)=self.fec_carrier.as_mut()else{return false;};
        if !c.rx.set_joint_coalesce(enabled){return false;}c.joint_rx_coalesce=enabled;true
    }
    pub fn set_lab_fec_joint_partial(&mut self,enabled:bool)->bool{
        if self.state!=State::Closed{return false;}
        let Some(c)=self.fec_carrier.as_mut()else{return false;};
        if !c.rx.set_joint_partial(enabled){return false;}c.joint_rx_partial=enabled;true
    }
    /// Maximum frequency of receive-path joint graph scheduling (one
    /// bounded search per interval). Zero is not a valid enabled interval.
    pub fn set_lab_fec_joint_ingress(&mut self,interval_us:u64)->bool {
        if self.state!=State::Closed || interval_us==0{return false;}
        let Some(c)=self.fec_carrier.as_mut()else{return false;};
        if c.joint_rx_limit.is_none(){return false;}
        c.joint_rx_ingress_us=Some(interval_us);true
    }
    pub fn set_lab_fec_joint_head_only(&mut self)->bool {
        if self.state!=State::Closed{return false;}
        let Some(c)=self.fec_carrier.as_mut()else{return false;};
        if c.joint_rx_ingress_us.is_none(){return false;}
        c.joint_rx_head_only=true;true
    }
    pub fn set_lab_fec_joint_quiet(&mut self)->bool {
        if self.state!=State::Closed{return false;}
        let Some(c)=self.fec_carrier.as_mut()else{return false;};
        if !c.rx.set_joint_quiet(true){return false;}c.joint_rx_quiet=true;true
    }
    pub fn lab_fec_joint_search_stats(&self)->Option<[u64;4]>{self.fec_carrier.as_ref().map(|c|c.rx.joint_search_stats())}
    pub fn lab_fec_joint_stats(&self)->Option<[u64;4]>{self.fec_carrier.as_ref().map(|c|c.rx.joint_stats())}
    pub fn lab_fec_async_stats(&self)->Option<([u64;11],[u64;6],usize,usize)>{self.fec_carrier.as_ref()?.rx.async_stats()}
    pub(super) fn fec_service_async_rx(&mut self,now:Instant)->Option<(IpRepr,TcpRepr<'static>)>{
        if self.state!=State::Established{return None;}
        let mut c=self.fec_carrier.take()?;
        let result=(||{
            if !c.rx.async_pending(){return None;}
            let got=match c.rx.service_async_peeling(now.total_micros().max(0) as u64){Ok(v)=>v,Err(e)=>{c.note_rx_error(e);return None;}};
            let (_,origin)=c.origin?;let tuple=self.tuple?;
            let ip=IpRepr::new(tuple.remote.addr,tuple.local.addr,IpProtocol::Tcp,TCP_HEADER_LEN,self.hop_limit.unwrap_or(64));
            let repr=TcpRepr{src_port:tuple.remote.port,dst_port:tuple.local.port,control:TcpControl::Fec,seq_number:TcpSeqNumber(0),ack_number:None,window_len:0,window_scale:None,max_seg_size:None,sack_permitted:false,sack_ranges:[None,None,None],timestamp:None,payload:&[]};
            let mut admitted=false;
            for r in got {
                if !recovered_range_current(c.rx_read,self.recv_capacity(),r.offset,r.bytes.len()){continue;}
                let seq=TcpSeqNumber(origin.0.wrapping_add(r.offset as u32 as i32));
                if let Some(bytes)=self.admit_fec_recovered_range(now,&ip,&repr,seq,&r.bytes){c.rx.invalidate_gap_range(r.offset..r.offset.saturating_add(r.bytes.len() as u64));c.stats[4]+=bytes as u64;admitted=true;}
            }
            admitted.then(||self.ack_reply(&ip,&repr))
        })();self.fec_carrier=Some(c);result
    }
    pub fn set_lab_fec_receiver_limits(&mut self, max_groups: usize, max_sources: usize, ttl_us: u64) -> bool {
        if self.state != State::Closed || max_groups == 0 || max_sources < 2 || ttl_us == 0 { return false; }
        let Some(c) = self.fec_carrier.as_mut() else { return false; };
        c.rx_limits = Limits { max_groups, max_sources, ttl_ticks: ttl_us, ..Carrier::default_receiver_limits() };
        c.rx = Carrier::receiver(c.rx_limits);
        if c.fragments.is_some(){c.fragments=Some(fragments::Reassembly::new(max_groups,ttl_us,c.rx_limits.max_frame));}
        if c.peeling_rx {c.rx.enable_peeling();}
        if let Some(jobs)=c.async_rx_jobs {if !c.rx.enable_async_peeling(jobs){return false;}}
        if c.retain_evicted_peel && !c.rx.retain_evicted_peel_results(){return false;}
        true
    }
    pub fn set_lab_fec_rx_defer(&mut self, delay_us: u64, age_us: u64, bytes: usize, work_us:u64) -> bool {
        if self.state != State::Closed || delay_us == 0 || age_us <= delay_us || bytes == 0 || work_us == 0 { return false; }
        let Some(c) = self.fec_carrier.as_mut() else { return false; };
        c.deferred_rx=Some(DeferredRx::new(Duration::from_micros(delay_us),Duration::from_micros(age_us),bytes,work_us)); true
    }
    pub fn lab_fec_rx_defer_stats(&self) -> Option<([u64;7],usize)> {
        let q=self.fec_carrier.as_ref()?.deferred_rx.as_ref()?; Some((q.stats,q.bytes))
    }
    pub(super) fn fec_rx_poll(&self, now: Instant) -> PollAt {
        if self.state != State::Established {return PollAt::Ingress;}
        let deferred=match self.fec_carrier.as_ref().and_then(|c|c.deferred_rx.as_ref()).and_then(|q|q.deadline()) {
            Some(t) if t<=now => PollAt::Now, Some(t)=>PollAt::Time(t), None=>PollAt::Ingress
        };
        let pending=if self.fec_carrier.as_ref().is_some_and(|c|c.rx.async_pending()) {PollAt::Time(now+Duration::from_micros(200))}else{PollAt::Ingress};
        deferred.min(pending)
    }
    pub(super) fn fec_service_deferred_rx(&mut self, now: Instant) -> Option<(IpRepr,TcpRepr<'static>)> {
        if self.state != State::Established {return None;}
        let mut c=self.fec_carrier.take()?;
        let result=(|| {
            let tuple=self.tuple?;
            let ip=IpRepr::new(tuple.remote.addr,tuple.local.addr,IpProtocol::Tcp, TCP_HEADER_LEN, self.hop_limit.unwrap_or(64));
            let repr=TcpRepr{src_port:tuple.remote.port,dst_port:tuple.local.port,control:TcpControl::Fec,seq_number:TcpSeqNumber(0),ack_number:None,window_len:0,window_scale:None,max_seg_size:None,sack_permitted:false,sack_ranges:[None,None,None],timestamp:None,payload:&[]};
            let work_us=c.deferred_rx.as_ref()?.work_us;
            let begin=std::time::Instant::now();
            let mut count=0u64;
            let mut admitted=false;
            // At most one work quantum per cooperative poll epoch. Ordinary
            // ingress/egress and the application regain the lock between
            // quanta; a single decode may itself take longer than the budget.
            loop {
                let Some(frame)=c.deferred_rx.as_mut()?.take_due(now,count==0) else {break;};
                count+=1;
                admitted |= self.fec_decode_frame(&mut c,now,&ip,&repr,&frame).unwrap_or(false);
                if begin.elapsed().as_micros() >= u128::from(work_us) {break;}
            }
            let q=c.deferred_rx.as_mut()?;
            q.stats[5]=q.stats[5].max(count);
            q.stats[6]=q.stats[6].max(begin.elapsed().as_micros().min(u128::from(u64::MAX)) as u64);
            admitted.then(||self.ack_reply(&ip,&repr))
        })();
        self.fec_carrier=Some(c); result
    }
    pub fn lab_fec_decoder_stats(&self) -> Option<([u64; 7], [u64; 8])> {
        self.fec_carrier.as_ref().map(|c| (c.rx_errors, c.rx.stats()))
    }
    pub fn set_lab_fec_audit(&mut self, enabled: bool) -> bool {
        if self.state != State::Closed { return false; }
        let Some(c) = self.fec_carrier.as_mut() else { return false; };
        c.audit = enabled;
        true
    }
    fn fec_audit_emitted(&mut self, now: Instant, extra: &Extra) {
        let Some(base) = self.fec_send.as_ref().and_then(|f| f.ack_offset) else { return; };
        let una = self.local_seq_no;
        let Some(m) = self.lab_mature.as_mut() else { return; };
        let mut expose = |offset: u64, len: usize| {
            if let Some(delta) = offset.checked_sub(base).and_then(|v| usize::try_from(v).ok()).filter(|&v| v <= i32::MAX as usize) {
                m.audit_first_fec_exposure(una+delta, len, now);
            }
        };
        match extra {
            Extra::Parity{frame,..} => if let Ok(sources) = qtcp_repair_fec_experiment::wire::parity_sources(frame) {
                for d in sources { expose(d.offset, usize::from(d.len)); }
            },
            Extra::Copy{offset,payload,..} => expose(*offset,payload.len()),
        }
    }
    pub fn lab_fec_pending_stats(&self) -> Option<[u64; 4]> {
        self.fec_carrier.as_ref().map(|c| c.pending_stats)
    }
    pub fn lab_fec_row_wire_stats(&self) -> Option<[u64; 4]> {
        self.fec_carrier.as_ref().map(|c| c.row_wire_stats)
    }
    pub fn set_lab_fec_confirmed_gap_cache(&mut self, enabled: bool) -> bool {
        if self.state != State::Closed { return false; }
        let Some(c) = self.fec_carrier.as_mut() else { return false; };
        c.cache_confirmed_gaps = enabled;
        true
    }
    pub fn lab_fec_confirmed_gap_stats(&self) -> Option<(u64, usize)> {
        self.fec_carrier.as_ref().map(|c| c.rx.gap_cache_stats())
    }
    pub fn lab_fec_source_stats(&self) -> Option<[u64; 5]> {
        self.fec_carrier.as_ref().map(|c| c.source_lookups)
    }
    pub fn set_lab_fec_recent_gap_cache(&mut self, limit: usize, age_us: u64, min_gap_age_us: u64) -> bool {
        if self.state != State::Closed || limit == 0 || age_us == 0 { return false; }
        let Some(c) = &mut self.fec_carrier else { return false; };
        c.recent_gaps = Some(RecentGapCache::new(limit, age_us, min_gap_age_us));
        true
    }
    #[cfg(test)]
    pub(super) fn fec_test_recent_gap_bytes(&mut self, now: u64, offset: u64, len: usize) -> Option<Vec<u8>> {
        self.fec_carrier.as_mut()?.recent_gaps.as_mut()?.lookup(now, offset, len, false)
    }
    pub fn lab_fec_recent_gap_stats(&self) -> Option<([u64; 5], usize)> {
        let cache = self.fec_carrier.as_ref()?.recent_gaps.as_ref()?;
        Some((cache.stats, cache.bytes))
    }
    /// The optional recent-gap policy is independent of the payload backend.
    /// For the RAM ring, a new forward frontier cannot populate the cache;
    /// avoid allocating a temporary missing-range list on that hot path.
    pub(super) fn fec_gap_cache_needs_holes(&self, payload_offset: usize) -> bool {
        let Some(c)=self.fec_carrier.as_ref() else{return false;};
        let Some(cache)=c.recent_gaps.as_ref() else{return false;};
        c.origin.is_some() && c.rx_read.checked_add(self.rx_len() as u64)
            .and_then(|v|v.checked_add(payload_offset as u64))
            .is_some_and(|start|start<cache.high)
    }
    pub(super) fn fec_note_admission(&mut self, now: Instant, payload_offset: usize, payload: &[u8], holes: &[(usize, usize)]) {
        let queued = self.rx_len();
        let Some(c) = &mut self.fec_carrier else { return; };
        let Some(cache) = &mut c.recent_gaps else { return; };
        if c.origin.is_none() { return; }
        let Some(start) = c.rx_read.checked_add(queued as u64).and_then(|v| v.checked_add(payload_offset as u64)) else { return; };
        cache.note(now.total_micros().max(0) as u64, start, payload_offset, payload, holes);
    }
    /// Reuse only provably unoverwritten retired bytes in the RAM ring;
    /// no extra history buffer, no ACK or window semantic changes.
    pub fn set_lab_fec_ram_history(&mut self, enabled: bool) -> bool {
        if self.state!=State::Closed || self.fec_carrier.is_none(){return false;}
        self.fec_ram_history=enabled.then(FecRamHistory::new);
        true
    }
    pub fn lab_fec_ram_history_stats(&self)->Option<(u64,u64,bool)>{
        self.fec_ram_history.as_ref().map(|h|(h.hits,h.read.saturating_sub(h.floor),h.valid))
    }
    pub(super) fn fec_ram_history_source(&mut self, consumed:u64, offset:u64, len:usize)->Option<Vec<u8>>{
        if self.experimental_tiered_rx.is_some(){return None;}
        let h=self.fec_ram_history.as_mut()?;
        let back=h.distance(consumed,offset,len)?;
        let mut bytes=alloc::vec![0;len];
        if !self.rx_buffer.copy_retired(back,&mut bytes){return None;}
        h.hits=h.hits.saturating_add(1);
        Some(bytes)
    }
    fn fec_lookup_source(&mut self, consumed: u64, offset: u64, seq: TcpSeqNumber, len: usize, stats: &mut [u64; 5], recent: &mut Option<RecentGapCache>, now: u64, cache_gap: bool) -> SourceLookup {
        if offset < consumed {
            stats[1] += 1;
            if let Some(bytes)=self.fec_ram_history_source(consumed,offset,len) {
                return SourceLookup::Available(bytes);
            }
            return recent.as_mut().and_then(|r| r.lookup(now, offset, len, true)).map_or(SourceLookup::Retryable, SourceLookup::Available);
        }
        match self.fec_rx_source_detailed(seq, len) {
            Ok(bytes) => { stats[0] += 1; SourceLookup::Available(bytes) },
            Err(miss) => {
                let index = match miss { FecSourceMiss::Gap => 2, FecSourceMiss::Nonresident => 3, FecSourceMiss::Invalid => 4 };
                stats[index] += 1;
                if matches!(miss, FecSourceMiss::Nonresident) {
                    recent.as_mut().and_then(|r| r.lookup(now, offset, len, false)).map_or(SourceLookup::Retryable, SourceLookup::Available)
                } else if cache_gap && matches!(miss, FecSourceMiss::Gap) {
                    SourceLookup::Gap
                } else { SourceLookup::Retryable }
            }
        }
    }
    pub fn lab_fec_carrier_stats(&self) -> Option<[u64; 5]> {
        self.fec_carrier.as_ref().map(|c| c.stats)
    }
    pub fn lab_fec_staging_stats(
        &self,
    ) -> Option<qtcp_repair_fec_experiment::sender::StagingStats> {
        self.fec_send.as_ref().map(|s| s.batches.stats())
    }
    pub(super) fn fec_mss(&self, mtu: usize, ip_header: usize) -> Option<usize> {
        let c=self.fec_carrier.as_ref()?;
        if c.fragments.is_some(){return None;}
        let f = self.fec_send.as_ref()?.rolling.as_ref()?;
        qtcp_repair_fec_experiment::wire::max_source_payload(
            f.config().window_sources,
            mtu.checked_sub(ip_header + TCP_HEADER_LEN + TAG)?,
        )
    }
    pub(super) fn fec_receive(
        &mut self,
        cx: &mut Context,
        ip: &IpRepr,
        repr: &TcpRepr,
    ) -> Option<(IpRepr, TcpRepr<'static>)> {
        if self.state != State::Established || !self.fec_sack_active() || repr.ack_number.is_some()
        {
            return None;
        }
        let mut c = self.fec_carrier.take()?;
        let result = (|| {
            let Some(frame) = c.verify(repr.payload) else { c.rx_errors[0] += 1; return None; };
            let assembled;
            let frame=if frame.first()==Some(&fragments::VERSION){
                let q=c.fragments.as_mut()?;
                match q.accept(cx.now().total_micros().max(0) as u64,frame){
                    Ok(Some(v))=>{assembled=v;&assembled[..]},
                    Ok(None)=>return None,
                    Err(e)=>{c.note_rx_error(e);return None;}
                }
            }else{frame};
            if let Some(q)=&mut c.deferred_rx { q.enqueue(cx.now(),frame); return None; }
            let mut admitted=self.fec_decode_frame(&mut c,cx.now(),ip,repr,frame).unwrap_or(false);
            admitted |= self.fec_drain_ready(&mut c,cx.now(),ip,repr);
            admitted.then(||self.ack_reply(ip,repr))
        })();
        self.fec_carrier = Some(c);
        result
    }
    fn fec_decode_frame(&mut self,c:&mut Carrier,now:Instant,ip:&IpRepr,repr:&TcpRepr,frame:&[u8])->Option<bool> {
            let (_, origin) = c.origin?;
            let consumed = c.rx_read;
            let capacity = self.recv_capacity() as u64;
            let end = consumed.checked_add(capacity)?;
            let floor = consumed.saturating_sub(capacity);
            let valid = |d: &qtcp_repair_fec_experiment::wire::Source| {
                d.offset >= floor
                    && d.offset
                        .checked_add(u64::from(d.len))
                        .is_some_and(|v| v <= end)
            };
            let seq = |offset: u64| TcpSeqNumber(origin.0.wrapping_add(offset as u32 as i32));
            let trace = crate::rx_trace::fec_rows_enabled().then(|| c.rx.stats());
            // Authenticated processing entry and registration outcome are
            // separate: ingress processing is not the NIC arrival time.
            if trace.is_some() { crate::rx_trace::fec_row_rx(frame, 0); }
            let got =
                c.rx.accept_classified(now.total_micros().max(0) as u64, frame, valid, |d| {
                    self.fec_lookup_source(consumed, d.offset, seq(d.offset), usize::from(d.len), &mut c.source_lookups, &mut c.recent_gaps, now.total_micros().max(0) as u64, c.cache_confirmed_gaps)
                })
                ;
            if let Some(before) = trace {
                let after = c.rx.stats();
                // 1=fresh, 2=duplicate, 3=stale, 4=limit, 5=error/other.
                let status = if got.is_err() { 5 } else {
                    (0..4).find(|&i| after[i] > before[i]).map_or(5, |i| i+1)
                };
                crate::rx_trace::fec_row_rx(frame, status);
            }
            let got = match got { Ok(v) => v, Err(e) => { c.note_rx_error(e); return None; } };
            c.stats[3] += 1;
            let mut admitted = false;
            for r in got {
                if !recovered_range_current(c.rx_read,self.recv_capacity(),r.offset,r.bytes.len()){continue;}
                if let Some(missing) = self.admit_fec_recovered_range(now, ip, repr, seq(r.offset), &r.bytes) {
                    c.rx.invalidate_gap_range(r.offset..r.offset.saturating_add(r.bytes.len() as u64));
                    c.stats[4] += missing as u64;
                    admitted = true;
                }
            }
            // The interface can send only one reply for this input. Do not
            // generate intermediate phantom ACKs or re-advertise window.
            Some(admitted)
    }
    /// Drain already completed solves after ordinary receive admission.
    /// Cheap ready flag avoids polling an empty worker on each packet.
    /// Never wait for a worker and use the same real receipt/window checks.
    fn fec_drain_ready(&mut self,c:&mut Carrier,now:Instant,ip:&IpRepr,repr:&TcpRepr)->bool {
        let tick=now.total_micros().max(0) as u64;
        if let Some(interval)=c.joint_rx_ingress_us
            && tick>=c.joint_rx_next_service_us
        {
            // Head lookup itself can touch the range index. Pace those
            // checks too, even if no eligible work was found.
            if c.joint_rx_head_only {
                c.joint_rx_next_service_us=tick.saturating_add(interval);
                if let Some(head)=c.rx_read.checked_add(self.rx_len() as u64) {
                    c.rx.service_due_joint_at(tick,head);
                }
            } else if c.rx.service_due_joint(tick) {
                c.joint_rx_next_service_us=tick.saturating_add(interval);
            }
        }
        if !c.rx.async_result_ready() {return false;}
        let Some((_,origin))=c.origin else{return false;};
        let got=match c.rx.service_async_peeling_budget(now.total_micros().max(0) as u64,50){Ok(v)=>v,Err(e)=>{c.note_rx_error(e);return false;}};
        let mut admitted=false;
        for r in got {
            if !recovered_range_current(c.rx_read,self.recv_capacity(),r.offset,r.bytes.len()){continue;}
            let seq=TcpSeqNumber(origin.0.wrapping_add(r.offset as u32 as i32));
            if let Some(bytes)=self.admit_fec_recovered_range(now,ip,repr,seq,&r.bytes){c.rx.invalidate_gap_range(r.offset..r.offset.saturating_add(r.bytes.len() as u64));c.stats[4]+=bytes as u64;admitted=true;}
        }
        admitted
    }
    pub(super) fn fec_refresh(
        &mut self,
        cx: &mut Context,
        ip: &IpRepr,
        repr: &TcpRepr,
        offset: usize,
        len: usize,
    ) -> Option<(IpRepr, TcpRepr<'static>)> {
        if self.state != State::Established {
            return None;
        }
        let mut c = self.fec_carrier.take()?;
        let result = (|| {
            let (_, origin) = c.origin?;
            if c.rx.pending_rows() == 0 {
                return self.fec_drain_ready(&mut c,cx.now(),ip,repr).then(||self.ack_reply(ip,repr));
            }
            let consumed = c.rx_read;
            let seq = |offset: u64| TcpSeqNumber(origin.0.wrapping_add(offset as u32 as i32));
            let start = consumed.checked_add(offset as u64)?;
            let end = start.checked_add(len as u64)?;
            let got =
                c.rx.refresh_range_classified(cx.now().total_micros().max(0) as u64, start..end, |d| {
                    self.fec_lookup_source(consumed, d.offset, seq(d.offset), usize::from(d.len), &mut c.source_lookups, &mut c.recent_gaps, cx.now().total_micros().max(0) as u64, c.cache_confirmed_gaps)
                })
                ;
            let got = match got { Ok(v) => v, Err(e) => { c.note_rx_error(e); return None; } };
            let mut admitted = false;
            for r in got {
                if !recovered_range_current(c.rx_read,self.recv_capacity(),r.offset,r.bytes.len()){continue;}
                if let Some(missing) = self.admit_fec_recovered_range(cx.now(), ip, repr, seq(r.offset), &r.bytes) {
                    c.rx.invalidate_gap_range(r.offset..r.offset.saturating_add(r.bytes.len() as u64));
                    c.stats[4] += missing as u64;
                    admitted = true;
                }
            }
            // The interface can send only one reply for this input. Do not
            // generate intermediate phantom ACKs or re-advertise window.
            admitted |= self.fec_drain_ready(&mut c,cx.now(),ip,repr);
            admitted.then(|| self.ack_reply(ip, repr))
        })();
        self.fec_carrier = Some(c);
        result
    }
    pub fn lab_fec_flight_snapshot(&self, now: Instant) -> Option<(usize, usize, u64, Option<i64>)> {
        let c = self.fec_carrier.as_ref()?;
        Some((c.flight_bytes, c.flight.len()+c.flight_out_of_order.len(), c.flight_inversions,
            c.next_flight_expiry().map(|t| t.total_micros().saturating_sub(now.total_micros()))))
    }

    /// Flight accounting can unlock ordinary sends even when an SSD read
    /// is outstanding and the optional FEC dispatcher is not eligible.
    pub(super) fn fec_flight_poll(&self, now: Instant) -> PollAt {
        let Some(c) = self.fec_carrier.as_ref() else { return PollAt::Ingress; };
        match c.next_flight_expiry() {
            Some(t) if t <= now => PollAt::Now,
            Some(t) => PollAt::Time(t),
            None => PollAt::Ingress,
        }
    }

    fn fec_retry_deadline(&self, c: &Carrier) -> Option<Instant> {
        c.retry?.deadline(
            || self.cwnd_remaining().saturating_sub(c.flight_bytes),
            self.fec_send
                .as_ref()
                .is_some_and(|f| f.batches.pending_sources() != 0),
        )
    }

    /// Poll readiness is independent of ordinary data/ACK timers. No wake
    /// spins on exhausted optional flight credit; dispatch sets retry deadline.
    pub(super) fn fec_poll(&self, now: Instant) -> PollAt {
        let Some(c) = self.fec_carrier.as_ref() else {
            return PollAt::Ingress;
        };
        if c.origin.is_none() || self.state != State::Established {
            return PollAt::Ingress;
        }
        let Some(f) = self.fec_send.as_ref() else {
            return PollAt::Ingress;
        };
        let pending = f.batches.pending_sources();
        let t = if !c.pending.is_empty() || f.batches.has_ready() {
            Some(now)
        } else if pending > 0 {
            f.batches
                .deadline_us()
                .map(|v| Instant::from_micros(v.min(i64::MAX as u64) as i64))
        } else {
            f.rolling
                .as_ref()
                .and_then(|r| r.idle_deadline_us())
                .map(|v| Instant::from_micros(v.min(i64::MAX as u64) as i64))
        };
        let t = t.map(|t| self.fec_retry_deadline(c).map_or(t, |retry| t.max(retry)));
        let expiry = c.next_flight_expiry();
        match (t, expiry) {
            (None, None) => PollAt::Ingress,
            (Some(t), None) | (None, Some(t)) => {
                if t <= now {
                    PollAt::Now
                } else {
                    PollAt::Time(t)
                }
            }
            (Some(a), Some(b)) => {
                if a.min(b) <= now {
                    PollAt::Now
                } else {
                    PollAt::Time(a.min(b))
                }
            }
        }
    }
    /// A bounded cooperative reactor pass may service staged optional work
    /// when ingress/application yield interrupted egress. This is readiness
    /// only: the dispatch path still checks control, ordinary repair, pacing,
    /// flight credit, and device acceptance.
    pub fn lab_fec_dispatch_due(&self, now: Instant) -> bool {
        let Some(c)=self.fec_carrier.as_ref() else {return false;};
        let Some(f)=self.fec_send.as_ref() else {return false;};
        if c.origin.is_none() || self.state!=State::Established || !self.fec_sack_active()
            || self.lab_pace_data_deadline().is_some_and(|t| t>now)
            || self.fec_retry_deadline(c).is_some_and(|t|t>now) {return false;}
        let tick=now.total_micros().max(0) as u64;
        !c.pending.is_empty() || f.batches.has_ready()
            || f.batches.deadline_us().is_some_and(|d|d<=tick)
    }

    pub(super) fn fec_next(&mut self, cx: &mut Context, ip_header: usize) -> Option<Outgoing> {
        if self.state != State::Established || !self.fec_sack_active() {
            return None;
        }
        let c = self.fec_carrier.as_ref()?;
        let now = cx.now();
        if c.origin.is_none() || self.fec_retry_deadline(c).is_some_and(|t| t > now) {
            return None;
        }
        if c.pending.is_empty() {
            let f = self.fec_send.as_ref()?;
            let tick = now.total_micros().max(0) as u64;
            let due = f.batches.has_ready()
                || f.batches.deadline_us().is_some_and(|d| d <= tick)
                || (f.batches.pending_sources() == 0
                    && f.rolling
                        .as_ref()
                        .and_then(|r| r.idle_deadline_us())
                        .is_some_and(|d| d <= tick));
            if !due {
                return None;
            }
        }
        if let Some(deadline) = self.lab_pacer.deadline(false).filter(|&t| t > now) {
            self.fec_carrier.as_mut().unwrap().retry = Some(Retry::Pacer(deadline));
            return None;
        }
        let credit = self.cwnd_remaining().saturating_sub(c.flight_bytes);
        let rtt = Duration::from_millis(u64::from(self.rtte.srtt).max(1));
        let minimum = ip_header + TCP_HEADER_LEN + TAG + 1;
        if credit < minimum {
            self.fec_carrier.as_mut().unwrap().retry = Some(Retry::Credit {
                bytes: minimum,
                until: now + rtt,
            });
            return None;
        }
        if c.pending.is_empty() { self.fec_refresh_loss(now); }
        let c = self.fec_carrier.as_mut().unwrap();
        let loss = c.auto_loss.as_ref().map_or(c.loss,|a|f64::from(a.ppm)/1_000_000.);
        c.retry = None;
        if c.pending.is_empty() {
            let budget = Budget {
                extra_packets: 256,
                extra_wire_bytes: credit,
            };
            let outer = ip_header + TCP_HEADER_LEN + TAG;
            let fresh = self
                .take_lab_sliding_repair_fec_packets(now, loss, cx.ip_mtu(), outer, budget)
                .ok()
                .flatten();
            let idle = fresh.is_none();
            let prep = fresh.or_else(|| {
                self.finish_lab_sliding_repair_fec_idle(now, loss, cx.ip_mtu(), outer, budget)
                    .ok()
                    .flatten()
            });
            if let Some(p) = prep {
                let c = self.fec_carrier.as_mut().unwrap();
                c.queue(p, now,cx.ip_mtu());
                // An empty advance consumed a batch. Let the next batch run.
                // Only an unchanged idle tail needs a guard against spinning.
                if idle && c.pending.is_empty() {
                    c.retry = Some(Retry::Idle(now + rtt));
                }
            }
        }
        let tx_queued = self.tx_queued();
        let c = self.fec_carrier.as_mut()?;
        if tx_queued == 0 {
            c.pending.clear();
            return None;
        }
        while let Some(p) = c.pending.front() {
            let out = match &p.extra {
                Extra::Parity { frame, wire_bytes } => {
                    let (physical,next_part,physical_wire)=if c.fragments.is_some(){
                        // The whole row was budgeted at its original MTU.
                        // A mid-row PMTU change abandons optional parity
                        // rather than producing an unbudgeted extra packet.
                        if p.mtu!=cx.ip_mtu(){c.pending.pop_front();continue;}
                        let outer=ip_header+TCP_HEADER_LEN+TAG;
                        if fragments::cost(frame.len(),p.mtu,outer).map(|r|r.wire_bytes)!=Some(*wire_bytes){
                            c.pending.pop_front();continue;
                        }
                        let Some((part,next))=fragments::part(frame,p.part_offset,p.mtu,outer)else{c.pending.pop_front();continue;};
                        let wire=part.len()+outer;
                        (alloc::borrow::Cow::Owned(part),(next<frame.len()).then_some(next),wire)
                    }else{(alloc::borrow::Cow::Borrowed(frame.as_slice()),None,*wire_bytes)};
                    if physical_wire > credit {
                        c.retry = Some(Retry::Credit {
                            bytes: physical_wire,
                            until: now + rtt,
                        });
                        return None;
                    }
                    let payload = c.seal(&physical)?;
                    Some(Outgoing {
                        payload,
                        seq: TcpSeqNumber(self.remote_last_seq.0.wrapping_add(i32::MIN)),
                        parity: true,
                        wire_bytes: physical_wire,
                        next_part,
                    })
                }
                Extra::Copy {
                    offset, payload, ..
                } => {
                    let base = self.fec_send.as_ref()?.ack_offset?;
                    let Some(delta) = offset
                        .checked_sub(base)
                        .and_then(|x| usize::try_from(x).ok())
                        .filter(|&d| d <= i32::MAX as usize)
                    else {
                        c.pending.pop_front();
                        continue;
                    };
                    let seq = self.local_seq_no + delta;
                    // A copied source may have become ACKed/SACKed or no
                    // longer fit the current advertised window. Never send
                    // a different range from the one actually captured.
                    if delta
                        .checked_add(payload.len())
                        .is_none_or(|end| end > self.remote_win_len || end > tx_queued)
                        || if let Some(q) = self.experimental_tiered_tx.as_ref() {
                            // Optional copies never request a read or block ordinary recovery.
                            q.bytes(delta, payload.len()) != Some(payload.as_slice())
                        } else if let Some(q) = self.lab_sparse_tx.as_ref() {
                            q.bytes(delta, payload.len()) != payload.as_slice()
                        } else if let Some(q) = self.lab_owned_tx.as_ref() {
                            q.bytes(delta, payload.len()) != payload.as_slice()
                        } else {
                            self.tx_buffer.get_allocated(delta, payload.len()) != payload.as_slice()
                        }
                    {
                        c.pending.pop_front();
                        continue;
                    }
                    let wire_bytes = ip_header + TCP_HEADER_LEN + payload.len();
                    if wire_bytes > credit {
                        c.retry = Some(Retry::Credit {
                            bytes: wire_bytes,
                            until: now + rtt,
                        });
                        return None;
                    }
                    Some(Outgoing {
                        payload: payload.clone(),
                        seq,
                        parity: false,
                        wire_bytes,
                        next_part:None,
                    })
                }
            };
            if out.as_ref().is_some_and(|o| o.wire_bytes > cx.ip_mtu()) {
                c.pending.pop_front();
                continue;
            }
            return out;
        }
        None
    }
    pub(super) fn fec_emitted(&mut self, now: Instant, out: &Outgoing) {
        let rtt = Duration::from_millis(u64::from(self.rtte.srtt).max(1));
        let Some(c) = self.fec_carrier.as_mut() else {
            return;
        };
        let Some(prepared_at) = c.pending.front().map(|p| p.prepared_at) else {
            return;
        };
        c.record_flight(now + rtt, out.wire_bytes);
        c.stats[usize::from(!out.parity)] += 1;
        c.stats[2] += out.wire_bytes as u64;
        c.retry = None;
        let delay = if now >= prepared_at { (now-prepared_at).total_micros() as u64 } else { 0 };
        c.repair_since_optional = false;
        c.pending_stats[0] += 1;
        c.pending_stats[1] += delay;
        c.pending_stats[2] = c.pending_stats[2].max(delay);
        if let Some(next)=out.next_part{
            c.pending.front_mut().unwrap().part_offset=next;
            // Charge every physical packet, but do not confirm the equation
            // until its final part has actually reached the device.
            self.lab_pacer.sent(now,out.wire_bytes,0,self.rtte.srtt,false);
            return;
        }
        let p=c.pending.pop_front().unwrap();
        if let Extra::Parity { frame, .. } = &p.extra {
            // Only after all physical parts are accepted. This records actual
            // logical row metadata, rather than assuming every sliding group
            // contains the configured maximum number of sources.
            if qtcp_repair_fec_experiment::wire::parity_row_identity(frame).is_some() {
                let width=u16::from_be_bytes([frame[4],frame[5]]) as usize;
                let meta=frame.len().saturating_sub(width);
                for (sum,n) in c.row_wire_stats.iter_mut().zip([1,meta as u64,4*u64::from(frame[1]),width as u64]) {
                    *sum=sum.saturating_add(n);
                }
            }
        }
        if crate::rx_trace::fec_rows_enabled() {
            if let (Some((origin, _)), Extra::Parity { frame, .. }) = (c.origin, &p.extra) {
                crate::rx_trace::fec_row_tx(frame, origin.0 as u32, delay);
            }
        }
        let audit = c.audit;
        if audit { self.fec_audit_emitted(now, &p.extra); }
        if let Some(index) = p.index {
            if !self.confirm_lab_sliding_repair_fec_parity(p.generation, index) {
                self.fec_carrier.as_mut().unwrap().pending_stats[3] += 1;
            }
        }
        self.lab_pacer
            .sent(now, out.wire_bytes, 0, self.rtte.srtt, false);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn auto_fec_loss_updates_from_qualified_samples_without_false_idle_zero() {
        let mut a=AutoFecLoss::default();
        assert_eq!((a.ppm,a.learned),(100_000,false));
        a.refresh(Instant::ZERO,None);
        // At most once per measurement tick.
        a.refresh(Instant::from_millis(10),Some(0));
        assert_eq!((a.ppm,a.learned),(100_000,false));
        a.refresh(Instant::from_millis(500),Some(93_001));
        assert_eq!((a.ppm,a.learned),(94_000,true));
        a.refresh(Instant::from_millis(1_000),Some(25_000));
        assert_eq!(a.ppm,25_000);
        a.refresh(Instant::from_millis(3_500),None);
        assert_eq!(a.ppm,25_000);
        a.refresh(Instant::from_millis(4_000),Some(0));
        assert_eq!(a.ppm,0);
        a.refresh(Instant::from_millis(4_500),Some(1_000_000));
        assert_eq!(a.ppm,1_000_000);
    }

    #[test]
    fn fec_flight_expires_by_deadline_not_emission_order() {
        let mut c = Carrier::new(&[17; 32], 0.1);
        c.record_flight(Instant::from_millis(500), 1400);
        c.record_flight(Instant::from_millis(330), 400);
        c.record_flight(Instant::from_millis(400), 1200);
        assert_eq!(c.flight_inversions, 1);
        assert_eq!(c.flight_bytes, 3000);
        assert_eq!(c.next_flight_expiry(), Some(Instant::from_millis(330)));
        c.expire_flight(Instant::from_millis(329));
        assert_eq!(c.flight_bytes, 3000);
        c.expire_flight(Instant::from_millis(330));
        assert_eq!(c.flight_bytes, 2600);
        c.expire_flight(Instant::from_millis(499));
        assert_eq!(c.flight_bytes, 1400);
        c.expire_flight(Instant::from_millis(500));
        assert_eq!(c.flight_bytes, 0);
        assert_eq!(c.next_flight_expiry(), None);
    }
    #[test]
    fn fec_flight_poll_wakes_at_earliest_physical_expiry() {
        let mut s = Socket::new(SocketBuffer::new(vec![0u8; 8]), SocketBuffer::new(vec![0u8; 8]));
        assert_eq!(s.fec_flight_poll(Instant::ZERO), PollAt::Ingress);
        let mut c = Carrier::new(&[17; 32], 0.1);
        c.record_flight(Instant::from_millis(500), 1400);
        c.record_flight(Instant::from_millis(330), 400);
        s.fec_carrier = Some(Box::new(c));
        assert_eq!(s.fec_flight_poll(Instant::from_millis(329)), PollAt::Time(Instant::from_millis(330)));
        assert_eq!(s.fec_flight_poll(Instant::from_millis(330)), PollAt::Now);
        s.fec_carrier.as_mut().unwrap().expire_flight(Instant::from_millis(330));
        assert_eq!(s.fec_flight_poll(Instant::from_millis(330)), PollAt::Time(Instant::from_millis(500)));
    }
    #[test]
    fn recovered_absolute_range_cannot_alias_after_tcp_wrap() {
        let consumed=(1u64<<32)+100;
        assert!(!recovered_range_current(consumed,4096,100,960));
        assert!(recovered_range_current(consumed,4096,consumed-12,24));
        assert!(!recovered_range_current(consumed,4096,consumed-12,12));
        assert!(!recovered_range_current(consumed,4096,consumed+4095,2));
        assert!(!recovered_range_current(u64::MAX-1,4096,u64::MAX-1,2));
    }
    #[test]
    fn deferred_rx_respects_delay_budget_age_and_one_job_per_poll_epoch() {
        let mut q=DeferredRx::new(Duration::from_millis(5),Duration::from_millis(30),8,200);
        q.enqueue(Instant::ZERO,b"abcd"); q.enqueue(Instant::ZERO,b"efgh"); q.enqueue(Instant::ZERO,b"x");
        assert!(q.take_due(Instant::from_millis(4),true).is_none());
        assert_eq!(q.take_due(Instant::from_millis(5),true),Some(b"abcd".to_vec()));
        assert!(q.take_due(Instant::from_millis(5),true).is_none());
        assert_eq!(q.take_due(Instant::from_millis(6),true),Some(b"efgh".to_vec()));
        q.enqueue(Instant::from_millis(7),b"xyz");
        assert!(q.take_due(Instant::from_millis(37),true).is_none());
        assert_eq!(q.stats,[3,1,1,2,8,0,0]);
    }
    #[test]
    fn recent_gap_cache_only_copies_admitted_earlier_holes_and_expires() {
        let mut cache = RecentGapCache::new(8, 20, 0);
        cache.note(1, 8, 8, b"abcd", &[(8, 12)]); // new high water: no cache
        assert_eq!(cache.bytes, 0);
        cache.note(2, 0, 0, b"ABCDEFGH", &[(0, 4), (6, 8)]);
        assert_eq!(cache.lookup(3, 0, 4, false), Some(b"ABCD".to_vec()));
        assert_eq!(cache.lookup(3, 0, 8, false), None); // unadmitted overlap not cached
        cache.note(4, 4, 4, b"EF", &[(4, 6)]);
        assert_eq!(cache.lookup(5, 0, 8, true), Some(b"ABCDEFGH".to_vec()));
        assert_eq!(cache.lookup(25, 0, 4, true), None);
        assert_eq!(cache.bytes, 0);
    }
    #[test]
    fn young_reordering_does_not_fill_recent_gap_cache() {
        let mut cache = RecentGapCache::new(32, 100_000, 30_000);
        cache.note(1000, 16, 16, b"abcd", &[(16, 20)]);
        cache.note(5000, 8, 8, b"EFGH", &[(8, 12)]);
        assert_eq!(cache.bytes, 0);
        cache.note(31_000, 0, 0, b"ABCD", &[(0, 4)]);
        assert_eq!(cache.lookup(32_000, 0, 4, false), Some(b"ABCD".to_vec()));
        assert_eq!(cache.lookup(32_000, 8, 4, false), None);
    }
    #[test]
    fn credit_wait_ends_when_ack_opens_room_but_pacing_is_independent() {
        let t = Instant::from_millis(300);
        let wait = Retry::Credit {
            bytes: 1374,
            until: t,
        };
        assert_eq!(wait.deadline(|| 1373, true), Some(t));
        assert_eq!(wait.deadline(|| 1374, false), None);
        assert_eq!(Retry::Pacer(t).deadline(|| 4096, true), Some(t));
    }

    #[test]
    fn idle_backoff_does_not_delay_new_repairs() {
        let t = Instant::from_millis(300);
        assert_eq!(Retry::Idle(t).deadline(|| 4096, false), Some(t));
        assert_eq!(Retry::Idle(t).deadline(|| 4096, true), None);
    }

    #[test]
    fn reused_auth_is_exactly_the_original_full_tag_and_verification() {
        let mut a=Carrier::new(&[17;32],0.1);
        let mut b=Carrier::new(&[17;32],0.1);
        a.start(TcpSeqNumber(-12),TcpSeqNumber(123));
        b.start(TcpSeqNumber(123),TcpSeqNumber(-12));
        for n in [0,1,23,64,1350,300,1] {
            let data:Vec<u8>=(0..n).map(|i|(i%251)as u8).collect();
            a.reuse_auth=false;let old=a.seal(&data).unwrap();
            a.reuse_auth=true;let fresh=a.seal(&data).unwrap();
            assert_eq!(old,fresh);
            b.reuse_auth=true;assert_eq!(b.verify(&fresh),Some(data.as_slice()));
            b.reuse_auth=false;assert_eq!(b.verify(&fresh),Some(data.as_slice()));
            b.reuse_auth=true;
            let mut tampered=fresh.clone();*tampered.last_mut().unwrap()^=1;
            assert!(b.verify(&tampered).is_none());
        }
    }

    #[test]
    fn tag_is_bound_to_live_connection_and_direction() {
        let mut a = Carrier::new(&[17; 32], 0.1);
        let mut b = Carrier::new(&[17; 32], 0.1);
        a.start(TcpSeqNumber(1), TcpSeqNumber(2));
        b.start(TcpSeqNumber(2), TcpSeqNumber(1));
        let sealed = a.seal(b"test parity payload").unwrap();
        assert_eq!(b.verify(&sealed), Some(&b"test parity payload"[..]));
        assert!(a.verify(&sealed).is_none()); // wrong direction
        b.start(TcpSeqNumber(3), TcpSeqNumber(1));
        assert!(b.verify(&sealed).is_none()); // different connection
        let mut bad_key = Carrier::new(&[18; 32], 0.1);
        bad_key.start(TcpSeqNumber(2), TcpSeqNumber(1));
        assert!(bad_key.verify(&sealed).is_none());
        let mut corrupt = sealed.clone();
        corrupt[0] ^= 1;
        b.start(TcpSeqNumber(2), TcpSeqNumber(1));
        assert!(b.verify(&corrupt).is_none());
    }
}
