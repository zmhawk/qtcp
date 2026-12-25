//! Optional transmitter staging only. Call `record_sent` AFTER the ordinary
//! packet is accepted by the device, never before emission. Dropping a batch
//! does not change TCP loss marks, timer, pacing, or normal retry eligibility.
use crate::{
    Budget, Goals, InvalidInput, Plan, Redundancy,
    wire::{EncoderCache, WireError, encode_group, encode_group_cached, encode_group_compact_cached, fragments, plan_wire},
};
use std::collections::VecDeque;

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Config {
    /// Group-wide success target, independent of retransmission attempt number.
    pub repair_success_probability: f64,
    /// Fraction (%) of measured RTT for the optional batch window. Zero
    /// selects fixed `batch_delay_us` instead. In either mode the deadline
    /// is captured when the first ordinary repair dispatch succeeds.
    pub batch_delay_rtt_percent: u8,
    /// Fixed wait (us), also used until a trustworthy RTT sample exists.
    pub batch_delay_us: u64,
    /// Maximum source packets per GF8 batch (1..=255).
    pub max_sources: usize,
    /// Maximum captured payload bytes per batch.
    pub max_batch_bytes: usize,
    /// Maximum ready batches awaiting the optional scheduler. On pressure,
    /// decline new optional work rather than blocking ordinary transmission.
    pub max_ready_batches: usize,
    /// Optional laboratory freshness bound from the first source's ordinary
    /// emit. Expired work is discarded, never holding ordinary repairs.
    pub max_ready_age_us: Option<u64>,
    /// Optional overload policy: retain the batch containing SND.UNA and
    /// prefer recent candidates over old non-head batches.
    pub prefer_fresh_ready: bool,
}
impl Default for Config {
    fn default() -> Self {
        Self {
            repair_success_probability: 0.9999,
            batch_delay_rtt_percent: 3,
            batch_delay_us: 2_000,
            max_sources: 16,
            max_batch_bytes: 32 * 1024,
            max_ready_batches: 4,
            max_ready_age_us: None,
            prefer_fresh_ready: false,
        }
    }
}
impl Config {
    pub fn batch_wait_us(&self, rtt_us: Option<u64>) -> u64 {
        if self.batch_delay_rtt_percent == 0 {
            return self.batch_delay_us;
        }
        let Some(rtt) = rtt_us.filter(|&rtt| rtt != 0) else {
            return self.batch_delay_us;
        };
        // u128 avoids overflow even with a very large measured RTT. The
        // only minimum is one microsecond, the timer's representation.
        ((u128::from(rtt) * u128::from(self.batch_delay_rtt_percent) / 100)
            .min(u128::from(u64::MAX)) as u64)
            .max(1)
    }
    pub fn validate(self) -> Result<Self, InvalidInput> {
        Goals::from_group_success(self.repair_success_probability)?;
        if self.batch_delay_us == 0
            || self.batch_delay_rtt_percent > 100
            || !(1..=255).contains(&self.max_sources)
            || self.max_batch_bytes == 0
            || self.max_ready_batches == 0
            || self.max_ready_age_us == Some(0)
        {
            return Err(InvalidInput);
        }
        Ok(self)
    }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SentRepair {
    pub offset: u64,
    pub payload: Vec<u8>,
    pub wire_bytes: usize,
}
#[derive(Debug)]
pub struct Batch {
    pub id: u64,
    pub opened_us: u64,
    pub last_sent_us: u64,
    /// Snapshot: later RTT estimates cannot lengthen an already-open batch.
    pub deadline_us: u64,
    pub sources: Vec<SentRepair>,
    payload_bytes: usize,
}
#[derive(Debug)]
pub enum Extra {
    Copy {
        offset: u64,
        payload: Vec<u8>,
        wire_bytes: usize,
    },
    Parity {
        frame: Vec<u8>,
        wire_bytes: usize,
    },
}
impl Extra {
    pub fn wire_bytes(&self) -> usize {
        match self {
            Self::Copy { wire_bytes, .. } | Self::Parity { wire_bytes, .. } => *wire_bytes,
        }
    }
}
#[derive(Debug)]
pub enum PrepareError {
    Plan(InvalidInput),
    Wire(WireError),
}
impl From<InvalidInput> for PrepareError {
    fn from(e: InvalidInput) -> Self {
        Self::Plan(e)
    }
}
impl From<WireError> for PrepareError {
    fn from(e: WireError) -> Self {
        Self::Wire(e)
    }
}
impl Batch {
    /// Once the caller has the real optional pacing/flight budget, construct
    /// only the additional packets. An insufficient budget reports unmet
    /// probability rather than displacing any eligible ordinary packets.
    pub fn prepare(
        mut self,
        config: Config,
        loss: f64,
        max_wire: usize,
        parity_outer_bytes: usize,
        budget: Budget,
    ) -> Result<(Plan, Vec<Extra>), PrepareError> {
        self.sources.sort_unstable_by_key(|s| s.offset);
        let sizes: Vec<_> = self
            .sources
            .iter()
            .map(|s| (s.payload.len(), s.wire_bytes))
            .collect();
        let plan = plan_wire(
            loss,
            Goals::from_group_success(config.repair_success_probability)?,
            &sizes,
            max_wire,
            parity_outer_bytes,
            budget,
        )?;
        self.prepare_planned(plan, max_wire, parity_outer_bytes, None, false)
    }

    // Caller supplies the plan for this exact sorted source geometry.
    fn prepare_planned(
        self,
        plan: Plan,
        max_wire: usize,
        parity_outer_bytes: usize,
        cache: Option<&mut EncoderCache>,
        compact: bool,
    ) -> Result<(Plan, Vec<Extra>), PrepareError> {
        let mut extra = Vec::new();
        let mut copy = |s: &SentRepair, n: u16| {
            for _ in 0..n {
                extra.push(Extra::Copy {
                    offset: s.offset,
                    payload: s.payload.clone(),
                    wire_bytes: s.wire_bytes,
                });
            }
        };
        match &plan.redundancy {
            Redundancy::Copies(n) => {
                for (s, &n) in self.sources.iter().zip(n) {
                    copy(s, n)
                }
            }
            Redundancy::ClassicGf8 {
                parity,
                head_copies,
            } => {
                copy(&self.sources[0], *head_copies);
                let refs: Vec<_> = self
                    .sources
                    .iter()
                    .map(|s| (s.offset, s.payload.as_slice()))
                    .collect();
                let frames = match cache {
                    Some(cache) if compact=>encode_group_compact_cached(cache,self.id,&refs,*parity as u8,u16::MAX as usize),
                    Some(cache) => encode_group_cached(
                        cache,
                        self.id,
                        &refs,
                        *parity as u8,
                        max_wire - parity_outer_bytes,
                    ),
                    None => {
                        encode_group(self.id, &refs, *parity as u8, max_wire - parity_outer_bytes)
                    }
                }?;
                for frame in frames {
                    let wire_bytes = if compact {
                        fragments::cost(frame.len(),max_wire,parity_outer_bytes).ok_or(WireError::Mtu)?.wire_bytes
                    }else{frame.len()+parity_outer_bytes};
                    extra.push(Extra::Parity { frame, wire_bytes });
                }
            }
        }
        debug_assert_eq!(extra.iter().map(|e|match e{
            Extra::Parity{frame,..} if compact=>fragments::cost(frame.len(),max_wire,parity_outer_bytes).unwrap().packets,
            _=>1,
        }).sum::<usize>(),usize::from(plan.extra_packets));
        debug_assert_eq!(
            extra.iter().map(Extra::wire_bytes).sum::<usize>(),
            plan.extra_wire_bytes
        );
        Ok((plan, extra))
    }
}
/// Byte counters refer to ordinary repair payload, never optional wire cost.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StagingStats {
    pub captured: u64,
    pub queue_full: u64,
    pub cumulative_pruned: u64,
    pub handed_to_planner: u64,
    pub expired: u64,
    pub planned_batches: u64,
    pub planner_age_sum_us: u64,
    pub planner_age_max_us: u64,
}

#[derive(Debug)]
pub struct Batcher {
    config: Config,
    current: Option<Batch>,
    ready: VecDeque<Batch>,
    next_id: u64,
    pub dropped_batches: u64,
    stats: StagingStats,
    cumulative_offset: u64,
    trace: Option<fn(char, u64, u64, usize)>,
}
impl Batcher {
    pub fn new(config: Config) -> Result<Self, InvalidInput> {
        Ok(Self {
            config: config.validate()?,
            current: None,
            ready: VecDeque::new(),
            next_id: 0,
            dropped_batches: 0,
            stats: StagingStats::default(),
            cumulative_offset: 0,
            trace: None,
        })
    }
    pub fn config(&self) -> Config {
        self.config
    }
    /// Optional metadata-only observer. C=captured, Q=queue pressure,
    /// E=expired, A=cumulatively pruned, H=handed to planner.
    pub fn set_trace(&mut self, trace: fn(char, u64, u64, usize)) {
        self.trace = Some(trace);
    }
    fn trace_batch(&self, event: char, batch: &Batch) {
        if let Some(trace) = self.trace {
            for source in &batch.sources {
                trace(event, batch.id, source.offset, source.payload.len());
            }
        }
    }
    pub fn clear(&mut self) {
        self.current = None;
        self.ready.clear();
        self.next_id = 0;
        self.dropped_batches = 0;
        self.stats = StagingStats::default();
        self.cumulative_offset = 0;
    }
    pub fn stats(&self) -> StagingStats {
        self.stats
    }
    pub fn has_ready(&self) -> bool {
        !self.ready.is_empty()
    }
    pub fn pending_sources(&self) -> usize {
        self.current.as_ref().map_or(0, |b| b.sources.len())
            + self.ready.iter().map(|b| b.sources.len()).sum::<usize>()
    }
    pub fn deadline_us(&self) -> Option<u64> {
        self.current.as_ref().map(|b| b.deadline_us)
    }
    fn flush(&mut self) {
        if let Some(batch) = self.current.take() {
            if self.ready.len() < self.config.max_ready_batches {
                self.ready.push_back(batch)
            } else {
                self.dropped_batches += 1;
                // Ordinary repair already emitted. Replacing stale optional
                // work cannot drop or block a normal TCP retransmission.
                let victim = if self.config.prefer_fresh_ready {
                    self.ready
                        .iter()
                        .position(|b| !b.sources.iter().any(|s| s.offset == self.cumulative_offset))
                } else {
                    None
                };
                if let Some(index) = victim {
                    let old = self.ready.remove(index).unwrap();
                    self.stats.queue_full += old.payload_bytes as u64;
                    self.trace_batch('Q', &old);
                    self.ready.push_back(batch);
                } else {
                    self.stats.queue_full += batch.payload_bytes as u64;
                    self.trace_batch('Q', &batch);
                }
            }
        }
    }
    fn evict_expired(&mut self, now: u64) {
        let Some(limit) = self.config.max_ready_age_us else {
            return;
        };
        while self
            .ready
            .front()
            .is_some_and(|b| now.saturating_sub(b.opened_us) > limit)
        {
            let b = self.ready.pop_front().unwrap();
            self.stats.expired += b.payload_bytes as u64;
            self.trace_batch('E', &b);
        }
    }
    fn flush_due(&mut self, now: u64) {
        self.evict_expired(now);
        if self.deadline_us().is_some_and(|d| now >= d) {
            self.flush();
            self.evict_expired(now);
        }
    }
    /// Observe one exact on-wire ordinary repair after successful dispatch.
    /// Overlapping retransmissions are never treated as independent sources.
    pub fn record_sent(&mut self, now: u64, offset: u64, payload: &[u8], wire_bytes: usize) {
        self.record_sent_with_rtt(now, offset, payload, wire_bytes, None);
    }
    /// Same post-emit capture, with the current measured RTT for a newly
    /// opened group. Unknown RTT uses the configurable fixed fallback.
    pub fn record_sent_with_rtt(
        &mut self,
        now: u64,
        offset: u64,
        payload: &[u8],
        wire_bytes: usize,
        rtt_us: Option<u64>,
    ) {
        self.flush_due(now);
        let Some(end) = offset.checked_add(payload.len() as u64) else {
            return;
        };
        if payload.is_empty()
            || payload.len() > u16::MAX as usize
            || payload.len() > self.config.max_batch_bytes
            || wire_bytes < payload.len()
        {
            return;
        }
        if self.current.as_ref().is_some_and(|b| {
            b.payload_bytes.saturating_add(payload.len()) > self.config.max_batch_bytes
                || b.sources
                    .iter()
                    .any(|s| offset < s.offset + s.payload.len() as u64 && s.offset < end)
        }) {
            self.flush();
        }
        if self.current.is_none() {
            // Never reuse an identifier even at theoretical u64 exhaustion.
            let Some(next) = self.next_id.checked_add(1) else {
                return;
            };
            self.current = Some(Batch {
                id: self.next_id,
                opened_us: now,
                last_sent_us: now,
                deadline_us: now.saturating_add(self.config.batch_wait_us(rtt_us)),
                sources: Vec::new(),
                payload_bytes: 0,
            });
            self.next_id = next;
        }
        let b = self.current.as_mut().unwrap();
        self.stats.captured += payload.len() as u64;
        b.payload_bytes += payload.len();
        b.last_sent_us = now;
        if let Some(trace) = self.trace {
            trace('C', b.id, offset, payload.len());
        }
        b.sources.push(SentRepair {
            offset,
            payload: payload.to_vec(),
            wire_bytes,
        });
        if b.sources.len() >= self.config.max_sources
            || b.payload_bytes >= self.config.max_batch_bytes
        {
            self.flush()
        }
    }
    /// Remove sources acknowledged before actually preparing optional packets.
    /// Drop partially ACKed sources as well: a sliced copy is not the same
    /// ordinary erasure event for the planner's probability model.
    pub fn prune_cumulative(&mut self, ack_offset: u64) {
        self.cumulative_offset = self.cumulative_offset.max(ack_offset);
        let trace = self.trace;
        let mut prune = |b: &mut Batch| {
            let before = b.payload_bytes;
            b.sources.retain(|s| {
                let keep = s.offset >= ack_offset;
                if !keep && let Some(trace) = trace {
                    trace('A', b.id, s.offset, s.payload.len());
                }
                keep
            });
            b.payload_bytes = b.sources.iter().map(|s| s.payload.len()).sum();
            self.stats.cumulative_pruned += (before - b.payload_bytes) as u64;
        };
        if let Some(b) = self.current.as_mut() {
            prune(b);
            if b.sources.is_empty() {
                self.current = None;
            }
        }
        self.ready.retain_mut(|b| {
            prune(b);
            !b.sources.is_empty()
        });
    }
    pub fn take_ready(&mut self, now: u64) -> Option<Batch> {
        self.flush_due(now);
        let batch = self.ready.pop_front()?;
        self.stats.handed_to_planner += batch.payload_bytes as u64;
        self.trace_batch('H', &batch);
        let age = now.saturating_sub(batch.opened_us);
        self.stats.planned_batches += 1;
        self.stats.planner_age_sum_us += age;
        self.stats.planner_age_max_us = self.stats.planner_age_max_us.max(age);
        Some(batch)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn budget() -> Budget {
        Budget {
            extra_packets: 30,
            extra_wire_bytes: 45_000,
        }
    }
    #[test]
    fn trace_observes_unique_capture_and_terminal_lifetimes() {
        use std::cell::RefCell;
        thread_local! {
            static EVENTS: RefCell<Vec<(char, u64, u64, usize)>> = const { RefCell::new(Vec::new()) };
        }
        fn observe(k: char, id: u64, offset: u64, size: usize) {
            EVENTS.with(|e| e.borrow_mut().push((k, id, offset, size)));
        }
        let mut b = Batcher::new(Config {
            max_sources: 1, max_ready_batches: 1, max_ready_age_us: Some(100),
            ..Config::default()
        }).unwrap();
        b.set_trace(observe);
        b.record_sent(0, 0, &[3; 4], 44);
        b.record_sent(1, 4, &[4; 4], 44);
        assert!(b.take_ready(101).is_none());
        b.record_sent(102, 8, &[5; 4], 44);
        b.prune_cumulative(9);
        b.record_sent(103, 12, &[6; 4], 44);
        assert!(b.take_ready(104).is_some());
        EVENTS.with(|e| assert_eq!(&*e.borrow(), &[
            ('C',0,0,4), ('C',1,4,4), ('Q',1,4,4), ('E',0,0,4),
            ('C',2,8,4), ('A',2,8,4), ('C',3,12,4), ('H',3,12,4)
        ]));
    }
    #[test]
    fn uniform_target_both_rounds_and_single_copy() {
        let c = Config::default();
        let mut b = Batcher::new(c).unwrap();
        for t in [0, 300_000] {
            b.record_sent(t, 0, &[7; 1200], 1240);
            let (p, e) = b
                .take_ready(t + 2000)
                .unwrap()
                .prepare(c, 0.1, 1500, 56, budget())
                .unwrap();
            assert!(p.meets_goals);
            assert_eq!(p.redundancy, Redundancy::Copies(vec![3]));
            assert_eq!(e.len(), 3);
        }
    }
    #[test]
    fn batch_deadline_count_sorted_and_exact_wire_cost() {
        let c = Config {
            max_sources: 10,
            ..Config::default()
        };
        let mut b = Batcher::new(c).unwrap();
        for i in (0..10).rev() {
            b.record_sent(100, i * 1500, &[9; 1200], 1240);
        }
        let (p, e) = b
            .take_ready(100)
            .unwrap()
            .prepare(c, 0.1, 1500, 56, budget())
            .unwrap();
        assert!(p.meets_goals);
        assert!(matches!(p.redundancy, Redundancy::ClassicGf8 { .. }));
        assert_eq!(
            e.iter().map(Extra::wire_bytes).sum::<usize>(),
            p.extra_wire_bytes
        );
        b.record_sent(200, 10, &[7; 8], 48);
        assert!(b.take_ready(2199).is_none());
        assert!(b.take_ready(2200).is_some());
    }
    #[test]
    fn rtt_fraction_snapshot_and_immediate_count_flush() {
        let c = Config::default();
        assert_eq!(c.batch_wait_us(Some(300_000)), 9000);
        assert_eq!(c.batch_wait_us(Some(10_000)), 300);
        assert_eq!(c.batch_wait_us(Some(100)), 3);
        assert_eq!(c.batch_wait_us(Some(1)), 1);
        assert_eq!(c.batch_wait_us(None), 2000);
        let fixed = Config {
            batch_delay_rtt_percent: 0,
            ..c
        };
        assert_eq!(fixed.batch_wait_us(Some(300_000)), 2000);
        let mut b = Batcher::new(c).unwrap();
        b.record_sent_with_rtt(100, 0, &[1; 8], 48, Some(300_000));
        b.record_sent_with_rtt(150, 8, &[2; 8], 48, Some(900_000));
        assert_eq!(b.deadline_us(), Some(9100));
        assert!(b.take_ready(9099).is_none());
        assert_eq!(b.take_ready(9100).unwrap().sources.len(), 2);
        for i in 0..16 {
            b.record_sent_with_rtt(10_000, i * 8, &[3; 8], 48, Some(300_000));
        }
        assert_eq!(b.take_ready(10_000).unwrap().sources.len(), 16);
    }
    #[test]
    fn pressure_overlap_and_ack_never_block_or_double_count() {
        let c = Config {
            max_sources: 2,
            max_ready_batches: 1,
            ..Config::default()
        };
        let mut b = Batcher::new(c).unwrap();
        b.record_sent(1, 0, &[1; 4], 44);
        b.record_sent(1, 2, &[2; 4], 44); // overlap seals old group
        b.record_sent(1, 8, &[3; 4], 44); // ready queue saturated, this group is optional and dropped
        assert_eq!(b.dropped_batches, 1);
        assert_eq!(b.pending_sources(), 1);
        b.prune_cumulative(1);
        assert!(b.take_ready(10_000).is_none());
        b.record_sent(10_001, 16, &[4; 3], 43);
        assert!(b.take_ready(20_000).is_some());
        assert_eq!(
            b.stats(),
            StagingStats {
                captured: 15,
                queue_full: 8,
                cumulative_pruned: 4,
                handed_to_planner: 3,
                planned_batches: 1,
                planner_age_sum_us: 9999,
                planner_age_max_us: 9999,
                ..StagingStats::default()
            }
        );
        b.clear();
        assert_eq!(b.stats(), StagingStats::default());
    }
    #[test]
    fn fresh_overload_keeps_head_batch_and_replaces_old_non_head() {
        let mut b = Batcher::new(Config {
            max_sources: 1,
            max_ready_batches: 2,
            prefer_fresh_ready: true,
            ..Config::default()
        })
        .unwrap();
        b.record_sent(1, 0, &[1; 4], 44);
        b.record_sent(2, 4, &[2; 4], 44);
        b.record_sent(3, 8, &[3; 4], 44);
        assert_eq!(b.take_ready(4).unwrap().sources[0].offset, 0);
        assert_eq!(b.take_ready(4).unwrap().sources[0].offset, 8);
        assert_eq!(b.stats().queue_full, 4);
    }
    #[test]
    fn freshness_bound_drops_expired_batches_without_displacing_fresh_work() {
        let mut b = Batcher::new(Config {
            max_sources: 1,
            max_ready_batches: 1,
            max_ready_age_us: Some(10),
            ..Config::default()
        })
        .unwrap();
        b.record_sent(0, 0, &[1; 4], 44);
        b.record_sent(11, 4, &[2; 4], 44);
        assert_eq!(b.stats().expired, 4);
        assert_eq!(b.stats().queue_full, 0);
        assert_eq!(b.take_ready(15).unwrap().sources[0].offset, 4);
        assert_eq!(b.stats().planner_age_max_us, 4);
    }
    #[test]
    fn full_mss_uses_copies_and_budget_shortfall_is_reported() {
        let c = Config {
            max_sources: 2,
            ..Config::default()
        };
        let mut b = Batcher::new(c).unwrap();
        for i in 0..2 {
            b.record_sent(0, i * 1460, &[7; 1460], 1500);
        }
        let (p, e) = b
            .take_ready(0)
            .unwrap()
            .prepare(
                c,
                0.1,
                1500,
                56,
                Budget {
                    extra_packets: 1,
                    extra_wire_bytes: 1500,
                },
            )
            .unwrap();
        assert!(!p.meets_goals);
        assert!(matches!(p.redundancy, Redundancy::Copies(_)));
        assert_eq!(e.len(), 1);
    }
}

/// Cumulative rolling-window sender and idle-tail protection.
pub mod sliding;
