//! Rolling parity credit and tail completion for optional repair-only FEC.
//! Input is a sealed *already emitted* ordinary-repair cohort. The caller
//! owns real pacing/flight budget and confirms optional parity device emits;
//! preparation alone is not counted as protection.
use super::{Batch, Config, Extra, PrepareError, SentRepair};
use crate::{
    Budget, Goals, InvalidInput, add_trial,
    wire::{EncoderCache, WireError, encode_group_cached, encode_group_compact_cached, compact_delta_bytes, compact_frame_bytes, fragments::RowCost, fragments, max_source_payload, plan_wire, plan_wire_compact},
};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

#[derive(Debug, Clone, Copy)]
pub struct SlidingConfig {
    pub batch: Config,
    pub window_sources: usize,
    /// Fixed-window reference whose wire cost supplies the parity credit.
    pub reference_sources: usize,
    /// Diagnostic: protect only the actual sealed fresh cohort, with no overlap.
    pub independent_batches: bool,
}
impl Default for SlidingConfig {
    fn default() -> Self {
        Self {
            batch: Config {
                max_sources: 8,
                ..Config::default()
            },
            window_sources: 32,
            reference_sources: 16,
            independent_batches: false,
        }
    }
}
impl SlidingConfig {
    pub fn validate(self) -> Result<Self, InvalidInput> {
        self.batch.validate()?;
        if self.window_sources < self.batch.max_sources
            || self.window_sources > 255
            || self.reference_sources < self.batch.max_sources
            || self.reference_sources > 255
        {
            return Err(InvalidInput);
        }
        Ok(self)
    }
}
#[derive(Debug)]
pub struct Prepared {
    /// Changed whenever the source set changes, including ACK pruning.
    pub generation: u64,
    /// Parity rows for `packets` in the same order; None means ordinary copy.
    pub indices: Vec<Option<u8>>,
    pub packets: Vec<Extra>,
    /// Reference fixed-group model could meet its configured target.
    pub reference_goal_met: bool,
    /// True only if the tail plan, including already confirmed distinct
    /// parity rows, would meet the whole trailing window target IF emitted.
    pub planned_tail_goal: Option<bool>,
}
impl Prepared {
    pub fn wire_bytes(&self) -> usize {
        self.packets.iter().map(Extra::wire_bytes).sum()
    }
}
#[derive(Debug)]
pub struct RollingSender {
    config: SlidingConfig,
    history: VecDeque<SentRepair>,
    generation: u64,
    next_group: u64,
    credit_q32: u128,
    idle_deadline_us: Option<u64>,
    offered: BTreeSet<usize>,
    confirmed: BTreeSet<usize>,
    encoder_cache: EncoderCache,
    compact: bool,
    row_packets: usize,
    reference_cache: BTreeMap<(u64, Vec<(usize, usize)>, usize, usize, u16, usize), crate::Plan>,
}
impl RollingSender {
    pub fn new(config: SlidingConfig) -> Result<Self, InvalidInput> {
        Ok(Self {
            config: config.validate()?,
            history: VecDeque::new(),
            generation: 0,
            next_group: 0,
            credit_q32: 0,
            idle_deadline_us: None,
            offered: BTreeSet::new(),
            confirmed: BTreeSet::new(),
            encoder_cache: EncoderCache::new(8),
            compact:false, row_packets:0,
            reference_cache: BTreeMap::new(),
        })
    }
    pub fn enable_compact_rows(&mut self)->bool{
        if !self.history.is_empty(){return false;}
        self.compact=true;self.reference_cache.clear();true
    }
    pub fn compact_rows(&self)->bool{self.compact}
    pub fn config(&self) -> SlidingConfig {
        self.config
    }
    pub fn window_len(&self) -> usize {
        self.history.len()
    }
    pub fn idle_deadline_us(&self) -> Option<u64> {
        self.idle_deadline_us
    }
    pub fn confirmed_rows(&self) -> usize {
        self.confirmed.len()
    }
    pub fn reset(&mut self) {
        self.history.clear();
        self.credit_q32 = 0;
        self.idle_deadline_us = None;
        self.offered.clear();
        self.confirmed.clear();
        self.generation = 0;
        self.next_group = 0;
        self.row_packets=0;
    }
    fn changed(&mut self) -> Result<(), InvalidInput> {
        self.generation = self.generation.checked_add(1).ok_or(InvalidInput)?;
        self.offered.clear();
        self.confirmed.clear();
        self.row_packets=0;
        Ok(())
    }
    fn group(&mut self) -> Result<u64, InvalidInput> {
        let id = self.next_group;
        self.next_group = id.checked_add(1).ok_or(InvalidInput)?;
        Ok(id)
    }
    /// Old or partly ACKed ranges no longer need optional protection. A new
    /// source geometry cannot reuse parity confirmations from the old one.
    pub fn prune_cumulative(&mut self, offset: u64) {
        let before = self.history.len();
        self.history.retain(|s| s.offset >= offset);
        if self.history.len() != before && self.changed().is_err() {
            self.history.clear();
            self.offered.clear();
            self.confirmed.clear();
        }
        if self.history.is_empty() {
            self.credit_q32 = 0;
            self.idle_deadline_us = None;
        }
    }
    /// Must be called ONLY after the actual optional parity device emit.
    /// An old geometry or a row never offered by this sender cannot count.
    pub fn confirm_emitted(&mut self, generation: u64, index: u8) -> bool {
        generation == self.generation
            && self.offered.contains(&usize::from(index))
            && self.confirmed.insert(usize::from(index))
    }
    fn empty(&self, ref_met: bool, tail: Option<bool>) -> Prepared {
        Prepared {
            generation: self.generation,
            indices: vec![],
            packets: vec![],
            reference_goal_met: ref_met,
            planned_tail_goal: tail,
        }
    }
    fn parity_wire(&self, max_wire: usize, outer: usize) -> Option<RowCost> {
        let k = self.history.len();
        if self.compact {
            let delta=compact_delta_bytes(self.history.iter().map(|s|s.offset))?;
            let lengths:Vec<_>=self.history.iter().map(|s|s.payload.len()).collect();
            return fragments::cost(compact_frame_bytes(&lengths,delta)?,max_wire,outer);
        }
        let width = self.history.iter().map(|s| s.payload.len()).max()?;
        let cap = max_source_payload(k, max_wire.checked_sub(outer)?)?;
        (width <= cap).then_some(RowCost{wire_bytes:max_wire-cap+width,packets:1})
    }
    fn make_parity(
        &mut self,
        indices: &[usize],
        max_wire: usize,
        outer: usize,
        ref_met: bool,
        tail: Option<bool>,
    ) -> Result<Prepared, PrepareError> {
        if indices.is_empty() {
            return Ok(self.empty(ref_met, tail));
        }
        let r = indices.iter().copied().max().unwrap() + 1;
        let id = self.group()?;
        let refs: Vec<_> = self
            .history
            .iter()
            .map(|s| (s.offset, s.payload.as_slice()))
            .collect();
        let frames = if self.compact {
            encode_group_compact_cached(&mut self.encoder_cache,id,&refs,
                r.try_into().map_err(|_|InvalidInput)?,u16::MAX as usize)?
        }else{
            encode_group_cached(&mut self.encoder_cache,id,&refs,
                r.try_into().map_err(|_|InvalidInput)?,max_wire.checked_sub(outer).ok_or(WireError::Mtu)?)?
        };
        let mut selected = Vec::new();
        let mut out_indices = Vec::new();
        for (i, frame) in frames.into_iter().enumerate() {
            if indices.contains(&i) {
                let wire_bytes = if self.compact{
                    fragments::cost(frame.len(),max_wire,outer).ok_or(WireError::Mtu)?.wire_bytes
                }else{frame.len()+outer};
                selected.push(Extra::Parity { frame, wire_bytes });
                out_indices.push(Some(i as u8));
                self.offered.insert(i);
            }
        }
        Ok(Prepared {
            generation: self.generation,
            indices: out_indices,
            packets: selected,
            reference_goal_met: ref_met,
            planned_tail_goal: tail,
        })
    }
    fn cached_plan(
        &mut self,
        loss: f64,
        reference: &[(usize, usize)],
        max_wire: usize,
        outer: usize,
        budget: Budget,
        delta: usize,
    ) -> Result<crate::Plan, PrepareError> {
        let key = (
            loss.to_bits(),
            reference.to_vec(),
            max_wire,
            outer,
            budget.extra_packets,
            delta,
        );
        // Cheapest satisfying plan remains cheapest when only the byte budget
        // changes and the previously chosen plan still fits. Do not reuse an
        // unmet-target plan or change the caller's packet budget.
        let plan = if let Some(plan) = self
            .reference_cache
            .get(&key)
            .filter(|p| p.meets_goals && p.extra_wire_bytes <= budget.extra_wire_bytes)
        {
            plan.clone()
        } else {
            let goals=Goals::from_group_success(self.config.batch.repair_success_probability)?;
            let p=if self.compact{plan_wire_compact(loss,goals,reference,delta,max_wire,outer,budget)?}
                  else{plan_wire(loss,goals,reference,max_wire,outer,budget)?};
            if self.reference_cache.len() >= 16 {
                self.reference_cache.pop_first();
            }
            self.reference_cache.insert(key, p.clone());
            p
        };
        Ok(plan)
    }

    fn independent(
        &mut self,
        mut batch: Batch,
        loss: f64,
        max_wire: usize,
        outer: usize,
        budget: Budget,
    ) -> Result<Prepared, PrepareError> {
        batch.sources.sort_unstable_by_key(|s| s.offset);
        let sizes: Vec<_> = batch
            .sources
            .iter()
            .map(|s| (s.payload.len(), s.wire_bytes))
            .collect();
        self.history.clear();
        self.credit_q32 = 0;
        self.idle_deadline_us = None;
        self.changed()?;
        batch.id = self.group()?;
        let delta=compact_delta_bytes(batch.sources.iter().map(|s|s.offset)).unwrap_or(4);
        let plan = self.cached_plan(loss, &sizes, max_wire, outer, budget,delta)?;
        let (plan, packets) =
            batch.prepare_planned(plan, max_wire, outer, Some(&mut self.encoder_cache),self.compact)?;
        Ok(Prepared {
            generation: self.generation,
            indices: vec![None; packets.len()],
            packets,
            reference_goal_met: plan.meets_goals,
            planned_tail_goal: None,
        })
    }

    /// Each advance earns bytes from the same-target fixed reference. When a
    /// batch is timer-limited (fewer than stride), use its actual small-group
    /// geometry instead of assuming later repairs. No per-window 0.9999 target.
    /// Insufficient real wire credit reduces optional parity, not ordinary data.
    pub fn advance(
        &mut self,
        mut batch: Batch,
        loss: f64,
        max_wire: usize,
        outer: usize,
        budget: Budget,
    ) -> Result<Prepared, PrepareError> {
        let fresh = batch.sources.len();
        if fresh == 0 || fresh > self.config.batch.max_sources {
            return Err(InvalidInput.into());
        }
        if batch
            .sources
            .iter()
            .any(|s| s.payload.is_empty() || s.offset.checked_add(s.payload.len() as u64).is_none())
        {
            return Err(InvalidInput.into());
        }
        if self.config.independent_batches {
            return self.independent(batch, loss, max_wire, outer, budget);
        }
        // A new retry overlapping an earlier source starts a fresh coding
        // geometry: do not represent duplicate bytes as independent symbols.
        if batch.sources.iter().any(|s| {
            self.history.iter().any(|old| {
                s.offset < old.offset + old.payload.len() as u64
                    && old.offset < s.offset + s.payload.len() as u64
            })
        }) {
            self.history.clear();
            self.credit_q32 = 0;
        }
        let fresh_sizes: Vec<_> = batch
            .sources
            .iter()
            .map(|s| (s.payload.len(), s.wire_bytes))
            .collect();
        for s in batch.sources.drain(..) {
            self.history.push_back(s);
        }
        while self.history.len() > self.config.window_sources {
            self.history.pop_front();
        }
        self.changed()?;
        self.idle_deadline_us = Some(
            batch
                .last_sent_us
                .saturating_add(batch.deadline_us.saturating_sub(batch.opened_us)),
        );
        // MTU-ineligible rolling groups cannot be silently fragmented. Use
        // the independent fresh cohort's actual cost-aware plan instead.
        let Some(row) = self.parity_wire(max_wire, outer) else {
            let cohort: Vec<_> = self
                .history
                .iter()
                .rev()
                .take(fresh)
                .cloned()
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .collect();
            batch.sources = cohort;
            if self.compact{return self.independent(batch,loss,max_wire,outer,budget);}
            batch.id = self.group()?;
            let (plan, packets) =
                batch.prepare(self.config.batch, loss, max_wire, outer, budget)?;
            self.history.clear();
            self.credit_q32 = 0;
            self.idle_deadline_us = None;
            return Ok(Prepared {
                generation: self.generation,
                indices: vec![None; packets.len()],
                packets,
                reference_goal_met: plan.meets_goals,
                planned_tail_goal: None,
            });
        };
        self.row_packets=self.row_packets.max(row.packets);
        let parity_wire=row.wire_bytes;
        let reference_n = if fresh == self.config.batch.max_sources {
            self.config.reference_sources
        } else {
            fresh
        };
        let reference: Vec<_> = (0..reference_n).map(|i| fresh_sizes[i % fresh]).collect();
        let rb = Budget {
            extra_packets: usize::from(budget.extra_packets)
                .saturating_mul(reference_n)
                .div_ceil(fresh)
                .min(u16::MAX as usize) as u16,
            extra_wire_bytes: budget
                .extra_wire_bytes
                .saturating_mul(reference_n)
                .div_ceil(fresh),
        };
        let delta=compact_delta_bytes(self.history.iter().map(|s|s.offset)).unwrap_or(4);
        let plan = self.cached_plan(loss, &reference, max_wire, outer, rb,delta)?;
        let added = (plan.extra_wire_bytes as u128 * q32() * fresh as u128) / reference_n as u128;
        self.credit_q32 = self.credit_q32.saturating_add(added);
        // Keep fractional carry, but no multi-window backlog of stale optional
        // byte debt when the real pacer is busy. One current window is the
        // largest repair scope this sender actually retains.
        let cap = (plan.extra_wire_bytes as u128 * q32() * self.config.window_sources as u128)
            / reference_n as u128;
        self.credit_q32 = self.credit_q32.min(cap);
        let count = (self.credit_q32 / (parity_wire as u128 * q32()))
            .min((usize::from(budget.extra_packets)/row.packets) as u128)
            .min((budget.extra_wire_bytes / parity_wire) as u128)
            .min((256 - self.history.len()) as u128) as usize;
        self.credit_q32 -= count as u128 * parity_wire as u128 * q32();
        self.make_parity(
            &(0..count).collect::<Vec<_>>(),
            max_wire,
            outer,
            plan.meets_goals,
            None,
        )
    }
    /// Idle-tail completion: without future advances, target a full-window
    /// independent RS success probability. Count ONLY confirmed distinct
    /// rows for this identical geometry. Additional rows use new indices,
    /// not freshly encoded copies of the same parity equation.
    pub fn finish_idle(
        &mut self,
        now_us: u64,
        loss: f64,
        max_wire: usize,
        outer: usize,
        budget: Budget,
    ) -> Result<Prepared, PrepareError> {
        if self.history.is_empty() {
            return Ok(self.empty(true, Some(true)));
        }
        if self.idle_deadline_us.is_some_and(|d| now_us < d) {
            return Ok(self.empty(true, None));
        }
        if !loss.is_finite() || !(0.0..=1.0).contains(&loss) {
            return Err(InvalidInput.into());
        }
        let Some(row) = self.parity_wire(max_wire, outer) else {
            return Ok(self.empty(false, Some(false)));
        };
        let k = self.history.len();
        let goal =
            Goals::from_group_success(self.config.batch.repair_success_probability)?.group_failure;
        self.row_packets=self.row_packets.max(row.packets);
        let q=RowCost{wire_bytes:row.wire_bytes,packets:self.row_packets}.erasure(loss);
        let target = required_rows(k, loss, q, goal);
        let room = (usize::from(budget.extra_packets)/row.packets).min(budget.extra_wire_bytes / row.wire_bytes);
        let need = target
            .unwrap_or(256 - k)
            .saturating_sub(self.confirmed.len());
        let indices: Vec<_> = (0..256 - k)
            .filter(|i| !self.confirmed.contains(i))
            .take(need.min(room))
            .collect();
        let met = target.is_some_and(|r| self.confirmed.len() + indices.len() >= r);
        self.make_parity(&indices, max_wire, outer, true, Some(met))
    }
    /// Complete an idle epoch only after its tail was actually device-emitted.
    pub fn close_idle_if_protected(&mut self, loss: f64) -> bool {
        let Some(goal) =
            Goals::from_group_success(self.config.batch.repair_success_probability).ok()
        else {
            return false;
        };
        if self.history.is_empty()
            || (self.row_packets!=0 && required_rows(self.history.len(),loss,RowCost{wire_bytes:0,packets:self.row_packets}.erasure(loss),goal.group_failure)
                .is_some_and(|r| self.confirmed.len() >= r))
        {
            self.history.clear();
            self.credit_q32 = 0;
            self.idle_deadline_us = None;
            let _ = self.changed();
            true
        } else {
            false
        }
    }
}
fn q32() -> u128 {
    1u128 << 32
}
fn required_rows(k: usize, loss: f64, parity_loss:f64, goal: f64) -> Option<usize> {
    if k == 0 || k > 255 || !(0.0..=1.0).contains(&loss) {
        return None;
    }
    let mut d = vec![1.];
    for _ in 0..k {
        add_trial(&mut d, loss);
    }
    for r in 0..=256 - k {
        if r > 0 {
            add_trial(&mut d, parity_loss);
        }
        if d[r + 1..].iter().sum::<f64>() <= goal * (1. + 1e-10) {
            return Some(r);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        sender::Batcher,
        wire::{
            Source,
            sliding::{Limits, OnlineReceiver},
        },
    };
    fn budget() -> Budget {
        Budget {
            extra_packets: 40,
            extra_wire_bytes: 60_000,
        }
    }
    fn batch(c: SlidingConfig, start: usize, n: usize, width: usize) -> Batch {
        let mut b = Batcher::new(c.batch).unwrap();
        for i in start..start + n {
            let data: Vec<_> = (0..width)
                .map(|j| ((i * 13 + j * 71) % 251) as u8)
                .collect();
            b.record_sent_with_rtt(0, (i * 1500) as u64, &data, width + 40, Some(300_000));
        }
        b.take_ready(9000).unwrap()
    }
    #[test]
    fn compact_full_mss_rolling_counts_physical_parts_not_rows(){
        let c=SlidingConfig::default();let mut sender=RollingSender::new(c).unwrap();
        assert!(sender.enable_compact_rows());
        let mut total=0;
        for i in 0..4{
            let p=sender.advance(batch(c,i*8,8,1360),0.1,1400,72,budget()).unwrap();
            assert!(p.wire_bytes()<=budget().extra_wire_bytes);
            let mut physical=0;
            for (extra,idx) in p.packets.iter().zip(&p.indices){
                let Extra::Parity{frame,wire_bytes}=extra else{panic!("unexpected copy");};
                let row=fragments::cost(frame.len(),1400,72).unwrap();
                assert_eq!(row.packets,2);assert_eq!(*wire_bytes,row.wire_bytes);
                physical+=row.packets;
                assert!(sender.confirm_emitted(p.generation,idx.unwrap()));
                total+=1;
            }
            assert!(physical<=usize::from(budget().extra_packets));
        }
        assert!(total>0);
        let n=sender.window_len();
        assert!(required_rows(n,0.1,0.19,0.0001).unwrap()>required_rows(n,0.1,0.1,0.0001).unwrap());
    }

    #[test]
    fn rolling_credit_same_budget_and_full_payload_recovery() {
        let c = SlidingConfig::default();
        let mut s = RollingSender::new(c).unwrap();
        let mut rx = OnlineReceiver::new(Limits {
            max_groups: 8,
            max_sources: 88,
            ttl_ticks: 100,
            max_frame: 1444,
        });
        let ref_cost = plan_wire(
            0.1,
            Goals::from_group_success(0.9999).unwrap(),
            &[(960, 1000); 16],
            1500,
            56,
            budget(),
        )
        .unwrap()
        .extra_wire_bytes;
        let mut total = 0;
        let mut restored = BTreeSet::new();
        for i in 0..8 {
            let p = s
                .advance(batch(c, i * 8, 8, 960), 0.1, 1500, 56, budget())
                .unwrap();
            total += p.wire_bytes();
            assert!(total <= ref_cost * (i + 1) / 2);
            assert_eq!(s.window_len(), ((i + 1) * 8).min(32));
            for (packet, index) in p.packets.iter().zip(&p.indices) {
                let Extra::Parity { frame, wire_bytes } = packet else {
                    panic!("expected parity")
                };
                assert!(*wire_bytes <= 1500);
                assert!(s.confirm_emitted(p.generation, index.unwrap()));
                let got = rx
                    .accept(
                        i as u64,
                        frame,
                        |_| true,
                        |src: &Source| {
                            let j = (src.offset / 1500) as usize;
                            (j % 8 != 0).then(|| {
                                (0..960).map(|k| ((j * 13 + k * 71) % 251) as u8).collect()
                            })
                        },
                    )
                    .unwrap();
                for r in got {
                    let j = (r.offset / 1500) as usize;
                    assert_eq!(
                        r.bytes,
                        (0..960)
                            .map(|k| ((j * 13 + k * 71) % 251) as u8)
                            .collect::<Vec<_>>()
                    );
                    restored.insert(j);
                }
            }
        }
        assert_eq!(restored.len(), 8);
    }
    #[test]
    fn independent_batches_protect_only_the_actual_sealed_cohort() {
        let c = SlidingConfig {
            batch: Config {
                max_sources: 16,
                ..Config::default()
            },
            independent_batches: true,
            ..SlidingConfig::default()
        };
        let mut s = RollingSender::new(c).unwrap();
        for (start, n) in [(0, 16), (16, 5), (21, 16)] {
            let b = batch(c, start, n, 960);
            let (_, expected) = batch(c, start, n, 960)
                .prepare(c.batch, 0.1, 1500, 56, budget())
                .unwrap();
            let p = s.advance(b, 0.1, 1500, 56, budget()).unwrap();
            assert!(p.reference_goal_met);
            assert_eq!(
                p.wire_bytes(),
                expected.iter().map(Extra::wire_bytes).sum::<usize>()
            );
            assert!(p.indices.iter().all(Option::is_none));
            assert_eq!(s.window_len(), 0);
            assert_eq!(s.idle_deadline_us(), None);
            assert!(
                s.finish_idle(10_000, 0.1, 1500, 56, budget())
                    .unwrap()
                    .packets
                    .is_empty()
            );
            let mut rx = OnlineReceiver::new(Limits {
                max_groups: 8,
                max_sources: 88,
                ttl_ticks: 100,
                max_frame: 1444,
            });
            let mut recovered = BTreeSet::new();
            for e in p.packets {
                if let Extra::Parity { frame, .. } = e {
                    assert_eq!(usize::from(frame[1]), n);
                    for r in rx
                        .accept(
                            0,
                            &frame,
                            |src| {
                                let i = src.offset as usize / 1500;
                                assert!((start..start + n).contains(&i));
                                true
                            },
                            |src| {
                                let i = src.offset as usize / 1500;
                                (i != start).then(|| {
                                    (0..960).map(|j| ((i * 13 + j * 71) % 251) as u8).collect()
                                })
                            },
                        )
                        .unwrap()
                    {
                        recovered.insert(r.offset);
                        assert_eq!(
                            r.bytes,
                            (0..960)
                                .map(|j| ((start * 13 + j * 71) % 251) as u8)
                                .collect::<Vec<_>>()
                        );
                    }
                }
            }
            assert_eq!(recovered, BTreeSet::from([(start * 1500) as u64]));
        }
        let p = s
            .advance(
                batch(c, 40, 16, 960),
                0.1,
                1500,
                56,
                Budget {
                    extra_packets: 0,
                    extra_wire_bytes: 0,
                },
            )
            .unwrap();
        assert!(p.packets.is_empty());
        assert!(!p.reference_goal_met);
        assert!(s.idle_deadline_us().is_none());
    }
    #[test]
    fn tail_counts_only_confirmed_rows_and_never_reuses_them() {
        let c = SlidingConfig::default();
        let mut s = RollingSender::new(c).unwrap();
        let p = s
            .advance(batch(c, 0, 8, 960), 0.1, 1500, 56, budget())
            .unwrap();
        assert!(!p.packets.is_empty());
        assert_eq!(s.idle_deadline_us(), Some(9000));
        assert!(
            s.finish_idle(8999, 0.1, 1500, 56, budget())
                .unwrap()
                .packets
                .is_empty()
        );
        assert_eq!(s.confirmed_rows(), 0);
        assert!(!s.close_idle_if_protected(0.1));
        let first = p.indices[0].unwrap();
        assert!(s.confirm_emitted(p.generation, first));
        assert!(!s.confirm_emitted(p.generation, first));
        let limited = s
            .finish_idle(
                9000,
                0.1,
                1500,
                56,
                Budget {
                    extra_packets: 1,
                    extra_wire_bytes: 1500,
                },
            )
            .unwrap();
        assert_eq!(limited.planned_tail_goal, Some(false));
        assert_eq!(limited.packets.len(), 1);
        assert_ne!(limited.indices[0], Some(first));
        let tail = s.finish_idle(9000, 0.1, 1500, 56, budget()).unwrap();
        assert_eq!(tail.planned_tail_goal, Some(true));
        assert!(tail.indices.iter().all(|i| *i != Some(first)));
        assert!(!s.close_idle_if_protected(0.1)); // prepared isn't emitted
        for index in &tail.indices {
            assert!(s.confirm_emitted(tail.generation, index.unwrap()));
        }
        assert!(s.close_idle_if_protected(0.1));
        assert_eq!(s.window_len(), 0);
        assert!(!s.confirm_emitted(tail.generation, tail.indices[0].unwrap()));
    }
    #[test]
    fn mtu_ineligible_and_overlap_fall_back_without_holding_normal_repair() {
        let c = SlidingConfig::default();
        let mut s = RollingSender::new(c).unwrap();
        let p = s
            .advance(batch(c, 0, 8, 1460), 0.1, 1500, 56, budget())
            .unwrap();
        assert!(p.packets.iter().all(|e| matches!(e, Extra::Copy { .. })));
        assert_eq!(s.window_len(), 0);
        let p = s
            .advance(batch(c, 0, 8, 960), 0.1, 1500, 56, budget())
            .unwrap();
        assert_ne!(p.packets.len(), 0);
        s.confirm_emitted(p.generation, p.indices[0].unwrap());
        let next = s
            .advance(batch(c, 4, 8, 960), 0.1, 1500, 56, budget())
            .unwrap();
        assert_eq!(s.window_len(), 8);
        assert_ne!(next.generation, p.generation);
        assert_eq!(s.confirmed_rows(), 0);
        s.prune_cumulative(8 * 1500);
        assert_eq!(s.window_len(), 4);
        assert!(!s.confirm_emitted(next.generation, next.indices[0].unwrap()));
    }
}
