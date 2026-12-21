// Sender-side delivery sampling with optional journal-backed SACK coverage.
use super::{Instant, TcpSeqNumber};
use alloc::{boxed::Box, collections::{BTreeMap, VecDeque}, vec};

const MAX_RECORDS: usize = 32_768;
const MAX_RANGES: usize = 1024;

#[derive(Debug, Clone, Copy)]
pub(super) struct RateSample {
    pub bps: u64,
    pub prior: u64,
    pub rtt_us: u64,
    pub app_limited: bool,
}

#[derive(Debug, Clone, Copy)]
struct Packet {
    end: u64,
    sent_us: i64,
    first_send_us: i64,
    delivered_us: i64,
    delivered: u64,
    app_limited: bool,
    ambiguous: bool,
    used: bool,
    stride: u16,
}

// Byte coverage is attached to the already outstanding send record.
// Whole TCP segments need only a counter; resegmentation can create a
// partially covered record and only then needs one bit per payload byte.
#[derive(Debug)]
struct PartialCoverage {
    covered: u64,
    words: Box<[u64]>,
}

impl Packet {
    fn cover(&mut self, partial: &mut BTreeMap<u64, PartialCoverage>, start: u64, a: u64, b: u64) -> (u64, bool) {
        let len = self.end - start;
        if self.used || a >= b {
            return (0, false);
        }
        if a == start && b == self.end {
            let fresh = len - partial.remove(&start).map_or(0, |state| state.covered);
            return (fresh, true);
        }
        let part = partial.entry(start).or_insert_with(|| PartialCoverage {
            covered: 0,
            words: vec![0; len.div_ceil(64) as usize].into_boxed_slice(),
        });
        let mut at = (a - start) as usize;
        let end = (b - start) as usize;
        let mut fresh = 0u64;
        while at < end {
            let off = at % 64;
            let span = (64 - off).min(end - at);
            let mask = (u64::MAX >> (64 - span)) << off;
            let word = &mut part.words[at / 64];
            fresh += u64::from((mask & !*word).count_ones());
            *word |= mask;
            at += span;
        }
        part.covered += fresh;
        let full = part.covered == len;
        if full {
            partial.remove(&start);
        }
        (fresh, full)
    }

    fn has(&self, partial: &BTreeMap<u64, PartialCoverage>, start: u64, a: u64, b: u64) -> bool {
        if self.used {
            return true;
        }
        let Some(part) = partial.get(&start) else { return false; };
        let mut at = (a - start) as usize;
        let end = (b - start) as usize;
        while at < end {
            let off = at % 64;
            let span = (64 - off).min(end - at);
            let mask = (u64::MAX >> (64 - span)) << off;
            if part.words[at / 64] & mask != mask {
                return false;
            }
            at += span;
        }
        true
    }
}

#[derive(Debug, Default)]
pub(super) struct Sampler {
    anchor: Option<TcpSeqNumber>,
    cum: u64,
    high: u64,
    records: BTreeMap<u64, Packet>,
    pub(super) fifo_enabled: bool,
    pub(super) lab_fifo_train: bool,
    pub(super) fifo_trains: u64,
    fifo_units: usize,
    fifo: Option<VecDeque<(u64, Packet)>>,
    partial_receipts: BTreeMap<u64, PartialCoverage>,
    pub(super) journal_budget: Option<usize>,
    selectively_delivered: BTreeMap<u64, u64>,
    delivered: u64,
    delivered_us: i64,
    first_send_us: i64,
    app_until: Option<u64>,
    min_rtt_us: Option<u64>,
    retrans: u64,
    disabled: bool,
    fail_reason: u8,
    max_ranges_seen: usize,
    pub(super) large_sack: bool,
    pub(super) skip_full_sack: bool,
    skipped_sack_ranges: usize,
    last: Option<RateSample>,
    // Lifetime counts: unique sent, first-known delivered, wire data retrans,
    // accepted samples, app-limited samples, invalid time, metadata refusal,
    // ambiguous newly delivered records, rwnd-limited polls, cwnd-limited polls.
    counters: [u64; 10],
    // Per reporting interval: count, rate sum, rate max, naive ACK rate max,
    // non-app-limited count/sum/max, interval count using send-span guard.
    bins: [u64; 8],
}

impl Sampler {
    fn fail_closed(&mut self, reason: u8) {
        self.fail_reason = reason;
        self.counters[6] += 1;
        self.disabled = true;
        self.records.clear();
        self.fifo = None;
        self.partial_receipts.clear();
        self.selectively_delivered.clear();
    }

    pub(super) fn guard_snap(&self) -> [usize; 3] {
        [self.fail_reason as usize, self.max_ranges_seen, self.skipped_sack_ranges]
    }

    pub(super) fn feedback(&self) -> (u64, u64, Option<RateSample>) {
        (
            self.delivered,
            self.high.saturating_sub(self.delivered),
            self.last,
        )
    }
    pub(super) fn probe_limited(&mut self) {
        self.mark_app();
    }

    pub(super) fn mark_app(&mut self) {
        if !self.disabled {
            self.app_until = Some(self.high.max(self.delivered.saturating_add(1)));
        }
    }

    pub(super) fn limit(&mut self, rwnd: bool, cwnd: bool) {
        self.counters[8] += u64::from(rwnd);
        self.counters[9] += u64::from(cwnd);
    }

    pub(super) fn report(&mut self) -> [[u64; 10]; 2] {
        let mut b = [0; 10];
        b[..8].copy_from_slice(&self.bins);
        b[8] = self.min_rtt_us.unwrap_or(0);
        b[9] = self.high.saturating_sub(self.delivered);
        self.bins = [0; 8];
        [self.counters, b]
    }

    fn offset(&self, seq: TcpSeqNumber) -> Option<u64> {
        let base = self.anchor?;
        self.cum
            .checked_add_signed(seq.0.wrapping_sub(base.0) as i64)
    }

    pub(super) fn sent_train(&mut self, seq: TcpSeqNumber, len: usize, mss: usize, now: Instant) -> bool {
        if !self.lab_fifo_train || self.fifo.is_none() || len <= mss || mss > u16::MAX as usize
            || self.offset(seq) != Some(self.high) { return false; }
        self.sent_record(seq, len, mss as u16, now);
        self.fifo_trains += 1;
        true
    }

    pub(super) fn sent(&mut self, seq: TcpSeqNumber, len: usize, now: Instant) {
        self.sent_record(seq, len, 0, now)
    }

    fn sent_record(&mut self, seq: TcpSeqNumber, len: usize, stride: u16, now: Instant) {
        if self.disabled {
            return;
        }
        self.anchor.get_or_insert(seq);
        let Some(start) = self.offset(seq) else {
            self.fail_closed(1);
            return;
        };
        let end = start + len as u64;
        if start > self.high {
            self.fail_closed(2);
            return;
        }
        let new_start = start.max(self.high);
        if new_start > start {
            self.materialize_fifo();
            self.retrans += new_start.min(end) - start;
            self.counters[2] = self.retrans;
            for (_, p) in self.records.range_mut(..new_start.min(end)).rev()
                .take_while(|(_, p)| p.end > start)
            {
                p.ambiguous = true;
            }
        }
        if end <= self.high {
            return;
        }
        let stride = if new_start == start { stride } else { 0 };
        let units = if stride == 0 { 1 } else { len.div_ceil(stride as usize) };
        let used = if self.lab_fifo_train && self.fifo.is_some() { self.fifo_units }
            else { self.fifo.as_ref().map_or(self.records.len(), VecDeque::len) };
        if used.saturating_add(units) > self.journal_budget.unwrap_or(MAX_RECORDS) {
            self.fail_closed(3);
            return;
        }
        let at = now.total_micros();
        if self.delivered == self.high {
            self.first_send_us = at;
            self.delivered_us = at;
        }
        let packet = Packet {
            end,
            sent_us: at,
            first_send_us: self.first_send_us,
            delivered_us: self.delivered_us,
            delivered: self.delivered,
            app_limited: self.app_until.is_some(),
            ambiguous: new_start != start,
            used: false,
            stride,
        };
        if let Some(fifo) = self.fifo.as_mut() {
            fifo.push_back((new_start, packet));
            if self.lab_fifo_train { self.fifo_units += units; }
        } else {
            self.records.insert(new_start, packet);
        }
        self.high = end;
        self.counters[0] = self.high;
    }

    /// On overflow, skip only a fresh disjoint report, without changing
    /// delivered bytes. A future cumulative ACK still counts it once.
    /// Reports that merge with old ranges cannot make us exceed the bound.
    fn sack_range(&mut self, a: u64, b: u64, max: usize) -> Option<u64> {
        if self.skip_full_sack && self.selectively_delivered.len() >= max {
            let overlaps_old = self.selectively_delivered.range(..=a).next_back()
                .is_some_and(|(_, &hi)| hi >= a)
                || self.selectively_delivered.range(a..=b).next().is_some();
            if !overlaps_old {
                self.skipped_sack_ranges = self.skipped_sack_ranges.saturating_add(1);
                return None;
            }
        }
        Some(self.insert_range(a, b))
    }

    /// Add SACK coverage and return only bytes first reported on this ACK.
    fn insert_range(&mut self, mut a: u64, mut b: u64) -> u64 {
        let mut fresh = b - a;
        if let Some((&lo, &hi)) = self.selectively_delivered.range(..=a).next_back() {
            if hi >= a {
                fresh -= hi.min(b) - a;
                self.selectively_delivered.remove(&lo);
                a = lo;
                b = b.max(hi);
            }
        }
        while let Some((&lo, &hi)) = self.selectively_delivered.range(a..=b).next() {
            fresh -= b.min(hi) - lo;
            b = b.max(hi);
            self.selectively_delivered.remove(&lo);
        }
        self.selectively_delivered.insert(a, b);
        fresh
    }

    pub(super) fn configure_journal(&mut self, tx_bytes: usize) {
        // Budget scales with the connection's byte budget, not the number
        // of disjoint SACKs. The factor of two leaves room for tree overhead.
        let estimate = 2 * (core::mem::size_of::<Packet>() + core::mem::size_of::<u64>());
        self.journal_budget = Some((tx_bytes / estimate).max(1));
    }

    pub(super) fn select_fifo(&mut self, enable: bool) {
        self.fifo_enabled = enable;
        // Only switch representation while there are no outstanding records.
        if enable && self.high == self.cum && self.records.is_empty() && self.journal_budget.is_some() {
            self.fifo = Some(VecDeque::new());
        } else if !enable {
            self.materialize_fifo();
        }
    }

    pub(super) fn fifo_active(&self) -> bool { self.fifo.is_some() }

    fn materialize_fifo(&mut self) {
        if let Some(fifo) = self.fifo.take() {
            if self.lab_fifo_train {
                for (mut start, packet) in fifo {
                    if packet.stride == 0 { self.records.insert(start, packet); continue; }
                    while start < packet.end {
                        let end = packet.end.min(start + u64::from(packet.stride));
                        self.records.insert(start, Packet { end, stride: 0, ..packet });
                        start = end;
                    }
                }
                self.fifo_units = 0;
            } else {
                self.records.extend(fifo);
            }
        }
    }

    fn fifo_ack(&mut self, ack: u64, wire: TcpSeqNumber, now: Instant) -> bool {
        let Some(fifo) = self.fifo.as_mut() else { return false; };
        if ack == self.cum {
            return true;
        }
        let (whole, tail) = match fifo.binary_search_by_key(&ack, |(_, p)| p.end) {
            Ok(end) => (end + 1, None),
            Err(i) if self.lab_fifo_train => {
                let Some(&(start, p)) = fifo.get(i) else { return false; };
                if p.stride == 0 || ack <= start || (ack - start) % u64::from(p.stride) != 0 { return false; }
                (i, Some((start, Packet { end: ack, ..p })))
            }
            _ => return false,
        };
        let at = now.total_micros();
        let mut chosen: Option<Packet> = None;
        let count_units = self.lab_fifo_train;
        let mut drained = 0;
        for (start, p) in fifo.drain(..whole).chain(tail) {
            if count_units {
                drained += if p.stride == 0 { 1 } else { (p.end - start).div_ceil(u64::from(p.stride)) as usize };
            }
            if at > p.sent_us {
                let rtt = (at - p.sent_us) as u64;
                self.min_rtt_us = Some(self.min_rtt_us.map_or(rtt, |min| min.min(rtt)));
            }
            if chosen.as_ref().is_none_or(|q| (p.sent_us, p.end) > (q.sent_us, q.end)) {
                chosen = Some(p);
            }
        }
        if tail.is_some() {
            fifo.front_mut().unwrap().0 = ack;
        }
        self.fifo_units -= drained;
        self.delivered += ack - self.cum;
        self.counters[1] = self.delivered;
        self.delivered_us = at;
        self.cum = ack;
        self.anchor = Some(wire);
        self.sample_from(chosen, at);
        true
    }

    pub(super) fn shares_receipts(&self) -> bool {
        self.journal_budget.is_some() && !self.disabled
    }

    pub(super) fn has_receipt(&self, lo: TcpSeqNumber, hi: TcpSeqNumber) -> bool {
        let (Some(mut a), Some(b)) = (self.offset(lo), self.offset(hi)) else { return false; };
        if b <= self.cum {
            return true;
        }
        a = a.max(self.cum);
        if let Some(p) = self.records.get(&a).filter(|p| p.end >= b) {
            return p.has(&self.partial_receipts, a, a, b);
        }
        let first = self.records.range(..=a).next_back().map_or(a, |(&start, _)| start);
        for (&start, p) in self.records.range(first..b) {
            if start > a || p.end <= a {
                if start > a { return false; }
                continue;
            }
            let next = p.end.min(b);
            if !p.has(&self.partial_receipts, start, a, next) {
                return false;
            }
            a = next;
            if a == b {
                return true;
            }
        }
        false
    }

    fn journal_cover(
        records: &mut BTreeMap<u64, Packet>,
        partial: &mut BTreeMap<u64, PartialCoverage>,
        a: u64,
        b: u64,
        at: i64,
        chosen: &mut Option<Packet>,
        ambiguous: &mut u64,
        min_rtt: &mut Option<u64>,
    ) -> u64 {
        if a >= b { return 0; }
        let first = records.range(..=a).next_back().map_or(a, |(&start, _)| start);
        let mut fresh = 0;
        for (&start, p) in records.range_mut(first..b) {
            let lo = a.max(start);
            let hi = b.min(p.end);
            let (added, full) = p.cover(partial, start, lo, hi);
            fresh += added;
            if full {
                p.used = true;
                if p.ambiguous {
                    *ambiguous += 1;
                    continue;
                }
                if at > p.sent_us {
                    let rtt = (at - p.sent_us) as u64;
                    *min_rtt = Some(min_rtt.map_or(rtt, |v| v.min(rtt)));
                }
                if chosen.as_ref().is_none_or(|q| (p.sent_us, p.end) > (q.sent_us, q.end)) {
                    *chosen = Some(*p);
                }
            }
        }
        fresh
    }

    fn journal_ack(
        &mut self, ack: u64, wire_ack: TcpSeqNumber, reports: [Option<(u32, u32)>; 3], now: Instant,
    ) {
        let at = now.total_micros();
        let mut chosen = None;
        let mut cursor = self.cum;
        let mut unique = 0;
        while self.records.first_key_value().is_some_and(|(_, p)| p.end <= ack) {
            let (start, p) = self.records.pop_first().unwrap();
            cursor = cursor.max(p.end);
            let partial = self.partial_receipts.remove(&start).map_or(0, |p| p.covered);
            if !p.used {
                unique += p.end - start - partial;
                if p.ambiguous {
                    self.counters[7] += 1;
                    continue;
                }
                if at > p.sent_us {
                    let rtt = (at - p.sent_us) as u64;
                    self.min_rtt_us = Some(self.min_rtt_us.map_or(rtt, |v| v.min(rtt)));
                }
                if chosen.as_ref().is_none_or(|q: &Packet| (p.sent_us, p.end) > (q.sent_us, q.end)) {
                    chosen = Some(p);
                }
            }
        }
        if cursor < ack {
            unique += Self::journal_cover(
                &mut self.records, &mut self.partial_receipts, cursor, ack, at, &mut chosen,
                &mut self.counters[7], &mut self.min_rtt_us,
            );
        }
        self.cum = ack;
        self.anchor = Some(wire_ack);
        for (a, b) in reports.into_iter().flatten() {
            if let (Some(a), Some(b)) = (self.offset(TcpSeqNumber(a as i32)), self.offset(TcpSeqNumber(b as i32))) {
                if a >= ack && b > a && b <= self.high {
                    unique += Self::journal_cover(
                        &mut self.records, &mut self.partial_receipts, a, b, at, &mut chosen,
                        &mut self.counters[7], &mut self.min_rtt_us,
                    );
                }
            }
        }
        if unique != 0 {
            self.delivered += unique;
            self.counters[1] = self.delivered;
            self.delivered_us = at;
            self.sample_from(chosen, at);
        }
    }

    pub(super) fn ack(
        &mut self,
        wire_ack: TcpSeqNumber,
        reports: [Option<(u32, u32)>; 3],
        now: Instant,
    ) {
        self.last = None;
        if self.disabled {
            return;
        }
        let Some(ack) = self.offset(wire_ack) else {
            return;
        };
        if ack < self.cum || ack > self.high {
            return;
        }
        if self.journal_budget.is_some() {
            if reports.iter().all(Option::is_none) && self.fifo_ack(ack, wire_ack, now) {
                return;
            }
            self.materialize_fifo();
            self.journal_ack(ack, wire_ack, reports, now);
            return;
        }
        let mut unique = ack - self.cum;
        while let Some((&lo, &hi)) = self.selectively_delivered.first_key_value() {
            if lo >= ack {
                break;
            }
            self.selectively_delivered.pop_first();
            unique -= hi.min(ack) - lo;
            if hi > ack {
                self.selectively_delivered.insert(ack, hi);
                break;
            }
        }
        self.cum = ack;
        self.anchor = Some(wire_ack);
        let mut last = ack;
        let max_ranges = if self.large_sack { 8192 } else { MAX_RANGES };
        for (a, b) in reports.into_iter().flatten() {
            let (a, b) = (
                self.offset(TcpSeqNumber(a as i32)),
                self.offset(TcpSeqNumber(b as i32)),
            );
            if let (Some(a), Some(b)) = (a, b) {
                if a >= ack && b > a && b <= self.high {
                    if let Some(fresh) = self.sack_range(a, b, max_ranges) {
                        unique += fresh;
                        last = last.max(b);
                    }
                }
            }
        }
        self.max_ranges_seen = self.max_ranges_seen.max(self.selectively_delivered.len());
        if self.selectively_delivered.len() > max_ranges {
            self.fail_closed(4);
            return;
        }
        if unique == 0 {
            return;
        }
        self.delivered += unique;
        self.counters[1] = self.delivered;
        let at = now.total_micros();
        self.delivered_us = at;
        let mut chosen = None;
        for (&lo, p) in self.records.range_mut(..last) {
            if p.used {
                continue;
            }
            let covered = p.end <= ack
                || self
                    .selectively_delivered
                    .range(..=lo.max(ack))
                    .next_back()
                    .is_some_and(|(_, hi)| *hi >= p.end);
            if covered {
                p.used = true;
                if p.ambiguous {
                    self.counters[7] += 1;
                    continue;
                }
                if at > p.sent_us {
                    let rtt = (at - p.sent_us) as u64;
                    self.min_rtt_us = Some(self.min_rtt_us.map_or(rtt, |v| v.min(rtt)));
                }
                if chosen
                    .as_ref()
                    .is_none_or(|q: &Packet| (p.sent_us, p.end) > (q.sent_us, q.end))
                {
                    chosen = Some(*p);
                }
            }
        }
        self.sample_from(chosen, at);
        self.retire(ack);
    }

    fn sample_from(&mut self, chosen: Option<Packet>, at: i64) {
        if self.app_until.is_some_and(|until| self.delivered > until) {
            self.app_until = None;
        }
        if let Some(p) = chosen {
            let ack_us = at.saturating_sub(p.delivered_us);
            let send_us = p.sent_us.saturating_sub(p.first_send_us);
            let interval = ack_us.max(send_us);
            self.first_send_us = self.first_send_us.max(p.sent_us);
            if ack_us <= 0
                || send_us < 0
                || interval <= 0
                || (interval as u64) < self.min_rtt_us.unwrap_or(0)
            {
                self.counters[5] += 1;
            } else {
                let bytes = self.delivered - p.delivered;
                let bps = bytes.saturating_mul(8_000_000) / interval as u64;
                let naive = bytes.saturating_mul(8_000_000) / ack_us as u64;
                self.last = Some(RateSample {
                    bps,
                    prior: p.delivered,
                    rtt_us: (at - p.sent_us).max(0) as u64,
                    app_limited: p.app_limited,
                });
                self.counters[3] += 1;
                self.bins[0] += 1;
                self.bins[1] = self.bins[1].saturating_add(bps);
                self.bins[2] = self.bins[2].max(bps);
                self.bins[3] = self.bins[3].max(naive);
                if p.app_limited {
                    self.counters[4] += 1;
                } else {
                    self.bins[4] += 1;
                    self.bins[5] = self.bins[5].saturating_add(bps);
                    self.bins[6] = self.bins[6].max(bps);
                }
                self.bins[7] += u64::from(send_us > ack_us);
            }
        }
    }

    fn retire(&mut self, ack: u64) {
        while self
            .records
            .first_key_value()
            .is_some_and(|(_, p)| p.end <= ack)
        {
            self.records.pop_first();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn us(n: i64) -> Instant {
        Instant::from_micros(n)
    }

    #[test]
    fn fifo_and_tree_agree_until_and_after_promoting_on_sack() {
        let mut fifo = Sampler::default();
        let mut tree = Sampler::default();
        for s in [&mut fifo, &mut tree] { s.configure_journal(1 << 20); }
        fifo.select_fifo(true);
        let base = TcpSeqNumber(i32::MAX - 63);
        let check = |a: &mut Sampler, b: &mut Sampler| {
            let (x, y) = (a.feedback(), b.feedback());
            assert_eq!((x.0,x.1), (y.0,y.1));
            let fields = |s: RateSample| (s.bps,s.prior,s.rtt_us,s.app_limited);
            assert_eq!(x.2.map(fields), y.2.map(fields));
            assert_eq!(a.report(), b.report());
            assert_eq!(a.guard_snap(), b.guard_snap());
        };
        for i in 0..12 {
            for s in [&mut fifo, &mut tree] { s.sent(base + i * 50, 50, us(100+i as i64*2)); }
        }
        for (n,t) in [(100,1000),(100,1001),(250,1200)] {
            for s in [&mut fifo, &mut tree] { s.ack(base+n, [None;3], us(t)); }
            check(&mut fifo,&mut tree);
        }
        assert!(fifo.fifo.is_some());
        let sack = [(Some(((base+300).0 as u32,(base+375).0 as u32))),None,None];
        for s in [&mut fifo,&mut tree] { s.ack(base+250,sack,us(1400)); }
        assert!(fifo.fifo.is_none());
        assert!(fifo.has_receipt(base+300,base+375));
        check(&mut fifo,&mut tree);
        for s in [&mut fifo,&mut tree] {
            s.sent(base+250,50,us(1500));
            s.ack(base+600,[None;3],us(1700));
        }
        check(&mut fifo,&mut tree);
    }

    #[test]
    fn fifo_promotes_before_partial_ack_or_retransmit() {
        for partial_ack in [true, false] {
            let mut s = Sampler::default();
            s.configure_journal(1 << 20);
            s.select_fifo(true);
            let base = TcpSeqNumber(5);
            s.sent(base, 100, us(100));
            if partial_ack {
                s.ack(base+40,[None;3],us(400));
                assert!(s.has_receipt(base,base+40));
                assert_eq!(s.feedback().0,40);
            } else {
                s.sent(base+5,10,us(400));
                assert!(s.records.get(&0).unwrap().ambiguous);
            }
            assert!(s.fifo.is_none());
            s.ack(base+100,[None;3],us(500));
            assert_eq!(s.feedback().0,100);
        }
    }

    #[test]
    fn journal_counts_partial_overlapping_sacks_once_across_wrap() {
        let mut s = Sampler::default();
        s.configure_journal(1 << 20);
        let start = TcpSeqNumber(i32::MAX - 130);
        let n = |x: usize| (start + x).0 as u32;
        for i in 0..4 {
            s.sent(start + i*130, 130, us(10 + i as i64));
        }
        s.ack(start, [Some((n(131), n(195))), Some((n(190), n(310))), None], us(1000));
        assert_eq!(s.feedback().0, 179);
        assert!(s.has_receipt(start + 131, start + 310));
        assert!(!s.has_receipt(start + 130, start + 310));
        s.ack(start + 170, [Some((n(300), n(350))), None, None], us(2000));
        assert_eq!(s.feedback().0, 350);
        assert!(s.has_receipt(start + 130, start + 350));
        s.ack(start + 520, [None; 3], us(3000));
        assert_eq!(s.feedback().0, 520);
        assert!(s.records.is_empty());
        assert!(s.partial_receipts.is_empty());
        assert!(s.selectively_delivered.is_empty());
    }

    #[test]
    fn journal_matches_reference_on_many_partial_acks_and_sack_overlaps() {
        const N: usize = 765;
        let start = TcpSeqNumber(i32::MAX - 244);
        let wire = |i| (start + i).0 as u32;
        let mut s = Sampler::default();
        s.configure_journal(1 << 20);
        for lo in (0..N).step_by(103) {
            s.sent(start + lo, (N - lo).min(103), us(10 + lo as i64));
        }
        let mut wanted = [false; N];
        let mut state = 17u32;
        let mut next = |modulus: usize| {
            state = state.wrapping_mul(1664525).wrapping_add(1013904223);
            state as usize % modulus
        };
        let mut ack = 0;
        for tick in 0..120 {
            if tick % 5 == 0 {
                ack = (ack + next(21)).min(N);
            }
            wanted[..ack].fill(true);
            let mut reports = [None; 3];
            if ack < N {
                for r in &mut reports {
                    let lo = ack + next(N - ack);
                    let hi = (lo + 1 + next(87)).min(N);
                    wanted[lo..hi].fill(true);
                    *r = Some((wire(lo), wire(hi)));
                }
            }
            s.ack(start + ack, reports, us(5000 + tick * 100));
            assert_eq!(s.feedback().0, wanted.iter().filter(|v| **v).count() as u64);
            if ack < N {
                let lo = ack + next(N - ack);
                let hi = (lo + 1 + next(130)).min(N);
                assert_eq!(s.has_receipt(start + lo, start + hi), wanted[lo..hi].iter().all(|v| *v));
            }
        }
        s.ack(start + N, [None; 3], us(20000));
        assert_eq!(s.feedback().0, N as u64);
        assert!(s.records.is_empty() && s.partial_receipts.is_empty());
    }

    #[test]
    fn journal_handles_thousands_of_disjoint_receipts_without_range_map() {
        let mut s = Sampler::default();
        s.configure_journal(1 << 20);
        let start = TcpSeqNumber(100);
        for i in 0..2600 {
            s.sent(start + i*10, 10, us(10 + i as i64));
        }
        for i in (1..2600).step_by(2) {
            let a = start + i*10;
            s.ack(start, [Some((a.0 as u32, (a+10).0 as u32)), None, None], us(8000+i as i64));
        }
        assert_eq!(s.feedback().0, 13000);
        assert_eq!(s.guard_snap(), [0; 3]);
        assert!(s.selectively_delivered.is_empty());
        assert!(s.partial_receipts.is_empty());
        s.ack(start + 26000, [None; 3], us(12000));
        assert_eq!(s.feedback().0, 26000);
        assert!(s.records.is_empty());
        assert!(s.partial_receipts.is_empty());
    }

    #[test]
    fn many_independent_sacks_expose_the_sampler_limit_without_double_counting() {
        let a = TcpSeqNumber(100);
        let n = |i: usize| (a + i).0 as u32;
        for (large, skip) in [(false, false), (true, false), (false, true)] {
            let mut s = Sampler { large_sack: large, skip_full_sack: skip, ..Sampler::default() };
            s.sent(a, 2 * (MAX_RANGES + 2), us(10));
            for i in 1..=MAX_RANGES + 1 {
                s.ack(a, [Some((n(2 * i), n(2 * i + 1))), None, None], us(1000 + i as i64));
            }
            assert_eq!(s.guard_snap(), [
                if large || skip { 0 } else { 4 },
                MAX_RANGES + usize::from(!skip),
                usize::from(skip),
            ]);
            if skip {
                assert_eq!(s.feedback().0, MAX_RANGES as u64);
                s.ack(a, [Some((n(1), n(4))), None, None], us(4400));
                assert_eq!(s.feedback().0, (MAX_RANGES + 2) as u64);
                assert_eq!(s.guard_snap(), [0, MAX_RANGES, 1]);
            }
            if large || skip {
                s.ack(a + 2 * (MAX_RANGES + 2), [None; 3], us(5000));
                assert_eq!(s.feedback().0, (2 * (MAX_RANGES + 2)) as u64);
            }
        }
    }

    #[test]
    fn unique_byte_accounting_merges_partial_sacks_across_serial_wrap() {
        let mut s = Sampler::default();
        let a = TcpSeqNumber(-16);
        for i in 0..4 {
            s.sent(a + i * 16, 16, us(i as i64 * 1000));
        }
        let n = |i: usize| (a + i).0 as u32;
        s.ack(a, [Some((n(20), n(40))), None, None], us(100_000));
        assert_eq!(s.delivered, 20);
        s.ack(
            a,
            [Some((n(28), n(52))), Some((n(20), n(40))), None],
            us(102_000),
        );
        assert_eq!(s.delivered, 32);
        s.ack(
            a + 30,
            [Some((n(50), n(60))), Some((n(5), n(10))), None],
            us(104_000),
        );
        assert_eq!(s.delivered, 60);
        s.sent(a + 54, 10, us(105_000));
        s.ack(a + 64, [None; 3], us(207_000));
        assert_eq!(s.report()[0][..3], [64, 64, 10]);
        assert!(s.records.is_empty());
        assert!(s.selectively_delivered.is_empty());
        assert!(s.counters[7] > 0);
    }

    #[test]
    fn send_span_bounds_a_compressed_ack_sample_and_app_limit_is_sticky() {
        let mut s = Sampler::default();
        let a = TcpSeqNumber(50);
        s.mark_app();
        s.sent(a, 100, us(1));
        s.sent(a + 100, 100, us(50_001));
        s.ack(a + 100, [None; 3], us(100_001));
        assert_eq!(s.counters[4], 1);
        assert!(s.app_until.is_none());
        s.sent(a + 200, 100, us(160_001));
        s.ack(a + 300, [None; 3], us(170_001));
        let r = s.report();
        assert_eq!(r[0][..5], [300, 300, 0, 2, 1]);
        assert_eq!(r[1][7], 1);
        assert_eq!(r[1][5], 10_000);
        assert!(r[1][3] > r[1][2]);
    }

    #[test]
    fn scoreboard_totals_match_byte_oracle_with_duplicate_and_overlapping_reports() {
        let mut s = Sampler::default();
        let base = TcpSeqNumber(-31);
        for i in 0..8 {
            s.sent(base + i * 16, 16, us(i as i64));
        }
        let mut oracle = [false; 128];
        let mut random = 17u32;
        let mut n = || {
            random = random.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            ((random >> 16) as usize) % 128
        };
        for i in 0..128 {
            let mut reports = [None; 3];
            for slot in &mut reports {
                let (x, y) = (n(), n());
                let (lo, hi) = (x.min(y).max(i), x.max(y));
                if lo < hi {
                    oracle[lo..hi].fill(true);
                    *slot = Some(((base + lo).0 as u32, (base + hi).0 as u32));
                }
            }
            oracle[..i].fill(true);
            s.ack(base + i, reports, us((i + 1) as i64 * 100_000));
            assert_eq!(s.delivered, oracle.iter().filter(|&&b| b).count() as u64);
        }
        s.ack(base + 128, [None; 3], us(15_000_000));
        assert_eq!(s.delivered, 128);
    }
}
