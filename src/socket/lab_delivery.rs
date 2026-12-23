// Sender-side delivery sampling with optional journal-backed SACK coverage.
use super::{Instant, TcpSeqNumber};
use alloc::{boxed::Box, collections::{BTreeMap, VecDeque}, vec};

#[path = "../verified/receipt_bitmap.rs"]
mod receipt_bitmap;
#[path = "../verified/delivery_sample.rs"]
mod delivery_sample;
#[path = "../verified/delivery_ranges.rs"]
mod delivery_ranges;
#[path = "../verified/delivery_journal.rs"]
mod delivery_journal;
use delivery_journal::Packet;

const MAX_RECORDS: usize = 32_768;
const MAX_RANGES: usize = 1024;

#[derive(Debug, Clone, Copy)]
pub(super) struct RateSample {
    pub bps: u64,
    pub prior: u64,
    pub rtt_us: u64,
    pub app_limited: bool,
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
            let fresh = delivery_journal::retire_credit(start, *self,
                partial.remove(&start).map_or(0, |state| state.covered));
            return (fresh, true);
        }
        let part = partial.entry(start).or_insert_with(|| PartialCoverage {
            covered: 0,
            words: vec![0; len.div_ceil(64) as usize].into_boxed_slice(),
        });
        let fresh = receipt_bitmap::cover_range(&mut part.words, (a - start) as usize, (b - start) as usize);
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
            if !receipt_bitmap::contains_word(part.words[at / 64], off, span) {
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
    // Payload records are append-only in absolute byte order. Cumulative
    // ACKs retire a prefix; selective ACKs only mutate record coverage.
    records: VecDeque<(u64, Packet)>,
    pub(super) fifo_enabled: bool,
    pub(super) lab_fifo_train: bool,
    pub(super) fifo_trains: u64,
    fifo_units: usize,
    fifo: Option<VecDeque<(u64, Packet)>>,
    partial_receipts: BTreeMap<u64, PartialCoverage>,
    // The journal retains covered bytes until cumulative retirement; reuse
    // the last valid wire SACK ranges as hints, not as the receipt authority.
    previous_journal_sacks: [(u64, u64); 3],
    pub(super) journal_budget: Option<usize>,
    pub(super) payload_span_budget: Option<usize>,
    selectively_delivered: BTreeMap<u64, u64>,
    #[cfg(test)]
    walk_all_nonjournal: bool,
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
        self.fifo_units = 0;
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
        if !self.lab_fifo_train || self.fifo.is_none() || mss == 0 || len <= mss || mss > u16::MAX as usize
            || self.offset(seq) != Some(self.high) { return false; }
        self.sent_record(seq, len, mss as u16, now, false);
        self.fifo_trains += 1;
        true
    }

    pub(super) fn sent(&mut self, seq: TcpSeqNumber, len: usize, now: Instant) {
        self.sent_record(seq, len, 0, now, false)
    }

    /// Persist data is real sequence space, but persist timing is not a
    /// bandwidth or RTT sample. A new probe can remain in the FIFO as an
    /// explicitly ambiguous record; actual retransmission takes the existing
    /// materialization path so its older copy is also marked ambiguous.
    pub(super) fn sent_probe(&mut self, seq: TcpSeqNumber, len: usize, now: Instant) {
        self.sent_record(seq, len, 0, now, true);
    }

    fn sent_record(&mut self, seq: TcpSeqNumber, len: usize, stride: u16, now: Instant, probe: bool) {
        if self.disabled {
            return;
        }
        self.anchor.get_or_insert(seq);
        let Some(start) = self.offset(seq) else {
            self.fail_closed(1);
            return;
        };
        let Some(end) = start.checked_add(len as u64) else {
            self.fail_closed(1);
            return;
        };
        if start > self.high {
            self.fail_closed(2);
            return;
        }
        let (upper, new_start) = delivery_journal::split_send(start, end, self.high);
        if upper > start {
            self.materialize_fifo();
            self.retrans += upper - start;
            self.counters[2] = self.retrans;
            // Retain the standard library's optimized VecDeque search; the
            // verified reverse traversal consumes its ordered partition.
            let count = self.records.partition_point(|(lo, _)| *lo < upper);
            delivery_journal::mark_retries(&mut self.records, start, upper, count);
        }
        if end <= self.high {
            return;
        }
        let stride = if new_start == start { stride } else { 0 };
        let units = delivery_journal::wire_units(end - new_start, stride) as usize;
        let used = if self.lab_fifo_train && self.fifo.is_some() { self.fifo_units }
            else { self.fifo.as_ref().map_or(self.records.len(), VecDeque::len) };
        let limit = self.journal_budget.unwrap_or(MAX_RECORDS)
            .max(self.payload_span_budget.unwrap_or(0));
        let Some(new_used) = delivery_journal::admit_units(used, units, limit) else {
            self.fail_closed(3);
            return;
        };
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
            ambiguous: probe || new_start != start,
            used: false,
            stride,
        };
        if let Some(fifo) = self.fifo.as_mut() {
            fifo.push_back((new_start, packet));
            if self.lab_fifo_train { self.fifo_units = new_used; }
        } else {
            debug_assert!(self.records.back().is_none_or(|(_, p)| p.end <= new_start));
            self.records.push_back((new_start, packet));
        }
        self.high = end;
        self.counters[0] = self.high;
    }

    /// On overflow, skip only a fresh disjoint report, without changing
    /// delivered bytes. A future cumulative ACK still counts it once.
    /// Reports that merge with old ranges cannot make us exceed the bound.
    fn sack_range(&mut self, a: u64, b: u64, max: usize) -> Option<(u64, u64, u64)> {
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

    /// Return the unique bytes and the bounds of new coverage only. Any old
    /// coverage between the bounds is harmless: records deduplicate it.
    fn insert_range(&mut self, mut a: u64, mut b: u64) -> (u64, u64, u64) {
        let report_start = a;
        let report_end = b;
        let mut delta = delivery_ranges::begin(a, b);
        if let Some((&lo, &hi)) = self.selectively_delivered.range(..=a).next_back() {
            if hi >= b {
                // Exact duplicates and narrower reports don't change the tree.
                return (0, a, a);
            }
            if hi >= a {
                delta = delivery_ranges::cover_old(delta, report_start, report_end, lo, hi);
                self.selectively_delivered.remove(&lo);
                (a, b) = delivery_ranges::merge(a, b, lo, hi);
            }
        }
        while let Some((&lo, &hi)) = self.selectively_delivered.range(a..=b).next() {
            delta = delivery_ranges::cover_old(delta, report_start, report_end, lo, hi);
            (a, b) = delivery_ranges::merge(a, b, lo, hi);
            self.selectively_delivered.remove(&lo);
        }
        delta = delivery_ranges::cover_old(delta, report_start, report_end, report_end, report_end);
        self.selectively_delivered.insert(a, b);
        (delta.bytes, delta.first, delta.last)
    }

    pub(super) fn configure_journal(&mut self, tx_bytes: usize) {
        // Budget scales with the connection's byte budget, not the number
        // of disjoint SACKs. The factor of two leaves room for tree overhead.
        let estimate = 2 * (core::mem::size_of::<Packet>() + core::mem::size_of::<u64>());
        self.journal_budget = Some((tx_bytes / estimate).max(1));
    }

    /// Use the actual logical payload span. One outstanding record or
    /// disjoint SACK interval per byte is already a conservative worst
    /// case; allocation remains lazy and ordinary SACK retains payload.
    pub(super) fn provision_send_span(&mut self, span_bytes: usize) {
        self.payload_span_budget = Some(super::record_budget::span_budget(span_bytes, MAX_RECORDS));
    }

    pub(super) fn select_fifo(&mut self, enable: bool) {
        self.fifo_enabled = enable;
        // Only switch representation while there are no outstanding records.
        if enable && self.high == self.cum && self.records.is_empty() && self.journal_budget.is_some() {
            self.fifo = Some(VecDeque::new());
            self.fifo_units = 0;
        } else if !enable {
            self.materialize_fifo();
        }
    }

    pub(super) fn enable_fifo_train(&mut self) {
        if !self.lab_fifo_train {
            // Prior to enabling train compression, each existing FIFO
            // entry is one original wire record.
            self.fifo_units = self.fifo.as_ref().map_or(0, delivery_journal::fifo_enable_units);
            self.lab_fifo_train = true;
        }
    }

    pub(super) fn fifo_active(&self) -> bool { self.fifo.is_some() }

    fn materialize_fifo(&mut self) {
        if let Some(fifo) = self.fifo.take() {
            if self.lab_fifo_train {
                for (start, packet) in fifo {
                    delivery_journal::materialize_train(&mut self.records, start, packet);
                }
            } else {
                debug_assert!(self.records.is_empty());
                self.records = fifo;
            }
            self.fifo_units = 0;
        }
    }

    fn fifo_ack(&mut self, ack: u64, wire: TcpSeqNumber, now: Instant) -> bool {
        let Some(fifo) = self.fifo.as_mut() else { return false; };
        if ack == self.cum {
            return true;
        }
        let Some((whole, tail)) = delivery_journal::fifo_cut(fifo, ack, self.lab_fifo_train)
            else { return false; };
        let at = now.total_micros();
        let mut chosen: Option<Packet> = None;
        let drained = delivery_journal::drain_fifo(fifo, whole, tail, self.lab_fifo_train, |_, p| {
            if p.ambiguous {
                self.counters[7] += 1;
                return;
            }
            if let Some(rtt) = delivery_sample::elapsed(at, p.sent_us).filter(|rtt| *rtt != 0) {
                self.min_rtt_us = Some(self.min_rtt_us.map_or(rtt, |min| min.min(rtt)));
            }
            if chosen.as_ref().is_none_or(|q| (p.sent_us, p.end) > (q.sent_us, q.end)) {
                chosen = Some(p);
            }
        });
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
        let first = self.records.partition_point(|(_, p)| p.end <= a);
        for (start, p) in self.records.range(first..) {
            if *start > a { return false; }
            let next = p.end.min(b);
            if !p.has(&self.partial_receipts, *start, a, next) {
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
        records: &mut VecDeque<(u64, Packet)>,
        partial: &mut BTreeMap<u64, PartialCoverage>,
        a: u64,
        b: u64,
        at: i64,
        chosen: &mut Option<Packet>,
        ambiguous: &mut u64,
        min_rtt: &mut Option<u64>,
    ) -> u64 {
        if a >= b { return 0; }
        let first = records.partition_point(|(_, p)| p.end <= a);
        let mut fresh = 0;
        for (start, p) in records.range_mut(first..).take_while(|(start, _)| *start < b) {
            let lo = a.max(*start);
            let hi = b.min(p.end);
            let (added, full) = p.cover(partial, *start, lo, hi);
            fresh += added;
            if full {
                p.used = true;
                if p.ambiguous {
                    *ambiguous += 1;
                    continue;
                }
                if let Some(rtt) = delivery_sample::elapsed(at, p.sent_us).filter(|rtt| *rtt != 0) {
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
        while let Some((start, p)) = delivery_journal::pop_acknowledged(&mut self.records, ack) {
            cursor = cursor.max(p.end);
            let partial = self.partial_receipts.remove(&start).map_or(0, |p| p.covered);
            unique += delivery_journal::retire_credit(start, p, partial);
            if !p.used {
                if p.ambiguous {
                    self.counters[7] += 1;
                    continue;
                }
                if let Some(rtt) = delivery_sample::elapsed(at, p.sent_us).filter(|rtt| *rtt != 0) {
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
        if reports.iter().any(Option::is_some) {
            let mut current = [(0, 0); 3];
            let mut count = 0;
            for (a, b) in reports.into_iter().flatten() {
                let (Some(a), Some(b)) =
                    (self.offset(TcpSeqNumber(a as i32)), self.offset(TcpSeqNumber(b as i32)))
                else { continue };
                if a <= ack || b <= a || b > self.high { continue; }
                current[count] = (a, b);
                count += 1;

                // Visit only bytes not previously reported. New records are
                // append-only above high, while ACK and retransmit cannot
                // invalidate receipts for outstanding bytes. The per-record
                // bitmap still deduplicates older coverage and partial edges.
                let mut cursor = a;
                for (lo, hi) in self.previous_journal_sacks {
                    if hi <= cursor { continue; }
                    if lo >= b { break; }
                    if cursor < lo {
                        unique += Self::journal_cover(
                            &mut self.records, &mut self.partial_receipts, cursor, lo, at,
                            &mut chosen, &mut self.counters[7], &mut self.min_rtt_us,
                        );
                    }
                    cursor = cursor.max(hi);
                    if cursor >= b { break; }
                }
                if cursor < b {
                    unique += Self::journal_cover(
                        &mut self.records, &mut self.partial_receipts, cursor, b, at,
                        &mut chosen, &mut self.counters[7], &mut self.min_rtt_us,
                    );
                }
            }
            current[..count].sort_unstable();
            self.previous_journal_sacks = current;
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
        let mut credit = delivery_ranges::cumulative(self.cum, ack);
        // Only a record overlapping a newly covered byte can become fully
        // delivered. At most one cumulative advance and three SACK blocks
        // can introduce new coverage on this ACK.
        let mut work = [(0, 0); 4];
        let mut work_len = 0;
        if ack > self.cum {
            work[0] = (self.cum, ack);
            work_len = 1;
        }
        while let Some((&lo, &hi)) = self.selectively_delivered.first_key_value() {
            if lo >= ack {
                break;
            }
            self.selectively_delivered.pop_first();
            let (next, suffix) = delivery_ranges::retire_old(credit, self.cum, ack, lo, hi);
            credit = next;
            if let Some((lo, hi)) = suffix {
                self.selectively_delivered.insert(lo, hi);
                break;
            }
        }
        let mut unique = credit.remaining;
        self.cum = ack;
        self.anchor = Some(wire_ack);
        #[cfg(test)]
        let mut last = ack;
        let max_ranges = (if self.large_sack { 8192 } else { MAX_RANGES })
            .max(self.payload_span_budget.unwrap_or(0));
        for (a, b) in reports.into_iter().flatten() {
            let (a, b) = (
                self.offset(TcpSeqNumber(a as i32)),
                self.offset(TcpSeqNumber(b as i32)),
            );
            if let (Some(a), Some(b)) = (a, b) {
                if a > ack && b > a && b <= self.high {
                    if let Some((fresh, lo, hi)) = self.sack_range(a, b, max_ranges) {
                        unique += fresh;
                        if fresh != 0 {
                            work[work_len] = (lo, hi);
                            work_len += 1;
                        }
                        #[cfg(test)]
                        { last = last.max(b); }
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
            // Cumulative retirement is independent of new delivery credit.
            // Otherwise records already covered by SACK can linger until a
            // later ACK and exhaust the record budget on new sends.
            if work_len != 0 {
                self.retire(ack);
            }
            return;
        }
        self.delivered += unique;
        self.counters[1] = self.delivered;
        let at = now.total_micros();
        self.delivered_us = at;
        let mut chosen = None;
        #[cfg(test)]
        if self.walk_all_nonjournal {
            work[0] = (0, last);
            work_len = 1;
        }
        work[..work_len].sort_unstable();
        let mut scanned = 0;
        for &(a, b) in &work[..work_len] {
            let first = self.records.partition_point(|(_, p)| p.end <= a).max(scanned);
            scanned = first;
            for (lo, p) in self.records.range_mut(first..).take_while(|(lo, _)| *lo < b) {
                scanned += 1;
                if p.used { continue; }
                let covered = p.end <= ack
                    || self.selectively_delivered.range(..=(*lo).max(ack))
                        .next_back().is_some_and(|(_, hi)| *hi >= p.end);
                if !covered { continue; }
                p.used = true;
                if p.ambiguous {
                    self.counters[7] += 1;
                    continue;
                }
                if let Some(rtt) = delivery_sample::elapsed(at, p.sent_us).filter(|rtt| *rtt != 0) {
                    self.min_rtt_us = Some(self.min_rtt_us.map_or(rtt, |v| v.min(rtt)));
                }
                if chosen.as_ref().is_none_or(|q: &Packet| (p.sent_us, p.end) > (q.sent_us, q.end)) {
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
            self.first_send_us = self.first_send_us.max(p.sent_us);
            if let (Some((ack_us, interval, rtt_us, send_guard)), Some(bytes)) = (
                delivery_sample::intervals(at, p.delivered_us, p.sent_us, p.first_send_us,
                    self.min_rtt_us.unwrap_or(0)),
                delivery_sample::delta(self.delivered, p.delivered),
            ) {
                let bps = delivery_sample::rate(bytes, interval);
                let naive = delivery_sample::rate(bytes, ack_us);
                self.last = Some(RateSample {
                    bps,
                    prior: p.delivered,
                    rtt_us,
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
                self.bins[7] += u64::from(send_guard);
            } else {
                self.counters[5] += 1;
            }
        }
    }

    fn retire(&mut self, ack: u64) {
        while delivery_journal::pop_acknowledged(&mut self.records, ack).is_some() {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn us(n: i64) -> Instant {
        Instant::from_micros(n)
    }

    #[test]
    fn delivery_rejects_ack_before_selected_send_without_losing_bytes() {
        for mode in 0..3 {
            let mut s = Sampler::default();
            if mode != 0 { s.configure_journal(1 << 20); }
            if mode == 2 { s.select_fifo(true); }
            let base = TcpSeqNumber(100);
            s.sent(base, 100, us(100));
            s.sent(base + 100, 100, us(1000));
            s.ack(base + 200, [None; 3], us(500));
            assert_eq!(s.feedback().0, 200);
            assert!(s.feedback().2.is_none(), "mode {mode}: ACK before send produced a rate");
            s.sent(base + 200, 100, us(2000));
            s.ack(base + 300, [None; 3], us(3000));
            assert_eq!(s.feedback().0, 300);
            assert!(s.feedback().2.is_some());
        }
    }

    #[test]
    fn delivery_full_signed_clock_range_is_safe() {
        for mode in 0..3 {
            let mut s = Sampler::default();
            if mode != 0 { s.configure_journal(1 << 20); }
            if mode == 2 { s.select_fifo(true); }
            let base = TcpSeqNumber(100);
            s.sent(base, 100, us(i64::MIN));
            s.ack(base + 100, [None; 3], us(i64::MAX));
            assert_eq!(s.feedback().0, 100);
            assert_eq!(s.feedback().2.unwrap().rtt_us, u64::MAX);
            assert_eq!(s.min_rtt_us, Some(u64::MAX));
        }
    }

    #[test]
    fn delivery_wide_rate_multiplies_before_dividing_without_underreporting() {
        let mut s = Sampler::default();
        // Inject a long-lived snapshot: test arithmetic, not a claim that
        // this many bytes can be outstanding in a real TCP window.
        s.delivered = 4_000_000_000_000;
        let p = Packet { end: 1, sent_us: 10, first_send_us: 0,
            delivered_us: 0, delivered: 0, app_limited: false,
            ambiguous: false, used: false, stride: 0 };
        s.sample_from(Some(p), 1_000_000_000);
        assert_eq!(s.last.unwrap().bps, 32_000_000_000);
    }

    #[test]
    fn delivery_snapshot_excludes_repeated_coverage_across_sack_and_cumulative_ack() {
        for mode in 0..3 {
            let mut s = Sampler::default();
            if mode != 0 { s.configure_journal(1 << 20); }
            if mode == 2 { s.select_fifo(true); }
            let base = TcpSeqNumber(i32::MAX - 90);
            let wire = |n: usize| (base + n).0 as u32;
            for i in 0..3 { s.sent(base + i * 100, 100, us(100 + 10 * i as i64)); }
            let reports = [Some((wire(100), wire(165))), Some((wire(150), wire(200))), None];
            s.ack(base, reports, us(1000));
            assert_eq!(s.feedback().0, 100);
            s.ack(base, reports, us(1050));
            assert_eq!(s.feedback().0, 100);
            assert!(s.feedback().2.is_none());
            s.sent(base + 300, 100, us(1100));
            s.ack(base + 400, [None; 3], us(2000));
            let (delivered, flight, sample) = s.feedback();
            assert_eq!((delivered, flight), (400, 0));
            let sample = sample.unwrap();
            assert_eq!(sample.prior, 100);
            assert_eq!(sample.bps, 2_400_000);
            s.ack(base + 400, [None; 3], us(2100));
            assert_eq!(s.feedback().0, 400);
            assert!(s.feedback().2.is_none());
        }
    }

    #[test]
    fn delivery_absolute_send_endpoint_refuses_overflow() {
        let mut s = Sampler::default();
        let base = TcpSeqNumber(100);
        // A synthetic near-u64 lifetime, not a normal wire flight.
        s.anchor = Some(base);
        s.cum = u64::MAX - 5;
        s.high = s.cum;
        s.delivered = s.cum;
        s.sent(base, 10, us(1));
        assert_eq!(s.high, u64::MAX - 5);
        assert_eq!(s.guard_snap()[0], 1);
    }

    #[test]
    fn nonjournal_cumulative_ack_retires_previously_sacked_records_even_without_new_credit() {
        let mut s = Sampler::default();
        let base = TcpSeqNumber(i32::MAX - 5);
        for i in 0..MAX_RECORDS {
            s.sent(base + i, 1, us(10 + i as i64));
        }
        s.ack(base, [Some(((base + 1).0 as u32, (base + 4).0 as u32)), None, None], us(100_000));
        assert_eq!(s.feedback().0, 3);
        s.ack(base + 2, [None; 3], us(101_000));
        assert_eq!(s.feedback().0, 4);
        s.ack(base + 4, [None; 3], us(102_000));
        assert_eq!(s.feedback().0, 4);
        assert!(s.feedback().2.is_none());
        for i in MAX_RECORDS..MAX_RECORDS + 4 {
            s.sent(base + i, 1, us(103_000 + i as i64));
        }
        assert_eq!(s.guard_snap()[0], 0);
        assert_eq!(s.records.len(), MAX_RECORDS);
        s.ack(base + MAX_RECORDS + 4, [None; 3], us(200_000));
        assert_eq!(s.feedback().0, (MAX_RECORDS + 4) as u64);
        assert!(s.feedback().2.is_some());
        assert!(s.records.is_empty());
    }

    #[test]
    fn nonjournal_tree_merge_matches_every_small_receipt_set_and_absolute_edge() {
        const N: usize = 8;
        for base in [0, u64::MAX - N as u64] {
            for mask in 0u16..(1 << N) {
                for a in 0..N {
                    for b in a + 1..=N {
                        let mut s = Sampler::default();
                        let mut old = [false; N];
                        for (i, slot) in old.iter_mut().enumerate() {
                            *slot = mask & (1 << i) != 0;
                            if *slot {
                                s.insert_range(base + i as u64, base + i as u64 + 1);
                            }
                        }
                        let want = (a..b).filter(|&i| !old[i]).collect::<alloc::vec::Vec<_>>();
                        let (fresh, first, last) = s.insert_range(base + a as u64, base + b as u64);
                        assert_eq!(fresh, want.len() as u64);
                        if !want.is_empty() {
                            assert_eq!(first, base + *want.first().unwrap() as u64);
                            assert_eq!(last, base + *want.last().unwrap() as u64 + 1);
                        }
                        let mut actual = [false; N];
                        let mut previous = None;
                        for (&lo, &hi) in &s.selectively_delivered {
                            assert!(lo < hi && previous.is_none_or(|end| end < lo));
                            actual[(lo-base) as usize..(hi-base) as usize].fill(true);
                            previous = Some(hi);
                        }
                        old[a..b].fill(true);
                        assert_eq!(actual, old);
                        assert_eq!(s.insert_range(base + a as u64, base + b as u64).0, 0);
                    }
                }
            }
        }
    }

    #[test]
    fn hosted_controlled_sampler_supports_gigabit_sequence_span() {
        let mut s = Sampler::default();
        s.provision_send_span(256 * 1024 * 1024);
        assert!(!s.shares_receipts());
        let start = TcpSeqNumber(100);
        let n = MAX_RECORDS + 4096;
        // More in-flight records than the legacy guard could represent.
        for i in 0..n { s.sent(start + i * 1360, 1360, us(i as i64 + 1)); }
        assert_eq!(s.guard_snap()[0], 0);
        // Thousands of disjoint receipts must not disable delivery sampling.
        for i in 0..2048 {
            let lo = start + (2 * i + 1) * 1360;
            s.ack(start, [Some((lo.0 as u32,(lo+1360).0 as u32)),None,None], us(400_000+i as i64));
        }
        assert_eq!(s.guard_snap()[0], 0);
        let end = start + n * 1360;
        s.ack(end, [None;3], us(800_000));
        assert_eq!(s.feedback().0, (n * 1360) as u64);
        assert_eq!(s.feedback().1, 0);
    }

    #[test]
    fn fifo_and_full_journal_agree_until_and_after_promoting_on_sack() {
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
    fn fifo_late_train_enable_preserves_outstanding_unit_count() {
        let mut s = Sampler::default();
        s.configure_journal(1 << 20);
        s.select_fifo(true);
        let base = TcpSeqNumber(i32::MAX - 40);
        s.sent(base, 50, us(100));
        s.sent(base + 50, 50, us(110));
        // The socket's public set_lab_delivery_train may be called after
        // the FIFO has already accumulated ordinary (non-train) records.
        s.enable_fifo_train();
        s.ack(base + 50, [None; 3], us(500));
        assert_eq!(s.fifo_units, 1);
        assert_eq!(s.feedback().0, 50);
        assert!(s.sent_train(base + 100, 125, 50, us(510)));
        s.ack(base + 200, [None; 3], us(900));
        assert_eq!(s.fifo_units, 1);
        s.sent(base + 200, 25, us(910)); // materialize on retry
        assert!(s.fifo.is_none());
        assert_eq!(s.records.len(), 1);
        assert!(s.records[0].1.ambiguous);
        s.ack(base + 225, [None; 3], us(1300));
        assert_eq!(s.feedback().0, 225);
        assert_eq!(s.feedback().1, 0);
    }

    #[test]
    fn compressed_fifo_matches_segmented_journal_at_every_small_ack_boundary() {
        let compare = |a: &mut Sampler, b: &mut Sampler| {
            let (x, y) = (a.feedback(), b.feedback());
            let fields = |s: RateSample| (s.bps, s.prior, s.rtt_us, s.app_limited);
            assert_eq!((x.0, x.1, x.2.map(fields)), (y.0, y.1, y.2.map(fields)));
            assert_eq!(a.report(), b.report());
            assert_eq!(a.guard_snap(), b.guard_snap());
        };
        for base in [TcpSeqNumber(i32::MAX - 8), TcpSeqNumber(-8)] {
            for stride in 2..=5 {
                for len in stride+1..=stride*3+1 {
                    let high = len + 3;
                    for ack in 1..=high {
                        for retry in [false, true] {
                            let mut fifo = Sampler::default();
                            let mut tree = Sampler::default();
                            for s in [&mut fifo, &mut tree] { s.configure_journal(1 << 20); }
                            fifo.select_fifo(true);
                            fifo.enable_fifo_train();
                            for s in [&mut fifo, &mut tree] { s.sent(base, 1, us(100)); }
                            assert!(fifo.sent_train(base + 1, len, stride, us(110)));
                            let mut pos = 1;
                            while pos < len+1 {
                                let n = stride.min(len+1-pos);
                                tree.sent(base + pos, n, us(110));
                                pos += n;
                            }
                            for s in [&mut fifo, &mut tree] {
                                s.sent(base + len+1, 2, us(120));
                                s.ack(base + ack, [None; 3], us(500));
                                s.ack(base + ack, [None; 3], us(510));
                            }
                            assert_eq!(fifo.feedback().0, ack as u64);
                            compare(&mut fifo, &mut tree);
                            // A resegmented retry can intersect several original
                            // records or straddle the high-water mark.
                            if ack < high && retry {
                                for s in [&mut fifo, &mut tree] {
                                    s.sent(base + ack, high-ack+2, us(520));
                                    s.ack(base + high+2, [None; 3], us(1000));
                                }
                                assert_eq!(fifo.feedback().0, (high+2) as u64);
                            } else {
                                if ack+1<high {
                                    let report = [Some(((base+ack+1).0 as u32,(base+high).0 as u32)),None,None];
                                    for s in [&mut fifo, &mut tree] {
                                        s.ack(base + ack, report, us(600));
                                        s.ack(base + ack, report, us(610));
                                    }
                                    assert_eq!(fifo.feedback().0, (high-1) as u64);
                                    compare(&mut fifo, &mut tree);
                                }
                                for s in [&mut fifo, &mut tree] {
                                    s.ack(base + high, [None; 3], us(1000));
                                }
                                assert_eq!(fifo.feedback().0, high as u64);
                            }
                            compare(&mut fifo, &mut tree);
                            assert!(fifo.records.is_empty() && fifo.fifo.as_ref().is_none_or(VecDeque::is_empty));
                            assert_eq!(fifo.fifo_units, 0);
                            assert!(fifo.partial_receipts.is_empty());
                        }
                    }
                }
            }
        }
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
                assert!(s.records.front().is_some_and(|(start, p)| *start == 0 && p.ambiguous));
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
    fn journal_sack_delta_preserves_rate_samples_and_receipts() {
        fn sample(s: &Sampler) -> Option<(u64, u64, u64, bool)> {
            s.feedback().2.map(|r| (r.bps, r.prior, r.rtt_us, r.app_limited))
        }
        let origin = TcpSeqNumber(i32::MAX - 290);
        let range = |a: usize, b: usize| Some(((origin + a).0 as u32, (origin + b).0 as u32));
        let make = || {
            let mut s = Sampler::default();
            s.configure_journal(1 << 20);
            for i in 0..18 {
                s.sent(origin + i * 100, 100, us(i as i64 * 1000));
            }
            s
        };
        let mut fast = make();
        let mut full = make();
        for (k, (ack, reports)) in [
            (0, [range(315, 510), range(606, 981), range(1415, 1684)]),
            (0, [range(302, 530), range(586, 991), range(1415, 1690)]),
            (0, [range(302, 530), range(586, 991), range(1415, 1690)]),
            (360, [range(420, 999), range(1400, 1690), range(1701, 3001)]),
            (399, [None; 3]),
            (399, [range(501, 999), range(877, 1432), range(1690, 1756)]),
            (550, [range(553, 620), range(778, 1432), range(1301, 1725)]),
            (1800, [None; 3]),
        ].into_iter().enumerate() {
            if k == 2 {
                for s in [&mut fast, &mut full] {
                    s.sent(origin + 550, 120, us(100_000));
                }
            }
            full.previous_journal_sacks = [(0, 0); 3]; // Original full-report walk.
            let t = us((k as i64 + 1) * 110_000);
            fast.ack(origin + ack, reports, t);
            full.ack(origin + ack, reports, t);
            assert_eq!(fast.counters, full.counters);
            assert_eq!(fast.bins, full.bins);
            assert_eq!(fast.min_rtt_us, full.min_rtt_us);
            assert_eq!(sample(&fast), sample(&full));
            for a in (0..1790).step_by(11) {
                assert_eq!(fast.has_receipt(origin + a, origin + a + 9),
                           full.has_receipt(origin + a, origin + a + 9));
            }
        }
    }

    #[test]
    fn journal_preserves_overlaps_when_the_record_deque_wraps() {
        let origin = TcpSeqNumber(i32::MAX - 70);
        let mut s = Sampler::default();
        s.configure_journal(1 << 20);
        s.records = VecDeque::with_capacity(16);
        let mut observed_split = false;
        let mut want = [false; 1020];
        for k in 0..100 {
            for n in 0..if k == 0 { 3 } else { 1 } {
                let lo = if k == 0 { 10*n } else { 10*(k+2) };
                s.sent(origin + lo, 10, us(2_000 * k as i64 + n as i64));
            }
            let ack = 10*k + 3;
            let lo = 10*k + 15;
            let hi = 10*k + 29;
            want[..ack].fill(true);
            want[lo..hi].fill(true);
            s.ack(origin + ack, [Some(((origin + lo).0 as u32, (origin + hi).0 as u32)), None, None],
                  us(2_000 * k as i64 + 1000));
            assert_eq!(s.feedback().0, want.iter().filter(|&&b| b).count() as u64);
            assert!(s.has_receipt(origin + lo, origin + hi));
            assert!(!s.has_receipt(origin + lo, origin + hi + 1));
            observed_split |= !s.records.as_slices().1.is_empty();
        }
        assert!(observed_split);
        s.ack(origin + 1020, [None;3], us(201_000));
        assert_eq!(s.feedback().0, 1020);
        assert!(s.records.is_empty() && s.partial_receipts.is_empty());
    }

    // Hold a gap at the head while each ACK extends the same SACK block.
    // An opt-in microbenchmark, not a timing assertion in the test suite.
    #[cfg(feature = "std")]
    #[test]
    #[ignore]
    fn journal_sack_delta_microbench() {
        let start = TcpSeqNumber(1);
        let n = 2048usize;
        for cache in [false, true, true, false] {
            let mut elapsed = std::time::Duration::ZERO;
            for _ in 0..16 {
                let mut s = Sampler::default();
                s.configure_journal(1 << 20);
                for i in 0..n {
                    s.sent(start + i * 100, 100, us(i as i64));
                }
                let clock = std::time::Instant::now();
                for i in 2..=n {
                    if !cache { s.previous_journal_sacks = [(0, 0); 3]; }
                    s.ack(start, [Some(((start + 100).0 as u32, (start + i * 100).0 as u32)), None, None],
                          us(100_000 + i as i64));
                }
                elapsed += clock.elapsed();
                assert_eq!(s.feedback().0, ((n - 1) * 100) as u64);
                std::hint::black_box(&s);
            }
            eprintln!("cache={cache}: {:.1} ns/ACK", elapsed.as_nanos() as f64 / (16 * (n - 1)) as f64);
        }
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

    #[cfg(feature = "std")]
    #[test]
    #[ignore]
    fn active_scoreboard_sack_delta_microbench() {
        let start = TcpSeqNumber(10);
        let n = 4096usize;
        for walk_all_nonjournal in [true, false, false, true] {
            let mut elapsed = std::time::Duration::ZERO;
            for _ in 0..12 {
                let mut s = Sampler { walk_all_nonjournal, ..Sampler::default() };
                for i in 0..n {
                    s.sent(start + i * 100, 100, us(i as i64));
                }
                let clock = std::time::Instant::now();
                for i in 2..=n {
                    s.ack(start, [Some(((start + 100).0 as u32, (start + i * 100).0 as u32)), None, None],
                          us(100_000 + i as i64));
                }
                elapsed += clock.elapsed();
                assert_eq!(s.feedback().0, ((n - 1) * 100) as u64);
                std::hint::black_box(&s);
            }
            eprintln!("full_scan={walk_all_nonjournal}: {:.1} ns/ACK", elapsed.as_nanos() as f64 / (12 * (n - 1)) as f64);
        }
    }

    #[test]
    fn scoreboard_totals_match_byte_oracle_with_duplicate_and_overlapping_reports() {
        let mut s = Sampler::default();
        let mut full = Sampler { walk_all_nonjournal: true, ..Sampler::default() };
        let base = TcpSeqNumber(-31);
        for i in 0..8 {
            s.sent(base + i * 16, 16, us(i as i64));
            full.sent(base + i * 16, 16, us(i as i64));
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
                    // Keep submitting malformed head-touching reports as
                    // well: the independent receipt oracle ignores them.
                    if lo > i { oracle[lo..hi].fill(true); }
                    *slot = Some(((base + lo).0 as u32, (base + hi).0 as u32));
                }
            }
            oracle[..i].fill(true);
            if i % 13 == 0 {
                s.sent(base + i, 7, us((i + 1) as i64 * 100_000 - 100));
                full.sent(base + i, 7, us((i + 1) as i64 * 100_000 - 100));
            }
            s.ack(base + i, reports, us((i + 1) as i64 * 100_000));
            full.ack(base + i, reports, us((i + 1) as i64 * 100_000));
            assert_eq!(s.delivered, oracle.iter().filter(|&&b| b).count() as u64);
            assert_eq!(s.counters, full.counters);
            assert_eq!(s.bins, full.bins);
            assert_eq!(s.min_rtt_us, full.min_rtt_us);
            let snap = |s: &Sampler| s.last.map(|r| (r.bps,r.prior,r.rtt_us,r.app_limited));
            assert_eq!(snap(&s), snap(&full));
        }
        s.ack(base + 128, [None; 3], us(15_000_000));
        assert_eq!(s.delivered, 128);
    }
}
#[cfg(all(test, feature = "std"))]
mod journal_sliding_bench {
    use super::*;

    #[test]
    #[ignore]
    fn sliding_journal_microbench() {
        const IN_FLIGHT: usize = 8192;
        const ACKS: usize = 24_000;
        let start = TcpSeqNumber(i32::MAX - 2000);
        let wire = |i| (start + i).0 as u32;
        for _ in 0..3 {
            let mut s = Sampler::default();
            s.configure_journal(2 << 20);
            for i in 0..IN_FLIGHT {
                s.sent(start + 100 * i, 100, Instant::from_micros(i as i64 * 2));
            }
            let begin = std::time::Instant::now();
            for i in 0..ACKS {
                let ack = 100 * i + 25;
                let a = (i + 12) * 100 - 5;
                let b = (i + 14) * 100 + 10;
                let t = Instant::from_micros(500_000 + 4 * i as i64);
                s.ack(start + ack, [Some((wire(a), wire(b))), None, None], t);
                s.sent(start + 100 * (IN_FLIGHT + i), 100, t);
            }
            let elapsed = begin.elapsed();
            let final_offset = 100 * (ACKS + IN_FLIGHT);
            s.ack(start + final_offset, [None; 3], Instant::from_micros(2_000_000));
            assert_eq!(s.feedback().0, final_offset as u64);
            assert_eq!(s.counters[6], 0);
            eprintln!("{:.1} ns/ACK+send", elapsed.as_nanos() as f64 / ACKS as f64);
        }
    }
}
