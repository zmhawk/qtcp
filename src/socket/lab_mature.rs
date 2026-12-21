// Send-side experiment. This module does not change TCP framing.
use super::{Duration, Instant, LabSackBoard, TcpSeqNumber};
use alloc::collections::VecDeque;

const TRACKED: usize = 8192;

#[derive(Debug)]
struct Segment {
    lo: TcpSeqNumber,
    hi: TcpSeqNumber,
    sent: Instant,
    sacked: bool,
    lost: bool,
    retries: u8,
}

impl Segment {
    fn len(&self) -> usize {
        self.hi - self.lo
    }
}

#[derive(Debug)]
struct Episode {
    end: TcpSeqNumber,
    size: usize,
    target: usize,
    delivered: usize,
    sent: usize,
    credit: usize,
    prr: bool,
}

impl Episode {
    fn acknowledge(&mut self, bytes: usize, inflight: usize, safe: bool, mss: usize) {
        if bytes == 0 {
            return;
        }
        self.delivered = self.delivered.saturating_add(bytes);
        let credit = if inflight > self.target {
            ((self.delivered as u128 * self.target as u128)
                .div_ceil(self.size as u128)
                .min(usize::MAX as u128) as usize)
                .saturating_sub(self.sent)
        } else {
            self.delivered
                .saturating_sub(self.sent)
                .max(bytes)
                .saturating_add(if safe { mss } else { 0 })
                .min(self.target - inflight)
        };
        self.credit = if self.sent == 0 && credit == 0 {
            mss
        } else {
            credit
        };
    }
}

#[derive(Debug, Default)]
pub(super) struct Engine {
    tx: VecDeque<Segment>,
    latest: Option<(Instant, TcpSeqNumber, Duration)>,
    min_rtt: Option<Duration>,
    srtt: Option<Duration>,
    until: Option<TcpSeqNumber>,
    episode: Option<Episode>,
    mature_at: Option<Instant>,
    lost: bool,
    reo_gain: u32,
    reo_episodes: u8,
    pub(super) preserve_on_rto: bool,
    pub(super) head_rescue: bool,
    pub(super) rack_sack_threshold: bool,
    pub(super) rack_retrans_evidence: bool,
    pub(super) rwnd_stall: bool,
    pub(super) head_rescues: u64,
    pub(super) head_rescue_probe: Option<TcpSeqNumber>,
    pub(super) preserved_rtos: u64,
    // recoveries, retransmitted data segments, new data during recovery, time losses,
    // lost retransmissions, DSACK widening events, overflow/ambiguous fallback.
    pub(super) counts: [u64; 7],
    pub(super) declared_loss_bytes: u64,
}

impl Engine {
    pub(super) fn has_head(&self, ack: TcpSeqNumber) -> bool {
        self.until.is_none() && self.tx.front().is_some_and(|x| x.lo == ack)
    }
    pub(super) fn repair_rtt(&self) -> Option<u64> {
        self.in_recovery().then(|| self.srtt.map(|rtt| rtt.total_micros())).flatten()
    }

    pub(super) fn in_recovery(&self) -> bool {
        self.episode.is_some()
    }
    pub(super) fn has_loss(&self) -> bool {
        self.lost
    }
    pub(super) fn budget(&self) -> Option<usize> {
        self.episode.as_ref().map(|x| x.credit)
    }
    pub(super) fn new_data_budget(&self) -> Option<usize> {
        self.episode
            .as_ref()
            .map(|x| if self.lost { 0 } else { x.credit })
    }
    pub(super) fn due(&self) -> Option<Instant> {
        self.mature_at
    }
    pub(super) fn waiting_to_enter(&self) -> bool {
        self.lost && self.episode.is_none()
    }

    pub(super) fn preserve_rto(&mut self, ack: TcpSeqNumber, high: TcpSeqNumber, win: usize) -> bool {
        if !self.preserve_on_rto || !self.has_head(ack)
            || self.tx.front().is_none_or(|x| x.sacked || x.len() > win)
            || self.tx.back().is_none_or(|x| x.hi != high)
        {
            return false;
        }
        // Keep known SACKed data unless the cumulative head looks reneged.
        // RTO still lowers cwnd to one MSS; classify outstanding unsacked
        // segments outside pipe so its first repair has room immediately.
        for x in &mut self.tx {
            if !x.sacked && !x.lost {
                self.declared_loss_bytes += x.len() as u64;
            }
            x.lost = !x.sacked;
        }
        self.latest = None;
        self.mature_at = None;
        self.head_rescue_probe = None;
        self.lost = true;
        self.preserved_rtos += 1;
        self.enter_model_window(high);
        true
    }

    pub(super) fn rto(&mut self, ack: TcpSeqNumber, high: TcpSeqNumber) {
        let old = self.until;
        self.tx.clear();
        self.head_rescue_probe = None;
        self.episode = None;
        self.latest = None;
        self.mature_at = None;
        self.lost = false;
        self.until = [old, Some(high)]
            .into_iter()
            .flatten()
            .filter(|&seq| seq > ack)
            .reduce(|a, b| a.max(b));
    }

    pub(super) fn sent(
        &mut self,
        lo: TcpSeqNumber,
        hi: TcpSeqNumber,
        frontier: TcpSeqNumber,
        now: Instant,
        ack: TcpSeqNumber,
    ) {
        if self.until.is_some() {
            return;
        }
        let is_new = lo == frontier;
        if is_new && self.tx.len() < TRACKED {
            self.tx.push_back(Segment {
                lo,
                hi,
                sent: now,
                retries: 0,
                lost: false,
                sacked: false,
            });
        } else if let Some(i) = (!is_new)
            .then(|| {
                self.tx
                    .binary_search_by(|s| {
                        if s.lo == lo {
                            core::cmp::Ordering::Equal
                        } else if s.lo < lo {
                            core::cmp::Ordering::Less
                        } else {
                            core::cmp::Ordering::Greater
                        }
                    })
                    .ok()
            })
            .flatten()
        {
            let tx = &mut self.tx[i];
            if tx.hi != hi || tx.sacked {
                self.rto(ack, frontier);
                self.counts[6] += 1;
                return;
            }
            tx.sent = now;
            tx.retries = tx.retries.saturating_add(1);
            tx.lost = false;
            self.counts[1] += 1;
        } else {
            self.rto(ack, frontier.max(hi));
            self.counts[6] += 1;
            return;
        }
        if let Some(p) = self.episode.as_mut() {
            if p.prr {
                p.sent += hi - lo;
                p.credit = p.credit.saturating_sub(hi - lo);
            }
            if is_new {
                self.counts[2] += 1;
            }
        }
        // Refresh dirty state after retransmit or while waiting for a timer.
        if !is_new || self.episode.is_some() {
            self.mark(now);
        }
    }

    #[cfg(test)]
    pub(super) fn acknowledge(
        &mut self, ack: TcpSeqNumber, prev_ack: TcpSeqNumber, now: Instant,
        board: &LabSackBoard, reports: [Option<(u32, u32)>; 3], mss: usize,
    ) {
        self.acknowledge_shared(ack, prev_ack, now, board, reports, mss, None);
    }

    pub(super) fn acknowledge_shared(
        &mut self, ack: TcpSeqNumber, prev_ack: TcpSeqNumber, now: Instant,
        board: &LabSackBoard, reports: [Option<(u32, u32)>; 3], mss: usize,
        journal: Option<&super::lab_delivery::Sampler>,
    ) {
        if ack < prev_ack {
            return;
        }
        if self.head_rescue_probe.is_some_and(|seq| ack > seq) {
            self.head_rescue_probe = None;
        }
        if let Some(until) = self.until {
            if ack >= until {
                self.until = None;
            }
            return;
        }
        if self.episode.as_ref().is_some_and(|r| ack >= r.end) {
            self.episode = None;
            self.reo_episodes = self.reo_episodes.saturating_sub(1);
            if self.reo_episodes == 0 {
                self.reo_gain = 1;
            }
        }
        // A first block below SND.UNA indicates duplicate delivery; widen only
        // while we have recently retransmitted, and bound the lifetime and ceiling.
        if reports[0].is_some_and(|(a, b)| {
            let (a, b) = (TcpSeqNumber(a as i32), TcpSeqNumber(b as i32));
            a < b && b <= ack && b >= ack - (mss * 32)
        }) && self.counts[1] > 0
        {
            self.reo_gain = self.reo_gain.max(1).saturating_add(1).min(8);
            self.reo_episodes = 16;
            self.counts[5] += 1;
        }
        let mut bytes = 0;
        let mut best: Option<(Instant, TcpSeqNumber)> = None;
        let min_rtt = self.min_rtt;
        let retrans_evidence = self.rack_retrans_evidence;
        let mut consider = |x: &Segment| {
            // Never mistake a quick ACK of the older copy for evidence
            // about when a retransmission sent later left the network.
            let plausible_repair_ack = retrans_evidence
                && min_rtt.is_some_and(|min| now - x.sent >= min);
            if (x.retries == 0 || plausible_repair_ack)
                && best.is_none_or(|(time, end)| x.sent > time || (x.sent == time && x.hi > end))
            {
                best = Some((x.sent, x.hi));
            }
        };
        while self.tx.front().is_some_and(|x| x.hi <= ack) {
            let x = self.tx.pop_front().unwrap();
            if !x.sacked {
                bytes += x.len();
                consider(&x);
            }
        }
        if let Some(x) = self.tx.front_mut().filter(|x| x.lo < ack) {
            if !x.sacked {
                bytes += ack - x.lo;
            }
            x.lo = ack;
        }
        if reports.iter().any(Option::is_some) && board.ack == Some(ack) {
            // The bounded scoreboard favors the oldest ranges. Record a fresh
            // valid report even if its farther block did not fit in the board.
            let high = self.tx.back().map_or(ack, |s| s.hi);
            let direct = reports.map(|r| r.and_then(|block| super::lab_sack_offsets(ack, high, block)));
            for x in self.tx.iter_mut().filter(|x| !x.sacked && x.lo > ack) {
                let (a, b) = ((x.lo - ack) as u32, (x.hi - ack) as u32);
                let delivered = journal.map_or_else(
                    || {
                        let i = board.spans[..board.len].partition_point(|&(_, hi)| hi < b);
                        (i < board.len && board.spans[i].0 <= a)
                            || direct.iter().flatten().any(|&(lo, hi)| lo <= a && b <= hi)
                    },
                    |obs| {
                        // Already-shared receipts stay set in this journal.
                        // Only a changed SACK can complete an unmarked record.
                        direct.iter().flatten().any(|&(lo, hi)| lo < b && a < hi)
                            && obs.has_receipt(x.lo, x.hi)
                    },
                );
                if delivered {
                    x.sacked = true;
                    x.lost = false;
                    bytes += x.len();
                    consider(x);
                }
            }
        }
        if let Some((sent, end)) = best {
            let rtt = now - sent;
            if rtt > Duration::ZERO {
                self.min_rtt = Some(self.min_rtt.map_or(rtt, |v| v.min(rtt)));
                self.srtt = Some(self.srtt.map_or(rtt, |v| (v * 7 + rtt) / 8));
                if self
                    .latest
                    .is_none_or(|(t, n, _)| sent > t || (sent == t && end > n))
                {
                    self.latest = Some((sent, end, rtt));
                }
            }
        }
        let prior = self.counts[3];
        if self.episode.is_some() || self.mature_at.is_some() || reports.iter().any(Option::is_some)
        {
            self.mark(now);
        }
        if self.episode.as_ref().is_some_and(|p| p.prr) {
            let pipe = self.pipe();
            self.episode.as_mut().unwrap().acknowledge(
                bytes,
                pipe,
                ack > prev_ack && self.counts[3] == prior && !self.lost,
                mss,
            );
        }
    }

    pub(super) fn pipe(&self) -> usize {
        self.tx
            .iter()
            .filter(|x| !x.sacked && !x.lost)
            .map(Segment::len)
            .sum()
    }

    pub(super) fn mark(&mut self, now: Instant) {
        self.mature_at = None;
        self.lost = false;
        let evidence =
            self.latest
                .zip(self.min_rtt)
                .zip(self.srtt)
                .map(|(((time, end, rtt), min), srtt)| {
                    (
                        time,
                        end,
                        rtt,
                        ((min / 4) * self.reo_gain.max(1))
                            .min(srtt)
                            .max(Duration::from_millis(1)),
                    )
                });
        if self.head_rescue && self.rwnd_stall && self.episode.as_ref().is_some_and(|ep| !ep.prr) {
            if let (Some(head), Some(min), Some(srtt), Some((_, _, recent))) =
                (self.tx.front_mut(), self.min_rtt, self.srtt, self.latest)
            {
                // A window-full sender has no later packet with which RACK
                // can prove loss of the first repair. Allow one paced retry,
                // accounting for the recently observed RTT and its floor.
                if head.retries == 1 && !head.lost && !head.sacked {
                    let at = head.sent + (min + min / 2).max(srtt.max(recent))
                        + (min / 8).max(Duration::from_millis(1));
                    if at <= now {
                        head.lost = true;
                        self.declared_loss_bytes += head.len() as u64;
                        self.head_rescues += 1;
                        self.head_rescue_probe = Some(head.lo);
                    } else {
                        self.mature_at = Some(at);
                    }
                }
            }
        }
        let mut later_sacked = 0usize;
        for x in self.tx.iter_mut().rev() {
            if x.sacked {
                later_sacked += 1;
                continue;
            }
            if let Some((sent, end, rtt, reo)) = evidence {
                let reo = if self.rack_sack_threshold && self.reo_gain <= 1 && later_sacked >= 3 {
                    Duration::ZERO
                } else {
                    reo
                };
                if !x.lost && x.retries < 3 && (sent > x.sent || (sent == x.sent && end > x.hi)) {
                    let at = x.sent + rtt + reo;
                    if now >= at {
                        x.lost = true;
                        self.counts[3] += 1;
                        self.declared_loss_bytes += x.len() as u64;
                        if x.retries > 0 {
                            self.counts[4] += 1;
                        }
                    } else {
                        self.mature_at = Some(self.mature_at.map_or(at, |old| old.min(at)));
                    }
                }
            }
            self.lost |= x.lost;
        }
    }

    pub(super) fn force_head(&mut self) -> bool {
        if let Some(x) = self.tx.front_mut().filter(|x| !x.sacked && !x.lost && x.retries == 0) {
            x.lost = true;
            self.lost = true;
            self.declared_loss_bytes += x.len() as u64;
            true
        } else {
            false
        }
    }
    pub(super) fn enter(&mut self, high: TcpSeqNumber, target: usize, mss: usize) {
        let size = self
            .tx
            .iter()
            .filter(|x| !x.sacked)
            .map(Segment::len)
            .sum::<usize>()
            .max(1);
        self.episode = Some(Episode {
            end: high,
            size,
            target,
            delivered: 0,
            sent: 0,
            credit: mss,
            prr: true,
        });
        self.counts[0] += 1;
    }
    // In model-window modes an episode tracks which repairs belong together.
    // Repairs and new segments are charged to the controller window, not PRR.
    pub(super) fn enter_model_window(&mut self, high: TcpSeqNumber) {
        self.episode = Some(Episode {
            end: high,
            size: 0,
            target: 0,
            delivered: 0,
            sent: 0,
            credit: 0,
            prr: false,
        });
        self.counts[0] += 1;
    }
    pub(super) fn next(&self, ack: TcpSeqNumber, win: usize) -> Option<(TcpSeqNumber, usize)> {
        self.next_with_credit(ack, win, self.budget()?)
    }
    pub(super) fn next_with_credit(
        &self, ack: TcpSeqNumber, win: usize, credit: usize
    ) -> Option<(TcpSeqNumber, usize)> {
        self.episode.as_ref()?;
        if credit == 0 || !self.lost {
            return None;
        }
        let x = self.tx.iter().find(|x| x.lost && !x.sacked)?;
        (x.hi - ack <= win && x.len() <= credit).then_some((x.lo, x.len()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ms(n: i64) -> Instant {
        Instant::from_millis(n)
    }


    #[test]
    fn three_later_sacks_shorten_the_clock_only_without_recent_reordering() {
        let start = TcpSeqNumber(100);
        let end = start + 400;
        for (enabled, reorder, expected_loss) in [(false, 1, false), (true, 1, true), (true, 2, false)] {
            let mut e = Engine { rack_sack_threshold: enabled, reo_gain: reorder, ..Engine::default() };
            let mut board = LabSackBoard::default();
            for i in 0..4 {
                let lo = start + 100*i;
                e.sent(lo, lo + 100, lo, ms(i as i64), start);
            }
            let blocks = [Some((200, 500)), None, None];
            board.observe(start, end, blocks);
            e.acknowledge(start, start, ms(303), &board, blocks, 100);
            assert_eq!(e.has_loss(), expected_loss);
        }
    }

    #[test]
    fn ack_of_retransmission_is_evidence_only_after_minimum_rtt() {
        let start = TcpSeqNumber(100);
        let hi = start + 200;
        for (now, expected) in [(199, false), (200, true)] {
            let mut e = Engine {
                rack_retrans_evidence: true,
                min_rtt: Some(Duration::from_millis(100)),
                ..Engine::default()
            };
            e.sent(start, start + 100, start, ms(1), start);
            e.sent(start + 100, hi, start + 100, ms(2), start);
            e.sent(start, start + 100, hi, ms(100), start);
            let board = LabSackBoard::default();
            e.acknowledge(start + 100, start, ms(now), &board, [None; 3], 100);
            assert_eq!(e.latest.is_some(), expected);
        }
    }

    #[test]
    fn head_rescue_is_armed_only_for_the_first_repair_with_a_full_receive_window() {
        let head = TcpSeqNumber(100);
        let mut engine = Engine { head_rescue: true, ..Engine::default() };
        engine.sent(head, head + 100, head, ms(5), head);
        engine.enter_model_window(head + 100);
        engine.sent(head, head + 100, head + 100, ms(100), head);
        engine.min_rtt = Some(Duration::from_millis(100));
        engine.srtt = Some(Duration::from_millis(170));
        engine.latest = Some((ms(20), head + 200, Duration::from_millis(180)));
        engine.mark(ms(200));
        assert_eq!(engine.due(), None);
        engine.rwnd_stall = true;
        engine.mark(ms(200));
        assert_eq!(engine.due(), Some(Instant::from_micros(292_500)));
        engine.mark(ms(293));
        assert_eq!(engine.head_rescues, 1);
        assert_eq!(engine.next_with_credit(head, 100, 100), Some((head, 100)));
        engine.sent(head, head + 100, head + 100, ms(293), head);
        engine.mark(ms(800));
        assert_eq!(engine.head_rescues, 1);
    }

    #[test]
    fn rto_preserves_receipts_and_only_sends_within_cwnd_and_rwnd() {
        let start = TcpSeqNumber(100);
        let high = start + 400;
        let mut engine = Engine { preserve_on_rto: true, ..Engine::default() };
        let mut board = LabSackBoard::default();
        for i in 0..4 {
            let lo = start + 100*i;
            engine.sent(lo, lo + 100, lo, ms(i as i64), start);
        }
        let sack = [Some((200,400)), None, None];
        board.observe(start, high, sack);
        engine.acknowledge(start, start, ms(300), &board, sack, 100);
        assert!(!engine.preserve_rto(start, high, 99));
        assert!(!engine.preserve_rto(start, high + 100, 300));
        assert!(engine.preserve_rto(start, high, 400));
        assert_eq!(engine.pipe(), 0);
        assert_eq!(engine.next_with_credit(start, 400, 100), Some((start, 100)));
        engine.sent(start, start + 100, high, ms(350), start);
        assert_eq!(engine.pipe(), 100);
        assert_eq!(engine.next_with_credit(start, 400, 100), Some((start + 300, 100)));
        assert_eq!(engine.next_with_credit(start, 399, 100), None);
        // An apparently SACKed head is a reneging risk: use classic fallback.
        engine.tx.front_mut().unwrap().sacked = true;
        assert!(!engine.preserve_rto(start, high, 400));
    }
    #[test]
    fn a_fresh_tail_sack_is_not_lost_when_scoreboard_is_full() {
        let start = TcpSeqNumber(100);
        let mut engine = Engine::default();
        let mut board = LabSackBoard::default();
        let seq = |n: usize| start + n * 100;
        let raw = |n: usize| seq(n).0 as u32;
        let hi = seq(70);
        for i in 0..70 {
            engine.sent(seq(i), seq(i + 1), seq(i), ms(i as i64), start);
        }
        for i in (1..64).step_by(2) {
            let report = [Some((raw(i), raw(i + 1))), None, None];
            board.observe(start, hi, report);
            engine.acknowledge(start, start, ms(500), &board, report, 100);
        }
        let tail = [Some((raw(66), raw(70))), None, None];
        board.observe(start, hi, tail);
        assert_eq!(board.len, 32);
        assert_eq!(board.spans[31].1, 6400);
        engine.acknowledge(start, start, ms(501), &board, tail, 100);
        assert!(engine.tx.iter().skip(66).all(|s| s.sacked && !s.lost));
    }

    #[test]
    fn bbr_window_pays_for_two_repairs_before_any_new_ack() {
        let start = TcpSeqNumber(100);
        let hi = start + 600;
        let mut engine = Engine::default();
        let mut board = LabSackBoard::default();
        for i in 0..6 {
            let lo = start + i * 100;
            engine.sent(lo, lo + 100, lo, ms(i as i64), start);
        }
        let sack = [Some((200, 300)), Some((400, 700)), None];
        board.observe(start, hi, sack);
        engine.acknowledge(start, start, ms(305), &board, sack, 100);
        engine.mark(ms(377));
        assert_eq!(engine.pipe(), 0);
        assert!(!engine.force_head(), "already marked");
        engine.enter_model_window(hi);
        assert_eq!(engine.next_with_credit(start, 600, 99), None);
        assert_eq!(engine.next_with_credit(start, 600, 200), Some((start, 100)));
        engine.sent(start, start + 100, hi, ms(377), start);
        assert_eq!(engine.pipe(), 100);
        assert!(!engine.force_head(), "repair already in flight");
        assert_eq!(engine.next_with_credit(start, 600, 200 - engine.pipe()), Some((start + 200, 100)));
        assert_eq!(engine.next_with_credit(start, 250, 200 - engine.pipe()), None);
        engine.sent(start + 200, start + 300, hi, ms(378), start);
        assert_eq!(engine.pipe(), 200);
        assert_eq!(engine.next_with_credit(start, 600, 200 - engine.pipe()), None);
        assert_eq!(engine.counts[1], 2);
        assert!(engine.in_recovery());
    }

    #[test]
    fn two_nonadjacent_holes_are_repaired_in_one_episode_and_prr_caps_new_data() {
        let start = TcpSeqNumber(100);
        let mut m = Engine::default();
        let mut board = LabSackBoard::default();
        let hi = start + 600;
        for i in 0..6 {
            m.sent(
                start + i * 100,
                start + (i + 1) * 100,
                start + i * 100,
                ms(i as i64),
                start,
            );
        }
        let sack = [Some((200, 300)), Some((400, 700)), None];
        board.observe(start, hi, sack);
        m.acknowledge(start, start, ms(305), &board, sack, 100);
        assert_eq!(m.due(), Some(ms(375)));
        m.mark(ms(377));
        assert_eq!(m.counts[3], 2);
        m.enter(hi, 400, 100);
        assert_eq!(m.next(start, 600), Some((start, 100)));
        m.sent(start, start + 100, hi, ms(377), start);
        assert_eq!(m.new_data_budget(), Some(0));
        assert_eq!(m.next(start, 600), None);
        let later_ack = start + 200;
        board.observe(later_ack, hi, [Some((400, 700)), None, None]);
        m.acknowledge(
            later_ack,
            start,
            ms(677),
            &board,
            [Some((400, 700)), None, None],
            100,
        );
        assert_eq!(m.episode.as_ref().unwrap().delivered, 100);
        assert_eq!(m.next(later_ack, 400), Some((later_ack, 100)));
        m.sent(later_ack, later_ack + 100, hi, ms(677), later_ack);
        assert_eq!(m.counts[0], 1);
        assert_eq!(m.counts[1], 2);
        let ahead = hi + 100;
        m.sent(hi, ahead, hi, ms(678), later_ack);
        assert_eq!(m.counts[2], 1);
        assert_eq!(m.episode.as_ref().unwrap().sent, 300);
    }

    #[test]
    fn later_delivery_can_mark_a_lost_retransmission_and_dsack_widens_window() {
        let start = TcpSeqNumber(-50);
        let mut m = Engine::default();
        let mut board = LabSackBoard::default();
        let hi = start + 200;
        m.sent(start, start + 100, start, ms(0), start);
        m.sent(start, start + 100, start + 100, ms(100), start);
        m.sent(start + 100, hi, start + 100, ms(120), start);
        let sack = [Some(((start + 100).0 as u32, hi.0 as u32)), None, None];
        board.observe(start, hi, sack);
        m.acknowledge(start, start, ms(420), &board, sack, 100);
        m.mark(ms(475));
        assert_eq!(m.counts[4], 1);
        assert_eq!(m.reo_gain, 0);
        let dsack = [Some(((start - 100).0 as u32, start.0 as u32)), None, None];
        board.observe(start, hi, dsack);
        m.acknowledge(start, start, ms(480), &board, dsack, 100);
        assert_eq!(m.reo_gain, 2);
        assert_eq!(m.counts[5], 1);
    }

    #[test]
    fn prr_credits_control_repairs_and_new_data_across_both_branches() {
        let mut p = Episode {
            end: TcpSeqNumber(200),
            size: 1000,
            target: 700,
            delivered: 0,
            sent: 100,
            credit: 0,
            prr: true,
        };
        p.acknowledge(200, 800, false, 100);
        assert_eq!(p.credit, 40);
        p.acknowledge(200, 550, false, 100);
        assert_eq!(p.credit, 150);
        p.acknowledge(0, 1, true, 100);
        assert_eq!(p.credit, 150);
    }
}
