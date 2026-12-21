// Send-side experiment. This module does not change TCP framing.
use super::{Duration, Instant, LabSackBoard, TcpSeqNumber};
use alloc::collections::VecDeque;

const TRACKED: usize = 8192;

#[derive(Debug)]
struct Segment {
    lo: TcpSeqNumber,
    hi: TcpSeqNumber,
    first_sent: Instant,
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
    last_rack_rtt: Option<Duration>,
    until: Option<TcpSeqNumber>,
    episode: Option<Episode>,
    mature_at: Option<Instant>,
    lost: bool,
    reo_gain: u32,
    reo_episodes: u8,
    pub(super) copy_stall_enabled: bool,
    pub(super) copy_stall_first_send: bool,
    // Among repairs meeting the non-age gates: head-clock and first-send-clock eligibility.
    pub(super) copy_clock_counts: [u64; 2],
    copy_stall_head: Option<(TcpSeqNumber, Instant)>,
    copy_sack_progress: Option<Instant>,
    pub(super) copy_stall_counts: [u64; 2],
    pub(super) preserve_on_rto: bool,
    pub(super) rack_rto_age: bool,
    pub(super) rack_rto_zero_reo: bool,
    rto_reo_fack: Option<TcpSeqNumber>,
    rto_reo_seen: bool,
    // Last window (microseconds), zero-window RTOs, nonzero-window RTOs.
    pub(super) rack_rto_reo: [u64; 3],
    pub(super) rto_first_repair: Option<TcpSeqNumber>,
    // RTOs handled, additional segments newly declared lost, recent segments left alone.
    pub(super) rack_rto_counts: [u64; 3],
    pub(super) rto_head_only: bool,
    pub(super) rto_head_bounded: bool,
    rto_head_end: Option<TcpSeqNumber>,
    rto_head_deadline: Option<Instant>,
    pub(super) rto_head_escalations: u64,
    pub(super) rto_head_probes: u64,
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
    // RACK classified repairs beyond the old three-retry gate: head, other.
    pub(super) rack_late_retries: [u64; 2],
    pub(super) declared_loss_bytes: u64,
}

impl Engine {
    // Sender-only diagnostics; sampled by the lab, never by the transmit path.
    pub(super) fn head_snapshot(&self, ack: TcpSeqNumber, now: Instant) -> Option<[u64; 6]> {
        if !self.has_head(ack) {
            return None;
        }
        let head = self.tx.front()?;
        Some([
            (now - head.sent).total_micros(),
            u64::from(head.retries),
            u64::from(head.lost),
            self.tx.iter().filter(|s| s.sacked).count() as u64,
            self.mature_at.map_or(0, |at| {
                if at > now { (at - now).total_micros() } else { 0 }
            }),
            u64::from(self.in_recovery()),
        ])
    }

    fn update_copy_stall_head(&mut self, ack: TcpSeqNumber, now: Instant) {
        if !self.copy_stall_enabled {
            return;
        }
        let head = self.tx.front().filter(|seg| seg.lo == ack).map(|x| x.lo);
        if self.copy_stall_head.map(|(old, _)| old) != head {
            self.copy_stall_head = head.map(|seq| (seq, now));
            self.copy_sack_progress = None;
        }
    }

    // Called only once a normal head retransmission has been emitted,
    // before sent() updates its timestamp/retry count.
    pub(super) fn copy_stall_expiry(&mut self, ack: TcpSeqNumber, now: Instant) -> Option<Instant> {
        self.copy_stall_counts[0] += 1;
        let (head, since) = self.copy_stall_head?;
        let rtt = self.srtt.filter(|rtt| *rtt != Duration::ZERO)?;
        let progress = self.copy_sack_progress?;
        let seg = self.tx.front()?;
        let expires = progress + rtt;
        if head != ack || seg.lo != ack || seg.retries == 0
            || progress <= seg.sent || now >= expires
        {
            return None;
        }
        let cutoff = rtt + rtt / 2;
        let eligible = [now - since > cutoff, now - seg.first_sent > cutoff];
        for (count, passes) in self.copy_clock_counts.iter_mut().zip(eligible) {
            *count += u64::from(passes);
        }
        if !eligible[usize::from(self.copy_stall_first_send)] {
            return None;
        }
        self.copy_stall_counts[1] += 1;
        Some(expires)
    }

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

    pub(super) fn waiting_for_rto_head(&self) -> bool {
        self.rto_head_end.is_some()
    }

    pub(super) fn preserve_rto(
        &mut self, ack: TcpSeqNumber, high: TcpSeqNumber, win: usize, count_sweep_as_loss: bool, now: Instant,
    ) -> bool {
        if !self.preserve_on_rto || !self.has_head(ack)
            || self.tx.front().is_none_or(|x| x.sacked || x.len() > win)
            || self.tx.back().is_none_or(|x| x.hi != high)
        {
            return false;
        }
        // Keep known SACKed data unless the cumulative head looks reneged.
        // Classify outstanding unsacked segments outside pipe so recovery can start.
        // A Brutal timeout does not prove every outstanding unsacked packet was
        // lost. Don't let the repair sweep inflate its loss-compensation rate.
        self.rto_head_end = None;
        self.rto_head_deadline = None;
        self.rto_first_repair = None;
        if self.rack_rto_age {
            // RFC 8985 §6.3: classify by age at the time of the RTO,
            // not by the time since the new head repair.
            let min_rtt = self.min_rtt.unwrap_or(Duration::ZERO);
            let reo = if self.rack_rto_zero_reo && !self.rto_reo_seen {
                Duration::ZERO
            } else {
                ((min_rtt / 4) * self.reo_gain.max(1)).min(self.srtt.unwrap_or(min_rtt))
            };
            self.rack_rto_reo[0] = reo.total_micros();
            self.rack_rto_reo[if reo == Duration::ZERO { 1 } else { 2 }] += 1;
            let age = self.last_rack_rtt.map(|rtt| rtt + reo);
            self.rack_rto_counts[0] += 1;
            for (i, x) in self.tx.iter_mut().enumerate() {
                if x.sacked { continue; }
                if i == 0 {
                    x.lost = true;
                    self.rto_first_repair = Some(x.hi);
                } else if !x.lost {
                    if age.is_some_and(|threshold| now - x.sent >= threshold) {
                        x.lost = true;
                        self.rack_rto_counts[1] += 1;
                    } else {
                        self.rack_rto_counts[2] += 1;
                    }
                }
            }
        } else if self.rto_head_only && (!self.rto_head_bounded || self.srtt.is_some()) {
            let head = self.tx.front_mut().unwrap();
            head.lost = true;
            self.rto_head_end = Some(head.hi);
        } else {
            for x in &mut self.tx {
                if count_sweep_as_loss && !x.sacked && !x.lost {
                    self.declared_loss_bytes += x.len() as u64;
                }
                x.lost = !x.sacked;
            }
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
        self.rto_head_end = None;
        self.rto_head_deadline = None;
        self.rto_first_repair = None;
        self.tx.clear();
        self.copy_stall_head = None;
        self.copy_sack_progress = None;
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
                first_sent: now,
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
            if self.rto_head_end == Some(tx.hi) && tx.lo == ack && tx.lost {
                self.rto_head_probes += 1;
                if self.rto_head_bounded {
                    self.rto_head_deadline = self.srtt.map(|rtt| now + rtt.max(Duration::from_millis(1)));
                }
            }
            if self.rto_first_repair == Some(tx.hi) && tx.lo == ack {
                self.rto_first_repair = None;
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
        self.update_copy_stall_head(ack, now);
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
        if self.rto_head_end.is_some_and(|end| ack >= end) {
            self.rto_head_end = None;
            self.rto_head_deadline = None;
        }
        if self.rto_first_repair.is_some_and(|end| ack >= end) {
            self.rto_first_repair = None;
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
        // RFC 8985 §6.2 step 3: a gap below a SACK is not itself
        // proof of reordering. It is evidence only if a lower segment is
        // later acknowledged without ever having been retransmitted.
        let mut fack = self.rto_reo_fack;
        let mut reordered = self.rto_reo_seen;
        let track_reordering = self.rack_rto_zero_reo;
        let mut consider = |x: &Segment| {
            if track_reordering {
                if fack.is_none_or(|end| x.hi > end) {
                    fack = Some(x.hi);
                } else if x.retries == 0 && fack.is_some_and(|end| x.hi < end) {
                    reordered = true;
                }
            }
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
        self.update_copy_stall_head(ack, now);
        let mut fresh_sack = false;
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
                    fresh_sack = true;
                    x.sacked = true;
                    x.lost = false;
                    bytes += x.len();
                    consider(x);
                }
            }
        }
        if fresh_sack && self.copy_stall_head.is_some() {
            self.copy_sack_progress = Some(now);
        }
        self.rto_reo_fack = fack;
        self.rto_reo_seen = reordered;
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
                    self.last_rack_rtt = Some(rtt);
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
        if let Some(end) = self.rto_head_end {
            if self.rto_head_deadline.is_some_and(|at| now >= at) {
                self.rto_head_end = None;
                self.rto_head_deadline = None;
                self.rto_head_escalations += 1;
                // Retry the head and up to three more unsacked segments.
                // These are not new loss declarations for Brutal's rate estimator.
                for x in self.tx.iter_mut().filter(|x| !x.sacked).take(4) {
                    x.lost = true;
                }
            } else {
                self.mature_at = self.rto_head_deadline;
                self.lost = self.tx.front().is_some_and(|x| x.hi == end && x.lost && !x.sacked);
                return;
            }
        }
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
        let head = self.tx.front().map(|x| x.lo);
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
                // A newly delivered later transmission can also prove loss of
                // a retransmission, regardless of its previous retry count.
                if !x.lost && (sent > x.sent || (sent == x.sent && end > x.hi)) {
                    let at = x.sent + rtt + reo;
                    if now >= at {
                        x.lost = true;
                        self.counts[3] += 1;
                        self.declared_loss_bytes += x.len() as u64;
                        if x.retries > 0 {
                            self.counts[4] += 1;
                        }
                        if x.retries >= 3 {
                            self.rack_late_retries[usize::from(head != Some(x.lo))] += 1;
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
        if let Some(end) = self.rto_head_end.or(self.rto_first_repair) {
            // Like the first repair after an RTO, replace the timed-out head
            // even when the old flight fills cwnd. Never send past rwnd.
            return self.tx.front().filter(|x| {
                x.lo == ack && x.hi == end && x.lost && !x.sacked && x.len() <= win
            }).map(|x| (x.lo, x.len()));
        }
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
    fn rack_keeps_recovering_past_three_retries_only_with_later_delivery() {
        let head = TcpSeqNumber(100);
        let high = head + 300;
        let mut e = Engine::default();
        let mut board = LabSackBoard::default();
        e.sent(head, head + 100, head, ms(0), head);
        e.sent(head, head + 100, head + 100, ms(100), head);
        e.sent(head, head + 100, head + 100, ms(200), head);
        e.sent(head + 100, head + 200, head + 100, ms(250), head);
        e.sent(head, head + 100, head + 200, ms(300), head);
        e.sent(head + 200, high, head + 200, ms(310), head);

        let old_sack = [Some((200, 300)), None, None];
        board.observe(head, high, old_sack);
        e.acknowledge(head, head, ms(350), &board, old_sack, 100);
        e.mark(ms(409));
        assert!(!e.tx.front().unwrap().lost); // evidence predates the last repair
        assert_eq!(e.rack_late_retries, [0, 0]);

        let later_sack = [Some((200, 400)), None, None];
        board.observe(head, high, later_sack);
        e.acknowledge(head, head, ms(410), &board, later_sack, 100);
        assert_eq!(e.due(), Some(ms(425)));
        e.mark(ms(424));
        assert!(!e.tx.front().unwrap().lost); // honor the existing reorder timer
        e.mark(ms(425));
        assert!(e.tx.front().unwrap().lost);
        e.mark(ms(426));
        assert_eq!(e.rack_late_retries, [1, 0]); // no double accounting
        e.enter_model_window(high);
        assert_eq!(e.next_with_credit(head, 300, 99), None);
        assert_eq!(e.next_with_credit(head, 99, 100), None);
        assert_eq!(e.next_with_credit(head, 300, 100), Some((head, 100)));
        e.sent(head, head + 100, high, ms(426), head);
        e.mark(ms(700));
        assert!(!e.tx.front().unwrap().lost); // cannot reuse evidence from before this repair
        assert_eq!(e.rack_late_retries, [1, 0]);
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
        assert!(!engine.preserve_rto(start, high, 99, true, ms(400)));
        assert!(!engine.preserve_rto(start, high + 100, 300, true, ms(400)));
        assert!(engine.preserve_rto(start, high, 400, true, ms(400)));
        assert_eq!(engine.pipe(), 0);
        assert_eq!(engine.next_with_credit(start, 400, 100), Some((start, 100)));
        engine.sent(start, start + 100, high, ms(350), start);
        assert_eq!(engine.pipe(), 100);
        assert_eq!(engine.next_with_credit(start, 400, 100), Some((start + 300, 100)));
        assert_eq!(engine.next_with_credit(start, 399, 100), None);
        // An apparently SACKed head is a reneging risk: use classic fallback.
        engine.tx.front_mut().unwrap().sacked = true;
        assert!(!engine.preserve_rto(start, high, 400, true, ms(400)));
    }
    #[test]
    fn brutal_rto_keeps_sack_without_charging_unconfirmed_losses() {
        let start = TcpSeqNumber(100);
        let high = start + 300;
        let mut e = Engine { preserve_on_rto: true, ..Engine::default() };
        let mut baseline = Engine::default();
        for engine in [&mut e, &mut baseline] {
            for i in 0..3 {
                let lo = start + i * 100;
                engine.sent(lo, lo + 100, lo, ms(i as i64), start);
            }
            let mut board = LabSackBoard::default();
            let report = [Some((200, 300)), None, None];
            board.observe(start, high, report);
            engine.acknowledge(start, start, ms(310), &board, report, 100);
        }
        let prior = e.declared_loss_bytes;
        baseline.rto(start, high);
        assert!(baseline.head_snapshot(start, ms(400)).is_none());
        assert!(e.preserve_rto(start, high, 300, false, ms(400)));
        assert!(e.head_snapshot(start, ms(400)).is_some());
        assert_eq!(e.declared_loss_bytes, prior);
        assert_eq!(e.next_with_credit(start, 300, 100), Some((start, 100)));
        e.sent(start, start + 100, high, ms(400), start);
        assert_eq!(e.next_with_credit(start, 300, 100), Some((start + 200, 100)));
    }

    #[test]
    fn rto_head_only_waits_for_cumulative_ack_and_can_retry() {
        let start = TcpSeqNumber(100);
        let high = start + 400;
        let mut e = Engine { preserve_on_rto: true, rto_head_only: true, ..Engine::default() };
        let mut board = LabSackBoard::default();
        for i in 0..4 {
            let lo = start + i * 100;
            e.sent(lo, lo + 100, lo, ms(i as i64), start);
        }
        let reports = [Some((300, 400)), None, None];
        board.observe(start, high, reports);
        e.acknowledge(start, start, ms(300), &board, reports, 100);
        e.mark(ms(390));
        assert!(e.tx[1].lost); // Another confirmed hole is queued, but must wait.
        assert!(e.preserve_rto(start, high, 400, false, ms(400)));
        assert!(e.waiting_for_rto_head());
        assert_eq!(e.next_with_credit(start, 99, 1000), None);
        assert_eq!(e.next_with_credit(start, 400, 0), Some((start, 100)));
        e.sent(start, start + 100, high, ms(400), start);
        assert_eq!(e.rto_head_probes, 1);
        e.acknowledge(start, start, ms(750), &board, reports, 100);
        assert!(e.waiting_for_rto_head());
        assert_eq!(e.next_with_credit(start, 400, 1000), None);
        assert!(e.preserve_rto(start, high, 400, false, ms(400)));
        assert_eq!(e.next_with_credit(start, 400, 0), Some((start, 100)));
        e.sent(start, start + 100, high, ms(800), start);
        assert_eq!(e.rto_head_probes, 2);
        board.observe(start + 100, high, reports);
        e.acknowledge(start + 100, start, ms(1100), &board, reports, 100);
        assert!(!e.waiting_for_rto_head());
        assert_eq!(e.next_with_credit(start + 100, 300, 100), Some((start + 100, 100)));
    }

    #[test]
    fn rack_rto_repairs_aged_holes_without_waiting_for_the_head_ack() {
        let head = TcpSeqNumber(100);
        let high = head + 600;
        let mut e = Engine {
            preserve_on_rto: true,
            rack_rto_age: true,
            min_rtt: Some(Duration::from_millis(240)),
            srtt: Some(Duration::from_millis(300)),
            last_rack_rtt: Some(Duration::from_millis(300)),
            ..Engine::default()
        };
        for (i, sent_ms) in [300, 640, 641, 660, 680, 700].into_iter().enumerate() {
            let lo = head + i * 100;
            e.sent(lo, lo + 100, lo, ms(sent_ms), head);
        }
        e.tx[3].sacked = true;
        e.tx[4].lost = true;
        assert!(e.preserve_rto(head, high, 600, false, ms(1000)));
        assert!(!e.waiting_for_rto_head());
        assert_eq!(e.rack_rto_counts, [1, 1, 2]); // Cutoff 360 ms; 359 ms is too recent.
        assert_eq!(e.tx.iter().map(|x| x.lost).collect::<alloc::vec::Vec<_>>(),
            [true, true, false, false, true, false]);
        assert_eq!(e.next_with_credit(head, 99, 100), None);
        assert_eq!(e.next_with_credit(head, 600, 0), Some((head, 100)));
        e.sent(head, head + 100, high, ms(1000), head);
        assert_eq!(e.rto_first_repair, None);
        assert_eq!(e.next_with_credit(head, 600, 0), None);
        assert_eq!(e.next_with_credit(head, 600, 100), Some((head + 100, 100)));
        e.sent(head + 100, head + 200, high, ms(1001), head);
        assert_eq!(e.next_with_credit(head, 600, 100), Some((head + 400, 100)));
        assert_eq!(e.declared_loss_bytes, 0);
    }

    #[test]
    fn stalled_head_copy_needs_a_repeat_and_fresh_sack_after_the_prior_repair() {
        let head = TcpSeqNumber(100);
        let high = head + 400;
        let mut e = Engine { copy_stall_enabled: true, ..Engine::default() };
        let mut board = LabSackBoard::default();
        for i in 0..4 {
            let lo = head + i * 100;
            e.sent(lo, lo + 100, lo, ms(0), head);
        }
        let sack = [Some((200, 300)), None, None];
        board.observe(head, high, sack);
        e.acknowledge(head, head, ms(300), &board, sack, 100);
        assert_eq!(e.copy_stall_expiry(head, ms(460)), None); // first normal repair
        e.sent(head, head + 100, high, ms(460), head);
        e.acknowledge(head, head, ms(470), &board, sack, 100);
        assert_eq!(e.copy_stall_expiry(head, ms(490)), None); // duplicate SACK
        let later_sack = [Some((200, 400)), None, None];
        board.observe(head, high, later_sack);
        e.acknowledge(head, head, ms(480), &board, later_sack, 100);
        let rtt = e.srtt.unwrap();
        let expires = ms(480) + rtt;
        assert_eq!(e.copy_stall_expiry(head, ms(600)), Some(expires));
        assert_eq!(e.copy_stall_expiry(head, expires), None); // no recent progress
        e.acknowledge(head + 100, head, ms(650), &board, [None; 3], 100);
        assert_eq!(e.copy_stall_expiry(head + 100, ms(700)), None);
        assert_eq!(e.copy_stall_counts, [5, 1]);
    }

    #[test]
    fn first_send_copy_clock_survives_repair_and_late_promotion_to_head() {
        let old = TcpSeqNumber(100);
        let new = old + 100;
        let high = old + 300;
        let mut e = Engine { copy_stall_enabled: true, ..Engine::default() };
        let mut board = LabSackBoard::default();
        e.sent(old, new, old, ms(0), old);
        e.sent(new, new + 100, new, ms(10), old);
        e.sent(new + 100, high, new + 100, ms(120), old);
        e.sent(new, new + 100, high, ms(300), old); // Repair while still behind the head.
        e.acknowledge(new, old, ms(400), &board, [None; 3], 100);
        let sack = [Some((300, 400)), None, None];
        board.observe(new, high, sack);
        e.acknowledge(new, new, ms(420), &board, sack, 100);
        e.srtt = Some(Duration::from_millis(300));
        assert_eq!(e.copy_stall_head, Some((new, ms(400))));
        assert_eq!(e.tx.front().unwrap().first_sent, ms(10));
        assert_eq!(e.tx.front().unwrap().sent, ms(300));
        assert_eq!(e.copy_stall_expiry(new, ms(510)), None);
        e.copy_stall_first_send = true;
        assert_eq!(e.copy_stall_expiry(new, ms(460)), None); // Exactly 1.5 RTT.
        assert_eq!(e.copy_stall_expiry(new, ms(510)), Some(ms(720)));
        assert_eq!(e.copy_clock_counts, [0, 2]);
        assert_eq!(e.copy_stall_counts, [3, 1]);
    }

    #[test]
    fn rack_rto_zero_reo_requires_no_observed_reordering() {
        let head = TcpSeqNumber(100);
        let high = head + 500;
        for (late_delivery, retransmitted, expected_reo) in
            [(false, false, 0), (true, false, 75_000), (true, true, 0)]
        {
            let mut e = Engine {
                preserve_on_rto: true,
                rack_rto_age: true,
                rack_rto_zero_reo: true,
                ..Engine::default()
            };
            let mut board = LabSackBoard::default();
            for (i, sent_ms) in [0, 1, 50, 680, 710].into_iter().enumerate() {
                let lo = head + i * 100;
                e.sent(lo, lo + 100, lo, ms(sent_ms), head);
            }
            let reports = [Some((300, 400)), None, None];
            board.observe(head, high, reports);
            e.acknowledge(head, head, ms(350), &board, reports, 100);
            assert!(!e.rto_reo_seen, "a SACK gap alone proves nothing");
            if late_delivery {
                if retransmitted {
                    e.sent(head, head + 100, high, ms(380), head);
                }
                e.acknowledge(head + 100, head, ms(400), &board, reports, 100);
            }
            let head = if late_delivery { head + 100 } else { head };
            assert!(e.preserve_rto(head, high, 500, false, ms(1000)));
            assert_eq!(e.rack_rto_reo[0], expected_reo);
            let marginal = e.tx.iter().find(|x| x.hi == high - 100).unwrap();
            assert_eq!(marginal.lost, expected_reo == 0); // 320 ms elapsed.
            assert!(!e.tx.back().unwrap().lost); // Only 290 ms elapsed.
        }
    }

    #[test]
    fn rack_rto_without_rtt_evidence_retries_head_without_a_hold() {
        let head = TcpSeqNumber(100);
        let high = head + 200;
        let mut e = Engine {
            preserve_on_rto: true,
            rack_rto_age: true,
            ..Engine::default()
        };
        e.sent(head, head + 100, head, ms(0), head);
        e.sent(head + 100, high, head + 100, ms(1), head);
        assert!(e.preserve_rto(head, high, 200, false, ms(1000)));
        assert_eq!(e.rack_rto_counts, [1, 0, 1]);
        assert!(!e.waiting_for_rto_head());
        e.acknowledge(head + 100, head, ms(1001), &LabSackBoard::default(), [None; 3], 100);
        assert_eq!(e.rto_first_repair, None);
        assert_eq!(e.next_with_credit(head + 100, 100, 100), None);
    }

    #[test]
    fn bounded_rto_wait_starts_on_send_and_escalates_once() {
        let start = TcpSeqNumber(100);
        let high = start + 700;
        let mut e = Engine {
            preserve_on_rto: true,
            rto_head_only: true,
            rto_head_bounded: true,
            ..Engine::default()
        };
        let mut board = LabSackBoard::default();
        for i in 0..7 {
            let lo = start + i * 100;
            e.sent(lo, lo + 100, lo, ms(0), start);
        }
        let reports = [Some((200, 300)), None, None];
        board.observe(start, high, reports);
        e.acknowledge(start, start, ms(300), &board, reports, 100);
        let declared = e.declared_loss_bytes;
        assert!(e.preserve_rto(start, high, 700, false, ms(400)));
        e.mark(ms(799)); // Polling before the device sends does not start the clock.
        assert_eq!(e.due(), None);
        e.sent(start, start + 100, high, ms(800), start);
        assert_eq!(e.due(), Some(ms(1100)));
        e.mark(ms(1099));
        assert!(e.waiting_for_rto_head());
        assert_eq!(e.next_with_credit(start, 700, 100), None);
        e.mark(ms(1100));
        assert!(!e.waiting_for_rto_head());
        assert_eq!(e.rto_head_escalations, 1);
        assert_eq!(e.tx.iter().map(|x| x.lost).collect::<alloc::vec::Vec<_>>(),
            [true, false, true, true, true, false, false]);
        assert_eq!(e.next_with_credit(start, 99, 100), None);
        assert_eq!(e.next_with_credit(start, 700, 99), None);
        assert_eq!(e.next_with_credit(start, 700, 100), Some((start, 100)));
        assert_eq!(e.declared_loss_bytes, declared);
        e.mark(ms(1200));
        assert_eq!(e.rto_head_escalations, 1);
        assert_eq!(e.due(), None);
    }

    #[test]
    fn bounded_rto_cumulative_ack_cancels_escalation() {
        let start = TcpSeqNumber(100);
        let high = start + 200;
        let mut e = Engine {
            preserve_on_rto: true,
            rto_head_only: true,
            rto_head_bounded: true,
            srtt: Some(Duration::from_millis(300)),
            ..Engine::default()
        };
        e.sent(start, start + 100, start, ms(0), start);
        e.sent(start + 100, high, start + 100, ms(1), start);
        assert!(e.preserve_rto(start, high, 200, false, ms(400)));
        e.sent(start, start + 100, high, ms(500), start);
        e.acknowledge(start + 100, start, ms(799), &LabSackBoard::default(), [None; 3], 100);
        assert!(!e.waiting_for_rto_head());
        assert_eq!(e.due(), None);
        e.mark(ms(800));
        assert_eq!(e.rto_head_escalations, 0);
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
