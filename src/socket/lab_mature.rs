// Send-side experiment. This module does not change TCP framing.
use super::{Duration, Instant, LabSackBoard, TcpSeqNumber};
use alloc::{boxed::Box, collections::{BTreeSet, VecDeque}, vec::Vec};

#[path = "../verified/rack_bitmap.rs"]
mod rack_bitmap;

#[path = "../verified/rack_timing.rs"]
mod rack_timing;

#[path = "../verified/pipe_accounting.rs"]
mod pipe_accounting;

#[path = "../verified/sack_delta.rs"]
mod sack_delta;

#[path = "../verified/rack_record.rs"]
mod rack_record;
#[path = "../verified/prr_accounting.rs"]
mod prr_accounting;
pub(super) use rack_record::ReceiptRecovery;

#[path = "../verified/copy_feedback.rs"]
mod copy_feedback;

#[path = "rack_queue.rs"]
mod rack_queue;

const TRACKED: usize = 8192;

#[derive(Debug)]
struct Segment {
    lo: TcpSeqNumber,
    hi: TcpSeqNumber,
    record_id: u64,
    attempt_id: u64,
    first_sent: Instant,
    sent: Instant,
    sacked: bool,
    lost: bool,
    retries: u8,
    #[cfg(feature = "repair-fec-experiment")]
    first_fec_exposures: u16,
    feedback_sampled: u8,
    tail_probed: bool,
}

/// An exact index used only during the exceptional preserved-RTO lifetime.
/// Record identity is monotonically allocated on initial send and never reused.
/// Time ordering does not rely on wrap-prone TCP sequence ordering.
#[derive(Debug, Default)]
struct RtoTimeIndex {
    pending: BTreeSet<(i64,u64)>,
    lost: BTreeSet<u64>,
    due: Vec<((i64,u64),usize)>,
}

impl RtoTimeIndex {
    fn insert(&mut self, x: &Segment) {
        if !x.sacked {
            if x.lost { self.lost.insert(x.record_id); }
            else { self.pending.insert((x.sent.total_micros(),x.record_id)); }
        }
    }
    fn remove(&mut self, x: &Segment) {
        if !x.sacked {
            if x.lost { self.lost.remove(&x.record_id); }
            else { self.pending.remove(&(x.sent.total_micros(),x.record_id)); }
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub(super) struct RecoveryTailProbe {
    pub(super) seq: TcpSeqNumber,
    pub(super) len: usize,
    pub(super) sent: Instant,
    pub(super) due: Instant,
    retries: u8,
    attempt_id: u64,
}

impl Segment {
    fn len(&self) -> usize {
        self.hi - self.lo
    }

    #[inline]
    fn mark_lost(&mut self, pipe: &mut usize, cached: bool) {
        pipe_accounting::mark_lost(pipe, cached, self.len(), self.sacked, &mut self.lost);
    }

    #[inline]
    fn mark_received(&mut self, pipe: &mut usize, cached: bool) -> usize {
        let len = self.len();
        pipe_accounting::receive(pipe, cached, len, &mut self.sacked, &mut self.lost)
    }

    #[inline]
    fn retransmitted(&mut self, pipe: &mut usize, cached: bool) {
        pipe_accounting::repair(pipe, cached, self.len(), self.sacked, &mut self.lost);
    }

    #[inline]
    fn retire(&self, pipe: &mut usize, cached: bool, amount: usize) {
        pipe_accounting::retire(pipe, cached, self.len(), amount, self.sacked, self.lost);
    }

    // Resolve each of the first two ordinary attempts at most once. Those
    // attempts have no proactive duplicates, so no copy can masquerade as
    // their first successful receipt. Later retries are deliberately excluded.
    fn sample_feedback(&mut self, totals: &mut [u64; 4], missed: Option<bool>,
        #[cfg(feature = "repair-fec-experiment")] cohorts: Option<&mut OriginalLossCohorts>,
    ) {
        #[cfg(feature = "repair-fec-experiment")]
        if self.retries == 0 && self.feedback_sampled & 1 == 0
            && let Some(cohorts) = cohorts
        {
            cohorts.resolve(self.first_sent, missed);
        }
        rack_record::sample_feedback(self.retries, &mut self.feedback_sampled, totals, missed);
    }
}

/// FEC estimates loss over resolved original *send* cohorts. Resolution-time
/// bins can be badly biased by ACK compression, repair bursts or a draining
/// flight. Track send denominators explicitly and don't use an incomplete
/// cohort as if its still-in-flight packets had succeeded.
#[cfg(feature = "repair-fec-experiment")]
const ORIGINAL_COHORT_BINS: usize = 16;
#[cfg(feature = "repair-fec-experiment")]
#[derive(Debug, Default, Clone, Copy)]
struct OriginalLossCohort {
    tick: Option<i64>,
    sent: u64,
    resolved: u64,
    good: u64,
    missed: u64,
}
#[cfg(feature = "repair-fec-experiment")]
#[derive(Debug, Default)]
struct OriginalLossCohorts {
    bins: [OriginalLossCohort; ORIGINAL_COHORT_BINS],
    newest: Option<i64>,
}
#[cfg(feature = "repair-fec-experiment")]
impl OriginalLossCohorts {
    fn slot(tick: i64) -> usize {
        tick.rem_euclid(ORIGINAL_COHORT_BINS as i64) as usize
    }
    fn note_sent(&mut self, now: Instant) {
        let tick = copy_feedback::tick(now.total_micros());
        if self.newest.is_some_and(|newest| tick < newest) { return; }
        self.newest = Some(tick);
        let bin = &mut self.bins[Self::slot(tick)];
        if bin.tick != Some(tick) {
            *bin = OriginalLossCohort { tick: Some(tick), ..Default::default() };
        }
        bin.sent = bin.sent.saturating_add(1);
    }
    fn resolve(&mut self, first_sent: Instant, evidence: Option<bool>) {
        let tick = copy_feedback::tick(first_sent.total_micros());
        let bin = &mut self.bins[Self::slot(tick)];
        if bin.tick != Some(tick) || bin.resolved >= bin.sent { return; }
        bin.resolved += 1;
        match evidence {
            Some(false) => bin.good += 1,
            Some(true) => bin.missed += 1,
            None => {}, // ambiguous retries resolve the cohort but aren't evidence
        }
    }
    fn estimate(&self, now: Instant) -> Option<u32> {
        let tick = copy_feedback::tick(now.total_micros());
        if self.newest.is_some_and(|newest| tick < newest) { return None; }
        let live = |bin: &OriginalLossCohort| bin.tick.is_some_and(|t|
            t < tick && tick.saturating_sub(t) < ORIGINAL_COHORT_BINS as i64);
        // Do not cherry-pick later cohorts across an unresolved older one.
        let first_unresolved = self.bins.iter().filter(|b| live(b) && b.resolved != b.sent)
            .filter_map(|b| b.tick).min().unwrap_or(tick);
        let mut used = 0;
        let mut good = 0u128;
        let mut missed = 0u128;
        for t in (tick.saturating_sub(ORIGINAL_COHORT_BINS as i64 - 1)..first_unresolved).rev() {
            let bin = &self.bins[Self::slot(t)];
            if bin.tick != Some(t) || bin.sent == 0 { continue; }
            if bin.resolved != bin.sent { break; }
            good += u128::from(bin.good);
            missed += u128::from(bin.missed);
            used += 1;
            if used == 4 { break; }
        }
        let count = good + missed;
        if count < 128 { None } else { Some(((missed * 1_000_000 + count/2) / count) as u32) }
    }
}

/// Sender-inferred loss from confirmed or retransmitted original records.
/// Two seconds of resolved attempts; no guesses from an idle/stale window.
#[derive(Debug, Default)]
pub(super) struct CopyLossFeedback {
    window: copy_feedback::FeedbackWindow,
    #[cfg(feature = "repair-fec-experiment")]
    cohorts: OriginalLossCohorts,
}

impl CopyLossFeedback {
    fn add(&mut self, now: Instant, sample: [u64; 4]) {
        if sample==[0;4] {return;}
        copy_feedback::add_tick(&mut self.window,copy_feedback::tick(now.total_micros()),sample);
    }

    pub(super) fn snapshot(&self, now: Instant) -> (Option<u32>, [u64; 4], [u64; 4]) {
        copy_feedback::snapshot_tick(&self.window,copy_feedback::tick(now.total_micros()))
    }
    #[cfg(feature = "repair-fec-experiment")]
    pub(super) fn original_cohort_loss(&self, now: Instant) -> Option<u32> {
        self.cohorts.estimate(now)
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
        (self.delivered,self.credit)=prr_accounting::acknowledge(
            self.delivered,self.sent,self.credit,bytes,inflight,self.target,self.size,safe,mss);

    }
}

// Opt-in bounded lab observation. No file I/O or protocol decisions.
#[derive(Debug, Default)]
pub(super) struct LossTrace {
    pub(super) events: Vec<[i64; 5]>,
    pub(super) dropped: usize,
}

impl LossTrace {
    fn record(&mut self, now: Instant, x: &Segment, cause: i64) {
        if self.events.len() == 32_768 {
            self.dropped = self.dropped.saturating_add(1);
            return;
        }
        self.events.push([
            now.total_micros(), i64::from(x.lo.0), i64::from(x.hi.0),
            x.sent.total_micros(), cause,
        ]);
    }
}

#[derive(Debug)]
pub(super) struct AckProfile {
    clock: fn() -> u64,
    pub(super) seen: u64,
    pub(super) samples: u64,
    pub(super) ns: [u64; 3], // all ACK treatment, SACK receipt scan, RACK mark scan
}

impl AckProfile {
    pub(super) fn new(clock: fn() -> u64) -> Self {
        Self { clock, seen: 0, samples: 0, ns: [0; 3] }
    }
}

/// Optional index of unsacked journal slots. Ordinals follow the deque,
/// not TCP sequence numbers, so crossing the 32-bit wire wrap is harmless.
#[derive(Debug, Default)]
pub(super) struct UnsackedIndex {
    front: u64,
    ordinals: BTreeSet<u64>,
}

/// One bit per outstanding journal record; bit one means not SACKed.
/// A cumulative ACK advances the front bit and drops complete words.
#[derive(Debug, Default)]
pub(super) struct UnsackedBits {
    words: VecDeque<u64>,
    front: usize,
}

impl UnsackedBits {
    fn push(&mut self, deque_offset: usize) {
        rack_bitmap::push_record(&mut self.words, self.front, deque_offset);
    }

    fn pop(&mut self, len_before: usize) {
        self.front = rack_bitmap::pop_record(&mut self.words, self.front, len_before);
    }

    fn remove(&mut self, len: usize, deque_offset: usize) {
        rack_bitmap::remove_record(&mut self.words, self.front, len, deque_offset);
    }

    fn clear(&mut self) {
        self.front = rack_bitmap::clear_records(&mut self.words);
    }
}

// A difference of two 32-interval scoreboards produces at most 64
// intervals, plus up to three direct reports the scoreboard could not retain.
const MAX_RECEIPT_WORK: usize = 2 * super::LAB_SACK_RANGE_CAPACITY + 3;

#[derive(Debug, Default)]
pub(super) struct SackHistory {
    ack: Option<TcpSeqNumber>,
    spans: [(u32, u32); super::LAB_SACK_RANGE_CAPACITY],
    len: usize,
}

impl SackHistory {
    fn refresh(
        &mut self,
        ack: TcpSeqNumber,
        spans: &[(u32, u32)],
        extra: [Option<(u32, u32)>; 3],
        work: &mut [(u32, u32); MAX_RECEIPT_WORK],
    ) -> usize {
        let prior = self.ack.filter(|old| *old <= ack);
        let shift = prior.map_or(0, |old| (ack - old) as u32);
        let old = &self.spans[..if prior.is_some() { self.len } else { 0 }];
        let n = sack_delta::difference(spans, old, shift, work);
        // Direct reports not covered by the bounded scoreboard still count,
        // including fresh receipts outside the oldest 32 runs.
        let n = sack_delta::append_direct(work, n, &extra);
        self.ack = Some(ack);
        self.len = spans.len();
        self.spans[..self.len].copy_from_slice(spans);
        work[..n].sort_unstable();
        n
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum FastHead {
    #[default]
    Always,
    StartupOnly,
    Never,
}

impl FastHead {
    pub(super) fn allows(self, startup: bool) -> bool {
        match self {
            Self::Always => true,
            Self::StartupOnly => startup,
            Self::Never => false,
        }
    }
}

#[derive(Debug, Default)]
pub(super) struct Engine {
    tx: VecDeque<Segment>,
    // Never reused during RTO fallback; zero disables optional snapshots.
    identity_counter: u64,
    pub(super) ack_profile: Option<Box<AckProfile>>,
    pub(super) unsacked_index: Option<Box<UnsackedIndex>>,
    pub(super) unsacked_bits: Option<Box<UnsackedBits>>,
    pub(super) sack_cursor: bool,
    pub(super) sack_history: Option<Box<SackHistory>>,
    pub(super) loss_trace: Option<Box<LossTrace>>,
    pub(super) copy_loss_feedback: Option<Box<CopyLossFeedback>>,
    pub(super) lab_track_limit: Option<usize>,
    pub(super) payload_span_budget: Option<usize>,
    latest: Option<(Instant, TcpSeqNumber, Duration)>,
    // Pruning requires ordered first sends and sent >= first_sent for all
    // records. Either kind of clock rollback disables pruning for this journal.
    scan_time_invalid: bool,
    min_rtt: Option<Duration>,
    srtt: Option<Duration>,
    last_rack_rtt: Option<Duration>,
    until: Option<TcpSeqNumber>,
    episode: Option<Episode>,
    mature_at: Option<Instant>,
    pub(super) defer_ack_marks: bool,
    pending_ack_mark: Option<Instant>,
    /// ACKs requiring a scan / actual scans settling those ACKs.
    pub(super) ack_mark_counts: [u64; 2],
    lost: bool,
    // A lower bound, not a cached decision. Clearing loss can make it
    // stale toward the head, but cannot skip an eligible repair.
    repair_floor: usize,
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
    pub(super) renegable_replay_on_rto: bool,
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
    pub(super) fast_head: FastHead,
    pub(super) rack_retrans_evidence: bool,
    pub(super) rwnd_stall: bool,
    pub(super) head_rescues: u64,
    pub(super) head_rescue_probe: Option<TcpSeqNumber>,
    // RTO may declare records beyond the current RACK evidence. Until
    // that exceptional sequence prefix retires, pruning and ACK coalescing
    // use their old conservative paths. The lifetime telemetry counter
    // must not permanently disable them after the prefix is gone.
    rto_scan_until: Option<TcpSeqNumber>,
    rto_time_index: Option<Box<RtoTimeIndex>>,
    send_queue: Option<Box<rack_queue::SendQueue>>,
    pub(super) preserved_rtos: u64,
    // recoveries, retransmitted data segments, new data during recovery, time losses,
    // lost retransmissions, DSACK widening events, overflow/ambiguous fallback.
    pub(super) counts: [u64; 7],
    // Actual successful ordinary journal retransmissions, first / second /
    // third-or-later, counted in records and payload bytes. Optional copies
    // skip this path; journal fallback invalidates round attribution.
    #[cfg(feature = "repair-fec-experiment")]
    pub(super) repair_rounds: [[u64; 3]; 2],
    // first exposed records/bytes, second despite exposure records/bytes,
    // second without exposure records/bytes, total source-row exposures,
    // exposures after one measured RTT.
    #[cfg(feature = "repair-fec-experiment")]
    pub(super) fec_first_audit: [u64; 8],
    // Cumulatively retired repaired records. Rows: exactly one ordinary
    // repair versus two or more. Columns: 0,1–3,4–7,8–15,16+ exposures
    // before the second ordinary attempt (if any).
    #[cfg(feature = "repair-fec-experiment")]
    pub(super) fec_retired_exposure: [[u64; 5]; 2],
    // First fallback: reason, lo, hi, frontier, ack, record count,
    // first lo, last hi, timestamp. Kept for benchmark diagnosis.
    pub(super) first_fallback: Option<[i64; 9]>,
    pub(super) first_rto_refusal: Option<[i64; 10]>,
    cache_pipe: bool,
    pipe_bytes: usize,
    // RACK classified repairs beyond the old three-retry gate: head, other.
    pub(super) rack_late_retries: [u64; 2],
    pub(super) declared_loss_bytes: u64,
}

impl Engine {
    pub(super) fn provision_send_span(&mut self, span: usize) {
        // Each live record owns at least one payload byte. Size to the
        // actual logical span, not an assumed average segment length.
        // VecDeque and the bitmap grow lazily with real in-flight traffic.
        self.payload_span_budget = Some(super::record_budget::span_budget(span, TRACKED));
    }

    pub(super) fn record_room(&self) -> usize {
        self.lab_track_limit.or(self.payload_span_budget).unwrap_or(TRACKED)
            .saturating_sub(self.tx.len())
    }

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

    pub(super) fn receipt_recovery(&self,ack:TcpSeqNumber,high:TcpSeqNumber,freed_holes:bool)->ReceiptRecovery {
        let complete=rack_record::journal_covers(self.until.is_some(),ack.0,high.0,
            self.tx.front().map(|x|x.lo.0),self.tx.back().map(|x|x.hi.0));
        rack_record::receipt_recovery(complete,freed_holes)
    }

    pub(super) fn recovery_identity_lost(&self,freed_holes:bool)->bool {
        self.until.is_some() && rack_record::receipt_recovery(false,freed_holes)==ReceiptRecovery::Abort
    }

    pub(super) fn has_head(&self, ack: TcpSeqNumber) -> bool {
        self.until.is_none() && self.tx.front().is_some_and(|x| x.lo == ack)
    }
    pub(super) fn tracked_head_len(&self, ack: TcpSeqNumber) -> Option<usize> {
        self.tx
            .front()
            .filter(|x| self.until.is_none() && x.lo == ack)
            .map(Segment::len)
    }

    /// If recovery has no declared loss work left, a silent head repair
    /// can need a probe before the coarse RTO. Use its last wire send time.
    pub(super) fn recovery_tail_head(&self, ack: TcpSeqNumber, win: usize)
        -> Option<(TcpSeqNumber, usize, Instant)> {
        if !self.has_head(ack) || self.has_loss() || self.waiting_for_rto_head() {
            return None;
        }
        // An episode may already have ended at its earlier recovery boundary
        // even though a later retransmission is still missing.
        let in_recovery = self.in_recovery();
        self.tx.front().filter(|x| !x.sacked && !x.lost && ack.rack_window(x.lo, x.len(), win)
            && !x.tail_probed && x.attempt_id!=0 && (in_recovery || x.retries != 0))
            .map(|x| (x.lo, x.len(), x.sent))
    }

    /// Once the tail is quiet, snapshot all unconfirmed repair candidates,
    /// not merely SND.UNA. Each has its own age-based deadline. This scan
    /// happens once per tail episode, not on every ACK or dispatch.
    pub(super) fn recovery_tail_candidates(&self, ack: TcpSeqNumber, win: usize, delay: Duration)
        -> VecDeque<RecoveryTailProbe> {
        if !self.has_head(ack) || self.has_loss() || self.waiting_for_rto_head() {
            return VecDeque::new();
        }
        let in_recovery = self.in_recovery();
        let mut candidates: Vec<_> = self.tx.iter().filter(|x| !x.sacked && !x.lost
            && !x.tail_probed && x.attempt_id!=0 && ack.rack_window(x.lo, x.len(), win)
            && (x.retries != 0 || (in_recovery && x.lo == ack)))
            .filter_map(|x| {
                let due=rack_timing::deadline(x.sent.total_micros(),delay.total_micros(),0)?;
                Some(RecoveryTailProbe {seq:x.lo,len:x.len(),sent:x.sent,due:Instant::from_micros(due),retries:x.retries,attempt_id:x.attempt_id})
            })
            .collect();
        candidates.sort_unstable_by_key(|p| (p.due, p.seq - ack));
        candidates.into()
    }

    pub(super) fn recovery_tail_candidate_valid(&self, p: RecoveryTailProbe, ack: TcpSeqNumber, win: usize) -> bool {
        if self.until.is_some() || !ack.rack_window(p.seq, p.len, win) {
            return false;
        }
        self.tx.binary_search_by(|x| if x.lo == p.seq { core::cmp::Ordering::Equal } else if x.lo < p.seq { core::cmp::Ordering::Less } else { core::cmp::Ordering::Greater }).ok().is_some_and(|i| {
            let x = &self.tx[i];
            rack_record::identity_matches(x.attempt_id,p.attempt_id) && rack_record::probe_matches(x.lo==p.seq,x.len(),p.len,x.sent.total_micros(),
                p.sent.total_micros(),x.retries,p.retries,x.sacked,x.lost,x.tail_probed)
        })
    }

    pub(super) fn recovery_tail_probe_sent(&mut self, p: RecoveryTailProbe) {
        if let Ok(i) = self.tx.binary_search_by(|x| if x.lo == p.seq { core::cmp::Ordering::Equal } else if x.lo < p.seq { core::cmp::Ordering::Less } else { core::cmp::Ordering::Greater }) {
            let x=&mut self.tx[i];
            if !rack_record::identity_matches(x.attempt_id,p.attempt_id) {return;}
            let len=x.len();
            rack_record::consume_probe(x.lo==p.seq,len,p.len,x.sent.total_micros(),
                p.sent.total_micros(),x.retries,p.retries,x.sacked,x.lost,&mut x.tail_probed);
        }
    }

    pub(super) fn next_head_retransmit_number(&self, ack: TcpSeqNumber) -> Option<u8> {
        self.tx.front().filter(|s| s.lo == ack && !s.sacked)
            .map(|s| rack_record::next_retry(s.retries))
    }
    /// Exact, currently missing range in the ordinary retransmission journal.
    #[cfg(test)]
    pub(super) fn next_exact_retransmit_number(&self,lo:TcpSeqNumber,len:usize)->Option<u8> {
        self.exact_repair_record(lo,len).map(|(attempt,_)|attempt)
    }

    #[cfg(feature = "repair-fec-experiment")]
    pub(super) fn audit_first_fec_exposure(&mut self, lo: TcpSeqNumber, len: usize, now: Instant) {
        if self.until.is_some() { return; }
        let Ok(i) = self.tx.binary_search_by(|s| {
            if s.lo == lo { core::cmp::Ordering::Equal }
            else if s.lo < lo { core::cmp::Ordering::Less }
            else { core::cmp::Ordering::Greater }
        }) else { return; };
        let r = &mut self.tx[i];
        if r.lo != lo || r.len() != len || r.sacked || r.retries != 1 { return; }
        if r.first_fec_exposures == 0 {
            self.fec_first_audit[0] += 1;
            self.fec_first_audit[1] += len as u64;
        }
        r.first_fec_exposures = r.first_fec_exposures.saturating_add(1);
        self.fec_first_audit[6] += 1;
        if self.srtt.is_some_and(|rtt| now >= r.sent + rtt) { self.fec_first_audit[7] += 1; }
    }

    pub(super) fn exact_repair_record(&self,lo:TcpSeqNumber,len:usize)->Option<(u8,u64)> {
        if self.until.is_some() { return None; }
        let i = self.tx.binary_search_by(|s| {
            if s.lo == lo { core::cmp::Ordering::Equal }
            else if s.lo < lo { core::cmp::Ordering::Less }
            else { core::cmp::Ordering::Greater }
        }).ok()?;
        let r = &self.tx[i];
        rack_record::retry_number(r.lo==lo,r.len(),len,r.sacked,r.retries)
            .map(|attempt|(attempt,r.record_id))
    }

    #[cfg(feature = "std")]
    pub(super) fn storage_first_loss(&self,ack:TcpSeqNumber)->Option<usize>{
        if !self.lost || self.until.is_some(){return None}
        self.tx.range(self.repair_floor..).find(|x|x.lost&&!x.sacked)
            .and_then(|x|(x.lo>=ack).then(||x.lo-ack))
    }

    /// Snapshot only losses already declared in the selected storage block.
    /// The read completion does not authorize a retransmit; dispatch always
    /// selects again against the current RACK/SACK state.
    #[cfg(feature = "std")]
    pub(super) fn storage_repair_ranges(&self,ack:TcpSeqNumber,lo:usize,hi:usize)->Vec<(usize,usize)>{
        self.storage_read_ranges(ack,lo,hi,false)
    }
    /// A block can leave temporary whole-cache residency when all its
    /// live bytes are accounted for and have already been received,
    /// declared lost, or retransmitted. This is a storage policy only.
    #[cfg(feature = "std")]
    pub(super) fn storage_resolved_ranges(&self,ack:TcpSeqNumber,lo:usize,hi:usize)->Option<Vec<(usize,usize)>>{
        if self.until.is_some()||lo>=hi{return None}
        let left=ack+lo;let right=ack+hi;let mut cursor=left;
        let mut keep=Vec::new();
        for s in self.tx.iter().skip(self.tx.partition_point(|s|s.hi<=left)).take_while(|s|s.lo<right){
            if s.lo>cursor || (!s.sacked&&!s.lost&&s.retries==0){return None}
            let end=s.hi.min(right);
            if !s.sacked && cursor<end {keep.push((cursor-ack,end-ack));}
            cursor=end;
            if cursor==right{break}
        }
        (cursor==right).then_some(keep)
    }

    /// Optional cache policy: when a block is already being read for a
    /// declared loss, keep its other *unconfirmed* bytes too. This does not
    /// authorize retransmission or schedule reads of other unconfirmed blocks.
    #[cfg(feature = "std")]
    pub(super) fn storage_read_ranges(&self,ack:TcpSeqNumber,lo:usize,hi:usize,unconfirmed:bool)->Vec<(usize,usize)>{
        if self.until.is_some() || lo>=hi{return Vec::new()}
        let left=ack+lo;let right=ack+hi;
        self.tx.iter().skip(self.tx.partition_point(|s|s.hi<=left))
            .take_while(|s|s.lo<right)
            .filter(|s|!s.sacked&&(unconfirmed||s.lost))
            .map(|s|(s.lo.max(left)-ack,s.hi.min(right)-ack)).collect()
    }

    pub(super) fn repair_record_matches(&self,lo:TcpSeqNumber,len:usize,id:u64)->bool {
        self.exact_repair_record(lo,len)
            .is_some_and(|(_,current)|rack_record::identity_matches(current,id))
    }

    /// Independent delivery RTT derived from the RACK journal's valid
    /// transmission evidence. It survives a loss of cumulative ACK samples.
    pub(super) fn model_rtt(&self) -> Option<u64> {
        self.srtt.map(|rtt|rtt.total_micros()).filter(|us|*us!=0)
    }

    pub(super) fn model_min_rtt(&self) -> Option<u64> {
        self.min_rtt.map(|rtt|rtt.total_micros()).filter(|us|*us!=0)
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

    pub(super) fn ack_mark_pending(&self) -> bool {
        self.pending_ack_mark.is_some()
    }

    pub(super) fn flush_ack_mark(&mut self, now: Instant) -> bool {
        if !self.ack_mark_pending() { return false; }
        self.mark(now)
    }
    pub(super) fn waiting_to_enter(&self) -> bool {
        self.lost && self.episode.is_none()
    }

    pub(super) fn waiting_for_rto_head(&self) -> bool {
        self.rto_head_end.is_some()
    }

    fn rebuild_rto_time_index(&mut self) {
        self.rto_time_index = None;
        if self.rto_scan_until.is_none() || !self.defer_ack_marks || self.unsacked_bits.is_none()
            || self.rack_sack_threshold || self.head_rescue || self.loss_trace.is_some()
            || self.tx.iter().any(|x| x.record_id==0) { return; }
        let mut index = Box::<RtoTimeIndex>::default();
        for x in &self.tx { index.insert(x); }
        self.rto_time_index=Some(index);
    }

    pub(super) fn preserve_rto(
        &mut self,
        ack: TcpSeqNumber,
        high: TcpSeqNumber,
        win: usize,
        count_sweep_as_loss: bool,
        now: Instant,
        connection_rtt: Option<Duration>,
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
        // lost. Don't let the repair sweep inflate its loss estimate.
        self.rto_head_end = None;
        self.rto_head_deadline = None;
        self.rto_first_repair = None;
        if self.rack_rto_age {
            // RFC 8985 §6.3: classify by age at the time of the RTO,
            // not by the time since the new head repair.
            let min_rtt = self.min_rtt.or(connection_rtt).unwrap_or(Duration::ZERO);
            let reo = rack_timing::rto_reo(min_rtt.total_micros(),
                self.srtt.or(connection_rtt).unwrap_or(min_rtt).total_micros(),
                self.reo_gain, self.rack_rto_zero_reo, self.rto_reo_seen);
            self.rack_rto_reo[0] = reo;
            self.rack_rto_reo[if reo == 0 { 1 } else { 2 }] += 1;
            // A lost first data flight may leave RACK without a data sample
            // even though the transport already measured the handshake RTT.
            // Use that measurement only as an RTO age bound, not as evidence
            // for ACK-driven loss marking; without either sample, repair only
            // the oldest outstanding segment as before.
            let rtt = self.last_rack_rtt.or(connection_rtt).map(|rtt| rtt.total_micros());
            self.rack_rto_counts[0] += 1;
            for (i, x) in self.tx.iter_mut().enumerate() {
                match rack_timing::rto_age_action(x.sacked,i==0,x.lost,
                    now.total_micros(),x.sent.total_micros(),rtt,reo) {
                    1 => {
                        if !x.lost && let Some(trace) = self.loss_trace.as_mut() {
                            trace.record(now, x, 2);
                        }
                        x.mark_lost(&mut self.pipe_bytes, self.cache_pipe);
                        self.rto_first_repair = Some(x.hi);
                    }
                    2 => {
                        if let Some(trace) = self.loss_trace.as_mut() { trace.record(now, x, 2); }
                        x.mark_lost(&mut self.pipe_bytes, self.cache_pipe);
                        self.rack_rto_counts[1] += 1;
                    }
                    3 => self.rack_rto_counts[2] += 1,
                    _ => (),
                }
            }
        } else if self.rto_head_only && (!self.rto_head_bounded || self.srtt.is_some()) {
            let head = self.tx.front_mut().unwrap();
            if !head.lost && let Some(trace) = self.loss_trace.as_mut() { trace.record(now, head, 2); }
            head.mark_lost(&mut self.pipe_bytes, self.cache_pipe);
            self.rto_head_end = Some(head.hi);
        } else {
            for x in &mut self.tx {
                if count_sweep_as_loss && !x.sacked && !x.lost {
                    self.declared_loss_bytes=prr_accounting::charge_loss(self.declared_loss_bytes,x.len()).0;
                }
                if !x.sacked && !x.lost && let Some(trace) = self.loss_trace.as_mut() {
                    trace.record(now, x, 2);
                }
                x.mark_lost(&mut self.pipe_bytes, self.cache_pipe);
            }
        }
        self.latest = None;
        self.pending_ack_mark = None;
        self.mature_at = None;
        self.head_rescue_probe = None;
        self.repair_floor = 0;
        self.lost = true;
        self.send_queue = None;
        self.rto_scan_until = Some(high);
        self.rebuild_rto_time_index();
        self.preserved_rtos += 1;
        self.enter_model_window(high);
        true
    }

    /// Ordinary SACK may be reneged. In the controlled storage experiment
    /// keep *transmission identities/ranges*, not old selective receipts.
    /// Replay the outstanding flight as legacy rewind would, but continue
    /// accepting fresh RACK evidence throughout that replay. No presumed
    /// loss is charged to the controller or copy-loss estimator.
    pub(super) fn replay_renegable_rto(&mut self, ack: TcpSeqNumber, high: TcpSeqNumber, win: usize) -> bool {
        if !self.renegable_replay_on_rto || self.preserve_on_rto || !self.has_head(ack)
            || self.tx.front().is_none_or(|x| x.len() > win)
            || self.tx.back().is_none_or(|x| x.hi != high)
            || self.identity_counter.checked_add(self.tx.len() as u64).is_none()
        { return false; }
        self.rto_head_end = None;
        self.rto_head_deadline = None;
        self.rto_first_repair = self.tx.front().map(|x| x.hi);
        self.rto_time_index = None;
        self.send_queue = None;
        if let Some(index) = self.unsacked_index.as_mut() { **index = UnsackedIndex::default(); }
        if let Some(bits) = self.unsacked_bits.as_mut() { bits.clear(); }
        if let Some(history) = self.sack_history.as_mut() { history.ack = None; }
        for (i,x) in self.tx.iter_mut().enumerate() {
            // An already-scheduled copy/probe must never inherit this
            // new recovery generation. The current ambiguous attempt is
            // excluded from feedback, not recorded as a definite loss.
            x.record_id = rack_record::allocate_identity(&mut self.identity_counter);
            x.attempt_id = x.record_id;
            if x.retries < 2 { x.feedback_sampled |= 1u8 << x.retries; }
            x.sacked = false;
            x.lost = true;
            x.tail_probed = false;
            if let Some(index)=self.unsacked_index.as_mut() { index.ordinals.insert(i as u64); }
            if let Some(bits)=self.unsacked_bits.as_mut() { bits.push(i); }
        }
        pipe_accounting::reset(&mut self.pipe_bytes);
        self.copy_stall_head = None;
        self.copy_sack_progress = None;
        self.head_rescue_probe = None;
        self.latest = None;
        self.pending_ack_mark = None;
        self.mature_at = None;
        self.repair_floor = 0;
        self.lost = true;
        self.rto_scan_until = Some(high);
        self.rebuild_rto_time_index();
        self.enter_model_window(high);
        true
    }

    pub(super) fn rto(&mut self, ack: TcpSeqNumber, high: TcpSeqNumber) {
        let old = self.until;
        self.rto_head_end = None;
        self.rto_head_deadline = None;
        self.rto_first_repair = None;
        self.repair_floor = 0;
        self.rto_scan_until = None;
        self.rto_time_index = None;
        self.send_queue = None;
        self.tx.clear();
        self.scan_time_invalid = false;
        if let Some(index) = self.unsacked_index.as_mut() { **index = UnsackedIndex::default(); }
        if let Some(bits) = self.unsacked_bits.as_mut() { bits.clear(); }
        if let Some(history) = self.sack_history.as_mut() { history.ack = None; }
        pipe_accounting::reset(&mut self.pipe_bytes);
        self.copy_stall_head = None;
        self.copy_sack_progress = None;
        self.head_rescue_probe = None;
        self.episode = None;
        self.latest = None;
        self.pending_ack_mark = None;
        self.mature_at = None;
        self.lost = false;
        self.until = ack.rack_fallback_frontier(old, high);
    }

    pub(super) fn note_rto_refusal(&mut self,ack:TcpSeqNumber,high:TcpSeqNumber,win:usize,now:Instant) {
        if self.first_rto_refusal.is_none() {
            let x=self.tx.front();
            self.first_rto_refusal=Some([ack.0 as i64,high.0 as i64,win as i64,
                self.until.map_or(0,|s|s.0 as i64),self.tx.len() as i64,
                x.map_or(0,|s|s.lo.0 as i64),x.map_or(0,|s|s.hi.0 as i64),
                x.map_or(0,|s|i64::from(s.sacked)), self.tx.back().map_or(0,|s|s.hi.0 as i64),now.total_micros()]);
        }
    }

    fn note_fallback(&mut self, reason:i64, lo:TcpSeqNumber, hi:TcpSeqNumber,
        frontier:TcpSeqNumber, ack:TcpSeqNumber, now:Instant)
    {
        if self.first_fallback.is_none() {
            self.first_fallback=Some([reason,lo.0 as i64,hi.0 as i64,frontier.0 as i64,ack.0 as i64,
                self.tx.len() as i64,self.tx.front().map_or(0,|x|x.lo.0 as i64),
                self.tx.back().map_or(0,|x|x.hi.0 as i64),now.total_micros()]);
        }
    }

    pub(super) fn sent(
        &mut self,
        lo: TcpSeqNumber,
        hi: TcpSeqNumber,
        frontier: TcpSeqNumber,
        now: Instant,
        ack: TcpSeqNumber,
    ) {
        if let Some(until) = self.until {
            // During legacy recovery only the discarded prefix is unknown.
            // Keep the new, contiguous suffix journaled even before its
            // cumulative ACK arrives; otherwise that suffix becomes another
            // unknown prefix as soon as fallback clears.
            if ack.rack_endpoint_reached(until) && self.tx.is_empty() && ack == frontier && lo == frontier {
                self.until = None;
            } else {
                if hi <= until { return; }
                if lo < until || (lo == frontier
                    && self.tx.back().map_or(until, |x| x.hi) != lo)
                {
                    // A packet straddling the old boundary, or a gap between
                    // the unknown prefix and the tracked suffix, cannot be
                    // represented as an exact segment. Extend the fallback
                    // through the actual emitted high instead of inventing it.
                    self.rto(ack, ack.rack_fallback_frontier(Some(frontier),hi).unwrap_or(ack));
                    return;
                }
            }
        }
        let is_new = lo == frontier;
        if is_new && !ack.rack_append(lo, hi, self.tx.back().map(|x| x.hi)) {
            // Never create a zero-length, ambiguous, or discontinuous record.
            // If the range itself is legal, it was emitted but cannot be
            // represented by this journal. Otherwise keep the known frontier.
            self.note_fallback(5,lo,hi,frontier,ack,now);
            let high=if ack.rack_append(lo,hi,None) {hi} else {frontier};
            self.rto(ack, high);
            self.counts[6] += 1;
            return;
        }
        if is_new && self.record_room() != 0 {
            self.scan_time_invalid = rack_timing::invalidated(self.scan_time_invalid,
                self.tx.back().map(|seg| seg.first_sent.total_micros()), now.total_micros());
            pipe_accounting::append(&mut self.pipe_bytes, self.cache_pipe, hi - lo);
            if let Some(index) = self.unsacked_index.as_mut() {
                index.ordinals.insert(index.front + self.tx.len() as u64);
            }
            if let Some(bits) = self.unsacked_bits.as_mut() { bits.push(self.tx.len()); }
            let identity=rack_record::allocate_identity(&mut self.identity_counter);
            #[cfg(feature = "repair-fec-experiment")]
            crate::rx_trace::event('J',lo.0 as u32,hi-lo,0);
            #[cfg(feature = "repair-fec-experiment")]
            if (hi.0 as u32)>>16 != (lo.0 as u32)>>16 && crate::rx_trace::phases_enabled() {
                crate::rx_trace::phase_event('S',hi.0 as u32,hi-lo,0);
            }
            #[cfg(feature = "repair-fec-experiment")]
            if let Some(feedback) = self.copy_loss_feedback.as_mut() {
                feedback.cohorts.note_sent(now);
            }
            self.tx.push_back(Segment {
                lo,
                hi,
                record_id:identity,
                attempt_id:identity,
                first_sent: now,
                sent: now,
                retries: 0,
                #[cfg(feature = "repair-fec-experiment")]
                first_fec_exposures: 0,
                feedback_sampled: 0,
                tail_probed: false,
                lost: false,
                sacked: false,
            });
            if let Some(queue) = &mut self.send_queue
                && !queue.append(self.tx.len() - 1, now, self.tx.len())
            {
                self.send_queue = None;
            }
            if identity==0 { self.rto_time_index=None; }
            if let Some(index) = self.rto_time_index.as_mut() { index.insert(self.tx.back().unwrap()); }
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
                let reason=if tx.hi != hi {2} else {3};
                self.note_fallback(reason,lo,hi,frontier,ack,now);
                self.rto(ack, frontier);
                self.counts[6] += 1;
                return;
            }
            if self.rto_head_end == Some(tx.hi) && tx.lo == ack && tx.lost {
                self.rto_head_probes += 1;
                if self.rto_head_bounded {
                    self.rto_head_deadline = self.srtt.and_then(|rtt|
                        rack_timing::rto_head_deadline(now.total_micros(),rtt.total_micros()))
                        .map(Instant::from_micros);
                }
            }
            if self.rto_first_repair == Some(tx.hi) && tx.lo == ack {
                self.rto_first_repair = None;
            }
            if let Some(feedback) = self.copy_loss_feedback.as_mut() {
                let mut sample = [0; 4];
                tx.sample_feedback(&mut sample, tx.lost.then_some(true),
                    #[cfg(feature = "repair-fec-experiment")] Some(&mut feedback.cohorts));
                feedback.add(now, sample);
            }
            self.scan_time_invalid = rack_timing::invalidated(self.scan_time_invalid,
                Some(tx.first_sent.total_micros()), now.total_micros());
            if let Some(index)=self.rto_time_index.as_mut() { index.remove(tx); }
            tx.sent = now;
            tx.attempt_id=rack_record::allocate_identity(&mut self.identity_counter);
            tx.retries = rack_record::next_retry(tx.retries);
            #[cfg(feature = "repair-fec-experiment")]
            crate::rx_trace::event('J',lo.0 as u32,hi-lo,usize::from(tx.retries));
            #[cfg(feature = "repair-fec-experiment")]
            {
                let round = usize::from(tx.retries.saturating_sub(1)).min(2);
                self.repair_rounds[0][round] += 1;
                self.repair_rounds[1][round] += (hi-lo) as u64;
                if round == 1 {
                    let index = if tx.first_fec_exposures != 0 { 2 } else { 4 };
                    self.fec_first_audit[index] += 1;
                    self.fec_first_audit[index+1] += (hi-lo) as u64;
                }
            }
            tx.retransmitted(&mut self.pipe_bytes, self.cache_pipe);
            if let Some(index)=self.rto_time_index.as_mut() { index.insert(tx); }
            if let Some(queue) = &mut self.send_queue
                && !queue.append(i, now, self.tx.len())
            {
                self.send_queue = None;
            }
            self.counts[1] += 1;
        } else {
            self.note_fallback(if is_new {1} else {4},lo,hi,frontier,ack,now);
            self.rto(ack, ack.rack_fallback_frontier(Some(frontier),hi).unwrap_or(ack));
            self.counts[6] += 1;
            return;
        }
        self.update_copy_stall_head(ack, now);
        if let Some(p) = self.episode.as_mut() {
            if p.prr {
                (p.sent,p.credit)=prr_accounting::consume(p.sent,p.credit,hi-lo);
            }
            if is_new {
                self.counts[2] += 1;
            }
        }
        // A newly appended unsacked tail has no newer delivery evidence and
        // cannot change any existing segment's later-SACK count. During
        // recovery, revisit the journal here only if a timer became due or a
        // head-specific path needs its existing per-send handling. ACKs and
        // retransmissions still refresh the journal immediately.
        if self.until.is_none() && (!is_new || (self.episode.is_some() && (
            self.mature_at.is_some_and(|at| now >= at)
            || self.rto_head_end.is_some()
            || (self.head_rescue && self.rwnd_stall)
            || self.latest.is_some_and(|(sent, end, _)| sent > now || (sent == now && end > hi))
        ))) {
            self.mark(now);
        }
    }

    #[cfg(test)]
    pub(super) fn acknowledge(
        &mut self, ack: TcpSeqNumber, prev_ack: TcpSeqNumber, now: Instant,
        board: &LabSackBoard, reports: [Option<(u32, u32)>; 3], mss: usize,
    ) {
        self.acknowledge_shared(ack, prev_ack, now, board, reports, mss, None, true);
    }

    pub(super) fn acknowledge_shared(
        &mut self, ack: TcpSeqNumber, prev_ack: TcpSeqNumber, now: Instant,
        board: &LabSackBoard, reports: [Option<(u32, u32)>; 3], mss: usize,
        journal: Option<&super::lab_delivery::Sampler>,
        timestamp_free: bool,
    ) {
        if ack < prev_ack {
            return;
        }
        if self.rto_scan_until.is_some_and(|end| ack.rack_endpoint_reached(end)) {
            self.rto_scan_until = None;
            self.rto_time_index = None;
        }
        if self.rto_head_end.is_some_and(|end| ack.rack_endpoint_reached(end)) {
            self.rto_head_end = None;
            self.rto_head_deadline = None;
        }
        if self.rto_first_repair.is_some_and(|end| ack.rack_endpoint_reached(end)) {
            self.rto_first_repair = None;
        }
        if self.head_rescue_probe.is_some_and(|seq| ack > seq) {
            self.head_rescue_probe = None;
        }
        if let Some(until) = self.until {
            if !ack.rack_endpoint_reached(until) { return; }
            // The old prefix is now retired. Process this ACK against the
            // tracked suffix immediately, including a partial or full ACK.
            self.until = None;
        }
        let clock = self.ack_profile.as_mut().and_then(|p| {
            p.seen += 1;
            (p.seen % 64 == 1).then_some(p.clock)
        });
        let begin = clock.map_or(0, |clock| clock());
        if self.episode.as_ref().is_some_and(|r| ack.rack_endpoint_reached(r.end)) {
            self.episode = None;
            self.reo_episodes = self.reo_episodes.saturating_sub(1);
            if self.reo_episodes == 0 {
                self.reo_gain = 1;
            }
        }
        // A first block below SND.UNA indicates duplicate delivery; widen only
        // while we have recently retransmitted, and bound the lifetime and ceiling.
        if reports[0].is_some_and(|(a, b)| {
            ack.duplicate_offsets(a, b).is_some_and(|(_, end)| {
                end.unsigned_abs() as usize <= mss.saturating_mul(32)
            })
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
            if rack_timing::delivery_time_evidence(now.total_micros(),x.sent.total_micros(),
                x.retries!=0,retrans_evidence,timestamp_free,min_rtt.map(|min|min.total_micros()))
                && best.is_none_or(|(time, end)| rack_timing::newer(x.sent.total_micros(), time.total_micros(), x.hi > end))
            {
                best = Some((x.sent, x.hi));
            }
        };
        let tracking_feedback = self.copy_loss_feedback.is_some();
        let mut feedback_sample = [0; 4];
        while self.tx.front().is_some_and(|x| x.lo.rack_whole_ack(x.hi,ack)) {
            let mut x = self.tx.pop_front().unwrap();
            #[cfg(feature = "repair-fec-experiment")]
            if x.retries != 0 {
                let bin = match x.first_fec_exposures { 0 => 0, 1..=3 => 1, 4..=7 => 2, 8..=15 => 3, _ => 4 };
                self.fec_retired_exposure[usize::from(x.retries >= 2)][bin] += 1;
            }
            if let Some(queue) = &mut self.send_queue {
                queue.front += 1;
            }
            if let Some(index)=self.rto_time_index.as_mut() { index.remove(&x); }
            self.repair_floor = self.repair_floor.saturating_sub(1);
            if tracking_feedback && !x.sacked {
                x.sample_feedback(&mut feedback_sample, Some(false),
                    #[cfg(feature = "repair-fec-experiment")] self.copy_loss_feedback.as_mut().map(|f| &mut f.cohorts));
            }
            if let Some(bits) = self.unsacked_bits.as_mut() { bits.pop(self.tx.len() + 1); }
            if let Some(index) = self.unsacked_index.as_mut() {
                index.ordinals.remove(&index.front);
                index.front += 1;
            }
            x.retire(&mut self.pipe_bytes, self.cache_pipe, x.len());
            if !x.sacked {
                bytes += x.len();
                consider(&x);
            }
        }
        if let Some(x) = self.tx.front_mut()
            && let Some(prefix)=x.lo.rack_partial_ack(x.hi,ack)
        {
            x.retire(&mut self.pipe_bytes, self.cache_pipe, prefix);
            if !x.sacked {
                bytes += prefix;
            }
            x.lo = ack;
        }
        self.update_copy_stall_head(ack, now);
        let mut fresh_sack = false;
        let sack_begin = clock.map_or(0, |clock| clock());
        let valid_board = reports.iter().any(Option::is_some) && board.ack == Some(ack);
        if (!valid_board || journal.is_some()) && let Some(history) = self.sack_history.as_mut() {
            // Do not reuse history across a gap in observation or a change of
            // accounting path.
            history.ack = None;
        }
        if valid_board {
            // The bounded scoreboard favors the oldest ranges. Record a fresh
            // valid report even if its farther block did not fit in the board.
            let high = self.tx.back().map_or(ack, |s| s.hi);
            let direct = reports.map(|r| r.and_then(|block| super::lab_sack_offsets(ack, high, block)));
            let spans = &board.spans[..board.len];
            let use_cursor = self.sack_cursor && journal.is_none();
            let extra = if use_cursor {
                direct.map(|r| r.filter(|&(lo, hi)| {
                    let i = spans.partition_point(|&(_, end)| end < hi);
                    i == spans.len() || spans[i].0 > lo
                }))
            } else {
                direct
            };
            let mut cursor = 0;
            #[cfg(feature = "repair-fec-experiment")]
            let mut cohorts = self.copy_loss_feedback.as_mut().map(|f| &mut f.cohorts);
            let mut observe = |x: &mut Segment| {
                if x.sacked || x.lo <= ack { return false; }
                let (a, b) = ((x.lo - ack) as u32, (x.hi - ack) as u32);
                let delivered = journal.map_or_else(
                    || {
                        let i = if use_cursor {
                            // Each iterator visits records in increasing sequence
                            // order, so the selected scoreboard interval only advances.
                            while cursor < spans.len() && spans[cursor].1 < b { cursor += 1; }
                            cursor
                        } else {
                            spans.partition_point(|&(_, hi)| hi < b)
                        };
                        (i < spans.len() && spans[i].0 <= a)
                            || extra.iter().flatten().any(|&(lo, hi)| lo <= a && b <= hi)
                    },
                    |obs| {
                        // Already-shared receipts stay set in this journal.
                        // Only a changed SACK can complete an unmarked record.
                        direct.iter().flatten().any(|&(lo, hi)| lo < b && a < hi)
                            && obs.has_receipt(x.lo, x.hi)
                    },
                );
                if delivered {
                    if tracking_feedback { x.sample_feedback(&mut feedback_sample, Some(false),
                    #[cfg(feature = "repair-fec-experiment")] cohorts.as_deref_mut()); }
                    fresh_sack = true;
                    if let Some(index)=self.rto_time_index.as_mut() { index.remove(x); }
                    bytes += x.mark_received(&mut self.pipe_bytes, self.cache_pipe);
                    consider(x);
                }
                delivered
            };
            if let Some(history) = self.sack_history.as_mut().filter(|_| use_cursor) {
                let mut work = [(0, 0); MAX_RECEIPT_WORK];
                let n = history.refresh(ack, spans, extra, &mut work);
                let mut end = 0;
                let bits = self.unsacked_bits.as_mut().expect("delta uses bitmap");
                for &(lo, hi) in &work[..n] {
                    let left = ack + lo as usize;
                    let right = ack + hi as usize;
                    // Use interval overlap, not containment: a newly covered
                    // byte can finish a record straddling an old SACK edge.
                    let begin = self.tx.partition_point(|x| x.hi <= left).max(end);
                    end = self.tx.partition_point(|x| x.lo < right).max(begin);
                    for i in begin..end {
                        if observe(&mut self.tx[i]) { bits.remove(self.tx.len(), i); }
                    }
                }
            } else if let Some(index) = self.unsacked_index.as_mut() {
                let front = index.front;
                index.ordinals.retain(|ordinal| !observe(&mut self.tx[(ordinal - front) as usize]));
            } else if let Some(bits) = self.unsacked_bits.as_mut() {
                rack_bitmap::scan_forward_receipts(&mut bits.words,bits.front,self.tx.len(),
                    |i|observe(&mut self.tx[i]));
            } else {
                for x in &mut self.tx { observe(x); }
            }
        }
        if let Some(feedback) = self.copy_loss_feedback.as_mut() {
            feedback.add(now, feedback_sample);
        }
        let sack_ns = clock.map_or(0, |clock| clock().saturating_sub(sack_begin));
        if fresh_sack && self.copy_stall_head.is_some() {
            self.copy_sack_progress = Some(now);
        }
        self.rto_reo_fack = fack;
        self.rto_reo_seen = reordered;
        if let Some((sent, end)) = best {
            if let Some(sample) = rack_timing::elapsed(now.total_micros(), sent.total_micros())
                && sample > 0
            {
                let rtt = Duration::from_micros(sample);
                self.min_rtt = Some(self.min_rtt.map_or(rtt, |v| v.min(rtt)));
                self.srtt = Some(self.srtt.map_or(rtt, |v|
                    Duration::from_micros(rack_timing::smooth_rtt(v.total_micros(), sample))));
                if self
                    .latest
                    .is_none_or(|(t, n, _)| rack_timing::newer(sent.total_micros(), t.total_micros(), end > n))
                {
                    self.latest = Some((sent, end, rtt));
                    self.last_rack_rtt = Some(rtt);
                }
            }
        }
        let prior = self.counts[3];
        let mark_begin = clock.map_or(0, |clock| clock());
        if self.episode.is_some() || self.mature_at.is_some() || self.ack_mark_pending()
            || reports.iter().any(Option::is_some)
        {
            if self.defer_ack_marks
                && self.rto_scan_until.is_none() && self.rto_head_end.is_none() && !self.head_rescue
                && self.episode.as_ref().is_none_or(|p| !p.prr)
            {
                self.ack_mark_counts[0] += 1;
                let first = *self.pending_ack_mark.get_or_insert(now);
                if rack_timing::elapsed(now.total_micros(), first.total_micros()).is_some_and(|t| t >= 250) {
                    self.mark(now);
                }
            } else {
                self.mark(now);
            }
        }
        let mark_ns = clock.map_or(0, |clock| clock().saturating_sub(mark_begin));
        if self.episode.as_ref().is_some_and(|p| p.prr) {
            let pipe = self.pipe();
            self.episode.as_mut().unwrap().acknowledge(
                bytes,
                pipe,
                ack > prev_ack && self.counts[3] == prior && !self.lost,
                mss,
            );
        }
        if let Some(clock) = clock {
            let total = clock().saturating_sub(begin);
            let stats = self.ack_profile.as_mut().unwrap();
            stats.samples += 1;
            for (acc, ns) in stats.ns.iter_mut().zip([total, sack_ns, mark_ns]) {
                *acc += ns;
            }
        }
    }

    pub(super) fn cached_pipe_enabled(&self) -> bool {
        self.cache_pipe
    }

    pub(super) fn enable_cached_pipe(&mut self) {
        if !self.cache_pipe {
            // Establish the invariant from the existing journal before any
            // incremental update uses it, even if the caller has records.
            self.pipe_bytes = self.scan_pipe();
            self.cache_pipe = true;
        }
    }

    pub(super) fn pipe(&self) -> usize {
        if self.cache_pipe { self.pipe_bytes } else { self.scan_pipe() }
    }

    fn scan_pipe(&self) -> usize {
        self.tx
            .iter()
            .filter(|x| !x.sacked && !x.lost)
            .map(Segment::len)
            .sum()
    }

    pub(super) fn mark(&mut self, now: Instant) -> bool {
        if self.rack_sack_threshold || self.head_rescue || self.loss_trace.is_some() {
            self.rto_time_index=None;
        }
        let mut newly_declared=false;
        if self.pending_ack_mark.take().is_some() { self.ack_mark_counts[1] += 1; }
        self.mature_at = None;
        self.lost = false;
        self.repair_floor = 0;
        if let Some(end) = self.rto_head_end {
            let (matches_head,lost,sacked)=self.tx.front().map_or((false,false,false),
                |x|(x.hi==end,x.lost,x.sacked));
            let (escalate,head_lost)=rack_timing::rto_head_state(
                self.rto_head_deadline.map(|at|at.total_micros()),now.total_micros(),
                matches_head,lost,sacked);
            if escalate {
                self.rto_head_end = None;
                self.rto_head_deadline = None;
                self.rto_head_escalations += 1;
                // The head escalation can force additional records beyond
                // the original prefix if the journal has since grown.
                self.rto_scan_until = self.tx.back().map(|x|x.hi);
                // Retry the head and up to three more unsacked segments.
                // These are not new loss declarations for Brutal's rate estimator.
                for x in self.tx.iter_mut().filter(|x| !x.sacked).take(4) {
                    if !x.lost && let Some(trace) = self.loss_trace.as_mut() { trace.record(now, x, 3); }
                    x.mark_lost(&mut self.pipe_bytes, self.cache_pipe);
                }
                if self.rto_time_index.is_some() { self.rebuild_rto_time_index(); }
            } else {
                self.mature_at = self.rto_head_deadline;
                self.lost = head_lost;
                return false;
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
                        Duration::from_micros(rack_timing::reorder_window(
                            min.total_micros(), srtt.total_micros(), self.reo_gain)),
                    )
                });
        if self.head_rescue && self.rwnd_stall && self.episode.as_ref().is_some_and(|ep| !ep.prr) {
            if let (Some(head), Some(min), Some(srtt), Some((_, _, recent))) =
                (self.tx.front_mut(), self.min_rtt, self.srtt, self.latest)
            {
                // A window-full sender has no later packet with which RACK
                // can prove loss of the first repair. Allow one paced retry,
                // accounting for the recently observed RTT and its floor.
                if head.retries == 1 && !head.lost && !head.sacked
                    && let Some(at)=rack_timing::head_rescue_deadline(head.sent.total_micros(),
                        min.total_micros(),srtt.total_micros(),recent.total_micros())
                        .map(Instant::from_micros)
                {
                    if at <= now {
                        if let Some(trace) = self.loss_trace.as_mut() { trace.record(now, head, 4); }
                        head.mark_lost(&mut self.pipe_bytes, self.cache_pipe);
                        let (total,event)=prr_accounting::charge_loss(self.declared_loss_bytes,head.len());
                        self.declared_loss_bytes=total;
                        newly_declared|=event;
                        self.head_rescues += 1;
                        self.head_rescue_probe = Some(head.lo);
                    } else {
                        self.mature_at = Some(at);
                    }
                }
            }
        }
        let head = self.tx.front().map(|x| x.lo);
        let len = self.tx.len();
        if self.defer_ack_marks
            && self.unsacked_bits.is_some()
            && self.rto_scan_until.is_none()
            && !self.rack_sack_threshold
            && !self.head_rescue
            && self.loss_trace.is_none()
        {
            self.send_queue
                .get_or_insert_with(|| Box::new(rack_queue::SendQueue::build(&self.tx)));
        } else {
            self.send_queue = None;
        }
        let scan_end = if self.send_queue.is_none()
            && self.unsacked_bits.is_some()
            && !self.scan_time_invalid
            && self.rto_scan_until.is_none()
        {
            // A segment first sent strictly after the latest delivered send
            // cannot be declared lost by this or any earlier RACK evidence.
            // Always include the head (which can be marked without evidence).
            // A preserved RTO can mark other segments by separate criteria;
            // keep scanning the whole journal on that path.
            evidence.map_or(len, |(latest, _, _, _)| {
                let (a,b)=self.tx.as_slices();
                rack_timing::frontier_split(a.len(),b.len(),
                    |i| a[i].first_sent <= latest, |i| b[i].first_sent <= latest)
            })
        } else { len };
        let mut earliest = usize::MAX;
        let mut mark_one = |i: usize, x: &mut Segment, later_sacked: usize| {
            if let Some((sent, end, rtt, reo)) = evidence {
                let reo = rack_timing::effective_reo(self.rack_sack_threshold,
                    self.reo_gain, later_sacked, reo.total_micros());
                // A newly delivered later transmission can also prove loss of
                // a retransmission, regardless of its previous retry count.
                if let Some((deadline, due)) = rack_timing::loss_timing(x.lost,
                    sent.total_micros(), x.sent.total_micros(), end > x.hi,
                    rtt.total_micros(), reo, now.total_micros())
                {
                    let at = Instant::from_micros(deadline);
                    if due {
                        if let Some(trace) = self.loss_trace.as_mut() { trace.record(now, x, 1); }
                        x.mark_lost(&mut self.pipe_bytes, self.cache_pipe);
                        self.counts[3] += 1;
                        let (total,event)=prr_accounting::charge_loss(self.declared_loss_bytes,x.len());
                        self.declared_loss_bytes=total;
                        newly_declared|=event;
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
            if x.lost {
                self.lost = true;
                earliest = earliest.min(i);
            }
        };
        if let Some(queue) = &mut self.send_queue {
            let (floor, future) = queue.mark(&mut self.tx, evidence, now, mark_one);
            self.mature_at = future;
            self.lost = floor.is_some();
            self.repair_floor = floor.unwrap_or(0);
            return newly_declared;
        }
        if let Some(index) = self.rto_time_index.as_mut() {
            // Uniform REO in the time-only mode: among ordered pending keys,
            // deadlines are monotone. A future or unreachable deadline
            // precludes every later time; equal-time evidence still uses
            // the original serial comparison for each record.
            let mut future=None;
            let mut valid=true;
            let known_floor=index.lost.first().map(|id|
                self.tx.binary_search_by_key(id,|x|x.record_id).ok().filter(|&i| {
                    self.tx[i].lost && !self.tx[i].sacked
                }));
            if known_floor==Some(None) { valid=false; }
            index.due.clear();
            if valid && let Some((latest,end,rtt,reo))=evidence {
                for &key in &index.pending {
                    let (sent,id)=key;
                    let Some((at,due))=rack_timing::indexed_time_candidate(sent,latest.total_micros(),rtt.total_micros(),reo.total_micros(),now.total_micros()) else { break; };
                    let Ok(i)=self.tx.binary_search_by_key(&id,|x|x.record_id) else {valid=false;break;};
                    let x=&self.tx[i];
                    if x.sacked || x.lost || x.sent.total_micros()!=sent {valid=false;break;}
                    // A later transmission cannot be evidence for itself. At
                    // an equal clock tick, retain the TCP serial tie-break.
                    if sent==latest.total_micros() && !(end>x.hi) { continue; }
                    if !due {
                        future=Some(Instant::from_micros(at));
                        break;
                    }
                    index.due.push((key,i));
                }
            }
            if valid {
                let mut floor=known_floor.flatten();
                for (key,i) in index.due.drain(..) {
                    mark_one(i,&mut self.tx[i],0);
                    index.pending.remove(&key);
                    index.lost.insert(key.1);
                    floor=Some(floor.map_or(i,|old|old.min(i)));
                }
                // mark_one only runs genuinely due records. The first pending
                // future deadline is exact; already lost records require no visit.
                drop(mark_one);
                if let Some(at)=future { self.mature_at=Some(self.mature_at.map_or(at,|old|old.min(at))); }
                self.lost=floor.is_some();
                self.repair_floor=floor.unwrap_or(0);
                return newly_declared;
            }
            // Fail closed to the original full scan if an indexed record
            // cannot be resolved. No classification was applied yet.
            self.rto_time_index=None;
        }
        if let Some(index) = self.unsacked_index.as_ref() {
            let len = self.tx.len();
            for (later_unsacked, ordinal) in index.ordinals.iter().rev().enumerate() {
                let i = (ordinal - index.front) as usize;
                mark_one(i, &mut self.tx[i], len - 1 - i - later_unsacked);
            }
        } else if let Some(bits) = self.unsacked_bits.as_ref() {
            rack_bitmap::scan_reverse(&bits.words, bits.front, len, scan_end, |i, later_sacked| {
                mark_one(i, &mut self.tx[i], later_sacked);
            });
        } else {
            let mut later_sacked = 0;
            for (i, x) in self.tx.iter_mut().enumerate().rev() {
                if x.sacked {
                    later_sacked += 1;
                } else {
                    mark_one(i, x, later_sacked);
                }
            }
        }
        if earliest != usize::MAX {
            // Any omitted records were SACKed or later than the scan frontier.
            self.repair_floor = earliest;
        }
        newly_declared
    }

    pub(super) fn force_head(&mut self) -> bool {
        if let Some(x) = self.tx.front_mut().filter(|x| !x.sacked && !x.lost && x.retries == 0) {
            if let Some(index)=self.rto_time_index.as_mut() { index.remove(x); }
            x.mark_lost(&mut self.pipe_bytes, self.cache_pipe);
            if let Some(index)=self.rto_time_index.as_mut() { index.insert(x); }
            if let Some(queue) = &mut self.send_queue {
                queue.note_loss(0);
            }
            self.lost = true;
            self.repair_floor = 0;
            self.declared_loss_bytes=prr_accounting::charge_loss(self.declared_loss_bytes,x.len()).0;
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
    /// The exception is strictly for the already-declared lost SND.UNA.
    pub(super) fn lost_head_with_credit(
        &self, ack: TcpSeqNumber, win: usize, credit: usize,
    ) -> Option<(TcpSeqNumber, usize)> {
        self.episode.as_ref()?;
        self.tx.front().filter(|x| {
            x.lo == ack && x.lost && !x.sacked && ack.rack_window(x.lo,x.len(),win) && x.len() <= credit
        }).map(|x| (x.lo, x.len()))
    }

    /// Only the ordinary model-window recovery path may skip a lost
    /// record whose payload is not resident. RTO head exceptions and PRR
    /// retain their ordering; this is a read-only candidate selection.
    #[cfg(feature = "std")]
    pub(super) fn storage_regular_recovery(&self)->bool{
        self.until.is_none() && self.rto_head_end.is_none() && self.rto_first_repair.is_none()
            && self.lost && self.episode.as_ref().is_none_or(|p|!p.prr)
    }
    #[cfg(feature = "std")]
    pub(super) fn next_resident_with_credit(
        &self,ack:TcpSeqNumber,win:usize,credit:usize,
        mut ready:impl FnMut(TcpSeqNumber,usize)->bool,
    )->Option<(TcpSeqNumber,usize)>{
        if !self.storage_regular_recovery() || !self.in_recovery() || credit==0{return None;}
        self.tx.range(self.repair_floor..)
            .filter(|x|x.lost&&!x.sacked&&ack.rack_window(x.lo,x.len(),win)&&x.len()<=credit)
            .find(|x|ready(x.lo,x.len())).map(|x|(x.lo,x.len()))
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
                rack_timing::rto_first_allowed(x.lo==ack,x.hi==end,x.lost,x.sacked,ack.rack_window(x.lo,x.len(),win))
            }).map(|x| (x.lo, x.len()));
        }
        if credit == 0 || !self.lost {
            return None;
        }
        let x = self.tx.range(self.repair_floor..).find(|x| x.lost && !x.sacked)?;
        (ack.rack_window(x.lo,x.len(),win) && x.len() <= credit).then_some((x.lo, x.len()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "repair-fec-experiment")]
    #[test]
    fn original_loss_cohorts_wait_for_resolved_older_transmissions() {
        let mut cohorts = OriginalLossCohorts::default();
        let older = Instant::from_millis(0);
        let newer = Instant::from_millis(500);
        for _ in 0..1000 { cohorts.note_sent(older); }
        for _ in 0..1000 { cohorts.note_sent(newer); }
        for _ in 0..900 { cohorts.resolve(older, Some(false)); }
        for _ in 0..900 { cohorts.resolve(newer, Some(false)); }
        for _ in 0..100 { cohorts.resolve(newer, Some(true)); }
        // Instantaneous resolution-order samples undercount the earlier
        // lost packets. No falsely low estimate from the newer cohort.
        assert_eq!(cohorts.estimate(Instant::from_millis(1000)), None);
        for _ in 0..100 { cohorts.resolve(older, Some(true)); }
        assert_eq!(cohorts.estimate(Instant::from_millis(1000)), Some(100_000));
        // Duplicate or late resolutions must not inflate the cohort.
        cohorts.resolve(older, Some(true));
        assert_eq!(cohorts.estimate(Instant::from_millis(1000)), Some(100_000));
        assert_eq!(cohorts.estimate(Instant::from_millis(10_000)), None);
    }

    #[cfg(feature = "repair-fec-experiment")]
    #[test]
    fn original_loss_cohorts_exclude_ambiguous_attempts_and_open_bin() {
        let mut cohorts = OriginalLossCohorts::default();
        let now = Instant::from_millis(100);
        for _ in 0..300 { cohorts.note_sent(now); }
        for _ in 0..180 { cohorts.resolve(now, Some(false)); }
        for _ in 0..20 { cohorts.resolve(now, Some(true)); }
        for _ in 0..100 { cohorts.resolve(now, None); }
        assert_eq!(cohorts.estimate(Instant::from_millis(499)), None);
        assert_eq!(cohorts.estimate(Instant::from_millis(500)), Some(100_000));
        // A newer still-open cohort cannot corrupt old resolved estimates.
        cohorts.note_sent(Instant::from_millis(600));
        assert_eq!(cohorts.estimate(Instant::from_millis(700)), Some(100_000));
        assert_eq!(cohorts.estimate(Instant::from_millis(100)), None);
    }

    fn ms(n: i64) -> Instant {
        Instant::from_millis(n)
    }


    #[test]
    fn renegable_rto_replays_old_sack_and_accepts_only_fresh_sack_across_wrap() {
        for bitmap in [false,true] {
            let mut e = Engine { renegable_replay_on_rto:true, cache_pipe:true,
                unsacked_bits:bitmap.then(Box::default), sack_cursor:bitmap,
                sack_history:bitmap.then(Box::default), unsacked_index:(!bitmap).then(Box::default),
                defer_ack_marks:true,..Engine::default() };
            let base=TcpSeqNumber(i32::MAX-150);
            let high=base+400;
            for i in 0..4 {
                let lo=base+i*100;
                e.sent(lo,lo+100,lo,ms(1),base);
            }
            #[cfg(feature = "std")]
            assert_eq!(e.storage_resolved_ranges(base,0,400),None);
            let wire=|n:usize|(base+n).0 as u32;
            let mut board=LabSackBoard::default();
            let reports=[Some((wire(100),wire(400))),None,None];
            board.observe_offsets(base,high,[Some((100,400)),None,None]);
            e.acknowledge(base,base,ms(301),&board,reports,100);
            assert!(e.tx[1].sacked && e.tx[2].sacked && e.tx[3].sacked);
            let old_id=e.tx[1].record_id;
            assert!(e.replay_renegable_rto(base,high,400));
            board.clear();
            assert!(e.has_head(base));
            assert_eq!(e.pipe(),0);
            assert_eq!(e.declared_loss_bytes,0);
            assert_eq!(e.preserved_rtos,0);
            assert!(e.tx.iter().all(|x|!x.sacked && x.lost));
            #[cfg(feature = "std")]
            assert_eq!(e.storage_resolved_ranges(base,0,400),Some(vec![(0,100),(100,200),(200,300),(300,400)]));
            assert_ne!(e.tx[1].record_id,old_id);
            assert_eq!(e.next_with_credit(base,400,400),Some((base,100)));
            e.sent(base,base+100,high,ms(1000),base);
            assert_eq!(e.pipe(),100);
            // Only the last record is freshly SACKed. Old advisory receipts
            // for the middle records cannot suppress their retranmission.
            let reports=[Some((wire(300),wire(400))),None,None];
            board.observe_offsets(base,high,[Some((300,400)),None,None]);
            e.acknowledge(base,base,ms(1300),&board,reports,100);
            assert!(e.tx[3].sacked);
            #[cfg(feature = "std")]
            assert_eq!(e.storage_resolved_ranges(base,0,400),Some(vec![(0,100),(100,200),(200,300)]));
            assert!(!e.tx[1].sacked && !e.tx[2].sacked);
            assert_eq!(e.next_with_credit(base,400,400),Some((base+100,100)));
            e.sent(base+100,base+200,high,ms(1301),base);
            e.sent(base+200,base+300,high,ms(1302),base);
            e.acknowledge(high,base,ms(1602),&board,[None;3],100);
            assert_eq!(e.pipe(),0);
            assert!(e.tx.is_empty());
            assert!(!e.in_recovery());
        }
    }

    #[test]
    fn silent_tail_batches_multiple_unconfirmed_repairs_without_waiting_for_head_ack() {
        let mut e = Engine::default();
        let lo = TcpSeqNumber(100);
        for i in 0..3 {
            let seq = lo + i * 100;
            e.sent(seq, seq + 100, seq, ms(0), lo);
        }
        // Only the first and third original packets needed a normal retry.
        e.sent(lo, lo + 100, lo + 300, ms(300), lo);
        e.sent(lo + 200, lo + 300, lo + 300, ms(310), lo);
        let q = e.recovery_tail_candidates(lo, 300, Duration::from_millis(600));
        assert_eq!(q.len(), 2);
        assert_eq!((q[0].seq,q[0].due),(lo,ms(900)));
        assert_eq!((q[1].seq,q[1].due),(lo+200,ms(910)));
        assert!(e.recovery_tail_candidate_valid(q[0],lo,300));
        assert!(e.recovery_tail_candidate_valid(q[1],lo,300));
        e.recovery_tail_probe_sent(q[0]);
        assert!(!e.recovery_tail_candidate_valid(q[0],lo,300));
        assert!(e.recovery_tail_candidate_valid(q[1],lo,300));
        assert_eq!(e.recovery_tail_candidates(lo,300,Duration::from_millis(600)).len(),1);
    }

    #[test]
    fn recovery_tail_batch_omits_unreachable_probe_deadlines() {
        let mut e=Engine::default();
        let ack=TcpSeqNumber(100);
        let high=ack+200;
        e.sent(ack,ack+100,ack,ms(0),ack);
        e.sent(ack+100,high,ack+100,ms(1),ack);
        e.sent(ack,ack+100,high,Instant::from_micros(i64::MAX-5),ack);
        e.sent(ack+100,high,high,Instant::from_micros(i64::MAX-10),ack);
        let candidates=e.recovery_tail_candidates(ack,200,Duration::from_micros(10));
        assert_eq!(candidates.len(),1);
        assert_eq!(candidates[0].seq,ack+100);
        assert_eq!(candidates[0].due,Instant::from_micros(i64::MAX));
    }

    #[test]
    fn stale_tail_probe_rejected_when_normal_retry_has_same_clock_tick() {
        let mut e = Engine::default();
        let lo = TcpSeqNumber(i32::MAX-40);
        e.sent(lo,lo+100,lo,ms(0),lo);
        e.sent(lo,lo+100,lo+100,ms(300),lo);
        let p=e.recovery_tail_candidates(lo,100,Duration::from_millis(600))[0];
        assert!(e.recovery_tail_candidate_valid(p,lo,100));
        // Two successful emissions can have the same polling timestamp.
        // A queued probe belongs to the older ordinary attempt.
        e.sent(lo,lo+100,lo+100,ms(300),lo);
        assert!(!e.recovery_tail_candidate_valid(p,lo,100));
        e.recovery_tail_probe_sent(p);
        // A stale completion must not suppress the current record's probe.
        assert!(e.recovery_tail_head(lo,100).is_some());
    }

    #[test]
    fn stale_tail_probe_rejected_after_saturated_retry_with_equal_time() {
        let mut e=Engine::default();
        let lo=TcpSeqNumber(100);
        e.sent(lo,lo+100,lo,ms(0),lo);
        e.sent(lo,lo+100,lo+100,ms(300),lo);
        // Fault-injected counter boundary; successful attempts may share a
        // polling timestamp. A saturated retry count is not an identity.
        e.tx[0].retries=u8::MAX;
        let old=e.recovery_tail_candidates(lo,100,Duration::from_millis(600))[0];
        assert!(e.recovery_tail_candidate_valid(old,lo,100));
        e.sent(lo,lo+100,lo+100,ms(300),lo);
        assert!(!e.recovery_tail_candidate_valid(old,lo,100));
        e.recovery_tail_probe_sent(old);
        assert!(e.recovery_tail_head(lo,100).is_some());
    }

    #[test]
    fn fallback_and_wire_reuse_do_not_match_old_repair_identity() {
        let mut e=Engine::default();
        let lo=TcpSeqNumber(-40);
        let hi=lo+100;
        e.sent(lo,hi,lo,ms(0),lo);
        let (_,old)=e.exact_repair_record(lo,100).unwrap();
        let mut copies=super::super::lab_brutal::RepairCopies::new(2,Duration::from_millis(8),Duration::from_millis(1000));
        copies.arm_record(lo,100,lo,2,old,ms(100),None);
        assert_eq!(copies.pending.len(),1);
        e.sent(lo,hi,hi,ms(100),lo);
        let probe=e.recovery_tail_candidates(lo,100,Duration::from_millis(600))[0];
        assert!(e.repair_record_matches(lo,100,old));
        e.sent(lo,hi,hi,ms(101),lo);
        // Normal retries do not cancel the still-useful copy train.
        assert!(e.repair_record_matches(lo,100,old));
        copies.prune(ms(102),|t|e.repair_record_matches(t.seq,t.len,t.record_id));
        assert_eq!(copies.pending.len(),1);
        e.rto(lo,hi);
        let mut board=LabSackBoard::default();
        board.observe(hi,hi,[None;3]);
        e.acknowledge(hi,lo,ms(200),&board,[None;3],100);
        // Fault-injected reuse of wire coordinates after an entire wrap.
        e.sent(lo,hi,lo,ms(0),lo);
        e.sent(lo,hi,hi,ms(100),lo);
        let (_,new)=e.exact_repair_record(lo,100).unwrap();
        assert_ne!(old,new);
        assert!(!e.repair_record_matches(lo,100,old));
        assert!(e.repair_record_matches(lo,100,new));
        copies.prune(ms(201),|t|e.repair_record_matches(t.seq,t.len,t.record_id));
        assert!(copies.pending.is_empty());
        assert_eq!(copies.stats[6],2);
        assert!(!e.recovery_tail_candidate_valid(probe,lo,100));
        e.recovery_tail_probe_sent(probe);
        assert!(e.recovery_tail_head(lo,100).is_some());
    }

    #[test]
    fn identity_exhaustion_does_not_disable_normal_repairs() {
        let mut e=Engine {identity_counter:u64::MAX-1,..Engine::default()};
        let lo=TcpSeqNumber(100);
        let hi=lo+100;
        e.sent(lo,hi,lo,ms(0),lo);
        assert_eq!(e.exact_repair_record(lo,100),Some((1,u64::MAX)));
        e.sent(lo,hi,hi,ms(100),lo);
        assert!(e.recovery_tail_candidates(lo,100,Duration::from_millis(600)).is_empty());
        assert!(e.repair_record_matches(lo,100,u64::MAX));
        e.sent(hi,hi+100,hi,ms(101),lo);
        assert_eq!(e.exact_repair_record(hi,100),Some((1,0)));
        assert!(!e.repair_record_matches(hi,100,0));
        assert!(e.force_head()==false); // previously retransmitted head remains tracked
        assert_eq!(e.tx.len(),2);
    }

    #[test]
    fn stale_tail_probe_beyond_serial_half_space_is_rejected() {
        let mut e=Engine::default();
        let ack=TcpSeqNumber(5);
        e.sent(ack,ack+100,ack,ms(0),ack);
        let p=RecoveryTailProbe {seq:ack+i32::MAX as usize,len:1,sent:ms(0),due:ms(1),retries:0,attempt_id:1};
        assert!(!e.recovery_tail_candidate_valid(p,ack,100));
    }

    #[test]
    fn rack_admission_rejects_unrepresentable_and_discontinuous_records() {
        let base=TcpSeqNumber(i32::MAX-40);
        for (lo,hi) in [(base+100,base+100),(base+200,base+300),(base+100,TcpSeqNumber(base.0.wrapping_add(i32::MIN)))] {
            let mut e=Engine::default();
            e.enable_cached_pipe();
            e.sent(base,base+100,base,ms(0),base);
            assert_eq!(e.pipe(),100);
            e.sent(lo,hi,lo,ms(1),base);
            assert_eq!(e.first_fallback.unwrap()[0],5);
            assert!(e.tx.is_empty());
            assert_eq!(e.pipe(),0);
        }
    }

    #[test]
    fn rack_partial_ack_keeps_exact_suffix_and_retry_identity_across_wrap() {
        for base in [TcpSeqNumber(i32::MAX-30),TcpSeqNumber(-30)] {
            let mut e=Engine::default();
            e.enable_cached_pipe();
            e.sent(base,base+100,base,ms(0),base);
            e.sent(base,base+100,base+100,ms(300),base);
            let probe=e.recovery_tail_candidates(base,100,Duration::from_millis(600))[0];
            e.acknowledge(base+40,base,ms(400),&LabSackBoard::default(),[None;3],100);
            assert_eq!(e.pipe(),60);
            assert_eq!(e.tx.front().unwrap().lo,base+40);
            assert_eq!(e.tx.front().unwrap().hi,base+100);
            assert_eq!(e.tx.front().unwrap().sent,ms(300));
            assert_eq!(e.next_exact_retransmit_number(base+40,60),Some(2));
            assert_eq!(e.next_exact_retransmit_number(base,100),None);
            assert!(!e.recovery_tail_candidate_valid(probe,base+40,60));
            e.acknowledge(base+100,base+40,ms(500),&LabSackBoard::default(),[None;3],100);
            assert!(e.tx.is_empty());
            assert_eq!(e.pipe(),0);
        }
    }

    #[test]
    fn silent_head_retry_remains_probe_eligible_after_recovery_episode() {
        let mut e = Engine::default();
        let lo = TcpSeqNumber(100);
        e.sent(lo, lo + 100, lo, ms(0), lo);
        assert_eq!(e.recovery_tail_head(lo, 100), None);
        e.sent(lo, lo + 100, lo + 100, ms(300), lo);
        assert!(!e.in_recovery());
        assert_eq!(e.recovery_tail_head(lo, 100), Some((lo, 100, ms(300))));
        assert_eq!(e.recovery_tail_head(lo, 99), None);
    }

    #[test]
    fn repair_lower_bound_tracks_ack_and_is_invalidated_by_new_older_loss() {
        for bitmap in [false, true] {
            let start = TcpSeqNumber(i32::MAX - 90);
            let mut e = Engine { defer_ack_marks: true, unsacked_bits: bitmap.then(|| Box::default()), ..Engine::default() };
            for i in 0..150 {
                let lo = start + i * 100;
                e.sent(lo, lo + 100, lo, ms(i as i64), start);
            }
            let high = start + 15_000;
            e.enter_model_window(high);
            e.tx[111].lost = true;
            e.tx[130].lost = true;
            e.mark(ms(300));
            assert_eq!(e.repair_floor, 111);
            assert_eq!(e.next_with_credit(start, 15_000, 100), Some((start + 11_100, 100)));
            let ack = start + 6600;
            e.acknowledge(ack, start, ms(301), &LabSackBoard::default(), [None; 3], 100);
            assert_eq!(e.repair_floor, 45);
            e.tx[45].lost = false; // a successful normal re-send cleared the flag
            assert_eq!(e.next_with_credit(ack, 15_000, 100), Some((start + 13_000, 100)));
            assert!(e.force_head());
            assert_eq!(e.repair_floor, 0);
            assert_eq!(e.next_with_credit(ack, 15_000, 100), Some((ack, 100)));
        }
    }

    #[test]
    fn appending_new_data_preserves_rack_state_and_still_services_due_timers() {
        let seq = TcpSeqNumber(i32::MAX - 80);
        for bitmap in [false, true] {
            let make = || {
                let mut e = Engine {
                    cache_pipe: true,
                    unsacked_bits: bitmap.then(|| Box::default()),
                    ..Engine::default()
                };
                e.sent(seq, seq + 100, seq, ms(0), seq);
                e.sent(seq + 100, seq + 200, seq + 100, ms(10), seq);
                e.min_rtt = Some(Duration::from_millis(100));
                e.srtt = e.min_rtt;
                e.latest = Some((ms(10), seq + 200, Duration::from_millis(100)));
                e.mark(ms(110));
                e.enter_model_window(seq + 200);
                e
            };
            let mut fast = make();
            let mut reference = make();
            assert_eq!(fast.due(), Some(ms(125)));
            for (i, now) in [110, 124, 125, 126].into_iter().enumerate() {
                let lo = seq + 200 + i * 100;
                fast.sent(lo, lo + 100, lo, ms(now), seq);
                reference.sent(lo, lo + 100, lo, ms(now), seq);
                reference.mark(ms(now)); // Old unconditional recovery scan.
                assert_eq!(fast.pipe(), reference.pipe());
                assert_eq!(fast.due(), reference.due());
                assert_eq!(fast.counts, reference.counts);
                assert_eq!(fast.declared_loss_bytes, reference.declared_loss_bytes);
                assert_eq!(fast.next_with_credit(seq, 2000, 2000),
                           reference.next_with_credit(seq, 2000, 2000));
            }
            assert_eq!(fast.next_with_credit(seq, 2000, 2000), Some((seq, 100)));
        }
    }

    #[test]
    fn ack_batch_updates_sack_now_but_settles_loss_before_egress() {
        let seq = TcpSeqNumber(i32::MAX - 32);
        let mut e = Engine { defer_ack_marks: true, cache_pipe: true,
            rack_sack_threshold: true, ..Engine::default() };
        for k in 0..5 {
            let lo = seq + k * 100;
            e.sent(lo, lo + 100, lo, ms(20 * k as i64), seq);
        }
        let mut board = LabSackBoard::default();
        for k in [2, 3, 4] {
            let reports = [Some(((seq + k * 100).0 as u32, (seq + k * 100 + 100).0 as u32)), None, None];
            board.observe(seq, seq + 500, reports);
            e.acknowledge(seq, seq, Instant::from_micros(200_000 + k as i64 * 10), &board, reports, 100);
        }
        assert_eq!(e.pipe(), 200);
        assert!(e.ack_mark_pending());
        assert!(!e.has_loss());
        assert!(e.flush_ack_mark(ms(201)));
        assert!(e.has_loss());
        assert!(!e.ack_mark_pending());
        assert_eq!(e.ack_mark_counts, [3, 1]);
        assert!(!e.flush_ack_mark(ms(202)));

        let reports = [Some(((seq + 300).0 as u32, (seq + 500).0 as u32)), None, None];
        e.acknowledge(seq, seq, ms(205), &board, reports, 100);
        assert!(e.ack_mark_pending());
        e.acknowledge(seq, seq, Instant::from_micros(205_250), &board, reports, 100);
        assert!(!e.ack_mark_pending());
        assert_eq!(e.ack_mark_counts, [5, 2]);
    }

    #[test]
    fn a_settled_rto_does_not_permanently_disable_ack_mark_batching() {
        let start=TcpSeqNumber(i32::MAX-80);
        let high=start+100;
        let mut e=Engine{defer_ack_marks:true,preserve_on_rto:true,..Engine::default()};
        e.sent(start,high,start,ms(0),start);
        assert!(e.preserve_rto(start,high,1000,false,ms(400),None));
        e.sent(start,high,high,ms(400),start);
        e.acknowledge(high,start,ms(700),&LabSackBoard::default(),[None;3],100);
        assert_eq!(e.preserved_rtos,1);
        let new_high=high+300;
        for k in 0..3 {
            let lo=high+k*100;
            e.sent(lo,lo+100,lo,ms(710+k as i64),high);
        }
        let mut board=LabSackBoard::default();
        let reports=[Some(((high+200).0 as u32,new_high.0 as u32)),None,None];
        board.observe(high,new_high,reports);
        e.acknowledge(high,high,ms(1050),&board,reports,100);
        assert!(e.ack_mark_pending(),"completed RTO must not disable ordinary batching forever");
    }

    #[test]
    fn retiring_preserved_rto_prefix_restores_ack_coalescing_and_safe_frontier() {
        for start in [TcpSeqNumber(i32::MAX-180),TcpSeqNumber(-180)] {
            for age in [false,true] {
                let make = |bitmap:bool| Engine { defer_ack_marks:true,cache_pipe:true,
                    unsacked_bits:bitmap.then(Box::default),preserve_on_rto:true,
                    rack_rto_age:age,..Engine::default() };
                let mut fast=make(true);
                let mut full=make(false);
                let old_high=start+400;
                let new_high=start+800;
                for e in [&mut fast,&mut full] {
                    for k in 0..4 {
                        let lo=start+k*100;
                        e.sent(lo,lo+100,lo,ms(k as i64),start);
                    }
                    assert!(e.preserve_rto(start,old_high,2000,false,ms(400),
                        Some(Duration::from_millis(300))));
                    assert_eq!(e.rto_scan_until,Some(old_high));
                    for k in 4..8 {
                        let lo=start+k*100;
                        e.sent(lo,lo+100,lo,ms(410+k as i64),start);
                    }
                    let partial=start+200;
                    e.acknowledge(partial,start,ms(450),&LabSackBoard::default(),[None;3],100);
                    assert_eq!(e.rto_scan_until,Some(old_high));
                    assert_eq!(e.ack_mark_counts,[0,0]);
                    assert!(e.tx.iter().take(2).any(|x|x.lost));
                    let mut board=LabSackBoard::default();
                    let reports=[Some(((start+600).0 as u32,(start+700).0 as u32)),None,None];
                    board.observe(old_high,new_high,reports);
                    e.acknowledge(old_high,partial,ms(730),&board,reports,100);
                    assert_eq!(e.rto_scan_until,None);
                    assert_eq!(e.preserved_rtos,1);
                    assert!(e.ack_mark_pending());
                    assert_eq!(e.ack_mark_counts,[1,0]);
                    e.flush_ack_mark(ms(731));
                    assert_eq!(e.ack_mark_counts,[1,1]);
                }
                for time in [732,800,900] {
                    fast.mark(ms(time));
                    full.mark(ms(time));
                    assert_eq!(fast.pipe(),full.pipe());
                    assert_eq!(fast.lost,full.lost);
                    assert_eq!(fast.repair_floor,full.repair_floor);
                    assert_eq!(fast.due(),full.due());
                    assert_eq!(fast.declared_loss_bytes,full.declared_loss_bytes);
                    assert!(fast.tx.iter().zip(&full.tx).all(|(a,b)|a.lost==b.lost));
                }
                // Non-preserving fallback discards the journal and marker,
                // but does not rewrite historical RTO statistics.
                assert!(fast.preserve_rto(old_high,new_high,2000,false,ms(1000),None));
                assert_eq!(fast.rto_scan_until,Some(new_high));
                fast.rto(old_high,new_high);
                assert_eq!(fast.rto_scan_until,None);
                assert_eq!(fast.preserved_rtos,2);
            }
        }
    }

    #[test]
    fn bitmap_rack_keeps_later_sack_threshold_when_skipping_newer_transmissions() {
        let seq = TcpSeqNumber(i32::MAX - 180);
        for preserved in [false, true] {
            let make = |bitmap| {
                let mut e = Engine {
                    cache_pipe: true,
                    rack_sack_threshold: true,
                    unsacked_bits: if bitmap { Some(Box::default()) } else { None },
                    ..Engine::default()
                };
                for k in 0..150 {
                    let lo = seq + k * 100;
                    e.sent(lo, lo + 100, lo, ms(k as i64), seq);
                }
                let ack = seq + 300;
                e.acknowledge(ack, seq, ms(160), &LabSackBoard::default(), [None; 3], 100);
                // Model selective receipts for retransmitted records, which
                // need not update the latest non-ambiguous send timestamp.
                for k in [70, 90, 132] {
                    e.tx[k].sacked = true;
                    e.pipe_bytes -= e.tx[k].len();
                    if let Some(bits) = e.unsacked_bits.as_mut() { bits.remove(e.tx.len(), k); }
                }
                e.latest = Some((ms(64), seq + 6500, Duration::from_millis(100)));
                e.min_rtt = Some(Duration::from_millis(100));
                e.srtt = e.min_rtt;
                if preserved {
                    e.preserved_rtos = 1;
                    e.rto_scan_until = e.tx.back().map(|x|x.hi);
                    e.tx[141].lost = true;
                    e.pipe_bytes -= e.tx[141].len();
                }
                e
            };
            let mut full = make(false);
            let mut fast = make(true);
            let ack = seq + 300;
            for now in [160, 164, 190] {
                fast.mark(ms(now));
                full.mark(ms(now));
                assert_eq!(fast.pipe(), full.pipe());
                assert_eq!(fast.due(), full.due());
                assert_eq!(fast.counts, full.counts);
                assert_eq!(fast.declared_loss_bytes, full.declared_loss_bytes);
                assert_eq!(fast.lost, full.lost);
                assert!(fast.tx.iter().zip(&full.tx).all(|(a,b)| a.lost == b.lost));
            }
            assert!(fast.tx[60].lost);
            fast.enter_model_window(seq + 15_000);
            full.enter_model_window(seq + 15_000);
            assert_eq!(fast.next_with_credit(ack, 20_000, 20_000),
                       full.next_with_credit(ack, 20_000, 20_000));
        }
    }

    #[test]
    fn lost_head_exception_respects_the_remaining_window_and_never_sends_new_data() {
        let seq = TcpSeqNumber(100);
        let mut e = Engine::default();
        e.sent(seq, seq + 100, seq, ms(0), seq);
        e.enter_model_window(seq + 100);
        assert_eq!(e.lost_head_with_credit(seq, 100, 100), None);
        assert!(e.force_head());
        assert_eq!(e.lost_head_with_credit(seq, 99, 100), None);
        assert_eq!(e.lost_head_with_credit(seq, 100, 99), None);
        assert_eq!(e.lost_head_with_credit(seq + 1, 100, 100), None);
        assert_eq!(e.lost_head_with_credit(seq, 100, 100), Some((seq, 100)));
    }

    #[test]
    fn copy_feedback_clock_rollback_cannot_erase_a_newer_bucket() {
        let mut f=CopyLossFeedback::default();
        f.add(ms(2000),[127,1,0,0]);
        // A backwards timestamp aliases the same modulo-four bucket.
        f.add(ms(0),[0,128,0,0]);
        assert_eq!(f.snapshot(ms(0)),(None,[0;4],[127,129,0,0]));
        assert_eq!(f.snapshot(ms(2000)),(Some(7813),[127,1,0,0],[127,129,0,0]));
        f.add(ms(2500),[128,0,0,0]);
        assert_eq!(f.snapshot(ms(2500)),(Some(3906),[255,1,0,0],[255,129,0,0]));
    }

    #[test]
    fn copy_feedback_ack_history_preserves_newer_samples_across_clock_rollback() {
        let start=TcpSeqNumber(i32::MAX-40);
        let middle=start+12_800;
        let high=middle+12_800;
        let mut e=Engine {copy_loss_feedback:Some(Box::default()),..Engine::default()};
        for i in 0..128 {
            let lo=start+i*100;
            e.sent(lo,lo+100,lo,ms(0),start);
        }
        e.acknowledge(middle,start,ms(2000),&LabSackBoard::default(),[None;3],100);
        assert_eq!(e.copy_loss_feedback.as_ref().unwrap().snapshot(ms(2000)),
            (Some(0),[128,0,0,0],[128,0,0,0]));
        // Confirm a second flight after a rolled-back clock observation.
        for i in 0..128 {
            let lo=middle+i*100;
            e.sent(lo,lo+100,lo,ms(0),middle);
        }
        e.acknowledge(high,middle,ms(0),&LabSackBoard::default(),[None;3],100);
        e.acknowledge(high,high,ms(0),&LabSackBoard::default(),[None;3],100);
        let f=e.copy_loss_feedback.as_ref().unwrap();
        assert_eq!(f.snapshot(ms(0)),(None,[0;4],[256,0,0,0]));
        assert_eq!(f.snapshot(ms(2000)),(Some(0),[128,0,0,0],[256,0,0,0]));
    }

    #[test]
    fn copy_feedback_wide_denominator_keeps_the_exact_ratio() {
        let mut f=CopyLossFeedback::default();
        f.add(ms(0),[u64::MAX,0,0,0]);
        f.add(ms(500),[0,u64::MAX,0,0]);
        assert_eq!(f.snapshot(ms(500)),
            (Some(500_000),[u64::MAX,u64::MAX,0,0],[u64::MAX,u64::MAX,0,0]));
    }

    #[test]
    fn copy_feedback_saturates_lifetime_counts_but_not_the_recent_ratio() {
        let mut f=CopyLossFeedback::default();
        f.add(ms(0),[u64::MAX,u64::MAX,0,0]);
        f.add(ms(1),[1,0,0,0]); // A full bucket cannot wrap.
        f.add(ms(500),[u64::MAX,0,0,0]); // Ratio uses the wide sum, not clipped display.
        assert_eq!(f.snapshot(ms(500)),
            (Some(333_333),[u64::MAX,u64::MAX,0,0],[u64::MAX,u64::MAX,0,0]));
        assert_eq!(f.snapshot(ms(2500)),(None,[0;4],[u64::MAX,u64::MAX,0,0]));
    }

    #[test]
    fn copy_feedback_counts_each_uncopied_attempt_once_and_ages_out() {
        let start = TcpSeqNumber(10);
        let end = start + 12_800;
        let mut e = Engine { copy_loss_feedback: Some(Box::default()), ..Engine::default() };
        for idx in 0..128 {
            let seq = start + idx * 100;
            e.sent(seq, seq + 100, seq, ms(0), start);
        }
        e.tx.front_mut().unwrap().lost = true;
        e.sent(start, start + 100, end, ms(300), start);
        e.tx.front_mut().unwrap().lost = true;
        e.sent(start, start + 100, end, ms(600), start);
        let mut board = LabSackBoard::default();
        let block = [Some(((start + 100).0 as u32,end.0 as u32)),None,None];
        board.observe(start,end,block);
        e.acknowledge(start,start,ms(650),&board,block,100);
        e.acknowledge(start,start,ms(651),&board,block,100);
        e.acknowledge(end,start,ms(700),&board,[None;3],100);
        let f=e.copy_loss_feedback.as_ref().unwrap();
        assert_eq!(f.snapshot(ms(700)), (Some(7813),[127,1,0,1],[127,1,0,1]));
        assert_eq!(f.snapshot(ms(2600)),(None,[0;4],[127,1,0,1]));
    }

    #[test]
    fn exact_journal_counts_retry_of_non_head_without_counting_new_data() {
        let head = TcpSeqNumber(50);
        let later = head + 100;
        let high = later + 100;
        let mut e = Engine::default();
        e.sent(head, later, head, ms(0), head);
        e.sent(later, high, later, ms(0), head);
        assert_eq!(e.next_exact_retransmit_number(later, 100), Some(1));
        assert_eq!(e.next_exact_retransmit_number(later, 50), None);
        assert_eq!(e.next_exact_retransmit_number(high, 100), None);
        e.sent(later, high, high, ms(300), head);
        assert_eq!(e.next_exact_retransmit_number(later, 100), Some(2));
        #[cfg(feature = "repair-fec-experiment")]
        {
            e.audit_first_fec_exposure(later, 100, ms(310));
            e.audit_first_fec_exposure(later, 100, ms(311));
            e.audit_first_fec_exposure(head, 100, ms(311)); // never repaired
        }
        e.sent(later, high, high, ms(600), head);
        assert_eq!(e.next_exact_retransmit_number(later, 100), Some(3));
        assert_eq!(e.next_exact_retransmit_number(head, 100), Some(1));
        #[cfg(feature = "repair-fec-experiment")]
        assert_eq!(e.repair_rounds, [[1,1,0],[100,100,0]]);
        #[cfg(feature = "repair-fec-experiment")]
        assert_eq!(e.fec_first_audit, [1,100,1,100,0,0,2,0]);
    }

    #[test]
    fn indexed_rack_matches_full_scan_across_sacks_repair_partial_ack_and_wrap() {
        let start = TcpSeqNumber(i32::MAX - 120);
        let high = start + 1200;
        let mut ordinary = Engine { cache_pipe: true, rack_sack_threshold: true,
            rack_rto_zero_reo: true, ..Engine::default() };
        let mut indexed = Engine { cache_pipe: true, rack_sack_threshold: true,
            rack_rto_zero_reo: true, unsacked_index: Some(Box::default()), ..Engine::default() };
        for i in 0..12 {
            let lo = start + i * 100;
            for e in [&mut ordinary, &mut indexed] {
                e.sent(lo, lo + 100, lo, ms(i as i64), start);
            }
        }
        let wire = |lo: usize, hi: usize| Some(((start + lo).0 as u32, (start + hi).0 as u32));
        let mut prev_ack = start;
        let mut board = LabSackBoard::default();
        for (offset, sacks, time) in [
            (0, [wire(300, 450), wire(800, 1200), None], 310),
            (0, [wire(400, 500), wire(700, 1200), None], 335),
            (50, [wire(300, 500), wire(650, 1200), None], 375),
            (350, [wire(650, 1200), None, None], 690),
            (1200, [None; 3], 730),
        ] {
            let ack = start + offset;
            board.observe(ack, high, sacks);
            for e in [&mut ordinary, &mut indexed] {
                e.acknowledge(ack, prev_ack, ms(time), &board, sacks, 100);
                e.mark(ms(time + 80));
                if e.waiting_to_enter() { e.enter_model_window(high); }
            }
            assert_eq!(ordinary.counts, indexed.counts);
            assert_eq!(ordinary.declared_loss_bytes, indexed.declared_loss_bytes);
            assert_eq!(ordinary.pipe(), indexed.pipe());
            assert_eq!(ordinary.latest, indexed.latest);
            assert_eq!(ordinary.rto_reo_seen, indexed.rto_reo_seen);
            assert_eq!(ordinary.due(), indexed.due());
            let repair = ordinary.next_with_credit(ack, 1200, 1200);
            assert_eq!(repair, indexed.next_with_credit(ack, 1200, 1200));
            if let Some((lo, len)) = repair {
                for e in [&mut ordinary, &mut indexed] {
                    e.sent(lo, lo + len, high, ms(time + 81), ack);
                }
            }
            prev_ack = ack;
        }
        indexed.rto(high, high);
        assert!(indexed.unsacked_index.as_ref().unwrap().ordinals.is_empty());
    }

    #[test]
    fn rack_ack_before_send_timestamp_is_not_rtt_evidence() {
        let start=TcpSeqNumber(100);
        let high=start+200;
        let mut engine=Engine::default();
        let mut board=LabSackBoard::default();
        engine.sent(start,start+100,start,ms(100),start);
        engine.sent(start+100,high,start+100,ms(200),start);
        let report=[Some((200,300)),None,None];
        board.observe(start,high,report);
        // The packet really was received, but the clock moved backwards.
        // Do not turn the absolute timestamp difference into a positive RTT.
        engine.acknowledge(start,start,ms(150),&board,report,100);
        assert!(engine.tx[1].sacked);
        assert_eq!(engine.min_rtt,None);
        assert_eq!(engine.latest,None);
        engine.mark(ms(500));
        assert!(!engine.tx[0].lost);
    }

    #[test]
    fn rack_clock_rollback_on_retransmission_does_not_hide_record() {
        let start = TcpSeqNumber(100);
        let high = start + 300;
        let mut full = Engine::default();
        let mut bitmap = Engine { unsacked_bits: Some(Box::default()), ..Engine::default() };
        let mut board = LabSackBoard::default();
        let report = [Some((200,300)),None,None];
        board.observe(start,high,report);
        for engine in [&mut full,&mut bitmap] {
            for (i,t) in [100,200,300].into_iter().enumerate() {
                let lo=start+i*100;
                engine.sent(lo,lo+100,lo,ms(t),start);
            }
            // The device timestamp can step backwards between calls. The
            // journal's latest transmission timestamp is then earlier than
            // its first-send timestamp, even though first sends are ordered.
            engine.sent(start+200,high,high,ms(50),start);
            engine.acknowledge(start,start,ms(500),&board,report,100);
            engine.mark(ms(600));
        }
        assert!(full.tx[2].lost);
        assert_eq!(bitmap.tx[2].lost,full.tx[2].lost,"bitmap pruned a retransmitted record after clock rollback");
        assert_eq!(bitmap.due(),full.due());
        assert_eq!(bitmap.declared_loss_bytes,full.declared_loss_bytes);
    }

    #[test]
    fn bitmap_rack_matches_full_scan_after_partial_ack_and_word_rollover() {
        let start = TcpSeqNumber(i32::MAX - 200);
        let high = start + 14_000;
        let mut control = Engine { cache_pipe: true, rack_sack_threshold: true,
            rack_rto_zero_reo: true, ..Engine::default() };
        let mut bitmap = Engine { cache_pipe: true, rack_sack_threshold: true,
            rack_rto_zero_reo: true, sack_cursor: true, unsacked_bits: Some(Box::default()), ..Engine::default() };
        for i in 0..140 {
            let lo = start + i * 100;
            for e in [&mut control, &mut bitmap] { e.sent(lo, lo + 100, lo, ms(i as i64), start); }
        }
        let wire = |lo: usize, hi: usize| Some(((start + lo).0 as u32, (start + hi).0 as u32));
        let mut prev = start;
        let mut board = LabSackBoard::default();
        for (offset, sacks, t) in [
            (50, [wire(300, 6500), wire(7000, 12700), None], 430),
            (6350, [wire(6700, 6800), wire(7000, 13000), None], 451),
            (12850, [wire(13200, 14000), None, None], 720),
            (14000, [None; 3], 1070),
        ] {
            let ack = start + offset;
            board.observe(ack, high, sacks);
            for e in [&mut control, &mut bitmap] {
                e.acknowledge(ack, prev, ms(t), &board, sacks, 100);
                e.mark(ms(t + 90));
                if e.waiting_to_enter() { e.enter_model_window(high); }
            }
            let root = bitmap.unsacked_bits.as_ref().unwrap();
            for (i, segment) in bitmap.tx.iter().enumerate() {
                let pos = root.front + i;
                assert_eq!(root.words[pos / 64] & (1 << (pos % 64)) != 0, !segment.sacked);
            }
            assert_eq!(control.latest, bitmap.latest);
            assert_eq!(control.counts, bitmap.counts);
            assert_eq!(control.due(), bitmap.due());
            assert_eq!(control.pipe(), bitmap.pipe());
            assert_eq!(control.rto_reo_seen, bitmap.rto_reo_seen);
            assert_eq!(control.declared_loss_bytes, bitmap.declared_loss_bytes);
            let repair = control.next_with_credit(ack, 15_000, 15_000);
            assert_eq!(repair, bitmap.next_with_credit(ack, 15_000, 15_000));
            if let Some((lo, len)) = repair {
                for e in [&mut control, &mut bitmap] { e.sent(lo, lo + len, high, ms(t + 91), ack); }
            }
            prev = ack;
        }
        bitmap.sent(high, high + 100, high, ms(1171), high);
        assert_eq!(bitmap.pipe(), 100);
        bitmap.rto(high, high + 100);
        assert!(bitmap.unsacked_bits.as_ref().unwrap().words.is_empty());
    }

    #[test]
    fn sack_cursor_retains_direct_reports_beyond_full_scoreboard() {
        let start = TcpSeqNumber(100);
        let high = start + 7200;
        let mut engine = Engine { sack_cursor: true, unsacked_bits: Some(Box::default()),
            ..Engine::default() };
        let mut board = LabSackBoard::default();
        for i in 0..72 {
            let lo = start + i * 100;
            engine.sent(lo, lo + 100, lo, ms(i as i64), start);
        }
        for i in (1..=63).step_by(2) {
            let lo = (start + i * 100).0 as u32;
            board.observe(start, high, [Some((lo, lo + 100)), None, None]);
        }
        assert_eq!(board.len, 32);
        let far = [Some(((start + 7000).0 as u32, high.0 as u32)), None, None];
        board.observe(start, high, far);
        engine.acknowledge(start, start, ms(380), &board, far, 100);
        assert!(engine.tx[70].sacked && engine.tx[71].sacked);
        assert!(!engine.tx[69].sacked);
    }

    #[test]
    fn sack_delta_matches_full_receipt_scan_with_rotating_reports_and_wrap() {
        // Use irregular segment sizes and SACK endpoints so interval growth
        // often completes a record that straddled the prior boundary.
        for seed in 0..48u32 {
            let mut rand = seed + 1;
            let mut next = || {
                rand = rand.wrapping_mul(1664525).wrapping_add(1013904223);
                rand >> 10
            };
            let start = TcpSeqNumber(i32::MAX - 150);
            let mut full = Engine { cache_pipe: true, rack_sack_threshold: true,
                rack_rto_zero_reo: true, ..Engine::default() };
            let mut delta = Engine { cache_pipe: true, rack_sack_threshold: true,
                rack_rto_zero_reo: true, sack_cursor: true, unsacked_bits: Some(Box::default()),
                sack_history: Some(Box::default()), ..Engine::default() };
            let mut high = start;
            for i in 0..150 {
                let len = 23 + (next() % 151) as usize;
                for e in [&mut full, &mut delta] { e.sent(high, high + len, high, ms(i), start); }
                high += len;
            }
            let mut board = LabSackBoard::default();
            let mut ack = start;
            for i in 0..360i64 {
                let old = ack;
                if i % 23 == 22 { ack += ((high - ack) / 8).max(1); }
                let rem = high - ack;
                let mut reports = [None; 3];
                if i % 19 != 3 {
                    for r in &mut reports {
                        let left = ack + 1 + (next() as usize % (rem - 1));
                        let right = (left + 1 + (next() % 551) as usize).min(high);
                        *r = Some((left.0 as u32, right.0 as u32));
                    }
                }
                let now = ms(300 + i * 5);
                board.observe(ack, high, reports);
                for e in [&mut full, &mut delta] { e.acknowledge(ack, old, now, &board, reports, 100); }
                assert_eq!(full.counts, delta.counts, "seed {seed}, step {i}");
                assert_eq!(full.copy_stall_counts, delta.copy_stall_counts);
                assert_eq!(full.latest, delta.latest);
                assert_eq!(full.declared_loss_bytes, delta.declared_loss_bytes);
                assert_eq!(full.rto_reo_seen, delta.rto_reo_seen);
                assert_eq!(full.due(), delta.due());
                assert_eq!(full.pipe(), delta.pipe());
                assert!(full.tx.iter().zip(&delta.tx).all(|(a, b)| a.sacked == b.sacked && a.lost == b.lost));
                let bits = delta.unsacked_bits.as_ref().unwrap();
                assert!(delta.tx.iter().enumerate().all(|(offset, x)| {
                    let pos = bits.front + offset;
                    (bits.words[pos / 64] & (1 << (pos % 64)) != 0) == !x.sacked
                }));
            }
        }
    }

    #[test]
    fn sack_delta_workspace_holds_worst_case_split_and_all_direct_reports() {
        let ack = TcpSeqNumber(0);
        let mut history = SackHistory {
            ack: Some(ack),
            len: super::super::LAB_SACK_RANGE_CAPACITY,
            ..SackHistory::default()
        };
        let mut new_spans = history.spans;
        for (i, (old, new)) in history.spans.iter_mut().zip(&mut new_spans).enumerate() {
            let lo = 10 * i as u32 + 1;
            *old = (lo + 2, lo + 3);
            *new = (lo, lo + 5);
        }
        let mut work = [(0, 0); MAX_RECEIPT_WORK];
        let n = history.refresh(ack, &new_spans,
            [Some((501, 502)), Some((503, 504)), Some((505, 506))], &mut work);
        assert_eq!(n, MAX_RECEIPT_WORK);
        assert_eq!(work[..4], [(1, 3), (4, 6), (11, 13), (14, 16)]);
        assert_eq!(history.refresh(ack, &new_spans, [None; 3], &mut work), 0);
    }

    #[test]
    fn sack_delta_revisits_record_when_a_gap_between_covered_intervals_closes() {
        let ack = TcpSeqNumber(100);
        let mut e = Engine { sack_cursor: true, unsacked_bits: Some(Box::default()),
            sack_history: Some(Box::default()), ..Engine::default() };
        for i in 0..5 {
            let lo = ack + i * 100;
            e.sent(lo, lo + 100, lo, ms(i as i64), ack);
        }
        let mut board = LabSackBoard::default();
        let first = [Some((150, 260)), Some((280, 405)), None];
        board.observe(ack, ack + 500, first);
        e.acknowledge(ack, ack, ms(310), &board, first, 100);
        assert!(!e.tx[1].sacked);
        assert!(e.tx[2].sacked);
        let bridge = [Some((260, 280)), None, None];
        board.observe(ack, ack + 500, bridge);
        e.acknowledge(ack, ack, ms(320), &board, bridge, 100);
        assert!(e.tx[1].sacked);
        assert!(!e.tx[3].sacked); // the top interval still does not cover the full record
    }

    #[test]
    fn experiment_journal_extends_past_default_without_early_fallback() {
        let start = TcpSeqNumber(10);
        let mut stock = Engine::default();
        let mut experiment = Engine {
            lab_track_limit: Some(TRACKED + 1),
            ..Engine::default()
        };
        for i in 0..=TRACKED {
            let lo = start + i * 1400;
            stock.sent(lo, lo + 1400, lo, ms(i as i64), start);
            experiment.sent(lo, lo + 1400, lo, ms(i as i64), start);
        }
        assert_eq!(stock.counts[6], 1);
        assert_eq!(experiment.counts[6], 0);
        assert_eq!(experiment.tx.len(), TRACKED + 1);
    }

    #[test]
    fn fallback_tracks_new_suffix_while_untracked_prefix_drains() {
        let start=TcpSeqNumber(i32::MAX-50);
        let mid=start+100;
        let end=start+200;
        let mut e=Engine::default();
        e.enable_cached_pipe();
        e.sent(start,mid,start,ms(1),start);
        e.rto(start,mid);
        e.sent(start,mid,start,ms(300),start);
        assert!(!e.has_head(start));
        e.sent(mid,end,mid,ms(301),start);
        assert!(!e.has_head(start));
        let board=LabSackBoard::default();
        e.acknowledge(mid,start,ms(600),&board,[None;3],100);
        assert!(e.has_head(mid),"new suffix must already be recorded when fallback clears");
        assert_eq!(e.pipe(),100);
        e.acknowledge(end,mid,ms(601),&board,[None;3],100);
        assert_eq!(e.pipe(),0);
        assert_eq!(e.counts[6],0);
    }

    #[test]
    fn hosted_sparse_span_tracks_beyond_legacy_limit_without_preallocating() {
        let span = 24 * 1024 * 1024;
        let mut e = Engine::default();
        e.provision_send_span(span);
        assert_eq!(e.tx.capacity(), 0);
        let start = TcpSeqNumber(10);
        // 12 MiB in 1200-byte segments exceeds the old journal limit.
        let n = 12 * 1024 * 1024 / 1200;
        assert!(n > TRACKED);
        for i in 0..n {
            let lo = start + i * 1200;
            e.sent(lo, lo + 1200, lo, ms(i as i64), start);
        }
        assert!(e.has_head(start));
        assert_eq!(e.counts[6], 0);
        assert_eq!(e.tx.len(), n);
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
    fn enabling_pipe_cache_initializes_from_existing_records() {
        let start=TcpSeqNumber(100);
        let mut engine=Engine::default();
        for i in 0..3 {
            let lo=start+i*100;
            engine.sent(lo,lo+100,lo,ms(i as i64),start);
        }
        assert!(engine.force_head());
        assert_eq!(engine.pipe(),200);
        engine.enable_cached_pipe();
        assert_eq!(engine.pipe(),200);
        engine.enable_cached_pipe();
        assert_eq!(engine.pipe(),engine.scan_pipe());
        engine.sent(start,start+100,start+300,ms(100),start);
        assert_eq!(engine.pipe(),300);
    }

    #[test]
    fn cached_pipe_matches_full_journal_through_random_recovery_lifetimes() {
        for seed in 1..=48u64 {
            let mut state=seed;
            let mut draw=|| {
                state=state.wrapping_mul(6364136223846793005).wrapping_add(1);
                (state>>32) as usize
            };
            let start=if seed%2==0 {TcpSeqNumber(i32::MAX-200)} else {TcpSeqNumber(-200)};
            let make=|cache:bool| Engine {
                cache_pipe:cache, unsacked_bits:Some(Box::default()),sack_cursor:cache,
                sack_history:cache.then(Box::default),preserve_on_rto:true,
                rack_rto_age:seed%3==0,rto_head_only:seed%3==1,
                rack_sack_threshold:true, ..Engine::default()
            };
            let mut full=make(false);
            let mut cached=make(true);
            let mut board=LabSackBoard::default();
            let mut ack=start;
            let mut high=start;
            let mut time=0i64;
            let check=|full:&Engine,cached:&Engine,ack:TcpSeqNumber,high:TcpSeqNumber| {
                assert_eq!(cached.pipe(),cached.scan_pipe(),"seed={seed}");
                assert_eq!(cached.pipe(),full.pipe(),"seed={seed}");
                assert_eq!(cached.declared_loss_bytes,full.declared_loss_bytes,"seed={seed}");
                assert_eq!(cached.tx.len(),full.tx.len());
                assert!(cached.tx.iter().zip(&full.tx).all(|(a,b)|
                    a.lo==b.lo&&a.hi==b.hi&&a.sacked==b.sacked&&a.lost==b.lost));
                for e in [full,cached] {
                    let mut cursor=e.until.unwrap_or(ack);
                    let mut id=0;
                    for x in &e.tx {
                        assert_eq!(x.lo,cursor,"seed={seed}");
                        assert!(x.len()>0 && x.record_id>id && x.attempt_id>=x.record_id);
                        cursor=x.hi;
                        id=x.record_id;
                    }
                    assert_eq!(cursor,high,"seed={seed}");
                    let bits=e.unsacked_bits.as_ref().unwrap();
                    let size=bits.front+e.tx.len();
                    assert_eq!(bits.words.len(),size.div_ceil(64));
                    for p in 0..bits.words.len()*64 {
                        let set=bits.words[p/64]&(1<<(p%64))!=0;
                        assert_eq!(set,p>=bits.front&&p<size&&!e.tx[p-bits.front].sacked,"seed={seed}");
                    }
                    assert_eq!(e.pipe(),e.tx.iter().filter(|x|!x.sacked&&!x.lost).map(Segment::len).sum::<usize>());
                    assert!(e.repair_floor<=e.tx.len());
                    assert!(e.tx.iter().take(e.repair_floor).all(|x|!x.lost||x.sacked));
                }
            };
            for _ in 0..80 {
                let hi=high+1+draw()%300;
                time+=1;
                for e in [&mut full,&mut cached] { e.sent(high,hi,high,ms(time),ack); }
                high=hi;
                check(&full,&cached,ack,high);
            }
            for _ in 0..600 {
                time+=1+(draw()%20) as i64;
                let rem=high-ack;
                match draw()%10 {
                    0..=2 if rem<40_000 => {
                        let hi=high+1+draw()%300;
                        for e in [&mut full,&mut cached] { e.sent(high,hi,high,ms(time),ack); }
                        high=hi;
                    }
                    3..=5 if rem>0 => {
                        let old=ack;
                        // Some cumulative ACKs stop inside a segment.
                        if draw()%3==0 {ack=ack+draw()%(rem.min(2000)+1);}
                        let rem=high-ack;
                        let reports=if rem>2 {
                            core::array::from_fn(|_| {
                                let a=ack+1+draw()%(rem-1);
                                let b=a+1+draw()%(high-a);
                                Some((a.0 as u32,b.0 as u32))
                            })
                        } else {[None;3]};
                        board.observe(ack,high,reports);
                        for e in [&mut full,&mut cached] {
                            e.acknowledge(ack,old,ms(time),&board,reports,100);
                            e.acknowledge(ack,ack,ms(time),&board,reports,100);
                        }
                    }
                    6 => {for e in [&mut full,&mut cached] { e.mark(ms(time)); }}
                    7 => {
                        assert_eq!(full.force_head(),cached.force_head());
                    }
                    8 if rem>0 => {
                        let r=full.preserve_rto(ack,high,50_000,false,ms(time),Some(Duration::from_millis(300)));
                        assert_eq!(r,cached.preserve_rto(ack,high,50_000,false,ms(time),Some(Duration::from_millis(300))));
                    }
                    _ => {
                        let repair=full.next_with_credit(ack,50_000,50_000);
                        assert_eq!(repair,cached.next_with_credit(ack,50_000,50_000));
                        if let Some((lo,len))=repair {
                            for e in [&mut full,&mut cached] {
                                e.sent(lo,lo+len,high,ms(time),ack);
                                // A repeated send of a still-outstanding
                                // journal record must not double its charge.
                                e.sent(lo,lo+len,high,ms(time+1),ack);
                            }
                            time+=1;
                        }
                    }
                }
                check(&full,&cached,ack,high);
            }
            for e in [&mut full,&mut cached] { e.rto(ack,high); }
            check(&full,&cached,ack,high);
            assert_eq!(cached.pipe(),0);
        }
    }

    #[test]
    fn rto_time_index_equal_clock_and_unreachable_deadline_match_full_scan() {
        for start in [TcpSeqNumber(i32::MAX-180),TcpSeqNumber(-180)] {
            for sent in [0, i64::MAX-1000] {
                let build=|| {
                    let mut e=Engine {cache_pipe:true,defer_ack_marks:true,unsacked_bits:Some(Box::default()),
                        preserve_on_rto:true,..Engine::default()};
                    let clock=Instant::from_micros(sent);
                    for i in 0..5 {
                        let lo=start+i*100;
                        e.sent(lo,lo+100,lo,clock,start);
                    }
                    e.rto_scan_until=Some(start+500);
                    e.min_rtt=Some(Duration::from_micros(1000));
                    e.srtt=e.min_rtt;
                    e.latest=Some((clock,start+300,Duration::from_micros(1000)));
                    e.rebuild_rto_time_index();
                    e
                };
                let mut indexed=build();
                let mut full=build();
                full.rto_time_index=None;
                for now in [sent, sent.saturating_add(1500),i64::MAX] {
                    assert_eq!(indexed.mark(Instant::from_micros(now)),full.mark(Instant::from_micros(now)));
                    assert_eq!(indexed.mature_at,full.mature_at);
                    assert_eq!(indexed.repair_floor,full.repair_floor);
                    assert_eq!(indexed.counts,full.counts);
                    assert_eq!(indexed.pipe(),full.pipe());
                    assert!(indexed.tx.iter().zip(&full.tx).all(|(a,b)|a.lost==b.lost));
                }
                if sent==0 { assert_eq!(indexed.tx.iter().filter(|x| x.lost).count(),2); }
                else { assert!(!indexed.lost); }
            }
        }
    }

    #[test]
    fn rto_time_index_identity_exhaustion_falls_back_without_disabling_repairs() {
        let mut e=Engine {identity_counter:u64::MAX-1,cache_pipe:true,defer_ack_marks:true,
            unsacked_bits:Some(Box::default()),preserve_on_rto:true,..Engine::default()};
        let start=TcpSeqNumber(100);
        e.sent(start,start+100,start,ms(0),start);
        assert!(e.preserve_rto(start,start+100,1000,false,ms(300),None));
        assert!(e.rto_time_index.is_some());
        e.sent(start+100,start+200,start+100,ms(301),start);
        assert!(e.rto_time_index.is_none());
        assert_eq!(e.next_with_credit(start,1000,1000),Some((start,100)));
    }

    #[test]
    fn preserved_rto_time_index_matches_forced_full_mark_through_random_lifetimes() {
        for seed in 1..=48u64 {
            let mut state=seed;
            let mut draw=|| {
                state=state.wrapping_mul(6364136223846793005).wrapping_add(1);
                (state>>32) as usize
            };
            let start=if seed%2==0 {TcpSeqNumber(i32::MAX-200)} else {TcpSeqNumber(-200)};
            let make=|| Engine {
                cache_pipe:true, defer_ack_marks:true, unsacked_bits:Some(Box::default()),sack_cursor:true,
                sack_history:Some(Box::default()),preserve_on_rto:true,
                rack_rto_age:seed%3==0,rto_head_only:seed%3==1,
                rack_sack_threshold:false,rack_retrans_evidence:true, ..Engine::default()
            };
            let mut full=make();
            let mut cached=make();
            let mut board=LabSackBoard::default();
            let mut ack=start;
            let mut high=start;
            let mut time=0i64;
            let check=|full:&Engine,cached:&Engine,ack:TcpSeqNumber,high:TcpSeqNumber| {
                assert_eq!(cached.pipe(),cached.scan_pipe(),"seed={seed}");
                assert_eq!(cached.pipe(),full.pipe(),"seed={seed}");
                assert_eq!(cached.declared_loss_bytes,full.declared_loss_bytes,"seed={seed}");
                assert_eq!(cached.lost,full.lost,"seed={seed}");
                assert_eq!(cached.repair_floor,full.repair_floor,"seed={seed}");
                assert_eq!(cached.mature_at,full.mature_at,"seed={seed}");
                assert_eq!(cached.counts,full.counts,"seed={seed}");
                assert_eq!(cached.tx.len(),full.tx.len());
                assert!(full.rto_time_index.is_none());
                if let Some(index)=cached.rto_time_index.as_ref() {
                    let mut expected=RtoTimeIndex::default();
                    for x in &cached.tx { expected.insert(x); }
                    assert_eq!(index.pending,expected.pending,"seed={seed}");
                    assert_eq!(index.lost,expected.lost,"seed={seed}");
                }
                assert!(cached.tx.iter().zip(&full.tx).all(|(a,b)|
                    a.lo==b.lo&&a.hi==b.hi&&a.sacked==b.sacked&&a.lost==b.lost));
                for e in [full,cached] {
                    let mut cursor=e.until.unwrap_or(ack);
                    let mut id=0;
                    for x in &e.tx {
                        assert_eq!(x.lo,cursor,"seed={seed}");
                        assert!(x.len()>0 && x.record_id>id && x.attempt_id>=x.record_id);
                        cursor=x.hi;
                        id=x.record_id;
                    }
                    assert_eq!(cursor,high,"seed={seed}");
                    let bits=e.unsacked_bits.as_ref().unwrap();
                    let size=bits.front+e.tx.len();
                    assert_eq!(bits.words.len(),size.div_ceil(64));
                    for p in 0..bits.words.len()*64 {
                        let set=bits.words[p/64]&(1<<(p%64))!=0;
                        assert_eq!(set,p>=bits.front&&p<size&&!e.tx[p-bits.front].sacked,"seed={seed}");
                    }
                    assert_eq!(e.pipe(),e.tx.iter().filter(|x|!x.sacked&&!x.lost).map(Segment::len).sum::<usize>());
                    assert!(e.repair_floor<=e.tx.len());
                    assert!(e.tx.iter().take(e.repair_floor).all(|x|!x.lost||x.sacked));
                }
            };
            for _ in 0..80 {
                let hi=high+1+draw()%300;
                time+=1;
                for e in [&mut full,&mut cached] { e.sent(high,hi,high,ms(time),ack); }
                high=hi;
                check(&full,&cached,ack,high);
            }
            assert!(full.preserve_rto(ack,high,50_000,false,ms(time+300),Some(Duration::from_millis(300))));
            assert!(cached.preserve_rto(ack,high,50_000,false,ms(time+300),Some(Duration::from_millis(300))));
            assert!(cached.rto_time_index.is_some());
            full.rto_time_index=None;
            time+=300;
            for _ in 0..600 {
                time+=1+(draw()%20) as i64;
                let rem=high-ack;
                match draw()%10 {
                    0..=2 if rem<40_000 => {
                        let hi=high+1+draw()%300;
                        for e in [&mut full,&mut cached] { e.sent(high,hi,high,ms(time),ack); }
                        high=hi;
                    }
                    3..=5 if rem>0 => {
                        let old=ack;
                        // Some cumulative ACKs stop inside a segment.
                        if draw()%3==0 {ack=ack+draw()%(rem.min(2000)+1);}
                        let rem=high-ack;
                        let reports=if rem>2 {
                            core::array::from_fn(|_| {
                                let a=ack+1+draw()%(rem-1);
                                let b=a+1+draw()%(high-a);
                                Some((a.0 as u32,b.0 as u32))
                            })
                        } else {[None;3]};
                        board.observe(ack,high,reports);
                        for e in [&mut full,&mut cached] {
                            e.acknowledge(ack,old,ms(time),&board,reports,100);
                            e.acknowledge(ack,ack,ms(time),&board,reports,100);
                        }
                    }
                    6 => {for e in [&mut full,&mut cached] { e.mark(ms(time)); }}
                    7 => {
                        assert_eq!(full.force_head(),cached.force_head());
                    }
                    8 if rem>0 => {
                        let r=full.preserve_rto(ack,high,50_000,false,ms(time),Some(Duration::from_millis(300)));
                        assert_eq!(r,cached.preserve_rto(ack,high,50_000,false,ms(time),Some(Duration::from_millis(300))));
                        full.rto_time_index=None;
                    }
                    _ => {
                        let repair=full.next_with_credit(ack,50_000,50_000);
                        assert_eq!(repair,cached.next_with_credit(ack,50_000,50_000));
                        if let Some((lo,len))=repair {
                            full.sent(lo,lo+len,high,ms(time),ack);
                            cached.sent(lo,lo+len,high,ms(time),ack);
                            check(&full,&cached,ack,high);
                            // Sometimes a test clock moves backwards.
                            let second=if seed%2==0 {time-1} else {time+1};
                            full.sent(lo,lo+len,high,ms(second),ack);
                            cached.sent(lo,lo+len,high,ms(second),ack);
                            time+=1;
                        }
                    }
                }
                check(&full,&cached,ack,high);
            }
            for e in [&mut full,&mut cached] { e.rto(ack,high); }
            check(&full,&cached,ack,high);
            assert_eq!(cached.pipe(),0);
        }
    }

    #[test]
    fn cached_pipe_matches_scan_across_ack_sack_rto_and_repair() {
        let head = TcpSeqNumber(100);
        let high = head + 500;
        let mut e = Engine {
            cache_pipe: true, preserve_on_rto: true, rack_rto_age: true, ..Engine::default()
        };
        let mut board = LabSackBoard::default();
        let check = |e: &Engine, bytes| {
            assert_eq!(e.pipe(), e.scan_pipe());
            assert_eq!(e.pipe(), bytes);
        };
        for i in 0..5 {
            let lo = head + i * 100;
            e.sent(lo, lo + 100, lo, ms(i as i64), head);
        }
        check(&e, 500);
        let ack = head + 25;
        let reports = [Some((400, 500)), None, None];
        board.observe(ack, high, reports);
        e.acknowledge(ack, head, ms(100), &board, reports, 100);
        check(&e, 375); // 25 cumulatively acknowledged, 100 SACKed.
        assert!(e.preserve_rto(ack, high, 500, false, ms(300), None));
        check(&e, 0);
        e.sent(ack, head + 100, high, ms(300), ack);
        check(&e, 75);
        e.sent(head + 100, head + 200, high, ms(301), ack);
        check(&e, 175);
        e.acknowledge(head + 125, ack, ms(420), &board, [None; 3], 100);
        check(&e, 75);
        let new_ack = head + 125;
        let rest = [Some((500, 600)), None, None];
        board.observe(new_ack, high, rest);
        e.acknowledge(new_ack, new_ack, ms(420), &board, rest, 100);
        check(&e, 75); // SACK for a previously classified loss.
        e.rto(new_ack, high);
        check(&e, 0);
    }

    #[test]
    fn rack_keeps_recovering_past_three_retries_only_with_later_delivery() {
        let head = TcpSeqNumber(100);
        let high = head + 300;
        let mut e = Engine { loss_trace: Some(Box::default()), ..Engine::default() };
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
        let trace = e.loss_trace.as_ref().unwrap();
        let head_marks: Vec<_> = trace.events.iter().filter(|event| event[1] == 100).collect();
        assert_eq!(head_marks, [&[425_000, 100, 200, 300_000, 1]]);
        assert_eq!(trace.dropped, 0);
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
    fn retransmitted_receipt_remains_valid_without_timing_evidence() {
        for (allowed,known,time,expected) in [(false,true,ms(201),false),
            (true,false,ms(201),false), (true,true,ms(199),false),(true,true,ms(200),true)] {
            let start=TcpSeqNumber(i32::MAX-50);
            let end=start+100;
            let mut e=Engine{rack_retrans_evidence:true,
                min_rtt:known.then(||Duration::from_millis(100)),..Engine::default()};
            e.sent(start,end,start,ms(1),start);
            e.sent(start,end,end,ms(100),start);
            e.acknowledge_shared(end,start,time,&LabSackBoard::default(),[None;3],100,None,allowed);
            assert!(e.tx.is_empty());
            assert_eq!(e.latest.is_some(),expected);
            assert_eq!(e.pipe(),0);
        }
    }

    #[test]
    fn plausible_sack_of_later_repair_can_make_an_older_repair_due_again() {
        let head = TcpSeqNumber(100);
        let high = head + 200;
        for (enabled, at, expected) in [(false, 230, false), (true, 229, false), (true, 230, true)] {
            let mut e = Engine {
                rack_retrans_evidence: enabled,
                min_rtt: Some(Duration::from_millis(100)),
                srtt: Some(Duration::from_millis(100)),
                ..Engine::default()
            };
            e.sent(head, head + 100, head, ms(1), head);
            e.sent(head + 100, high, head + 100, ms(2), head);
            e.sent(head, head + 100, high, ms(100), head);
            e.sent(head + 100, high, high, ms(130), head);
            let sack = [Some((200, 300)), None, None];
            let mut board = LabSackBoard::default();
            board.observe(head, high, sack);
            e.acknowledge(head, head, ms(at), &board, sack, 100);
            assert!(e.tx[1].sacked);
            assert_eq!(e.tx[0].lost, expected);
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
        assert!(!engine.preserve_rto(start, high, 99, true, ms(400), None));
        assert!(!engine.preserve_rto(start, high + 100, 300, true, ms(400), None));
        assert!(engine.preserve_rto(start, high, 400, true, ms(400), None));
        assert_eq!(engine.pipe(), 0);
        assert_eq!(engine.next_with_credit(start, 400, 100), Some((start, 100)));
        engine.sent(start, start + 100, high, ms(350), start);
        assert_eq!(engine.pipe(), 100);
        assert_eq!(engine.next_with_credit(start, 400, 100), Some((start + 300, 100)));
        assert_eq!(engine.next_with_credit(start, 399, 100), None);
        // An apparently SACKed head is a reneging risk: use classic fallback.
        engine.tx.front_mut().unwrap().sacked = true;
        assert!(!engine.preserve_rto(start, high, 400, true, ms(400), None));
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
        assert!(e.preserve_rto(start, high, 300, false, ms(400), None));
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
        assert!(e.preserve_rto(start, high, 400, false, ms(400), None));
        assert!(e.waiting_for_rto_head());
        assert_eq!(e.next_with_credit(start, 99, 1000), None);
        assert_eq!(e.next_with_credit(start, 400, 0), Some((start, 100)));
        e.sent(start, start + 100, high, ms(400), start);
        assert_eq!(e.rto_head_probes, 1);
        e.acknowledge(start, start, ms(750), &board, reports, 100);
        assert!(e.waiting_for_rto_head());
        assert_eq!(e.next_with_credit(start, 400, 1000), None);
        assert!(e.preserve_rto(start, high, 400, false, ms(400), None));
        assert_eq!(e.next_with_credit(start, 400, 0), Some((start, 100)));
        e.sent(start, start + 100, high, ms(800), start);
        assert_eq!(e.rto_head_probes, 2);
        board.observe(start + 100, high, reports);
        e.acknowledge(start + 100, start, ms(1100), &board, reports, 100);
        assert!(!e.waiting_for_rto_head());
        assert_eq!(e.next_with_credit(start + 100, 300, 100), Some((start + 100, 100)));
    }

    #[test]
    fn head_rescue_cannot_wrap_a_future_deadline() {
        let head=TcpSeqNumber(100);
        let high=head+100;
        let mut e=Engine {head_rescue:true,..Engine::default()};
        e.sent(head,high,head,ms(0),head);
        e.enter_model_window(high);
        let near=Instant::from_micros(i64::MAX-1000);
        e.sent(head,high,high,near,head);
        e.min_rtt=Some(Duration::from_millis(100));
        e.srtt=Some(Duration::from_millis(170));
        e.latest=Some((ms(20),high,Duration::from_millis(180)));
        e.rwnd_stall=true;
        e.mark(Instant::from_micros(i64::MAX));
        assert_eq!(e.due(),None);
        assert_eq!(e.head_rescues,0);
        assert!(!e.tx[0].lost);
    }

    #[test]
    fn rack_rto_fallback_cannot_replace_known_high_with_stale_endpoint() {
        for ack in [TcpSeqNumber(5),TcpSeqNumber(i32::MAX-40)] {
            let high=ack+200;
            let mut e=Engine::default();
            e.sent(ack,ack+100,ack,ms(0),ack);
            e.sent(ack+100,high,ack+100,ms(1),ack);
            let stale=TcpSeqNumber(ack.0.wrapping_sub(i32::MAX));
            // An inconsistent completion falls through the journal's repair
            // lookup. It cannot erase the known, outstanding emitted prefix.
            e.sent(stale-100,stale,high,ms(300),ack);
            assert!(e.tx.is_empty());
            assert_eq!(e.until,Some(high));
            // A later valid append remains tracked while the prefix drains.
            e.sent(high,high+100,high,ms(301),ack);
            assert_eq!(e.tx.front().unwrap().lo,high);
            e.acknowledge(high,ack,ms(600),&LabSackBoard::default(),[None;3],100);
            assert_eq!(e.until,None);
            assert!(e.has_head(high));
        }
    }

    #[test]
    fn rack_rto_never_ages_a_segment_from_the_future() {
        let head=TcpSeqNumber(100);
        let high=head+300;
        let mut e=Engine { preserve_on_rto:true, rack_rto_age:true, ..Engine::default() };
        e.enable_cached_pipe();
        for (i,t) in [0,100,1500].into_iter().enumerate() {
            let lo=head+i*100;
            e.sent(lo,lo+100,lo,ms(t),head);
        }
        assert!(e.preserve_rto(head,high,300,false,ms(1000),Some(Duration::from_millis(300))));
        assert_eq!(e.tx.iter().map(|x|x.lost).collect::<Vec<_>>(),[true,true,false]);
        assert_eq!(e.pipe(),100);
    }

    #[test]
    fn rack_rto_age_handles_full_signed_clock_domain() {
        let head=TcpSeqNumber(100);
        let high=head+200;
        let mut e=Engine { preserve_on_rto:true, rack_rto_age:true, ..Engine::default() };
        let start=Instant::from_micros(i64::MIN);
        e.sent(head,head+100,head,start,head);
        e.sent(head+100,high,head+100,start,head);
        assert!(e.preserve_rto(head,high,200,false,Instant::from_micros(i64::MAX),
            Some(Duration::from_micros(u64::MAX))));
        // RTT + REO exceeds even the largest representable elapsed time.
        assert!(e.tx[0].lost && !e.tx[1].lost);
    }

    #[test]
    fn rack_rto_bounded_head_deadline_cannot_wrap_early() {
        let head=TcpSeqNumber(100);
        let high=head+200;
        let mut e=Engine { preserve_on_rto:true, rto_head_only:true,
            rto_head_bounded:true, srtt:Some(Duration::from_millis(300)), ..Engine::default() };
        e.sent(head,head+100,head,ms(0),head);
        e.sent(head+100,high,head+100,ms(1),head);
        assert!(e.preserve_rto(head,high,200,false,ms(400),None));
        let near=Instant::from_micros(i64::MAX-1000);
        e.sent(head,head+100,high,near,head);
        assert_eq!(e.due(),None);
        e.mark(Instant::from_micros(i64::MAX));
        assert!(e.waiting_for_rto_head());
        assert_eq!(e.rto_head_escalations,0);
        assert!(!e.tx[1].lost);
        e.acknowledge(high,head,Instant::from_micros(i64::MAX),&LabSackBoard::default(),[None;3],100);
        assert!(!e.waiting_for_rto_head());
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
        assert!(e.preserve_rto(head, high, 600, false, ms(1000), None));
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
            assert!(e.preserve_rto(head, high, 500, false, ms(1000), None));
            assert_eq!(e.rack_rto_reo[0], expected_reo);
            let marginal = e.tx.iter().find(|x| x.hi == high - 100).unwrap();
            assert_eq!(marginal.lost, expected_reo == 0); // 320 ms elapsed.
            assert!(!e.tx.back().unwrap().lost); // Only 290 ms elapsed.
        }
    }

    #[test]
    fn rack_first_data_rto_uses_known_connection_rtt_until_data_is_sampled() {
        let head = TcpSeqNumber(100);
        let high = head + 400;
        let mut e = Engine {
            preserve_on_rto: true,
            rack_rto_age: true,
            ..Engine::default()
        };
        for (i, sent) in [0, 3, 8, 950].into_iter().enumerate() {
            let lo = head + i * 100;
            e.sent(lo, lo + 100, lo, ms(sent), head);
        }
        assert!(e.last_rack_rtt.is_none());
        assert!(e.preserve_rto(head, high, 400, false, ms(1000), Some(Duration::from_millis(300))));
        assert_eq!(e.rack_rto_counts, [1, 2, 1]);
        assert!(e.tx[0].lost && e.tx[1].lost && e.tx[2].lost);
        assert!(!e.tx[3].lost);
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
        assert!(e.preserve_rto(head, high, 200, false, ms(1000), None));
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
        assert!(e.preserve_rto(start, high, 700, false, ms(400), None));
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
        assert!(e.preserve_rto(start, high, 200, false, ms(400), None));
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

    #[cfg(feature="std")]
    #[test]
    fn resident_repair_selection_skips_cold_record_without_retiring_it() {
        let start=TcpSeqNumber(100);
        let hi=start+600;
        let mut m=Engine::default();
        let mut board=LabSackBoard::default();
        for i in 0..6 {let lo=start+i*100;m.sent(lo,lo+100,lo,ms(i as i64),start);}
        let sack=[Some((200,300)),Some((400,700)),None];
        board.observe(start,hi,sack);
        m.acknowledge(start,start,ms(305),&board,sack,100);
        m.mark(ms(377));m.enter_model_window(hi);
        assert_eq!(m.next_with_credit(start,600,200),Some((start,100)));
        assert_eq!(m.next_resident_with_credit(start,600,200,|seq,_|seq!=start),Some((start+200,100)));
        assert_eq!(m.next_resident_with_credit(start,250,200,|seq,_|seq!=start),None);
        assert_eq!(m.next_resident_with_credit(start,600,99,|_,_|true),None);
        // Selection left the oldest record lost and its exact retry budget unchanged.
        assert_eq!(m.next_with_credit(start,600,200),Some((start,100)));
        m.sent(start+200,start+300,hi,ms(378),start);
        assert_eq!(m.next_with_credit(start,600,100),Some((start,100)));
        m.rto_first_repair=Some(start+100);
        assert_eq!(m.next_resident_with_credit(start,600,200,|_,_|true),None);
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
    fn prr_recovery_sent_counter_cannot_wrap_credit() {
        let mut e=Engine::default();
        let start=TcpSeqNumber(100);
        e.sent(start,start+4,start,ms(0),start);
        e.enter(start+4,8,4);
        let p=e.episode.as_mut().unwrap();
        p.sent=usize::MAX-1;
        p.credit=8;
        e.sent(start+4,start+8,start+4,ms(1),start);
        let p=e.episode.as_ref().unwrap();
        assert_eq!(p.sent,usize::MAX);
        assert_eq!(p.credit,4);
    }

    #[test]
    fn rack_loss_event_survives_saturated_byte_telemetry() {
        let seq=TcpSeqNumber(100);
        let mut e=Engine {defer_ack_marks:true,cache_pipe:true,rack_sack_threshold:true,..Engine::default()};
        for k in 0..5 {
            let lo=seq+k*100;
            e.sent(lo,lo+100,lo,ms(20*k as i64),seq);
        }
        let mut board=LabSackBoard::default();
        for k in [2,3,4] {
            let reports=[Some(((seq+k*100).0 as u32,(seq+k*100+100).0 as u32)),None,None];
            board.observe(seq,seq+500,reports);
            e.acknowledge(seq,seq,Instant::from_micros(200_000+k as i64*10),&board,reports,100);
        }
        e.declared_loss_bytes=u64::MAX;
        assert!(e.ack_mark_pending());
        assert!(e.flush_ack_mark(ms(201)));
        assert_eq!(e.declared_loss_bytes,u64::MAX);
        assert!(e.has_loss());
        assert!(!e.flush_ack_mark(ms(202)));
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
