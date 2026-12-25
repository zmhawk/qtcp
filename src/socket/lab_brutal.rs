// Experimental per-socket Brutal policy. TCP recovery and pacing stay in TcpSocket.
use super::{Duration, Instant, TcpSeqNumber};
use alloc::{boxed::Box, collections::VecDeque};

#[path = "../verified/repair_budget.rs"]
pub(super) mod repair_budget;
use repair_budget::feedback_copy_budget;

#[path = "../verified/brutal_math.rs"]
mod brutal_math;

#[cfg(test)]
const ONE_MILLION: u128 = 1_000_000;

/// IID planning model for this lab's 0 through 10% range. Integer arithmetic
/// compares against the configured probability of the original and all extras
/// being lost, inclusively (e.g. 10%^6 == 1 ppm).
fn second_copy_budget(loss_ppm: u32, target_ppm: u32) -> Option<u8> {
    if loss_ppm > 100_000 { return None; }
    feedback_copy_budget(loss_ppm, target_ppm)
}


#[derive(Clone, Copy, Debug)]
struct SecondCopyPlan {
    loss_ppm: u32,
    target_ppm: u32,
    extras: u8,
    lifetime: Option<Duration>,
    recover_late_head: bool,
    online_loss: bool,
}

#[derive(Debug, Default)]
pub(super) struct HeadCopy {
    enabled: bool,
    // Copies never outlive the current cumulative head.
    pending: Option<(TcpSeqNumber, usize, Instant)>,
    sent: Option<(TcpSeqNumber, usize, Instant)>,
    expires: Option<Instant>,
    staged_spacing: Option<Duration>,
    second_plan: Option<SecondCopyPlan>,
    second_groups: u64,
    second_planned: u64,
    second_canceled_by_ack: u64,
    copy_armed_through: Option<TcpSeqNumber>,
    late_head_counts: [u64; 2],
    staged_is_late_head: bool,
    staged_remaining: u8,
    staged_attempt: u8,
    staged_sent: [u64; 2],
    packets: u64,
    wire_bytes: u64,
}

impl HeadCopy {
    pub(super) fn enable(&mut self) {
        self.enabled = true;
    }

    pub(super) fn enable_staged(&mut self, spacing: Duration) {
        assert!(spacing > Duration::ZERO);
        self.enabled = true;
        self.staged_spacing = Some(spacing);
    }

    pub(super) fn enable_second_plan(
        &mut self, loss_ppm: u32, target_ppm: u32, spacing: Duration, lifetime: Option<Duration>,
    ) -> bool {
        let Some(extras) = second_copy_budget(loss_ppm, target_ppm) else { return false };
        if lifetime.is_some_and(|t| t <= spacing * u32::from(extras)) { return false; }
        self.enable_staged(spacing);
        self.second_plan = Some(SecondCopyPlan { loss_ppm, target_ppm, extras, lifetime, recover_late_head: false, online_loss: false });
        true
    }

    pub(super) fn cap_second_plan_extras(&mut self, cap: u8) {
        assert!((1..=5).contains(&cap));
        let plan = self.second_plan.as_mut().expect("enable second-copy plan first");
        plan.extras = plan.extras.min(cap);
    }

    pub(super) fn enable_late_head(&mut self) {
        self.second_plan.as_mut().expect("enable second-copy plan first").recover_late_head = true;
    }

    /// Groups first armed on attempt 3+, and their actual extra packets.
    pub(super) fn late_head_counts(&self) -> Option<[u64; 2]> {
        self.second_plan.filter(|p| p.recover_late_head).map(|_| self.late_head_counts)
    }

    pub(super) fn plan_target(&self) -> Option<[u32; 2]> {
        self.second_plan.map(|p| [p.loss_ppm, p.target_ppm])
    }

    // Input ppm, extra copies per batch, activated batches, planned copies,
    // and not-yet-sent copies canceled by a timely advancing ACK.
    pub(super) fn second_plan_stats(&self) -> Option<[u64; 5]> {
        self.second_plan.map(|p| [u64::from(p.loss_ppm), u64::from(p.extras),
            self.second_groups, self.second_planned, self.second_canceled_by_ack])
    }

    pub(super) fn is_staged(&self) -> bool {
        self.staged_spacing.is_some()
    }

    pub(super) fn staged_counts(&self) -> [u64; 2] {
        self.staged_sent
    }

    pub(super) fn reset(&mut self) {
        *self = Self {
            enabled: self.enabled,
            staged_spacing: self.staged_spacing,
            second_plan: self.second_plan,
            ..Self::default()
        };
    }

    pub(super) fn arm(&mut self, head: TcpSeqNumber, len: usize, now: Instant, expires: Option<Instant>) {
        if !self.enabled
            || self.pending(head, now).is_some()
            || self
                .sent
                .is_some_and(|(seq, _, at)| seq == head || now < at + Duration::from_millis(75))
            || expires.is_some_and(|at| now + Duration::from_millis(1) >= at)
            || len == 0
        {
            return;
        }
        self.pending = Some((head, len, now + Duration::from_millis(1)));
        self.expires = expires;
    }

    pub(super) fn arm_staged(&mut self, head: TcpSeqNumber, len: usize, now: Instant, attempt: u8) {
        let Some(spacing) = self.staged_spacing else { return };
        let recover_late_head = self.second_plan.is_some_and(|p| p.recover_late_head);
        if recover_late_head && (attempt < 2 || len == 0
            || self.copy_armed_through.is_some_and(|end| head < end))
        {
            // A later ordinary repair never replaces an existing train or
            // re-arms covered bytes, even after expiration or a partial ACK.
            return;
        }
        self.pending = None;
        self.expires = None;
        self.staged_remaining = 0;
        if len == 0 || (!recover_late_head && !(2..=3).contains(&attempt)) { return; }
        let (extras, lifetime) = if let Some(plan) = self.second_plan {
            if (!recover_late_head && attempt != 2) || plan.extras == 0 { return; }
            if recover_late_head {
                self.copy_armed_through = Some(head + len);
                self.late_head_counts[0] += u64::from(attempt > 2);
            }
            self.second_groups += 1;
            self.second_planned += u64::from(plan.extras);
            (plan.extras, plan.lifetime.unwrap_or(spacing * (u32::from(plan.extras) + 2)))
        } else {
            // Keep the previous 0/1/2-copy experiment unchanged.
            (attempt - 1, spacing * 4)
        };
        // Preserve the historical two-slot telemetry for existing second / third plans.
        self.staged_attempt = if self.second_plan.is_some() { 2 } else { attempt };
        self.staged_is_late_head = recover_late_head && attempt > 2;
        self.staged_remaining = extras;
        self.pending = Some((head, len, now + spacing));
        // Ignore pending copies that couldn't get pacing/window credit in time.
        self.expires = Some(now + lifetime);
    }

    pub(super) fn on_cumulative_ack(&mut self, ack: TcpSeqNumber, now: Instant) {
        if self.copy_armed_through.is_some_and(|end| ack >= end) {
            self.copy_armed_through = None;
        }
        if self.second_plan.is_none() || !self.pending.is_some_and(|(head, _, _)| ack > head) {
            return;
        }
        if self.expires.is_some_and(|at| now < at) {
            self.second_canceled_by_ack += u64::from(self.staged_remaining);
        }
        self.pending = None;
        self.expires = None;
        self.staged_remaining = 0;
    }

    pub(super) fn pending(&self, head: TcpSeqNumber, now: Instant) -> Option<(usize, Instant)> {
        if self.expires.is_some_and(|at| now >= at) { return None; }
        self.pending
            .filter(|(seq, _, _)| *seq == head)
            .map(|(_, len, at)| (len, at))
    }

    pub(super) fn sent(&mut self, head: TcpSeqNumber, len: usize, wire: usize, now: Instant) {
        if let Some(spacing) = self.staged_spacing {
            self.staged_sent[usize::from(self.staged_attempt - 2)] += 1;
            self.late_head_counts[1] += u64::from(self.staged_is_late_head);
            self.staged_remaining -= 1;
            if self.staged_remaining == 0 {
                self.pending = None;
                self.expires = None;
            } else {
                self.pending = Some((head, len, now + spacing));
            }
            self.sent = Some((head, self.outstanding(head) + len, now));
        } else {
            self.pending = None;
            self.expires = None;
            self.sent = Some((head, len, now));
        }
        self.packets += 1;
        self.wire_bytes += wire as u64;
    }

    pub(super) fn outstanding(&self, head: TcpSeqNumber) -> usize {
        self.sent
            .filter(|(seq, _, _)| *seq == head)
            .map_or(0, |(_, len, _)| len)
    }

    pub(super) fn counts(&self) -> [u64; 2] {
        [self.packets, self.wire_bytes]
    }
}

// One independent train per ordinary retry. Later retries can create new
// trains for the same range; selective/cumulative receipt cancels stale work.
#[derive(Clone, Copy, Debug)]
pub(super) struct RepairTrain {
    pub(super) seq: TcpSeqNumber,
    pub(super) len: usize,
    pub(super) record_id:u64,
    pub(super) due: Instant,
    expires: Option<i64>,
    remaining: u8,
}

impl RepairTrain {
    pub(super) fn expired(&self,now:Instant)->bool {
        repair_budget::copy_expired(self.expires,now.total_micros())
    }
}

#[derive(Debug)]
pub(super) struct RepairCopies {
    extras: u8,
    spacing: Duration,
    lifetime: Duration,
    pub(super) feedback_target: Option<u32>,
    feedback_cap: u8,
    pub(super) feedback_budgets: [u64; 8], // trains by extras 0..=5, insufficient-sample fallbacks, target saturated
    pub(super) pending: VecDeque<RepairTrain>,
    flight: VecDeque<(Option<i64>, usize)>,
    flight_bytes: usize,
    pub(super) stats: [u64; 7], // groups, nonhead, retry >=3, planned, sent, wire bytes, discarded extras
}

impl RepairCopies {
    pub(super) fn new(extras: u8, spacing: Duration, lifetime: Duration) -> Self {
        Self { extras, spacing, lifetime, feedback_target: None, feedback_cap: 5, feedback_budgets: [0;8], pending: VecDeque::new(),
            flight: VecDeque::new(), flight_bytes: 0, stats: [0; 7] }
    }

    pub(super) fn reset(&mut self) {
        let (feedback, cap) = (self.feedback_target, self.feedback_cap);
        *self = Self::new(self.extras, self.spacing, self.lifetime);
        self.feedback_target = feedback;
        self.feedback_cap = cap;
    }

    #[cfg(test)]
    pub(super) fn arm(&mut self, seq: TcpSeqNumber, len: usize, ack: TcpSeqNumber,
                      attempt: u8, now: Instant, feedback_ppm: Option<u32>) {
        self.arm_record(seq,len,ack,attempt,1,now,feedback_ppm);
    }

    pub(super) fn arm_record(&mut self,seq:TcpSeqNumber,len:usize,ack:TcpSeqNumber,
                      attempt:u8,record_id:u64,now:Instant,feedback_ppm:Option<u32>) {
        if record_id==0 || !repair_budget::should_arm(attempt,len) {return;}
        let extras = if let Some(target) = self.feedback_target {
            let n = if let Some(ppm) = feedback_ppm {
                let budget = feedback_copy_budget(ppm, target);
                let (n, saturated) = repair_budget::clamp_budget(budget, self.feedback_cap);
                if saturated { self.feedback_budgets[7] += 1; }
                n
            } else {
                // Repeated loss is already evidence to protect this range.
                // A quiet tail can outlast the feedback window: send one copy,
                // without inventing a link loss rate or budgeting more copies.
                self.feedback_budgets[6] += 1;
                1
            };
            self.feedback_budgets[usize::from(n)] += 1;
            n
        } else { self.extras };
        if extras == 0 { return; }
        self.stats[0] += 1;
        self.stats[1] += u64::from(seq != ack);
        self.stats[2] += u64::from(attempt >= 3);
        self.stats[3] += u64::from(extras);
        let expires=repair_budget::copy_time(now.total_micros(),self.lifetime.total_micros());
        if let Some(due)=repair_budget::copy_due(now.total_micros(),self.spacing.total_micros(),expires) {
            self.pending.push_back(RepairTrain {seq,len,record_id,due:Instant::from_micros(due),expires,remaining:extras});
        } else {
            self.stats[6]+=u64::from(extras);
        }
    }

    pub(super) fn discard_pending(&mut self) {
        while let Some(train)=self.pending.pop_front() {
            self.stats[6]=self.stats[6].saturating_add(u64::from(train.remaining));
        }
    }

    pub(super) fn configure_feedback(&mut self, target: u32, cap: u8, spacing: Duration) {
        self.feedback_target = Some(target);
        self.feedback_cap = cap;
        self.spacing = spacing;
        self.lifetime = spacing * 7;
    }

    pub(super) fn prune(&mut self, now: Instant, mut useful: impl FnMut(RepairTrain) -> bool) {
        while self.pending.front().is_some_and(|t| t.expired(now) || !useful(*t)) {
            self.stats[6] += u64::from(self.pending.pop_front().unwrap().remaining);
        }
        repair_budget::flight_prune(&mut self.flight,&mut self.flight_bytes,now.total_micros());
    }

    pub(super) fn outstanding(&self, now: Instant) -> usize {
        repair_budget::flight_outstanding(&self.flight,self.flight_bytes,now.total_micros())
    }

    pub(super) fn cached_outstanding(&self)->usize { self.flight_bytes }

    pub(super) fn next_flight_expiry(&self)->Option<Instant> {
        self.flight.front().and_then(|(at,_)|at.map(Instant::from_micros))
    }

    pub(super) fn sent(&mut self, len: usize, wire: usize, now: Instant, rtt: Duration) {
        let mut t = self.pending.pop_front().expect("selected copy train");
        assert_eq!(len, t.len);
        let until=repair_budget::copy_time(now.total_micros(),rtt.total_micros());
        repair_budget::flight_append(&mut self.flight,&mut self.flight_bytes,until,len);
        let (due,remaining,discarded)=repair_budget::copy_after_send(t.remaining,
            now.total_micros(),self.spacing.total_micros(),t.expires);
        if let Some(due)=due {
            t.due=Instant::from_micros(due);
            t.remaining=remaining;
            self.pending.push_back(t);
        }
        self.stats[6]+=u64::from(discarded);
        self.stats[4] += 1;
        self.stats[5] += wire as u64;
    }
}

#[derive(Debug)]
pub(super) struct Brutal {
    target_bps: u64,
    gain_tenths: u16,
    feedback: brutal_math::ByteFeedback,
    pub(super) head_copy: HeadCopy,
    pub(super) repair_copies: Option<Box<RepairCopies>>,
    pub(super) auto: Option<Box<super::lab_brutal_auto::AutoRate>>,
    // Present only for the public fixed-goodput profile, never the lab wire mode.
    fixed_cost: Option<Box<super::lab_brutal_auto::WireCost>>,
}

impl Brutal {
    pub(super) fn new(target_bps: u64, gain_tenths: u16) -> Self {
        assert!(target_bps > 0 && (5..=100).contains(&gain_tenths));
        Self {
            target_bps,
            gain_tenths,
            feedback: brutal_math::new_feedback(),
            head_copy: HeadCopy::default(),
            repair_copies: None,
            auto: None,
            fixed_cost: None,
        }
    }

    pub(super) fn enable_every_repair_copy(&mut self) {
        let plan = self.head_copy.second_plan.expect("enable the copy budget first");
        assert!(!plan.recover_late_head);
        let spacing = self.head_copy.staged_spacing.unwrap();
        let mut q = RepairCopies::new(plan.extras, spacing,
            plan.lifetime.unwrap_or(spacing * if plan.online_loss { 7 } else { u32::from(plan.extras) + 2 }));
        q.feedback_target = plan.online_loss.then_some(plan.target_ppm);
        self.repair_copies = Some(Box::new(q));
    }

    pub(super) fn enable_online_repair_loss(&mut self) {
        let plan = self.head_copy.second_plan.as_mut().expect("enable the copy budget first");
        let spacing = self.head_copy.staged_spacing.unwrap();
        assert!(plan.lifetime.is_none_or(|t| t > spacing * 5), "online mode needs room for five copies");
        plan.online_loss = true;
        self.enable_every_repair_copy();
    }

    pub(super) fn reset(&mut self) {
        let mut every = self.repair_copies.take();
        if let Some(q) = every.as_mut() { q.reset(); }
        let mut copy = core::mem::take(&mut self.head_copy);
        copy.reset();
        let auto = self.auto.as_ref().map(|a|a.config);
        let fixed_goodput = self.fixed_cost.is_some();
        *self = Self::new(self.target_bps, self.gain_tenths);
        self.auto = auto.map(|c|Box::new(super::lab_brutal_auto::AutoRate::new(c)));
        if fixed_goodput { self.enable_fixed_goodput(); }
        self.head_copy = copy;
        self.repair_copies = every;
    }

    pub(super) fn observe(
        &mut self,
        now: Instant,
        delivered: u64,
        total_loss_bytes: u64,
        mss: usize,
    ) {
        brutal_math::observe(&mut self.feedback,brutal_math::second(now.total_micros()),
            delivered,total_loss_bytes,mss);
    }

    fn target(&self) -> u64 {
        brutal_math::wire_target(self.target_bps,self.auto.as_ref().map(|a|a.target))
    }

    pub(super) fn enable_fixed_goodput(&mut self) {
        assert!(self.auto.is_none());
        self.fixed_cost=Some(Box::default());
    }

    pub(super) fn has_wire_cost(&self) -> bool {
        self.auto.is_some() || self.fixed_cost.is_some()
    }

    pub(super) fn observe_fixed_wire_cost(&mut self, now: Instant, unique: u64, wire: u64, rtt_us: u64, mss: usize) {
        if let Some(cost)=self.fixed_cost.as_mut() {
            cost.observe(now.total_micros(),unique,wire,rtt_us,mss);
        }
    }

    pub(super) fn rate(&self) -> u64 {
        // Fixed goodput is converted using matched sender counters. Auto
        // already stores a converted budget; the low-level lab wire profile
        // intentionally keeps its explicit wire rate without scaling.
        self.fixed_cost.as_ref().map_or_else(||self.target(),|cost|cost.gross(self.target_bps))
    }

    pub(super) fn window_from_rtt_evidence(&self,mss:usize,srtt_ms:u32,
        transport_min:Option<u64>,rack:Option<u64>)->usize {
        let us=brutal_math::window_rtt_us(srtt_ms,transport_min,rack);
        self.window(mss,Duration::from_micros(us))
    }

    pub(super) fn window(&self, mss: usize, srtt: Duration) -> usize {
        brutal_math::window(self.rate(),srtt.total_micros(),mss,self.gain_tenths)
    }

    pub(super) fn snapshot(&self) -> [u64; 4] {
        [
            self.target(),
            self.rate(),
            self.feedback.ack_percent,
            self.feedback.last_loss_bytes,
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_goodput_converts_only_wire_budget_and_resets_on_new_connection() {
        let mut b=Brutal::new(800_000_000,20);
        b.enable_fixed_goodput();
        b.observe_fixed_wire_cost(Instant::ZERO,0,0,300_000,1400);
        b.observe_fixed_wire_cost(Instant::from_millis(1000),800_000,1_000_000,300_000,1400);
        assert_eq!(b.snapshot()[..2],[800_000_000,1_000_000_000]);
        // Repair-only and undersized windows cannot create unbounded gross-up.
        b.observe_fixed_wire_cost(Instant::from_millis(2000),800_000,2_000_000,300_000,1400);
        assert_eq!(b.rate(),1_000_000_000);
        b.reset();
        assert!(b.has_wire_cost());
        assert_eq!(b.snapshot()[..2],[800_000_000,800_000_000]);
        let mut raw=Brutal::new(800_000_000,20);
        raw.observe_fixed_wire_cost(Instant::from_millis(1000),800_000,1_000_000,300_000,1400);
        assert!(!raw.has_wire_cost());
        assert_eq!(raw.rate(),800_000_000);
    }

    #[test]
    fn online_copy_policy_cap_and_spacing_survive_reset() {
        let mut b = Brutal::new(40_000_000, 20);
        assert!(b.head_copy.enable_second_plan(100_000, 10, Duration::from_millis(8), None));
        b.enable_online_repair_loss();
        b.repair_copies.as_mut().unwrap().configure_feedback(1, 2, Duration::from_millis(17));
        b.reset();
        let q = b.repair_copies.as_mut().unwrap();
        let seq = TcpSeqNumber(100);
        let now = Instant::from_millis(1000);
        q.arm(seq, 100, seq, 1, now, Some(500_000));
        assert!(q.pending.is_empty());
        q.arm(seq, 100, seq, 2, now, Some(500_000));
        assert_eq!(q.pending[0].remaining, 2);
        assert_eq!(q.pending[0].due, now+Duration::from_millis(17));
        q.arm(TcpSeqNumber(200), 100, seq, 2, now, Some(0));
        assert_eq!(q.pending[1].remaining, 1);
        assert_eq!(q.feedback_budgets[7], 1);
    }

    #[test]
    fn second_copy_budget_obeys_inclusive_probability_target() {
        assert_eq!(second_copy_budget(0, 1), Some(0));
        assert_eq!(second_copy_budget(1, 1), Some(0));
        assert_eq!(second_copy_budget(10_000, 1), Some(2));
        assert_eq!(second_copy_budget(20_000, 1), Some(3));
        assert_eq!(second_copy_budget(50_000, 1), Some(4));
        assert_eq!(second_copy_budget(100_000, 1), Some(5));
        assert_eq!(second_copy_budget(100_001, 1), None);
        for p in (0..=100_000).step_by(101) {
            let n = u32::from(second_copy_budget(p, 1).unwrap()) + 1;
            assert!(u128::from(p).pow(n) * ONE_MILLION <= ONE_MILLION.pow(n));
            if n > 1 {
                assert!(u128::from(p).pow(n-1) * ONE_MILLION > ONE_MILLION.pow(n-1));
            }
        }
    }

    #[test]
    fn feedback_budget_uses_observed_rate_not_the_static_seed() {
        let mut b = Brutal::new(100_000_000, 15);
        assert!(b.head_copy.enable_second_plan(0,10,Duration::from_millis(40),None));
        b.enable_online_repair_loss();
        b.reset();
        let q=b.repair_copies.as_mut().unwrap();
        for estimate in [None,Some(0),Some(20_000),Some(100_000),Some(200_000)] {
            q.arm(TcpSeqNumber(100),100,TcpSeqNumber(50),2,Instant::from_millis(0),estimate);
        }
        assert_eq!(q.feedback_budgets,[0,2,1,0,1,1,1,1]);
        assert_eq!(q.stats[3],13);
    }

    #[test]
    fn configurable_copy_target_uses_minimum_budget_and_survives_reset() {
        assert_eq!(second_copy_budget(100_000, 100), Some(3));
        assert_eq!(second_copy_budget(100_000, 10), Some(4));
        assert_eq!(second_copy_budget(100_000, 1), Some(5));
        assert_eq!(second_copy_budget(20_000, 10), Some(2));
        assert_eq!(second_copy_budget(10, 10), Some(0));
        assert_eq!(second_copy_budget(100_000, 1_000_000), Some(0));
        assert_eq!(second_copy_budget(100_000, 0), None);
        assert_eq!(second_copy_budget(100_000, 1_000_001), None);
        let mut b = Brutal::new(100_000_000, 15);
        assert!(b.head_copy.enable_second_plan(100_000, 10, Duration::from_millis(40),
                                               Some(Duration::from_millis(280))));
        b.enable_every_repair_copy();
        b.reset();
        assert_eq!(b.head_copy.plan_target(), Some([100_000,10]));
        let q = b.repair_copies.as_mut().unwrap();
        q.arm(TcpSeqNumber(7), 1, TcpSeqNumber(5), 3, Instant::from_millis(0), None);
        assert_eq!(q.stats[3], 4);
    }

    #[test]
    fn repair_train_clock_boundary_preserves_reachable_copies() {
        let mut q=RepairCopies::new(2,Duration::from_micros(10),Duration::from_micros(70));
        let seq=TcpSeqNumber(100);
        let now=Instant::from_micros(i64::MAX-20);
        q.arm(seq,100,seq,2,now,None);
        assert_eq!(q.pending.len(),1);
        let first=Instant::from_micros(i64::MAX-10);
        assert_eq!(q.pending[0].due,first);
        q.sent(100,140,first,Duration::from_micros(100));
        assert_eq!(q.outstanding(Instant::from_micros(i64::MAX)),100);
        assert_eq!(q.pending[0].due,Instant::from_micros(i64::MAX));
        q.sent(100,140,Instant::from_micros(i64::MAX),Duration::from_micros(100));
        q.prune(Instant::from_micros(i64::MAX),|_|true);
        assert!(q.pending.is_empty());
        assert_eq!(q.outstanding(Instant::from_micros(i64::MAX)),200);
        assert_eq!(q.stats,[1,0,0,2,2,280,0]);
    }

    #[test]
    fn repair_train_unreachable_due_is_not_queued() {
        let mut q=RepairCopies::new(2,Duration::from_micros(10),Duration::from_micros(70));
        let seq=TcpSeqNumber(100);
        q.arm(seq,100,seq,2,Instant::from_micros(i64::MAX-5),None);
        assert!(q.pending.is_empty());
        assert_eq!(q.stats,[1,0,0,2,0,0,2]);
    }

    #[test]
    fn every_repair_uses_segment_retry_count_not_head_and_never_consumes_normal_retry() {
        let ms = Instant::from_millis;
        let mut q = RepairCopies::new(1, Duration::from_millis(40), Duration::from_millis(280));
        let ack = TcpSeqNumber(5);
        for (seq, attempt) in [(5, 2), (5, 3), (8, 2), (9, 2), (13, 2), (17, 1), (20, 1)] {
            q.arm(TcpSeqNumber(seq), 1, ack, attempt, ms(0), None);
        }
        assert_eq!(q.pending.iter().map(|t| t.seq.0).collect::<alloc::vec::Vec<_>>(),
                   [5,5,8,9,13]);
        q.prune(ms(40), |t| t.seq.0 != 5 && t.seq.0 != 8);
        assert_eq!(q.pending.front().unwrap().seq, TcpSeqNumber(9));
        q.sent(1, 41, ms(40), Duration::from_millis(300));
        assert_eq!(q.pending.front().unwrap().seq, TcpSeqNumber(13));
        assert_eq!(q.outstanding(ms(339)), 1);
        q.prune(ms(340), |_| true);
        assert_eq!(q.outstanding(ms(340)), 0);
        assert!(q.pending.is_empty());
        assert_eq!(q.stats, [5,3,1,5,1,41,4]);
    }

    #[test]
    fn late_head_cap_keeps_the_same_trigger_and_pacing_for_first_copy() {
        let mut c = HeadCopy::default();
        let head = TcpSeqNumber(100);
        let ms = Instant::from_millis;
        assert!(c.enable_second_plan(100_000, 1, Duration::from_millis(40),
                                     Some(Duration::from_millis(280))));
        c.enable_late_head();
        c.cap_second_plan_extras(1);
        c.arm_staged(head, 100, ms(100), 3);
        assert_eq!(c.pending(head, ms(100)), Some((100, ms(140))));
        c.sent(head, 100, 140, ms(140));
        c.arm_staged(head, 100, ms(500), 4);
        assert_eq!(c.pending(head, ms(500)), None);
        assert_eq!(c.second_plan_stats(), Some([100_000, 1, 1, 1, 0]));
        c.reset();
        assert_eq!(c.second_plan_stats(), Some([100_000, 1, 0, 0, 0]));
    }

    #[test]
    fn late_head_gets_one_train_even_after_expiry_or_partial_ack() {
        let head = TcpSeqNumber(1000);
        let ms = Instant::from_millis;
        let mut c = HeadCopy::default();
        assert!(c.enable_second_plan(100_000, 1, Duration::from_millis(40),
                                     Some(Duration::from_millis(280))));
        c.enable_late_head();
        c.arm_staged(head, 100, ms(0), 1);
        assert_eq!(c.pending(head, ms(0)), None);
        c.arm_staged(head, 100, ms(10), 4);
        assert_eq!(c.pending(head, ms(20)), Some((100, ms(50))));
        c.arm_staged(head, 100, ms(25), 5);
        assert_eq!(c.pending(head, ms(30)), Some((100, ms(50))));
        c.sent(head, 100, 140, ms(50));
        assert_eq!(c.late_head_counts(), Some([1, 1]));
        c.on_cumulative_ack(head + 50, ms(100));
        assert_eq!(c.pending(head, ms(100)), None);
        c.arm_staged(head + 50, 50, ms(350), 6);
        assert_eq!(c.pending(head + 50, ms(350)), None);
        c.on_cumulative_ack(head + 100, ms(360));
        c.arm_staged(head + 100, 100, ms(400), 2);
        assert_eq!(c.pending(head + 100, ms(400)), Some((100, ms(440))));
        c.arm_staged(head + 100, 100, ms(900), 3);
        assert_eq!(c.pending(head + 100, ms(900)), None);
        assert_eq!(c.second_plan_stats(), Some([100_000, 5, 2, 10, 4]));
        c.reset();
        assert_eq!(c.late_head_counts(), Some([0, 0]));
        c.arm_staged(head, 100, ms(1000), u8::MAX);
        assert_eq!(c.late_head_counts(), Some([1, 0]));
    }

    #[test]
    fn second_plan_can_share_an_absolute_lifetime_across_spacings() {
        let head = TcpSeqNumber(10);
        let ms = Instant::from_millis;
        for spacing in [5, 20, 40] {
            let mut c = HeadCopy::default();
            assert!(c.enable_second_plan(100_000, 1, Duration::from_millis(spacing),
                                         Some(Duration::from_millis(280))));
            c.arm_staged(head, 100, ms(100), 2);
            assert_eq!(c.pending(head, ms(379)), Some((100, ms(100 + spacing as i64))));
            assert_eq!(c.pending(head, ms(380)), None);
        }
        let mut c = HeadCopy::default();
        assert!(!c.enable_second_plan(100_000, 1, Duration::from_millis(40),
                                      Some(Duration::from_millis(200))));
    }

    #[test]
    fn second_plan_spreads_five_copies_only_after_second_repair_and_cancels_on_ack() {
        let mut c = HeadCopy::default();
        let seq = TcpSeqNumber(100);
        let ms = Instant::from_millis;
        assert!(c.enable_second_plan(100_000, 1, Duration::from_millis(5), None));
        c.arm_staged(seq, 1000, ms(0), 1);
        assert_eq!(c.pending(seq, ms(0)), None);
        c.arm_staged(seq, 1000, ms(100), 2);
        for at in [105, 110, 115, 120, 125] {
            assert_eq!(c.pending(seq, ms(at - 1)), Some((1000, ms(at))));
            c.sent(seq, 1000, 1040, ms(at));
        }
        assert_eq!(c.pending(seq, ms(126)), None);
        assert_eq!(c.outstanding(seq), 5000);
        assert_eq!(c.counts(), [5, 5200]);
        c.arm_staged(seq, 1000, ms(200), 3);
        assert_eq!(c.pending(seq, ms(205)), None);
        let next = seq + 1000;
        c.arm_staged(next, 1000, ms(400), 2);
        c.sent(next, 1000, 1040, ms(405));
        c.on_cumulative_ack(next, ms(409)); // duplicate ACK does not cancel
        assert!(c.pending(next, ms(409)).is_some());
        c.on_cumulative_ack(next + 1, ms(409));
        assert_eq!(c.pending(next, ms(410)), None);
        assert_eq!(c.second_plan_stats(), Some([100_000, 5, 2, 10, 4]));
        c.reset();
        assert_eq!(c.second_plan_stats(), Some([100_000, 5, 0, 0, 0]));
    }

    #[test]
    fn staged_copies_keep_spacing_budget_and_head_scope() {
        let mut c = HeadCopy::default();
        c.enable_staged(Duration::from_millis(5));
        let seq = TcpSeqNumber(100);
        let ms = Instant::from_millis;
        c.arm_staged(seq, 1000, ms(0), 1);
        assert_eq!(c.pending(seq, ms(10)), None);
        c.arm_staged(seq, 1000, ms(300), 2);
        assert_eq!(c.pending(seq, ms(300)), Some((1000, ms(305))));
        c.sent(seq, 1000, 1040, ms(306));
        assert_eq!(c.pending(seq, ms(306)), None);
        c.arm_staged(seq, 1000, ms(600), 3);
        assert_eq!(c.pending(seq, ms(604)), Some((1000, ms(605))));
        assert_eq!(c.pending(seq + 1000, ms(605)), None);
        c.sent(seq, 1000, 1040, ms(607));
        assert_eq!(c.pending(seq, ms(607)), Some((1000, ms(612))));
        c.sent(seq, 1000, 1040, ms(613));
        assert_eq!(c.pending(seq, ms(613)), None);
        assert_eq!(c.counts(), [3, 3120]);
        assert_eq!(c.staged_counts(), [1, 2]);
        assert_eq!(c.outstanding(seq), 3000);
        assert_eq!(c.outstanding(seq + 1000), 0);
        c.arm_staged(seq, 1000, ms(900), 4);
        assert_eq!(c.pending(seq, ms(901)), None);
        c.arm_staged(seq + 1000, 1000, ms(1000), 3);
        assert_eq!(c.pending(seq + 1000, ms(1020)), None);
        c.reset();
        assert!(c.is_staged());
        assert_eq!(c.counts(), [0, 0]);
    }

    #[test]
    fn one_copy_per_head_and_cooldown() {
        let mut c = HeadCopy::default();
        let seq = TcpSeqNumber(100);
        let now = Instant::ZERO;
        c.arm(seq, 1000, now, None);
        assert!(c.pending(seq, now).is_none());
        c.enable();
        c.arm(seq, 1000, now, None);
        let at = Instant::from_millis(1);
        assert_eq!(c.pending(seq, now), Some((1000, at)));
        assert!(c.pending(seq + 1000, now).is_none());
        c.sent(seq, 1000, 1040, at);
        assert_eq!(c.outstanding(seq), 1000);
        assert_eq!(c.outstanding(seq + 1000), 0);
        c.arm(seq + 1000, 1000, Instant::from_millis(75), None);
        assert!(c.pending(seq + 1000, now).is_none());
        c.arm(seq, 1000, Instant::from_millis(100), None);
        assert!(c.pending(seq, now).is_none());
        assert_eq!(c.counts(), [1, 1040]);
        c.reset();
        assert_eq!(c.counts(), [0, 0]);
        c.arm(seq, 1000, now, None);
        assert!(c.pending(seq, now).is_some());
    }

    #[test]
    fn expired_pending_copy_leaves_credit_untouched_and_can_be_rearmed() {
        let mut copy = HeadCopy::default();
        let seq = TcpSeqNumber(100);
        let ms = Instant::from_millis;
        copy.enable();
        copy.arm(seq, 100, ms(10), Some(ms(15)));
        assert_eq!(copy.pending(seq, ms(14)), Some((100, ms(11))));
        assert_eq!(copy.pending(seq, ms(15)), None);
        assert_eq!(copy.outstanding(seq), 0);
        copy.arm(seq, 100, ms(20), Some(ms(25)));
        assert_eq!(copy.pending(seq, ms(21)), Some((100, ms(21))));
    }

    #[test]
    fn brutal_loss_counter_regression_never_recredits_previous_loss() {
        let mut b=Brutal::new(100_000_000,20);
        let now=Instant::from_millis(100);
        b.observe(now,90_000,10_000,1000);
        assert_eq!(b.snapshot(),[100_000_000,100_000_000,90,10_000]);
        b.observe(now,0,5000,1000);
        // Older cumulative snapshot cannot reduce the consumed watermark.
        assert_eq!(b.snapshot(),[100_000_000,100_000_000,90,10_000]);
        b.observe(now,0,10_000,1000);
        assert_eq!(b.snapshot(),[100_000_000,100_000_000,90,10_000]);
        b.observe(now,0,20_000,1000);
        assert_eq!(b.snapshot(),[100_000_000,100_000_000,81,20_000]);
        b.reset();
        b.observe(now,90_000,10_000,1000);
        assert_eq!(b.snapshot(),[100_000_000,100_000_000,90,10_000]);
    }

    #[test]
    fn brutal_rollback_cannot_replace_newer_telemetry_or_recredit_loss() {
        let mut b=Brutal::new(100_000_000,20);
        b.observe(Instant::from_millis(4000),90_000,10_000,1000);
        assert_eq!(b.snapshot(),[100_000_000,100_000_000,90,10_000]);
        // Both ticks map to slot zero. Do not treat the rolled back clock
        // as a valid recent byte sample, but do consume the loss watermark.
        b.observe(Instant::from_millis(0),0,100_000,1000);
        assert_eq!(b.snapshot(),[100_000_000,100_000_000,100,100_000]);
        b.observe(Instant::from_millis(4001),0,100_000,1000);
        assert_eq!(b.snapshot(),[100_000_000,100_000_000,90,100_000]);
        b.observe(Instant::from_millis(8000),0,100_000,1000);
        assert_eq!(b.snapshot(),[100_000_000,100_000_000,100,100_000]);
    }

    #[test]
    fn loss_telemetry_does_not_inflate_wire_budget() {
        let mut cc = Brutal::new(100_000_000, 15);
        let t = Instant::from_millis(1);
        cc.observe(t, 30_000, 10_000, 1000);
        assert_eq!(cc.rate(), 100_000_000);
        cc.observe(t, 60_000, 10_000, 1000);
        assert_eq!(cc.snapshot(), [100_000_000, 100_000_000, 90, 10_000]);
        cc.observe(t, 0, 120_000, 1000);
        assert_eq!(cc.rate(), 100_000_000);
        assert_eq!(cc.snapshot()[2], 42);
        assert_eq!(cc.window(1000, Duration::from_millis(300)), 5_625_000);
        cc.observe(Instant::from_millis(4000), 50_000, 120_000, 1000);
        assert_eq!(cc.rate(), 100_000_000);
        cc.reset();
        assert_eq!(cc.snapshot(), [100_000_000, 100_000_000, 100, 0]);
    }

    #[test]
    fn window_scales_with_rtt_and_gain() {
        let cc = Brutal::new(100_000_000, 15);
        assert_eq!(cc.window(1000, Duration::from_millis(300)), 5_625_000);
        assert_eq!(Brutal::new(1, 15).window(1000, Duration::ZERO), 4000);
    }
}
