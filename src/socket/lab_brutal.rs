// Experimental per-socket Brutal policy. TCP recovery and pacing stay in TcpSocket.
use super::{Duration, Instant, TcpSeqNumber};

const SLOTS: usize = 4;

#[derive(Clone, Copy, Debug, Default)]
struct Bin {
    second: i64,
    delivered: u64,
    lost: u64,
}

#[derive(Debug, Default)]
pub(super) struct HeadCopy {
    enabled: bool,
    // Only the current cumulative head; retries of the same head never get another copy.
    pending: Option<(TcpSeqNumber, usize, Instant)>,
    sent: Option<(TcpSeqNumber, usize, Instant)>,
    expires: Option<Instant>,
    packets: u64,
    wire_bytes: u64,
}

impl HeadCopy {
    pub(super) fn enable(&mut self) {
        self.enabled = true;
    }

    pub(super) fn reset(&mut self) {
        *self = Self {
            enabled: self.enabled,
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

    pub(super) fn pending(&self, head: TcpSeqNumber, now: Instant) -> Option<(usize, Instant)> {
        if self.expires.is_some_and(|at| now >= at) { return None; }
        self.pending
            .filter(|(seq, _, _)| *seq == head)
            .map(|(_, len, at)| (len, at))
    }

    pub(super) fn sent(&mut self, head: TcpSeqNumber, len: usize, wire: usize, now: Instant) {
        self.pending = None;
        self.expires = None;
        self.sent = Some((head, len, now));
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

#[derive(Debug)]
pub(super) struct Brutal {
    target_bps: u64,
    gain_tenths: u16,
    pub(super) wire_cap_bps: Option<u64>,
    bins: [Bin; SLOTS],
    last_loss_bytes: u64,
    ack_percent: u64,
    pub(super) head_copy: HeadCopy,
}

impl Brutal {
    pub(super) fn new(target_bps: u64, gain_tenths: u16) -> Self {
        assert!(target_bps > 0 && (5..=100).contains(&gain_tenths));
        Self {
            target_bps,
            gain_tenths,
            wire_cap_bps: None,
            bins: [Bin::default(); SLOTS],
            last_loss_bytes: 0,
            ack_percent: 100,
            head_copy: HeadCopy::default(),
        }
    }

    pub(super) fn reset(&mut self) {
        let mut copy = core::mem::take(&mut self.head_copy);
        copy.reset();
        let cap = self.wire_cap_bps;
        *self = Self::new(self.target_bps, self.gain_tenths);
        self.wire_cap_bps = cap;
        self.head_copy = copy;
    }

    pub(super) fn observe(
        &mut self,
        now: Instant,
        delivered: u64,
        total_loss_bytes: u64,
        mss: usize,
    ) {
        let lost = total_loss_bytes.saturating_sub(self.last_loss_bytes);
        self.last_loss_bytes = total_loss_bytes;

        let second = now.total_micros().div_euclid(1_000_000);
        let bin = &mut self.bins[second.rem_euclid(SLOTS as i64) as usize];
        if bin.second != second {
            *bin = Bin {
                second,
                ..Bin::default()
            };
        }
        bin.delivered = bin.delivered.saturating_add(delivered);
        bin.lost = bin.lost.saturating_add(lost);

        let (mut delivered, mut lost) = (0u128, 0u128);
        for bin in &self.bins {
            if (0..SLOTS as i64).contains(&second.saturating_sub(bin.second)) {
                delivered += u128::from(bin.delivered);
                lost += u128::from(bin.lost);
            }
        }
        let total = delivered + lost;
        // Use byte-weighted evidence, normalized to 50 full segments to warm up.
        self.ack_percent = if total < 50 * mss.max(1) as u128 {
            100
        } else {
            ((100 * delivered / total) as u64).max(80)
        };
    }

    pub(super) fn rate(&self) -> u64 {
        (u128::from(self.target_bps) * 100 / u128::from(self.ack_percent)).min(u128::from(u64::MAX))
            as u64
    }

    pub(super) fn cap_wire_rate(&self, proposed_bps: u64) -> u64 {
        self.wire_cap_bps.map_or(proposed_bps, |cap| proposed_bps.min(cap))
    }

    pub(super) fn window(&self, mss: usize, srtt: Duration) -> usize {
        let mss = mss.max(1) as u128;
        let bdp = u128::from(self.rate()) * u128::from(srtt.total_micros().max(1000)) / 8_000_000;
        let segments = (bdp * u128::from(self.gain_tenths) / (10 * mss)).max(4);
        (segments * mss).min(usize::MAX as u128) as usize
    }

    pub(super) fn snapshot(&self) -> [u64; 4] {
        [
            self.target_bps,
            self.rate(),
            self.ack_percent,
            self.last_loss_bytes,
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
    fn compensation_warms_up_caps_and_expires() {
        let mut cc = Brutal::new(100_000_000, 15);
        let t = Instant::from_millis(1);
        cc.observe(t, 30_000, 10_000, 1000);
        assert_eq!(cc.rate(), 100_000_000);
        cc.observe(t, 60_000, 10_000, 1000);
        assert_eq!(cc.snapshot(), [100_000_000, 111_111_111, 90, 10_000]);
        cc.observe(t, 0, 120_000, 1000);
        assert_eq!(cc.rate(), 125_000_000);
        cc.observe(Instant::from_millis(4000), 50_000, 120_000, 1000);
        assert_eq!(cc.rate(), 100_000_000);
        cc.reset();
        assert_eq!(cc.snapshot(), [100_000_000, 100_000_000, 100, 0]);
    }

    #[test]
    fn optional_wire_cap_survives_reset_and_clamps_compensated_rate() {
        let mut cc = Brutal::new(100_000_000, 15);
        assert_eq!(cc.cap_wire_rate(104_000_000), 104_000_000);
        cc.wire_cap_bps = Some(50_000_000);
        cc.observe(Instant::from_millis(1), 75_000, 75_000, 1000);
        assert_eq!(cc.rate(), 125_000_000);
        assert_eq!(cc.cap_wire_rate(129_000_000), 50_000_000);
        assert_eq!(cc.cap_wire_rate(45_000_000), 45_000_000);
        cc.reset();
        assert_eq!(cc.cap_wire_rate(104_000_000), 50_000_000);
    }

    #[test]
    fn window_scales_with_rtt_and_gain() {
        let cc = Brutal::new(100_000_000, 15);
        assert_eq!(cc.window(1000, Duration::from_millis(300)), 5_625_000);
        assert_eq!(Brutal::new(1, 15).window(1000, Duration::ZERO), 4000);
    }
}
