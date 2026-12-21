// Experimental per-socket Brutal policy. TCP recovery and pacing stay in TcpSocket.
use super::{Duration, Instant};

const SLOTS: usize = 4;

#[derive(Clone, Copy, Debug, Default)]
struct Bin {
    second: i64,
    delivered: u64,
    lost: u64,
}

#[derive(Debug)]
pub(super) struct Brutal {
    target_bps: u64,
    gain_tenths: u16,
    bins: [Bin; SLOTS],
    last_loss_bytes: u64,
    ack_percent: u64,
}

impl Brutal {
    pub(super) fn new(target_bps: u64, gain_tenths: u16) -> Self {
        assert!(target_bps > 0 && (5..=100).contains(&gain_tenths));
        Self {
            target_bps,
            gain_tenths,
            bins: [Bin::default(); SLOTS],
            last_loss_bytes: 0,
            ack_percent: 100,
        }
    }

    pub(super) fn reset(&mut self) {
        *self = Self::new(self.target_bps, self.gain_tenths);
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
    fn window_scales_with_rtt_and_gain() {
        let cc = Brutal::new(100_000_000, 15);
        assert_eq!(cc.window(1000, Duration::from_millis(300)), 5_625_000);
        assert_eq!(Brutal::new(1, 15).window(1000, Duration::ZERO), 4000);
    }
}
