//! A small rate selector; Brutal still owns pacing, loss compensation and recovery.
use super::{Instant, lab_delivery::RateSample};

const SECOND_US: i64 = 1_000_000;

#[derive(Clone, Copy, Debug)]
pub(super) struct Config {
    pub initial: u64,
    pub floor: u64,
    pub ceiling: u64,
}

#[derive(Debug)]
pub(super) struct AutoRate {
    pub config: Config,
    pub target: u64,
    start: Option<i64>,
    bytes: u64,
    valid: u64,
    queued: u64,
    severe: u64,
    min_rtt: u64,
    ema: u64,
    high_epochs: u8,
    clean_epochs: u8,
    peak: u64,
    rises: u64,
    cuts: u64,
    updates: u64,
}

impl AutoRate {
    pub fn new(config: Config) -> Self {
        Self {
            config, target: config.initial, start: None, bytes: 0, valid: 0, queued: 0,
            severe: 0, min_rtt: 0, ema: 0, high_epochs: 0, clean_epochs: 0,
            peak: 0, rises: 0, cuts: 0, updates: 0,
        }
    }

    fn clear_epoch(&mut self, at: i64) {
        self.start = Some(at);
        self.bytes = 0;
        self.valid = 0;
        self.queued = 0;
        self.severe = 0;
    }

    pub fn observe(&mut self, now: Instant, bytes: u64, sample: Option<RateSample>, transport_rtt_us: u64, send_ready: bool) {
        if bytes == 0 { return; }
        let at = now.total_micros();
        let start = *self.start.get_or_insert(at);
        let dt = at.saturating_sub(start);
        if !(0..=3*SECOND_US).contains(&dt) {
            self.clear_epoch(at);
            self.high_epochs = 0;
            self.clean_epochs = 0;
            self.ema = 0;
            return;
        }
        self.bytes = self.bytes.saturating_add(bytes);
        // Loss/reordering may make the rate sampler discard an RTT from a
        // repaired segment. Keep the unique-byte measurement and use TCP's
        // already-validated smoothed RTT as a fallback congestion signal.
        let rtt=sample.filter(|s| s.rtt_us>0).map_or(transport_rtt_us,|s|s.rtt_us);
        if rtt > 0 {
            self.min_rtt = if self.min_rtt == 0 {rtt} else {self.min_rtt.min(rtt)};
            if send_ready && !sample.is_some_and(|s|s.app_limited) {
                let margin = (self.min_rtt/20).max(5_000);
                self.valid = self.valid.saturating_add(bytes);
                if rtt > self.min_rtt.saturating_add(margin) {
                    self.queued = self.queued.saturating_add(bytes);
                }
                if rtt > self.min_rtt.saturating_add(margin.saturating_mul(2)) {
                    self.severe = self.severe.saturating_add(bytes);
                }
            }
        }
        if dt < SECOND_US { return; }
        // App/receive-window-limited intervals do not estimate path capacity.
        if self.valid < self.bytes / 2 || self.valid < 16_000 {
            self.clear_epoch(at);
            self.high_epochs = 0;
            self.clean_epochs = 0;
            self.ema = 0;
            return;
        }
        let rate = self.bytes.saturating_mul(8_000_000) / dt as u64;
        self.ema = if self.ema == 0 {rate} else {self.ema / 2 + rate / 2};
        self.updates += 1;
        let queues = self.queued >= self.valid - self.valid / 4;
        let severe = self.severe >= self.valid - self.valid / 4;
        let low_queue = self.queued <= self.valid / 4;
        if queues && (severe || self.ema.saturating_mul(100) < self.target.saturating_mul(92)) {
            self.clean_epochs = 0;
            self.high_epochs = self.high_epochs.saturating_add(1);
            if self.high_epochs >= 2 {
                let before = self.target;
                let measured = self.ema.saturating_mul(95) / 100;
                self.target = (before.saturating_mul(75) / 100)
                    .max(measured.min(before.saturating_mul(90)/100))
                    .clamp(self.config.floor, self.config.ceiling);
                self.cuts += u64::from(self.target < before);
            }
        } else {
            self.high_epochs = 0;
            if low_queue {
                self.clean_epochs = self.clean_epochs.saturating_add(1);
                // Persist only actual delivery, never the target or compensated wire rate.
                if self.clean_epochs >= 2 {
                    self.peak = self.peak.max(rate.min(self.ema).min(self.config.ceiling));
                }
                // Allow a bounded exploratory step if the prior target was
                // substantially delivered. Confirm through subsequent ACKs.
                if self.ema.max(rate).saturating_mul(100) >= self.target.saturating_mul(88) {
                    let before = self.target;
                    self.target = (before.saturating_mul(125)/100).min(self.config.ceiling);
                    self.rises += u64::from(self.target > before);
                }
            } else {
                self.clean_epochs = 0;
            }
        }
        self.clear_epoch(at);
    }

    pub fn stats(&self) -> [u64; 5] {
        [self.ema, self.peak, self.updates, self.rises, self.cuts]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn auto() -> AutoRate {
        AutoRate::new(Config{initial: 40_000_000, floor: 5_000_000, ceiling:120_000_000})
    }
    fn step(auto: &mut AutoRate, ms: i64, bytes: u64, rtt: u64, ready: bool) {
        auto.observe(Instant::from_millis(ms),bytes,Some(RateSample{
            bps:1, prior:0,rtt_us:rtt,app_limited:!ready,
        }),0,ready);
    }
    #[test]
    fn verified_round_probes_and_only_measured_rate_enters_history() {
        let mut a=auto();
        for t in 0..=80 { step(&mut a,t*25,125_000,100_000,true); }
        assert_eq!(a.target,50_000_000);
        assert!(a.stats()[1]>=39_000_000 && a.stats()[1]<50_000_000);
    }
    #[test]
    fn sparse_or_app_limited_delivery_does_not_change_rate() {
        let mut a=auto();
        for t in 0..=180 { step(&mut a,t*25,25_000,140_000,false); }
        assert_eq!(a.target,40_000_000);
        assert_eq!(a.stats(),[0;5]);
    }
    #[test]
    fn valid_transport_rtt_can_back_up_missing_delivery_sample() {
        let mut a=auto();
        step(&mut a,0,1,100_000,false);
        for t in 1..=85 {
            a.observe(Instant::from_millis(t*25),40_000,None,140_000,true);
        }
        assert!(a.target<40_000_000);
    }

    #[test]
    fn a_slow_epoch_does_not_cut_without_persistent_queue() {
        let mut a=auto();
        step(&mut a,0,1,100_000,false);
        for t in 1..=40 { step(&mut a,t*25,50_000,100_000,true); }
        assert_eq!(a.target,40_000_000);
        for t in 41..=80 { step(&mut a,t*25,50_000,130_000,true); }
        assert_eq!(a.target,40_000_000);
        for t in 81..=120 { step(&mut a,t*25,50_000,130_000,true); }
        assert!(a.target<40_000_000);
        assert_eq!(a.stats()[4],1);
    }
}
