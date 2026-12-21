// BBRv1-style implementation based on the published algorithm, not a port of Linux code.
use super::Instant;
use super::lab_delivery::RateSample;

const HIGH: u64 = 2885;
const DRAIN: u64 = 347;
const CYCLE: [u64; 8] = [1250, 750, 1000, 1000, 1000, 1000, 1000, 1000];
const MIN_RTT_AGE: i64 = 10_000_000;
const PROBE_RTT_US: i64 = 200_000;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Mode {
    #[default]
    Startup,
    Drain,
    ProbeBw,
    ProbeRtt,
}

#[derive(Debug, Default)]
pub(super) struct Bbr {
    mode: Mode,
    pub(super) lab_bdp_floor_us: u64,
    pub(super) startup_window_gain: bool,
    pub(super) rate_is_payload: bool,
    pub(super) defer_loss_plateau: bool,
    startup_loss_skips: u8,
    pub(super) startup_deferrals_total: u64,
    pub(super) startup_repair_rtt: Option<u64>,
    pub(super) ack_aggregation: bool,
    ack_epoch: Option<(i64, u64)>,
    ack_extra: [u64; 2],
    ack_extra_generation: u64,
    pub(super) conserve_recovery_window: bool,
    pub(super) probe_bw_multiplier: u16,
    pub(super) probe_down_gain: u16,
    bw_rounds: [u64; 10],
    bw_epoch: [u64; 10],
    round: u64,
    next_round: u64,
    full_bw: u64,
    flat_rounds: u8,
    filled: bool,
    min_rtt_us: u64,
    min_at: i64,
    probe_done: Option<(i64, u64)>,
    cycle: usize,
    cycle_at: i64,
    cwnd: usize,
    pacing_bps: u64,
    prior_cwnd: usize,
    recovery: bool,
    recovery_round: u64,
    rto: bool,
    latest_delivered: u64,
    idle_restart: bool,
    transitions: [u64; 4],
}

impl Bbr {
    fn bw(&self) -> u64 {
        self.bw_rounds.iter().copied().max().unwrap_or(0)
    }
    fn gain(value: u64, milli: u64) -> u64 {
        ((value as u128 * milli as u128) / 1000).min(u64::MAX as u128) as u64
    }

    fn bdp(&self, mss: usize) -> usize {
        if self.bw() == 0 || self.min_rtt_us == 0 {
            return 10 * mss;
        }
        ((self.bw() as u128 * self.min_rtt_us.max(self.lab_bdp_floor_us) as u128).div_ceil(8_000_000)).min(i32::MAX as u128)
            as usize
    }

    pub(super) fn window(&self, mss: usize) -> usize {
        if self.cwnd == 0 { 10 * mss } else { self.cwnd }
    }
    pub(super) fn startup(&self) -> bool {
        self.mode == Mode::Startup
    }

    pub(super) fn rate(&self, mss: usize, srtt_ms: u32) -> u64 {
        if self.pacing_bps != 0 {
            return self.pacing_bps;
        }
        let rtt_us = if srtt_ms == 0 {
            1000
        } else {
            u64::from(srtt_ms) * 1000
        };
        Self::gain((10 * mss) as u64 * 8_000_000 / rtt_us, HIGH)
    }

    fn enter(&mut self, mode: Mode, at: i64, delivered: u64) {
        if self.mode == mode {
            return;
        }
        self.mode = mode;
        self.transitions[mode as usize] += 1;
        match mode {
            Mode::ProbeBw => {
                // Deterministic distribution across the eight phases for the lab.
                // Start outside the drain slot; this is not a new gain policy.
                self.cycle = (delivered as usize % 7 + 2) % 8;
                self.cycle_at = at;
                self.probe_done = None;
            }
            Mode::ProbeRtt => {
                self.probe_done = None;
            }
            _ => {}
        }
    }

    fn update_ack_aggregation(&mut self, at: i64, newly: u64) {
        let bw = self.bw();
        if bw == 0 || newly == 0 { return; }
        let generation = self.round / 5;
        if self.ack_extra_generation != generation {
            if generation.saturating_sub(self.ack_extra_generation) >= 2 {
                self.ack_extra = [0; 2];
            } else {
                self.ack_extra[generation as usize % 2] = 0;
            }
            self.ack_extra_generation = generation;
        }
        let (mut start, mut bytes) = self.ack_epoch.unwrap_or((at, 0));
        let elapsed = at.saturating_sub(start).max(0) as u128;
        let mut expected = ((bw as u128 * elapsed) / 8_000_000).min(u64::MAX as u128) as u64;
        if bytes <= expected || elapsed > 1_000_000 {
            start = at;
            bytes = 0;
            expected = 0;
        }
        bytes = bytes.saturating_add(newly);
        self.ack_epoch = Some((start, bytes));
        let excess = bytes.saturating_sub(expected).min(self.cwnd as u64);
        let target = &mut self.ack_extra[generation as usize % 2];
        *target = (*target).max(excess);
    }

    fn ack_headroom(&self) -> usize {
        if !self.ack_aggregation || !self.filled { return 0; }
        // Cap the extra window at 100ms of delivery at the estimated rate.
        // This is window headroom, never permission to increase pacing.
        self.ack_extra[0].max(self.ack_extra[1]).min(self.bw() / 80) as usize
    }

    pub(super) fn note_idle_restart(&mut self, mss: usize, srtt_ms: u32) -> u64 {
        self.idle_restart = true;
        self.ack_epoch = None;
        if self.mode == Mode::ProbeBw && self.bw() > 0 {
            self.pacing_bps = Self::gain(self.bw(), 990);
        }
        self.rate(mss, srtt_ms)
    }

    pub(super) fn loss(&mut self, flight: usize, mss: usize, timeout: bool) {
        if !self.recovery {
            self.prior_cwnd = self.window(mss);
            self.recovery_round = self.round.saturating_add(1);
            self.recovery = true;
            self.cwnd = flight
                .saturating_add(mss)
                .max(4 * mss)
                .min(self.prior_cwnd.max(4 * mss));
        }
        if timeout {
            self.cwnd = mss;
            self.rto = true;
        }
    }

    pub(super) fn ack(
        &mut self,
        now: Instant,
        delivered: u64,
        delivered_ack: u64,
        sample: Option<RateSample>,
        flight: usize,
        mss: usize,
        srtt_ms: u32,
    ) {
        let at = now.total_micros();
        if self.cwnd == 0 {
            self.cwnd = 10 * mss;
        }
        let expired = self.min_rtt_us != 0 && at.saturating_sub(self.min_at) >= MIN_RTT_AGE;
        let mut boundary = false;
        if let Some(s) = sample {
            if s.prior >= self.next_round {
                boundary = true;
                self.next_round = delivered;
                self.round = self.round.saturating_add(1);
            }
            if !s.app_limited || s.bps >= self.bw() {
                for (i, value) in self.bw_rounds.iter_mut().enumerate() {
                    if self.round.saturating_sub(self.bw_epoch[i]) >= 10 {
                        *value = 0;
                    }
                }
                let i = self.round as usize % self.bw_rounds.len();
                if self.bw_epoch[i] != self.round {
                    self.bw_rounds[i] = 0;
                    self.bw_epoch[i] = self.round;
                }
                self.bw_rounds[i] = self.bw_rounds[i].max(s.bps);
            }
            if s.rtt_us > 0 && (self.min_rtt_us == 0 || s.rtt_us <= self.min_rtt_us || expired) {
                self.min_rtt_us = s.rtt_us;
                self.min_at = at;
            }
            if self.mode == Mode::Startup && boundary && !s.app_limited && self.bw() > 0 {
                let bw = self.bw();
                if self.full_bw == 0 || (bw as u128) * 4 >= (self.full_bw as u128) * 5 {
                    self.full_bw = bw;
                    self.flat_rounds = 0;
                    self.startup_loss_skips = 0;
                } else {
                    // Recovery can make a round window-limited rather than
                    // link-limited. Recheck at most twice without evidence
                    // of material queueing; retain the original exit after.
                    let defer = self.defer_loss_plateau && self.startup_loss_skips < 2
                        && self.min_rtt_us > 0
                        && self.startup_repair_rtt.is_some_and(|rtt| rtt <= self.min_rtt_us * 9 / 8);
                    if defer {
                        self.startup_loss_skips += 1;
                        self.startup_deferrals_total += 1;
                    } else {
                        self.flat_rounds += 1;
                    }
                    if self.flat_rounds >= 3 {
                        self.filled = true;
                        self.enter(Mode::Drain, at, delivered);
                    }
                }
            }
        }
        if self.ack_aggregation { self.update_ack_aggregation(at, delivered_ack); }
        let bdp = self.bdp(mss);
        if self.mode == Mode::Drain && flight <= bdp {
            self.enter(Mode::ProbeBw, at, delivered);
        }
        if self.mode == Mode::ProbeBw && expired && !self.idle_restart {
            self.prior_cwnd = self.window(mss);
            self.enter(Mode::ProbeRtt, at, delivered);
        }
        if self.mode == Mode::ProbeBw {
            let full_phase = at.saturating_sub(self.cycle_at) >= self.min_rtt_us.max(1000) as i64;
            let advance = match CYCLE[self.cycle] {
                1250 => full_phase && flight >= bdp.saturating_mul(5) / 4,
                750 => full_phase || flight <= bdp,
                _ => full_phase,
            };
            if advance {
                self.cycle = (self.cycle + 1) % CYCLE.len();
                self.cycle_at = at;
            }
        }
        if self.mode == Mode::ProbeRtt {
            if self.probe_done.is_none() && flight <= 4 * mss {
                self.probe_done = Some((at + PROBE_RTT_US, self.round.saturating_add(1)));
            }
            if self
                .probe_done
                .is_some_and(|(time, round)| at >= time && self.round >= round)
            {
                self.min_at = at;
                self.cwnd = self.cwnd.max(self.prior_cwnd);
                self.enter(
                    if self.filled {
                        Mode::ProbeBw
                    } else {
                        Mode::Startup
                    },
                    at,
                    delivered,
                );
            }
        }
        if delivered_ack > 0 {
            self.idle_restart = false;
        }
        let pacing_gain = match self.mode {
            Mode::Startup => HIGH,
            Mode::Drain => DRAIN,
            Mode::ProbeBw if self.cycle == 1 && self.probe_down_gain != 0 && !self.recovery => {
                let severe_queue = u64::from(srtt_ms).saturating_mul(1000) > self.min_rtt_us.saturating_mul(5) / 4;
                if severe_queue { 750 } else { u64::from(self.probe_down_gain) }
            }
            Mode::ProbeBw => CYCLE[self.cycle],
            Mode::ProbeRtt => 1000,
        };
        if self.bw() > 0 {
            let permille = if self.mode == Mode::ProbeBw && !self.recovery && self.probe_bw_multiplier != 0 {
                u64::from(self.probe_bw_multiplier)
            } else { 990 };
            let proposed = Self::gain(Self::gain(self.bw(), pacing_gain), permille);
            if self.filled || self.mode != Mode::Startup || proposed > self.pacing_bps {
                self.pacing_bps = proposed;
            }
        } else if self.pacing_bps == 0 && srtt_ms > 0 {
            self.pacing_bps = self.rate(mss, srtt_ms);
        }
        let newly = delivered_ack.min(i32::MAX as u64) as usize;
        let window_gain = if self.startup_window_gain && matches!(self.mode, Mode::Startup | Mode::Drain) {
            HIGH
        } else {
            2000
        };
        let target = (Self::gain(bdp as u64, window_gain).min(usize::MAX as u64) as usize).saturating_add(self.ack_headroom()).max(4 * mss);
        if self.recovery && self.round >= self.recovery_round && newly > 0 {
            self.recovery = false;
            self.rto = false;
            self.cwnd = self.cwnd.max(self.prior_cwnd);
        } else if self.recovery {
            if self.conserve_recovery_window {
                // No delivered bytes means no new sending credit. Do not
                // revoke an already-advertised budget on an empty feedback.
                if newly > 0 {
                    self.cwnd = self.cwnd.max(flight.saturating_add(newly));
                }
            } else {
                self.cwnd =
                    flight
                        .saturating_add(newly.max(mss))
                        .max(if self.rto { mss } else { 4 * mss });
            }
        }
        if !self.recovery {
            if self.filled {
                self.cwnd = self.cwnd.saturating_add(newly).min(target);
            } else if self.cwnd < target || delivered < (10 * mss) as u64 {
                self.cwnd = self.cwnd.saturating_add(newly);
            }
            self.cwnd = self.cwnd.max(4 * mss);
        }
        if self.mode == Mode::ProbeRtt {
            self.cwnd = self.cwnd.min(4 * mss);
        }
        self.latest_delivered = delivered;
    }

    pub(super) fn snap(&self, mss: usize, srtt: u32) -> [u64; 13] {
        [
            self.mode as u64,
            self.bw(),
            self.min_rtt_us,
            self.window(mss) as u64,
            self.rate(mss, srtt),
            self.round,
            self.cycle as u64,
            self.transitions[1],
            self.transitions[2],
            self.transitions[3],
            u64::from(self.recovery),
            self.latest_delivered,
            u64::from(srtt) * 1000,
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ms(n: i64) -> Instant {
        Instant::from_millis(n)
    }
    fn sample(prior: u64, bps: u64, app_limited: bool, rtt_us: u64) -> Option<RateSample> {
        Some(RateSample {
            prior,
            bps,
            app_limited,
            rtt_us,
        })
    }

    #[test]
    fn startup_rechecks_at_most_two_unqueued_loss_limited_rounds() {
        let mut b = Bbr {
            defer_loss_plateau: true,
            full_bw: 10_000_000,
            flat_rounds: 2,
            min_rtt_us: 100_000,
            startup_repair_rtt: Some(105_000),
            ..Bbr::default()
        };
        for (i, prior) in [0_u64, 1_000, 2_000].into_iter().enumerate() {
            b.ack(ms((i + 1) as i64 * 100), prior + 1_000, 1_000,
                sample(prior, 10_000_000, false, 100_000), 600_000, 1000, 100);
            if i < 2 { assert!(b.startup()); }
        }
        assert!(b.filled);
        assert_eq!(b.startup_deferrals_total, 2);
        let mut queued = Bbr {
            defer_loss_plateau: true, full_bw: 10_000_000, flat_rounds: 2,
            min_rtt_us: 100_000, startup_repair_rtt: Some(140_000), ..Bbr::default()
        };
        queued.ack(ms(100), 1000, 1000, sample(0, 10_000_000, false, 100_000), 600_000, 1000, 140);
        assert!(queued.filled);
        assert_eq!(queued.startup_deferrals_total, 0);
    }

    #[test]
    fn startup_window_option_grows_cwnd_without_changing_pacing_gain() {
        let run = |startup_window_gain| {
            let mut b = Bbr { startup_window_gain, cwnd: 250_000, next_round: 1_000_000, ..Bbr::default() };
            b.ack(ms(300), 500_000, 1000, sample(100_000, 8_000_000, false, 100_000), 50_000, 1000, 100);
            (b.cwnd, b.pacing_bps)
        };
        let baseline = run(false);
        let candidate = run(true);
        assert_eq!((baseline.0, candidate.0), (250_000, 251_000));
        assert_eq!(baseline.1, candidate.1);
    }

    #[test]
    fn startup_drain_and_gain_cycle_use_the_bbr_v1_progression() {
        let mut b = Bbr::default();
        assert_eq!(b.window(1000), 10_000);
        for i in 0..4 {
            b.ack(
                ms(i * 100),
                (i + 1) as u64 * 10_000,
                10_000,
                sample(i as u64 * 10_000, 10_000_000, false, 100_000),
                300_000,
                1000,
                100,
            );
        }
        assert_eq!(b.mode, Mode::Drain);
        assert_eq!(b.bdp(1000), 125_000);
        assert_eq!(b.pacing_bps, 3_435_300);
        b.ack(
            ms(350),
            42_000,
            2000,
            sample(35_000, 10_000_000, false, 100_000),
            120_000,
            1000,
            100,
        );
        assert_eq!(b.mode, Mode::ProbeBw);
        b.cycle = 0;
        b.cycle_at = 350_000;
        b.ack(ms(450), 43_000, 1000, None, 160_000, 1000, 100);
        assert_eq!(b.cycle, 1);
        b.ack(ms(460), 44_000, 1000, None, 110_000, 1000, 100);
        assert_eq!(b.cycle, 2);
        assert_eq!(b.window(1000), 54_000);
        assert!(b.window(1000) <= 2 * b.bdp(1000));
    }

    #[test]
    fn app_limited_rounds_do_not_convince_bbr_that_the_pipe_is_full_or_slow() {
        let mut b = Bbr::default();
        b.ack(
            ms(100),
            10_000,
            10_000,
            sample(0, 20_000_000, false, 100_000),
            1000,
            1000,
            100,
        );
        for i in 1..13 {
            b.ack(
                ms(100 + i * 200),
                ((i + 1) * 10_000) as u64,
                10_000,
                sample((i * 10_000) as u64, 1_000_000, true, 100_000),
                1000,
                1000,
                100,
            );
        }
        assert_eq!(b.mode, Mode::Startup);
        assert_eq!(b.bw(), 20_000_000);
        b.ack(
            ms(2800),
            140_000,
            10_000,
            sample(130_000, 4_000_000, false, 100_000),
            1000,
            1000,
            100,
        );
        assert_eq!(b.bw(), 4_000_000);
    }

    #[test]
    fn probe_rtt_waits_for_four_packets_two_hundred_ms_and_an_ack_round() {
        let mut b = Bbr::default();
        b.mode = Mode::ProbeBw;
        b.filled = true;
        b.min_rtt_us = 100_000;
        b.min_at = 1;
        b.ack(
            ms(10_002),
            10_000,
            10_000,
            sample(0, 10_000_000, false, 130_000),
            40_000,
            1000,
            100,
        );
        assert_eq!(b.mode, Mode::ProbeRtt);
        assert_eq!(b.window(1000), 4000);
        b.ack(ms(10_030), 11_000, 1000, None, 4000, 1000, 100);
        assert!(b.probe_done.is_some());
        b.ack(ms(10_230), 11_000, 0, None, 4000, 1000, 100);
        assert_eq!(b.mode, Mode::ProbeRtt);
        b.ack(
            ms(10_231),
            12_000,
            1000,
            sample(10_000, 1_000_000, true, 105_000),
            3000,
            1000,
            100,
        );
        assert_eq!(b.mode, Mode::ProbeBw);
        assert_eq!(b.min_rtt_us, 105_000);
    }

    #[test]
    fn loss_runs_packet_conservation_and_preserves_rto_floor() {
        let mut b = Bbr::default();
        b.cwnd = 40_000;
        b.loss(10_000, 1000, false);
        assert_eq!(b.window(1000), 11_000);
        b.ack(ms(1), 1000, 1000, None, 8500, 1000, 100);
        assert_eq!(b.window(1000), 9500);
        b.loss(10_000, 1000, true);
        assert_eq!(b.window(1000), 1000);
        b.ack(
            ms(100),
            3000,
            2000,
            sample(1000, 3_000_000, false, 100_000),
            6000,
            1000,
            100,
        );
        assert!(!b.recovery);
        assert!(b.window(1000) >= 40_000);
    }
}
