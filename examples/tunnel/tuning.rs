//! Library defaults remain the single source of truth. TOML fields are only
//! explicit overrides and are resolved before opening a device.
use serde::Deserialize;
use smoltcp::socket::tcp::{HostedBufferConfig, SmartBrutalConfig, Socket};
use smoltcp::time::Duration;

type Error = Box<dyn std::error::Error + Send + Sync>;

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(rename_all = "lowercase", untagged)]
pub enum Rate {
    Fixed(u64),
    Mode(RateMode),
}
#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RateMode { Auto }

#[derive(Clone, Copy, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TuningSpec {
    pub rate_mbps: Option<Rate>,
    pub cold_start_mbps: Option<u64>,
    pub window_gain: Option<f64>,
    pub receive_mib: Option<usize>,
    pub send_mib: Option<usize>,
    pub h2_receive_mib: Option<usize>,
    pub controlled_span_mib: Option<usize>,
    pub phase_pacing: Option<bool>,
    pub experimental_traditional_sack: Option<bool>,
    pub repair_copies: Option<bool>,
    pub rack_packet_shortcuts: Option<bool>,
    pub repair_target_ppm: Option<u32>,
    pub repair_spacing_ms: Option<u64>,
    pub repair_max_extra: Option<u8>,
    pub nagle: Option<bool>,
    pub timeout_secs: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tuning {
    pub fixed_bps: Option<u64>,
    pub buffers: HostedBufferConfig,
    pub h2_receive_bytes: Option<u32>,
    pub brutal: SmartBrutalConfig,
    pub experimental_traditional_sack: bool,
    pub repair_target_ppm: u32,
    pub repair_spacing_ms: u64,
    pub repair_max_extra: u8,
    pub nagle: Option<bool>,
    pub timeout_secs: u64,
}
impl Default for Tuning {
    fn default() -> Self {
        Self { fixed_bps: None, buffers: HostedBufferConfig::default(), h2_receive_bytes: None, brutal: SmartBrutalConfig::default(),
            experimental_traditional_sack: false,
            repair_target_ppm: SmartBrutalConfig::DEFAULT_REPAIR_TARGET_PPM,
            repair_spacing_ms: SmartBrutalConfig::DEFAULT_REPAIR_SPACING_MS,
            repair_max_extra: SmartBrutalConfig::DEFAULT_REPAIR_MAX_EXTRA, nagle: None, timeout_secs: 60 }
    }
}
fn mbps(value: u64) -> Result<u64, Error> {
    value.checked_mul(1_000_000).filter(|&v| v != 0).ok_or("rate in Mbps must be positive and fit bit/s".into())
}
fn mib(value: usize) -> Result<usize, Error> {
    value.checked_mul(1024 * 1024).ok_or("buffer MiB overflows usize".into())
}

impl TuningSpec {
    pub fn resolve(self, mut base: Tuning) -> Result<Tuning, Error> {
        if let Some(rate) = self.rate_mbps {
            base.fixed_bps = match rate { Rate::Fixed(n) => Some(mbps(n)?), Rate::Mode(RateMode::Auto) => None };
        }
        if let Some(n) = self.cold_start_mbps { base.brutal.fallback_bps = mbps(n)?; }
        if let Some(gain) = self.window_gain {
            let scaled = gain * 10.;
            if !scaled.is_finite() || !(5. ..=100.).contains(&scaled)
                || (scaled - scaled.round()).abs() > 1e-8 {
                return Err("window_gain must be 0.5–10.0 in steps of 0.1".into());
            }
            base.brutal.window_gain_tenths = scaled.round() as u16;
        }
        base.buffers = HostedBufferConfig::new(
            self.receive_mib.map(mib).transpose()?.unwrap_or(base.buffers.rx_bytes()),
            self.send_mib.map(mib).transpose()?.unwrap_or(base.buffers.tx_bytes()))?;
        if let Some(n) = self.h2_receive_mib {
            let bytes = mib(n)?;
            if bytes == 0 || bytes > i32::MAX as usize { return Err("H2 receive window must be positive and fit 31 bits".into()); }
            base.h2_receive_bytes = Some(bytes as u32);
        }
        if let Some(n) = self.controlled_span_mib { base.brutal.controlled_send_span = Some(mib(n)?); }
        if let Some(v) = self.phase_pacing { base.brutal.phase_pacing = v; }
        if let Some(v) = self.experimental_traditional_sack { base.experimental_traditional_sack = v; }
        if let Some(v) = self.repair_copies { base.brutal.repair_copies = v; }
        if let Some(v) = self.rack_packet_shortcuts { base.brutal.rack_packet_shortcuts = v; }
        if let Some(v) = self.repair_target_ppm { base.repair_target_ppm = v; }
        if let Some(v) = self.repair_spacing_ms { base.repair_spacing_ms = v; }
        if let Some(v) = self.repair_max_extra { base.repair_max_extra = v; }
        if self.nagle.is_some() { base.nagle = self.nagle; }
        if let Some(v) = self.timeout_secs { base.timeout_secs = v; }
        base.validate()?;
        Ok(base)
    }
}
impl Tuning {
    pub fn validate(self) -> Result<(), Error> {
        if self.fixed_bps == Some(0) || self.brutal.controlled_send_span.is_some_and(|span|
            span < self.buffers.tx_bytes() || span > HostedBufferConfig::MAX_CONTROLLED_SEND_SPAN) {
            return Err("invalid fixed rate or controlled span (must cover send buffer and fit TCP sequence space)".into());
        }
        if !(1..=1_000_000).contains(&self.repair_target_ppm)
            || !(1..=100).contains(&self.repair_spacing_ms)
            || !(1..=5).contains(&self.repair_max_extra) {
            return Err("repair_target_ppm must be 1–1000000, repair_spacing_ms 1–100, repair_max_extra 1–5".into());
        }
        if self.timeout_secs > i64::MAX as u64 / 1_000_000 {
            return Err("timeout_secs too large".into());
        }
        Ok(())
    }

    pub fn h2_window(self) -> u32 { self.h2_receive_bytes.unwrap_or(self.buffers.rx_bytes() as u32) }

    pub fn socket(self) -> Socket<'static> {
        let mut s = Socket::new_hosted(self.buffers);
        let brutal = self.brutal;
        #[cfg(feature = "repair-fec-experiment")]
        let key = std::env::var("QTCP_LAB_FEC_KEY").ok().map(|hex| {
            assert!(
                self.experimental_traditional_sack,
                "SSD FEC requires traditional SACK"
            );
            assert!(
                hex.len() == 64 && hex.is_ascii(),
                "expected a 32-byte hex key"
            );
            std::array::from_fn(|i| {
                u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).expect("invalid hex key")
            })
        });
        #[cfg(feature = "repair-fec-experiment")]
        let brutal = SmartBrutalConfig {
            // Evaluate retaining the already-proven retry-copy safety net
            // separately from an FEC-only replacement. Default unchanged.
            repair_copies: (key.is_none() || std::env::var("QTCP_LAB_FEC_KEEP_REPAIR_COPIES").as_deref() == Ok("1")) && brutal.repair_copies,
            ..brutal
        };
        assert!(match self.fixed_bps {
            Some(rate) => s.set_fixed_brutal(rate, brutal),
            None => s.set_smart_brutal(brutal),
        });
        #[cfg(feature = "repair-fec-experiment")]
        let compact_rows=key.is_some() && std::env::var("QTCP_LAB_FEC_COMPACT_ROWS").as_deref()==Ok("1");
        #[cfg(feature = "repair-fec-experiment")]
        if !compact_rows && let Ok(mss) = std::env::var("QTCP_LAB_FEC_MSS") {
            assert!(s.set_lab_fec_mss_limit(mss.parse().expect("invalid FEC MSS")));
        }
        if self.experimental_traditional_sack {
            assert!(s.set_experimental_traditional_sack());
            #[cfg(feature = "repair-fec-experiment")]
            if let Some(key) = key {
                let loss = std::env::var("QTCP_LAB_FEC_LOSS")
                    .expect("FEC loss estimate required")
                    .parse()
                    .expect("invalid FEC loss");
                let mut config = qtcp_repair_fec_experiment::sender::sliding::SlidingConfig::default();
                // Two physical parity parts roughly double the optional
                // dispatch count. The measured hybrid lab profile needs
                // >32 ready cohorts at gigabit settings (~0.5MiB peak).
                // Keep the bound configurable and normal retransmit unchanged.
                if compact_rows {config.batch.max_ready_batches=128;}

                if let Ok(value)=std::env::var("QTCP_LAB_FEC_SUCCESS") {config.batch.repair_success_probability=value.parse().expect("invalid FEC success target");}
                if let Ok(value)=std::env::var("QTCP_LAB_FEC_WINDOW_SOURCES") {config.window_sources=value.parse().expect("invalid FEC window");}
                if let Ok(value)=std::env::var("QTCP_LAB_FEC_STRIDE_SOURCES") {config.batch.max_sources=value.parse().expect("invalid FEC stride");}
                if let Ok(value)=std::env::var("QTCP_LAB_FEC_REFERENCE_SOURCES") {config.reference_sources=value.parse().expect("invalid FEC reference group");}
                if let Ok(depth) = std::env::var("QTCP_LAB_FEC_READY_BATCHES") {
                    config.batch.max_ready_batches = depth.parse().expect("invalid FEC batch queue depth");
                }
                if let Ok(age) = std::env::var("QTCP_LAB_FEC_READY_AGE_US") {
                    config.batch.max_ready_age_us = Some(age.parse().expect("invalid FEC batch queue age"));
                }
                config.independent_batches = std::env::var("QTCP_LAB_FEC_INDEPENDENT_BATCHES").as_deref() == Ok("1");
                config.batch.prefer_fresh_ready = std::env::var("QTCP_LAB_FEC_FRESH_READY").as_deref() == Ok("1");
                assert!(s.set_lab_fec_carrier(config, key, loss));
                if compact_rows{assert!(s.set_lab_fec_compact_rows());}
                if std::env::var("QTCP_LAB_FEC_RAM_HISTORY").as_deref()==Ok("1") {assert!(s.set_lab_fec_ram_history(true));}
                if std::env::var("QTCP_LAB_FEC_RX_PEELING").as_deref()==Ok("1") {assert!(s.set_lab_fec_peeling_receiver(true));}
                if std::env::var("QTCP_LAB_FEC_CONFIRMED_GAP_CACHE").as_deref()==Ok("1") {assert!(s.set_lab_fec_confirmed_gap_cache(true));}
                if let Ok(delay) = std::env::var("QTCP_LAB_FEC_RX_DEFER_US") {
                    let delay=delay.parse().expect("invalid FEC RX deferral");
                    let age=std::env::var("QTCP_LAB_FEC_RX_DEFER_AGE_US").expect("FEC RX deferral age required").parse().expect("invalid FEC RX deferral age");
                    let kib=std::env::var("QTCP_LAB_FEC_RX_DEFER_KIB").expect("FEC RX deferral memory required").parse::<usize>().expect("invalid FEC RX deferral memory");
                    let work=std::env::var("QTCP_LAB_FEC_RX_DEFER_WORK_US").ok().map(|v|v.parse().expect("invalid FEC decode work quantum")).unwrap_or(200);
                    assert!(s.set_lab_fec_rx_defer(delay,age,kib.checked_mul(1024).unwrap(),work));
                }
                if let Ok(groups) = std::env::var("QTCP_LAB_FEC_RX_GROUPS") {
                    let groups = groups.parse().expect("invalid FEC RX group limit");
                    let sources = std::env::var("QTCP_LAB_FEC_RX_SOURCES").expect("FEC RX sources required").parse().expect("invalid FEC RX source limit");
                    let ttl = std::env::var("QTCP_LAB_FEC_RX_TTL_US").ok().map(|v| v.parse().expect("invalid FEC RX TTL")).unwrap_or(1_000_000);
                    assert!(s.set_lab_fec_receiver_limits(groups, sources, ttl));
                }
                if std::env::var("QTCP_LAB_FEC_AUDIT").as_deref() == Ok("1") {
                    assert!(s.set_lab_fec_audit(true));
                }
                if let Ok(jobs)=std::env::var("QTCP_LAB_FEC_RX_ASYNC_JOBS") {assert!(s.set_lab_fec_async_receiver(jobs.parse().expect("invalid FEC async queue")));}
                if std::env::var("QTCP_LAB_FEC_RETAIN_EVICTED_PEEL").as_deref()==Ok("1"){assert!(s.set_lab_fec_retain_evicted_peel());}
                if let Ok(limit)=std::env::var("QTCP_LAB_FEC_RX_JOINT_SOURCES") {assert!(s.set_lab_fec_joint_rescue(limit.parse().expect("invalid FEC joint rescue bound")));}
                if let Ok(us)=std::env::var("QTCP_LAB_FEC_RX_JOINT_GRACE_US") {assert!(s.set_lab_fec_joint_grace(us.parse().expect("invalid joint grace")));}
                if std::env::var("QTCP_LAB_FEC_RX_JOINT_COALESCE").as_deref()==Ok("1") {assert!(s.set_lab_fec_joint_coalesce(true));}
                if std::env::var("QTCP_LAB_FEC_RX_JOINT_PARTIAL").as_deref()==Ok("1") {assert!(s.set_lab_fec_joint_partial(true));}
                if let Ok(us)=std::env::var("QTCP_LAB_FEC_RX_JOINT_INGRESS_US") {assert!(s.set_lab_fec_joint_ingress(us.parse().expect("invalid joint ingress interval")));}
                if std::env::var("QTCP_LAB_FEC_RX_JOINT_HEAD_ONLY").as_deref()==Ok("1") {assert!(s.set_lab_fec_joint_head_only());}
                if std::env::var("QTCP_LAB_FEC_RX_JOINT_QUIET").as_deref()==Ok("1") {assert!(s.set_lab_fec_joint_quiet());}
                if std::env::var("QTCP_LAB_FEC_INTERLEAVE").as_deref() == Ok("1") {
                    assert!(s.set_lab_fec_interleave(true));
                }
                if std::env::var("QTCP_LAB_FEC_STORAGE_IDLE").as_deref() == Ok("1") {
                    assert!(s.set_lab_fec_storage_idle(true));
                }
                if let Ok(kib) = std::env::var("QTCP_LAB_FEC_RECENT_GAP_KIB") {
                    let bytes = kib.parse::<usize>().expect("invalid FEC recent gap cache").checked_mul(1024).unwrap();
                    let age = std::env::var("QTCP_LAB_FEC_RECENT_GAP_AGE_US").expect("FEC recent gap age required").parse().expect("invalid FEC recent gap age");
                    let min_gap_age = std::env::var("QTCP_LAB_FEC_RECENT_GAP_MIN_AGE_US").ok().map(|v| v.parse().expect("invalid FEC minimum gap age")).unwrap_or(0);
                    assert!(s.set_lab_fec_recent_gap_cache(bytes, age, min_gap_age));
                }
            }
        }
        if std::env::var("QTCP_LAB_STORAGE_AGE").as_deref() == Ok("1") {
            assert!(s.enable_experimental_rx_age());
        }
        if self.experimental_traditional_sack && std::env::var("QTCP_LAB_REPAIR_READS").as_deref() == Ok("1") {
            assert!(s.enable_experimental_repair_reads());
        }
        // Leave the standard path unchanged when defaults are used.
        if brutal.repair_copies
            && (self.repair_target_ppm != SmartBrutalConfig::DEFAULT_REPAIR_TARGET_PPM
                || self.repair_spacing_ms != SmartBrutalConfig::DEFAULT_REPAIR_SPACING_MS
                || self.repair_max_extra != SmartBrutalConfig::DEFAULT_REPAIR_MAX_EXTRA)
        {
            assert!(s.set_brutal_repair_copy_policy(
                self.repair_target_ppm,
                self.repair_spacing_ms,
                self.repair_max_extra
            ));
        }
        if std::env::var("QTCP_TX_STATS").as_deref() == Ok("1") {
            s.set_lab_pacing_clock(self.brutal.phase_pacing, true, false);
        }
        if let Some(nagle) = self.nagle { s.set_nagle_enabled(nagle); }
        s.set_timeout((self.timeout_secs != 0).then(|| Duration::from_secs(self.timeout_secs)));
        s
    }


}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn traditional_sack_is_an_explicit_experiment() {
        assert!(!Tuning::default().experimental_traditional_sack);
        let spec: TuningSpec = toml::from_str("experimental_traditional_sack = true").unwrap();
        let tuning = spec.resolve(Tuning::default()).unwrap();
        assert!(tuning.experimental_traditional_sack);
        assert!(TuningSpec::default().resolve(tuning).unwrap().experimental_traditional_sack);
        let spec: TuningSpec = toml::from_str("experimental_traditional_sack = false").unwrap();
        assert!(!spec.resolve(tuning).unwrap().experimental_traditional_sack);
    }

    #[test]
    fn packet_shortcuts_are_off_by_default_and_explicitly_inheritable() {
        let default = Tuning::default();
        assert!(!default.brutal.rack_packet_shortcuts);
        let enabled: TuningSpec = toml::from_str("rack_packet_shortcuts = true").unwrap();
        let enabled = enabled.resolve(default).unwrap();
        assert!(enabled.brutal.rack_packet_shortcuts);
        assert!(TuningSpec::default().resolve(enabled).unwrap().brutal.rack_packet_shortcuts);
        let disabled: TuningSpec = toml::from_str("rack_packet_shortcuts = false").unwrap();
        assert!(!disabled.resolve(enabled).unwrap().brutal.rack_packet_shortcuts);
    }

    #[test]
    fn overrides_and_auto_restore_are_inherited() {
        let defaults = TuningSpec { rate_mbps: Some(Rate::Fixed(250)), receive_mib: Some(32), ..Default::default() }
            .resolve(Tuning::default()).unwrap();
        let service: TuningSpec = toml::from_str("rate_mbps = \"auto\"\nwindow_gain = 3.5\nrepair_max_extra = 2").unwrap();
        let effective = service.resolve(defaults).unwrap();
        assert_eq!(effective.fixed_bps, None);
        assert_eq!(effective.buffers.rx_bytes(), 32*1024*1024);
        assert_eq!(effective.brutal.window_gain_tenths, 35);
        assert_eq!(effective.repair_max_extra, 2);
        assert_eq!(effective.h2_window(), 32*1024*1024);
    }
}
