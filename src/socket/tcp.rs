// Heads up! Before working on this file you should read, at least, RFC 793 and
// the parts of RFC 1122 that discuss TCP, as well as RFC 7323 for some of the TCP options.
// Consult RFC 7414 when implementing a new feature.

use core::fmt::Display;
#[cfg(feature = "async")]
use core::task::Waker;
use core::{fmt, mem};

use crate::phy::PacketMeta;
#[cfg(feature = "async")]
use crate::socket::WakerRegistration;
use crate::socket::{Context, PollAt};
use crate::storage::{Assembler, RingBuffer};
use crate::time::{Duration, Instant};
use crate::wire::{
    IpAddress, IpEndpoint, IpListenEndpoint, IpProtocol, IpRepr, TCP_HEADER_LEN, TcpControl,
    TcpRepr, TcpSeqNumber, TcpTimestampGenerator, TcpTimestampRepr, receive_fits, CumulativeAck, ResetAdmission,
};

mod congestion;
#[cfg(feature = "repair-fec-experiment")]
#[path = "fec_carrier.rs"]
mod fec_carrier;
#[path = "../verified/rx_lifecycle.rs"]
mod rx_lifecycle;

macro_rules! tcp_trace {
    ($($arg:expr),*) => (net_log!(trace, $($arg),*));
}

/// Error returned by [`Socket::listen`]
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum ListenError {
    InvalidState,
    Unaddressable,
}

impl Display for ListenError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match *self {
            ListenError::InvalidState => write!(f, "invalid state"),
            ListenError::Unaddressable => write!(f, "unaddressable destination"),
        }
    }
}

impl core::error::Error for ListenError {}

/// Error returned by [`Socket::connect`]
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum ConnectError {
    InvalidState,
    Unaddressable,
}

impl Display for ConnectError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match *self {
            ConnectError::InvalidState => write!(f, "invalid state"),
            ConnectError::Unaddressable => write!(f, "unaddressable destination"),
        }
    }
}

impl core::error::Error for ConnectError {}

/// Error returned by [`Socket::send`]
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum SendError {
    InvalidState,
}

impl Display for SendError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match *self {
            SendError::InvalidState => write!(f, "invalid state"),
        }
    }
}

impl core::error::Error for SendError {}

/// Error returned by [`Socket::recv`]
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum RecvError {
    InvalidState,
    Finished,
}

impl Display for RecvError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match *self {
            RecvError::InvalidState => write!(f, "invalid state"),
            RecvError::Finished => write!(f, "operation finished"),
        }
    }
}

impl core::error::Error for RecvError {}

/// A TCP socket ring buffer.
pub type SocketBuffer<'a> = RingBuffer<'a, u8>;

/// qtcp Smart Brutal policy. Apply before connect or listen.
#[cfg(feature = "alloc")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SmartBrutalConfig {
    /// Previously verified payload bit/s on the same path and direction, if known.
    pub historical_bps: Option<u64>,
    /// Cold-start IP-layer send budget in bit/s.
    pub fallback_bps: u64,
    pub window_gain_tenths: u16,
    pub phase_pacing: bool,
    pub repair_copies: bool,
    /// Experimental legacy packet-count shortcuts while the RACK journal is
    /// active. The default uses send time, RTT and reordering tolerance only.
    pub rack_packet_shortcuts: bool,
    /// Override the default logical span, at least the receive buffer or 1.5× send buffer.
    pub controlled_send_span: Option<usize>,
}

#[cfg(feature = "alloc")]
impl SmartBrutalConfig {
    pub const DEFAULT_REPAIR_TARGET_PPM: u32 = 10;
    pub const DEFAULT_REPAIR_SPACING_MS: u64 = 8;
    pub const DEFAULT_REPAIR_MAX_EXTRA: u8 = 5;
}

#[cfg(feature = "alloc")]
impl Default for SmartBrutalConfig {
    fn default() -> Self {
        Self {
            historical_bps: None,
            fallback_bps: 40_000_000,
            window_gain_tenths: 20,
            phase_pacing: true,
            repair_copies: true,
            rack_packet_shortcuts: false,
            controlled_send_span: None,
        }
    }
}

#[cfg(feature = "alloc")]
const MAX_CONTROLLED_SEND_SPAN: usize = (i32::MAX as usize) / 2;
#[cfg(feature = "alloc")]
fn default_controlled_send_span(send_capacity: usize, receive_capacity: usize) -> usize {
    // A controlled receiver can keep out-of-order data across its full
    // receive window. The sender's logical sequence span should not cut that
    // window short merely because already-SACKed payload has been reclaimed.
    send_capacity.saturating_add(send_capacity / 2)
        .max(receive_capacity).min(MAX_CONTROLLED_SEND_SPAN)
}

/// Per-connection payload capacities for hosted qtcp integrations.
/// Embedded callers can continue passing their own storage to [Socket::new].
#[cfg(feature = "std")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostedBufferConfig {
    rx_bytes: usize,
    tx_bytes: usize,
}

#[cfg(feature = "std")]
impl HostedBufferConfig {
    pub const DEFAULT_RX_BYTES: usize = 256 * 1024 * 1024;
    pub const DEFAULT_TX_BYTES: usize = 128 * 1024 * 1024;
    pub const MAX_CONTROLLED_SEND_SPAN: usize = MAX_CONTROLLED_SEND_SPAN;

    /// Create an explicit asymmetric buffer configuration, in bytes.
    pub fn new(rx_bytes: usize, tx_bytes: usize) -> Result<Self, HostedBufferError> {
        // Keep spans within TCP window scaling and signed sequence comparisons.
        const MAX_BYTES: usize = 1 << 30;
        if !(1..=MAX_BYTES).contains(&rx_bytes)
            || !(1..=Self::MAX_CONTROLLED_SEND_SPAN).contains(&tx_bytes)
        {
            return Err(HostedBufferError);
        }
        Ok(Self { rx_bytes, tx_bytes })
    }

    pub const fn rx_bytes(self) -> usize { self.rx_bytes }
    pub const fn tx_bytes(self) -> usize { self.tx_bytes }

    /// Logical send span for the mandatory controlled receipt contract.
    /// It is 256 MiB by default and does not allocate additional payload storage.
    pub fn controlled_send_span(self) -> usize {
        default_controlled_send_span(self.tx_bytes, self.rx_bytes)
    }
}

#[cfg(feature = "std")]
impl Default for HostedBufferConfig {
    fn default() -> Self {
        Self { rx_bytes: Self::DEFAULT_RX_BYTES, tx_bytes: Self::DEFAULT_TX_BYTES }
    }
}

#[cfg(feature = "std")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostedBufferError;

#[cfg(feature = "std")]
impl Display for HostedBufferError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("hosted TCP buffers must be nonzero; receive is limited to 1 GiB and send must be smaller")
    }
}

#[cfg(feature = "std")]
impl core::error::Error for HostedBufferError {}

#[cfg(feature = "std")]
impl Socket<'static> {
    /// Allocate owned buffers using the hosted qtcp policy.
    ///
    /// Each socket owns its allocation. Callers with many connections can
    /// choose smaller capacities or supply their own storage via [Socket::new].
    pub fn new_hosted(config: HostedBufferConfig) -> Self {
        Self::new(
            SocketBuffer::new(alloc::vec![0; config.rx_bytes()]),
            SocketBuffer::new(alloc::vec![0; config.tx_bytes()]),
        )
    }
}

pub use rx_lifecycle::{State,StreamReadAction,StreamWriteAction,StreamShutdownAction,DialAction};

impl State {
    // Application write shutdown is not a data acknowledgement. These states
    // can still contain queued payload or require loss recovery.
    #[inline]
    fn payload_tx(self) -> bool {
        matches!(self, Self::Established | Self::CloseWait | Self::FinWait1 |
            Self::Closing | Self::LastAck)
    }
}

impl fmt::Display for State {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match *self {
            State::Closed => write!(f, "CLOSED"),
            State::Listen => write!(f, "LISTEN"),
            State::SynSent => write!(f, "SYN-SENT"),
            State::SynReceived => write!(f, "SYN-RECEIVED"),
            State::Established => write!(f, "ESTABLISHED"),
            State::FinWait1 => write!(f, "FIN-WAIT-1"),
            State::FinWait2 => write!(f, "FIN-WAIT-2"),
            State::CloseWait => write!(f, "CLOSE-WAIT"),
            State::Closing => write!(f, "CLOSING"),
            State::LastAck => write!(f, "LAST-ACK"),
            State::TimeWait => write!(f, "TIME-WAIT"),
        }
    }
}

/// RFC 6298: (2.1) Until a round-trip time (RTT) measurement has been made for a
/// segment sent between the sender and receiver, the sender SHOULD
/// set RTO <- 1 second,
const RTTE_INITIAL_RTO: u16 = 1000;

// RFC 6298 (2.4): Whenever RTO is computed, if it is less than 1 second, then the
// RTO SHOULD be rounded up to 1 second.
const RTTE_MIN_RTO: u16 = 1000;

#[path = "../verified/tcp_time.rs"]
mod tcp_time;

/// Convert a user-supplied RTO to milliseconds, clamped to a usable range.
fn rto_millis(duration: Duration) -> u16 {
    tcp_time::configured_rto(duration.total_micros())
}

/// None represents a deadline beyond the signed Instant domain, never an
/// already-due deadline. Timer variants retain their armed state.
fn transport_deadline(timestamp:Instant,delay:Duration)->Option<Instant> {
    tcp_time::deadline(timestamp.total_micros(),delay.total_micros()).map(Instant::from_micros)
}
fn transport_due(timestamp:Instant,at:Option<Instant>)->bool {
    tcp_time::deadline_due(timestamp.total_micros(),at.map(|t|t.total_micros()))
}
fn transport_before_rto(at:Instant,rto:Option<Instant>)->bool {
    tcp_time::before_rto(at.total_micros(),rto.map(|t|t.total_micros()))
}

#[derive(Debug, Clone, Copy)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
struct RttEstimator {
    /// true if we have made at least one rtt measurement.
    have_measurement: bool,
    // Using u32 instead of Duration to save space (Duration is i64)
    /// Smoothed RTT
    srtt: u32,
    /// RTT variance.
    rttvar: u32,
    /// Retransmission Time-Out
    rto: u16,
    /// Lower bound for the computed RTO.
    min_rto: u16,
    /// RTO used until the first RTT measurement has been made.
    initial_rto: u16,
    timestamp: Option<(Instant, TcpSeqNumber)>,
    max_seq_sent: Option<TcpSeqNumber>,
    rto_count: u8,
    // True after a timeout even when doubling is already at the cap.
    backed_off: bool,
    sample_count: u64,
    min_sample_us: Option<u64>,
}

impl Default for RttEstimator {
    fn default() -> Self {
        Self {
            have_measurement: false,
            srtt: 0,   // ignored, will be overwritten on first measurement.
            rttvar: 0, // ignored, will be overwritten on first measurement.
            rto: RTTE_INITIAL_RTO,
            min_rto: RTTE_MIN_RTO,
            initial_rto: RTTE_INITIAL_RTO,
            timestamp: None,
            max_seq_sent: None,
            rto_count: 0,
            backed_off: false,
            sample_count: 0,
            min_sample_us: None,
        }
    }
}

impl RttEstimator {
    /// Discard the current estimate, keeping the configured RTO bounds.
    fn reset(&mut self) {
        *self = Self {
            rto: self.initial_rto,
            min_rto: self.min_rto,
            initial_rto: self.initial_rto,
            ..Self::default()
        };
    }

    fn retransmission_timeout(&self) -> Duration {
        Duration::from_millis(self.rto as _)
    }

    #[cfg(feature = "socket-tcp-cubic")]
    fn smoothed_rtt(&self) -> Duration {
        if self.have_measurement {
            Duration::from_millis(self.srtt as u64)
        } else {
            Duration::ZERO
        }
    }

    fn sample(&mut self, new_rtt: u32) {
        self.sample_count=self.sample_count.saturating_add(1);
        (self.srtt,self.rttvar,self.rto)=tcp_time::update_rtt(self.have_measurement,
            self.srtt,self.rttvar,new_rtt,self.min_rto);
        self.have_measurement=true;
        self.rto_count=0;
        self.backed_off=false;

        tcp_trace!(
            "rtte: sample={:?} srtt={:?} rttvar={:?} rto={:?}",
            new_rtt,
            self.srtt,
            self.rttvar,
            self.rto
        );
    }

    fn on_send(&mut self, timestamp: Instant, seq: TcpSeqNumber) {
        if self
            .max_seq_sent
            .map(|max_seq_sent| seq > max_seq_sent)
            .unwrap_or(true)
        {
            self.max_seq_sent = Some(seq);
            if self.timestamp.is_none() {
                self.timestamp = Some((timestamp, seq));
                tcp_trace!("rtte: sampling at seq={:?}", seq);
            }
        }
    }

    fn on_ack(&mut self, timestamp: Instant, seq: TcpSeqNumber) {
        if let Some((sent_timestamp, sent_seq)) = self.timestamp
            && seq >= sent_seq
        {
            if let Some(elapsed)=tcp_time::elapsed_us(timestamp.total_micros(),sent_timestamp.total_micros()) {
                self.min_sample_us=tcp_time::minimum_sample(self.min_sample_us,elapsed);
                self.sample(tcp_time::sample_ms(elapsed));
            }
            self.timestamp = None;
        }
    }

    fn on_rto(&mut self) {
        // RFC 6298 (5.5) The host MUST set RTO <- RTO * 2 ("back off the timer").  The
        // maximum value discussed in (2.5) above may be used to provide
        // an upper bound to this doubling operation.
        let invalidate=self.rto_count==2;
        // RFC 6298: three consecutive timeouts invalidate the estimate.
        (self.rto,self.rto_count,self.have_measurement)=tcp_time::backoff_rto(
            self.rto,self.rto_count,self.have_measurement);
        self.backed_off=true;
        tcp_trace!("rtte: doubling rto to {:?}",self.rto);
        if invalidate {
            tcp_trace!("rtte: too many retransmissions, clearing srtt, rttvar.");
        }
    }

    fn on_retransmit(&mut self) {
        if self.timestamp.is_some() {
            tcp_trace!("rtte: abort sampling due to retransmit");
        }
        self.timestamp = None;
    }
}

// Maximum delayed-ACK allowance for a one-segment flight in this experiment.
const LAB_TLP_ACK_DELAY: Duration = Duration::from_millis(40);

#[derive(Debug, Default)]
struct LabTlp {
    enabled: bool,
    anchor: Option<Instant>,
    tail: Option<(TcpSeqNumber, TcpSeqNumber)>,
    #[cfg(feature = "alloc")]
    fin_probe_at: Option<Instant>,
    sacked_end: Option<TcpSeqNumber>,
    recovery_end: Option<TcpSeqNumber>,
    probe: Option<(TcpSeqNumber, TcpSeqNumber, bool)>,
    recovery_probe_head: Option<TcpSeqNumber>,
    #[cfg(feature = "alloc")]
    recovery_probes: alloc::collections::VecDeque<lab_mature::RecoveryTailProbe>,
    last_sample: u64,
    new_probes: u64,
    retrans_probes: u64,
    loss_signals: u64,
}

impl LabTlp {
    fn enter_recovery(&mut self, high: TcpSeqNumber) {
        self.recovery_end = Some(self.recovery_end.map_or(high, |old| old.max(high)));
        self.probe = None;
    }

    fn ack(
        &mut self,
        now: Instant,
        una: TcpSeqNumber,
        high: TcpSeqNumber,
        ack: TcpSeqNumber,
        repr: &TcpRepr,
        reports: [Option<(u32, u32)>; 3],
        is_window_update: bool,
    ) -> bool {
        if ack > una {
            if self.recovery_probe_head.is_some_and(|head| ack > head) {
                self.recovery_probe_head = None;
            }
            self.anchor = Some(now);
            if self.recovery_end.is_some_and(|end| ack >= end) {
                self.recovery_end = None;
            }
            if self.sacked_end.is_some_and(|end| ack >= end) {
                self.sacked_end = None;
            }
        }

        // A newer SACK means this is a hole rather than silent flight. Let RACK/SACK handle it.
        for span in reports.iter().flatten() {
            if lab_sack_offsets(ack, high, *span).is_some() {
                let end = TcpSeqNumber(span.1 as i32);
                self.sacked_end = Some(self.sacked_end.map_or(end, |old| old.max(end)));
            }
        }

        if let Some((start, end, retransmitted)) = self.probe {
            if ack < end {
                return false;
            }
            // D-SACK in the first report covers the retransmitted range below cumulative ACK.
            let dsack = reports[0].is_some_and(|(lo, hi)| {
                ack.duplicate_offsets(lo, hi).is_some_and(|(lo, hi)| {
                    // The retained probe's sequence coordinates are in the
                    // same bounded flight as the acknowledged endpoint.
                    let (start, end) = (start.0.wrapping_sub(ack.0), end.0.wrapping_sub(ack.0));
                    start != i32::MIN && start < end && lo <= start && end <= hi
                })
            });
            let duplicate = ack == end
                && ack == una
                && !is_window_update
                && repr.payload.is_empty()
                && reports.iter().all(Option::is_none);
            if !retransmitted || dsack || duplicate {
                self.probe = None;
            } else if ack > end {
                self.probe = None;
                self.loss_signals += 1;
                return true;
            }
        }
        false
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
enum Timer {
    Idle {
        keep_alive_at: Option<Instant>,
    },
    Retransmit {
        expires_at: Option<Instant>,
    },
    FastRetransmit,
    ZeroWindowProbe {
        expires_at: Option<Instant>,
        delay: Duration,
    },
    Close {
        expires_at: Option<Instant>,
    },
}

const ACK_DELAY_DEFAULT: Duration = Duration::from_millis(10);
const CLOSE_DELAY: Duration = Duration::from_millis(10_000);

impl Timer {
    fn new() -> Timer {
        Timer::Idle {
            keep_alive_at: None,
        }
    }

    fn should_keep_alive(&self, timestamp: Instant) -> bool {
        match *self {
            Timer::Idle { keep_alive_at } => transport_due(timestamp,keep_alive_at),
            _ => false,
        }
    }

    fn should_retransmit(&self, timestamp: Instant) -> bool {
        match *self {
            Timer::Retransmit { expires_at } => transport_due(timestamp,expires_at),
            Timer::FastRetransmit => true,
            _ => false,
        }
    }

    fn should_close(&self, timestamp: Instant) -> bool {
        match *self {
            Timer::Close { expires_at } => transport_due(timestamp,expires_at),
            _ => false,
        }
    }

    fn should_zero_window_probe(&self, timestamp: Instant) -> bool {
        match *self {
            Timer::ZeroWindowProbe { expires_at, .. } => transport_due(timestamp,expires_at),
            _ => false,
        }
    }

    fn poll_at(&self) -> PollAt {
        match *self {
            Timer::Idle { keep_alive_at: expires_at }
            | Timer::ZeroWindowProbe { expires_at, .. }
            | Timer::Retransmit { expires_at }
            | Timer::Close { expires_at } => expires_at.map_or(PollAt::Ingress,PollAt::Time),
            Timer::FastRetransmit => PollAt::Now,
        }
    }

    fn set_for_idle(&mut self, timestamp: Instant, interval: Option<Duration>) {
        *self = Timer::Idle {
            keep_alive_at: interval.and_then(|interval|transport_deadline(timestamp,interval)),
        }
    }

    fn set_keep_alive(&mut self) {
        if let Timer::Idle { keep_alive_at } = self
            && keep_alive_at.is_none()
        {
            *keep_alive_at = Some(Instant::from_millis(0))
        }
    }

    fn cancel_keep_alive(&mut self) {
        if let Timer::Idle { keep_alive_at } = self {
            *keep_alive_at = None;
        }
    }

    fn rewind_keep_alive(&mut self, timestamp: Instant, interval: Option<Duration>) {
        if let Timer::Idle { keep_alive_at } = self {
            *keep_alive_at = interval.and_then(|interval|transport_deadline(timestamp,interval))
        }
    }

    fn set_for_retransmit(&mut self, timestamp: Instant, delay: Duration) {
        match *self {
            Timer::Idle { .. }
            | Timer::FastRetransmit
            | Timer::Retransmit { .. }
            | Timer::ZeroWindowProbe { .. } => {
                *self = Timer::Retransmit {
                    expires_at: transport_deadline(timestamp,delay),
                }
            }
            Timer::Close { .. } => (),
        }
    }

    fn set_for_fast_retransmit(&mut self) {
        *self = Timer::FastRetransmit
    }

    fn set_for_close(&mut self, timestamp: Instant) {
        *self = Timer::Close {
            expires_at: transport_deadline(timestamp,CLOSE_DELAY),
        }
    }

    fn set_for_zero_window_probe(&mut self, timestamp: Instant, delay: Duration) {
        *self = Timer::ZeroWindowProbe {
            expires_at: transport_deadline(timestamp,delay),
            delay,
        }
    }

    fn rewind_zero_window_probe(&mut self, timestamp: Instant) {
        if let Timer::ZeroWindowProbe { mut delay, .. } = *self {
            delay=Duration::from_micros(tcp_time::zero_probe_backoff(delay.total_micros()));
            *self = Timer::ZeroWindowProbe {
                expires_at: transport_deadline(timestamp,delay),
                delay,
            }
        }
    }

    fn is_idle(&self) -> bool {
        matches!(self, Timer::Idle { .. })
    }

    fn is_zero_window_probe(&self) -> bool {
        matches!(self, Timer::ZeroWindowProbe { .. })
    }

    fn is_retransmit(&self) -> bool {
        matches!(self, Timer::Retransmit { .. } | Timer::FastRetransmit)
    }
}

use tcp_time::AckDelayTimer;

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
struct Tuple {
    local: IpEndpoint,
    remote: IpEndpoint,
}

impl Display for Tuple {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.local, self.remote)
    }
}

/// A congestion control algorithm.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum CongestionControl {
    None,

    #[cfg(feature = "socket-tcp-reno")]
    Reno,

    #[cfg(feature = "socket-tcp-cubic")]
    Cubic,
}

/// The model used by the experimental BBR sender.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum LabBbrProfile {
    #[default]
    V1,
    Next,
}

/// Version that an application may negotiate for the Next profile.
/// This is not a TCP option or the irrevocable-SACK capability.
pub const LAB_BBR_NEXT_V1: u8 = 1;

/// Experimental sender pacing. Disabled by default.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum LabPacing {
    #[default]
    Disabled,
    /// Rate is 1.25 × congestion window / smoothed RTT.
    Model,
    /// Fixed IPv4/IPv6 wire bits per second, excluding link-layer overhead.
    Fixed(u64),
}

#[path = "../verified/pacing.rs"]
mod verified_pacing;

#[derive(Debug, Default)]
struct LabPacer {
    mode: LabPacing,
    next: Option<Instant>,
    #[cfg(feature = "alloc")]
    ack_retime_basis: Option<(u64, u64)>, // last outbound MSS and header bytes
    #[cfg(feature = "alloc")]
    ack_retimes: [u64; 2], // updates, saved scheduled microseconds
    packets: u64,
    wire_bytes: u64,
    phase: bool,
    phase_after_startup: bool,
    quantum_us: u16,
    trace: bool,
    late_us: [u64; 9],
    bypass_lab_gate: bool,
    lab_credit_train: bool,
    lab_debt_cap_us: u16,
    // Production Smart Brutal: preserve elapsed wire credit while runnable,
    // but do not bank credit during application/window stalls.
    elapsed_credit: bool,
    kernel_timing: bool,
    credit_idle: bool,
    // Optional small-flight pacing credit. Never changes BBR's rate estimate or window.
    short_spacing_us: u32,
    short_window_until: Option<Instant>,
    short_wire_used: usize,
    short_gap_cap_us: Option<u64>,
    // Scheduled send time, discarded phase time, discard count; microseconds.
    lab_clock_ledger: [u64; 3],
    idle_reason: usize,
    idle_discard_us: [u64; 6],
    #[cfg(feature = "repair-fec-experiment")]
    idle_other_reason: usize,
    #[cfg(feature = "repair-fec-experiment")]
    idle_other_discard_us: [u64; 6],
    #[cfg(feature = "repair-fec-experiment")]
    idle_other_enter: Option<Instant>,
    #[cfg(feature = "repair-fec-experiment")]
    idle_other_elapsed_us: [u64; 6],
    idle_rto_head: bool,
    idle_rto_head_us: u64,
}

impl LabPacer {
    #[cfg(feature = "alloc")]
    fn accelerate_on_ack(&mut self, now: Instant, model_bps: u64, srtt_ms: u32) {
        let (LabPacing::Fixed(old_wire), Some((mss, headers))) =
            (self.mode, self.ack_retime_basis) else { return };
        let Some(next) = self.next else { return };
        let at = now.total_micros();
        let remaining = verified_pacing::positive_elapsed(next.total_micros(),at);
        // The fix is a rescue for a stale long wait, not a new per-ACK
        // pacing strategy. Normal slots and overdue slots stay untouched.
        if remaining <= (u64::from(srtt_ms) * 1_000).max(250_000) { return; }
        let new_wire = Self::bbr_wire_rate(model_bps, mss, headers);
        if new_wire <= old_wire || old_wire == 0 { return; }
        let revised = verified_pacing::reprice_deadline(at,next.total_micros(),old_wire,new_wire);
        self.next = Some(Instant::from_micros(revised));
        self.ack_retimes[0] = self.ack_retimes[0].saturating_add(1);
        self.ack_retimes[1] = self.ack_retimes[1].saturating_add(
            verified_pacing::positive_elapsed(next.total_micros(),revised));
        self.mode = LabPacing::Fixed(new_wire);
    }

    #[cfg(feature = "alloc")]
    fn bbr_wire_rate(payload_bps: u64, mss: u64, headers: u64) -> u64 {
        verified_pacing::payload_wire_rate(payload_bps,mss,headers)
    }

    fn mark_credit_idle(&mut self) {
        if self.elapsed_credit {
            self.credit_idle = true;
        }
    }

    #[cfg(feature = "alloc")]
    fn update_wire_rate(&mut self, now: Instant, wire_rate: u64) {
        if self.elapsed_credit
            && let (LabPacing::Fixed(old), Some(next)) = (self.mode, self.next)
            && old != wire_rate && old != 0 && wire_rate != 0
        {
            // A rate change must not revalue already earned/spent wire bytes.
            self.next = Some(Instant::from_micros(verified_pacing::reprice_deadline(
                now.total_micros(),next.total_micros(),old,wire_rate)));
        }
        self.mode = LabPacing::Fixed(wire_rate);
    }

    fn quantum(&self, startup: bool) -> i64 {
        if startup { 0 } else { i64::from(self.quantum_us) }
    }

    fn credit_train_period(&self, startup: bool) -> Option<i64> {
        if !self.lab_credit_train || startup { return None; }
        let LabPacing::Fixed(bps) = self.mode else { return None; };
        // Aim for one ~64 KiB software-GSO record per wake.
        Some((64_000u64 * 8_000_000).div_ceil(bps.max(1)).clamp(1, 2500) as i64)
    }

    fn deadline(&self, startup: bool) -> Option<Instant> {
        if self.bypass_lab_gate && !startup { return None; }
        if let Some(period) = self.credit_train_period(startup) {
            return self.next.map(|next| Instant::from_micros(next.total_micros().saturating_add(period)));
        }
        let quantum = self.quantum(startup);
        self.next.map(|next| {
            if quantum == 0 {
                return next;
            }
            let t = next.total_micros();
            let remainder = t.rem_euclid(quantum);
            Instant::from_micros(t.saturating_add((quantum - remainder) % quantum))
        })
    }

    #[cfg(feature = "segmentation-offload")]
    fn segment_credit(&self, now: Instant, wire_bytes: usize, startup: bool) -> usize {
        if self.bypass_lab_gate && !startup { return 44; }
        if self.elapsed_credit {
            if self.credit_idle { return 1; }
            let (LabPacing::Fixed(bps), Some(next)) = (self.mode, self.next) else { return 1; };
            // Charge exactly the same virtual wire time as sent(). Do not
            // discard overdue slots when the OS wakes the sender late.
            let elapsed = verified_pacing::positive_elapsed(now.total_micros(),next.total_micros());
            return verified_pacing::elapsed_segments(elapsed, wire_bytes, bps);
        }
        if let Some(period) = self.credit_train_period(startup) {
            let LabPacing::Fixed(bps) = self.mode else { return 1; };
            let Some(next) = self.next else { return 1; };
            let debt = now.total_micros().saturating_sub(next.total_micros());
            let credit = debt.max(0).min(period.saturating_mul(4)) as u64;
            return (credit.saturating_mul(bps) / (wire_bytes as u64).saturating_mul(8_000_000).max(1) + 1).min(44) as usize;
        }
        let q = self.quantum(startup);
        if q == 0 { return 1; }
        let LabPacing::Fixed(bps) = self.mode else { return 1 };
        let Some(next) = self.next else { return 1 };
        let now = now.total_micros();
        let prev = next.total_micros();
        let age = now.saturating_sub(prev);
        if self.lab_debt_cap_us == 0 && age > 2 * q { return 1; }
        let grid = now.saturating_sub(now.rem_euclid(q));
        let available = grid.saturating_sub(prev).max(0);
        let available = if self.lab_debt_cap_us == 0 { available }
            else { available.min(i64::from(self.lab_debt_cap_us)) } as u64;
        let cost = (wire_bytes as u64).saturating_mul(8_000_000).max(1);
        (available.saturating_mul(bps.max(1)) / cost + 1).min(44) as usize
    }

    #[cfg(feature = "alloc")]
    fn allow_short_packet(
        &mut self, now: Instant, srtt_ms: u32, bytes: usize, full_wire: usize,
    ) {
        self.short_gap_cap_us = None;
        if self.short_spacing_us == 0 || srtt_ms < 60 || full_wire == 0 {
            return;
        }
        let LabPacing::Fixed(rate) = self.mode else { return };
        // Scale with actual packet size and keep even tiny sends at least 3ms apart
        // when using bonus credit. Do not delay a packet that the base rate sends faster.
        let gap = (u64::from(self.short_spacing_us) * bytes as u64)
            .div_ceil(full_wire as u64).max(3000);
        if (bytes as u64).saturating_mul(8_000_000).div_ceil(rate.max(1)) <= gap {
            return;
        }
        if self.short_window_until.is_none_or(|until| now >= until) {
            self.short_window_until = Some(now + Duration::from_millis(u64::from(srtt_ms)));
            self.short_wire_used = 0;
        }
        let cost = bytes.max(256);
        if self.short_wire_used.saturating_add(cost) <= 8usize.saturating_mul(full_wire) {
            self.short_wire_used += cost;
            self.short_gap_cap_us = Some(gap);
        }
    }

    fn sent(&mut self, now: Instant, bytes: usize, cwnd: usize, srtt_ms: u32, startup: bool) {
        // Use 10 ms until the first RTT observation, then a 1 ms model floor.
        let delay_us = match self.mode {
            LabPacing::Disabled => return,
            LabPacing::Fixed(bits) => verified_pacing::fixed_delay(bytes as u64, bits),
            LabPacing::Model => {
                let rtt = if srtt_ms == 0 {
                    10_000
                } else {
                    srtt_ms as u64 * 1_000
                };
                (bytes as u64)
                    .saturating_mul(4)
                    .saturating_mul(rtt)
                    .div_ceil((cwnd as u64).max(1).saturating_mul(5))
            }
        };
        let delay_us = self.short_gap_cap_us.take().map_or(delay_us, |cap| delay_us.min(cap));
        let delay = delay_us.clamp(1, i64::MAX as u64) as i64;
        let now = now.total_micros();
        let prev = self.next.map(|deadline| deadline.total_micros());
        let late = prev.map(|deadline| now.saturating_sub(deadline));
        if self.trace {
            if let Some(late) = late {
                let bin = match late {
                    ..=0 => 0,
                    1..=9 => 1,
                    10..=24 => 2,
                    25..=49 => 3,
                    50..=74 => 4,
                    75..=99 => 5,
                    100..=249 => 6,
                    250..=999 => 7,
                    _ => 8,
                };
                self.late_us[bin] += 1;
            }
        }
        // Preserve the slot phase for a short wake-up overshoot. Keep at
        // most one packet's debt and discard it after a longer interruption.
        let q = self.quantum(startup);
        let train_period = self.credit_train_period(startup);
        let base = match (prev, late) {
            (Some(prev), _) if self.elapsed_credit => {
                // Keep elapsed credit while runnable; after a real idle or
                // window stall discard historical credit, not future debt.
                verified_pacing::elapsed_base(prev, now, self.credit_idle)
            }
            (Some(prev), Some(late)) if train_period.is_some() => {
                let limit = train_period.unwrap().saturating_mul(4);
                if late >= 0 { prev.max(now.saturating_sub(limit)) } else { now }
            }
            // Experimental: keep only the most recent credit after a late
            // wake rather than discarding all credit at the threshold.
            (Some(prev), Some(late)) if q > 0 && self.lab_debt_cap_us != 0 && late >= 0
                && matches!(self.mode, LabPacing::Fixed(_)) =>
            {
                prev.max(now.saturating_sub(i64::from(self.lab_debt_cap_us)))
            }
            // Preserve the virtual send clock across a normal late wake.
            // Discard credit after two quanta, rather than banking an idle burst.
            (Some(prev), Some(late)) if q > 0 && (0..=2 * q).contains(&late) => prev,
            _ if q > 0 => now,
            (Some(prev), Some(late)) if self.phase && !(startup && self.phase_after_startup) && (0..=delay.saturating_mul(2)).contains(&late) => {
                prev.max(now.saturating_sub(delay))
            }
            _ => now,
        };
        if self.trace {
            let skipped = prev.map_or(0, |p| base.saturating_sub(p).max(0) as u64);
            self.lab_clock_ledger[0] = self.lab_clock_ledger[0].saturating_add(delay as u64);
            self.lab_clock_ledger[1] = self.lab_clock_ledger[1].saturating_add(skipped);
            self.lab_clock_ledger[2] = self.lab_clock_ledger[2].saturating_add(u64::from(skipped != 0));
            if self.elapsed_credit && self.credit_idle {
                self.idle_discard_us[self.idle_reason] = self.idle_discard_us[self.idle_reason].saturating_add(skipped);
                #[cfg(feature = "repair-fec-experiment")]
                if self.idle_reason == 5 {
                    self.idle_other_discard_us[self.idle_other_reason] =
                        self.idle_other_discard_us[self.idle_other_reason].saturating_add(skipped);
                    if let Some(entered) = self.idle_other_enter.take() {
                        let elapsed = now.saturating_sub(entered.total_micros()).max(0) as u64;
                        self.idle_other_elapsed_us[self.idle_other_reason] =
                            self.idle_other_elapsed_us[self.idle_other_reason].saturating_add(elapsed);
                    }
                }
                if self.idle_rto_head {
                    self.idle_rto_head_us = self.idle_rto_head_us.saturating_add(skipped);
                }
            }
        }
        self.next = Some(Instant::from_micros(base.saturating_add(delay)));
        self.credit_idle = false;
        self.packets += 1;
        self.wire_bytes += bytes as u64;
    }
}

#[cfg(feature = "alloc")]
#[path = "../verified/tx_admission.rs"]
mod tx_admission;

#[cfg(feature = "alloc")]
#[derive(Debug)]
struct LabOwnedRange {
    seq: u64,
    start: usize,
    end: usize,
    bytes: alloc::sync::Arc<[u8]>,
}

#[cfg(feature = "alloc")]
#[derive(Debug, Default)]
struct LabOwnedTx {
    base: u64,
    end: u64,
    ranges: alloc::collections::VecDeque<LabOwnedRange>,
}

#[cfg(feature = "alloc")]
impl LabOwnedTx {
    fn append(&mut self, bytes: alloc::sync::Arc<[u8]>, start: usize, count: usize) {
        let new_end = self.end.checked_add(count as u64).expect("TX stream offset overflow");
        let source_end=tx_admission::source_end(bytes.len(),start,count).expect("invalid owned source range");
        if let Some(tail) = self.ranges.back_mut().filter(|r| {
            r.end == start && r.seq + (r.end - r.start) as u64 == self.end
                && alloc::sync::Arc::ptr_eq(&r.bytes, &bytes)
        }) {
            tail.end = source_end;
        } else {
            self.ranges.push_back(LabOwnedRange { seq: self.end, start, end: source_end, bytes });
        }
        self.end = new_end;
    }

    fn release(&mut self, count: usize) {
        self.base = lab_sparse_tx::retirement_base(self.base, self.end, count)
            .expect("invalid owned cumulative TX retirement");
        while self.ranges.front().is_some_and(|r| r.seq + (r.end-r.start) as u64 <= self.base) {
            self.ranges.pop_front();
        }
        if self.ranges.is_empty() { self.base = 0; self.end = 0; }
    }

    fn bytes(&self, offset: usize, size: usize) -> &[u8] {
        let Some(pos)=lab_sparse_tx::position(self.base,self.end,offset) else {return &[]};
        if size==0 {return &[]}
        let i = self.ranges.partition_point(|r| r.seq <= pos);
        let Some(r)=i.checked_sub(1).and_then(|index|self.ranges.get(index)) else {return &[]};
        tx_admission::owned_slice(&r.bytes,r.start,r.end,r.seq,pos,size)
    }
}

#[cfg(feature = "alloc")]
#[path = "lab_sparse_tx.rs"]
mod lab_sparse_tx;

macro_rules! lab_tx_payload {
    ($s:ident, $offset:expr, $len:expr) => {{
        #[cfg(feature = "alloc")]
        {
            if let Some(sparse) = &$s.lab_sparse_tx { sparse.bytes($offset, $len) }
            else if let Some(owned) = &$s.lab_owned_tx { owned.bytes($offset, $len) }
            else { $s.tx_buffer.get_allocated($offset, $len) }
        }
        #[cfg(not(feature = "alloc"))]
        { $s.tx_buffer.get_allocated($offset, $len) }
    }};
}

macro_rules! dispatch_tx_payload {
    ($s:ident,$offset:expr,$len:expr) => {{
        let offset=$offset;let len=$len;
        #[cfg(feature = "std")]
        if $s.experimental_tiered_tx.is_some(){
            match $s.experimental_tiered_tx.as_ref().unwrap().bytes(offset,len) {
                Some(bytes)=>bytes,
                None=>{
                    let ack=$s.local_seq_no;
                    let mature=$s.lab_mature.as_ref();
                    $s.experimental_tiered_tx.as_mut().unwrap().trim_resolved_blocks(|lo,hi|
                        mature.and_then(|m|m.storage_resolved_ranges(ack,lo,hi)));
                    $s.experimental_tiered_tx.as_mut().unwrap().request_batch(offset,len,|lo,hi,unconfirmed|
                        mature.map(|m|m.storage_read_ranges(ack,lo,hi,unconfirmed)).unwrap_or_default());
                    return Ok(());
                }
            }
        }else { lab_tx_payload!($s,offset,len) }
        #[cfg(not(feature = "std"))]
        {lab_tx_payload!($s,offset,len)}
    }};
}

/// Receiver-observed head-of-line gap lifetime. Starts when out-of-order
/// data supplies evidence that RCV.NXT is missing; finishes on actual
/// contiguous receive admission. A subsequent hole starts a new lifetime.
/// This does not include a missing final packet without later evidence.
#[cfg(feature = "repair-fec-experiment")]
#[derive(Debug, Default)]
struct LabRxHol {
    since: Option<Instant>,
    // ordinary and FEC resolution separately. count, total us, max us,
    // counts of >=50/100/150/250/300/450/600/900 ms.
    resolved: [[u64; 11]; 2],
}
#[cfg(feature = "repair-fec-experiment")]
impl LabRxHol {
    fn admission(&mut self, now: Instant, advanced: bool, still_gap: bool, recovered: bool, frontier: u32) {
        if advanced && let Some(start) = self.since.take() {
            let us = if now >= start { (now - start).total_micros() as u64 } else { 0 };
            let a = &mut self.resolved[usize::from(recovered)];
            a[0] += 1;
            a[1] += us;
            a[2] = a[2].max(us);
            if us>=50_000 && crate::rx_trace::phases_enabled() {
                crate::rx_trace::phase_event('H',frontier,us as usize,usize::from(recovered));
            }
            for (i, threshold) in [50_000, 100_000, 150_000, 250_000, 300_000, 450_000, 600_000, 900_000].into_iter().enumerate() {
                a[i+3] += u64::from(us >= threshold);
            }
        }
        if still_gap { self.since.get_or_insert(now); } else { self.since = None; }
    }
}

/// Causes of failed FEC source lookups. A known cold source is different
/// from an actual hole but cannot be used without asynchronous I/O.
#[cfg(feature = "repair-fec-experiment")]
#[derive(Clone, Copy, Debug)]
enum FecSourceMiss { Invalid, Gap, Nonresident }

/// Optional retired RAM-ring source history. The application has consumed
/// every byte below read; floor advances conservatively BEFORE any possible
/// receive write, even if admission is rejected. Never move floor backward.
#[cfg(feature = "repair-fec-experiment")]
#[derive(Debug)]
struct FecRamHistory { read: u64, floor: u64, valid: bool, hits: u64 }
#[cfg(feature = "repair-fec-experiment")]
impl FecRamHistory {
    fn new() -> Self { Self {read:0,floor:0,valid:true,hits:0} }
    fn consume(&mut self, n: usize) {
        if let Some(read) = self.read.checked_add(n as u64) { self.read=read; }
        else { self.valid=false; }
    }
    fn potential_write(&mut self, queued: usize, offset: usize, len: usize, capacity: usize) {
        if !self.valid { return; }
        let end = self.read.checked_add(queued as u64)
            .and_then(|v|v.checked_add(offset as u64))
            .and_then(|v|v.checked_add(len as u64));
        if let Some(end)=end { self.floor=self.floor.max(end.saturating_sub(capacity as u64)); }
        else { self.valid=false; }
    }
    fn distance(&self, consumed: u64, offset: u64, len: usize) -> Option<usize> {
        if !self.valid || self.read!=consumed || offset<self.floor || len==0
            || offset.checked_add(len as u64)? > self.read { return None; }
        usize::try_from(self.read.checked_sub(offset)?).ok()
    }
}

/// Per-live-connection absolute send coordinate. Never derive a 64-bit
/// stream offset from the ISN alone (it aliases after 4 GiB).
#[cfg(feature = "repair-fec-experiment")]
#[derive(Debug)]
struct FecSendState {
    batches: qtcp_repair_fec_experiment::sender::Batcher,
    rolling: Option<qtcp_repair_fec_experiment::sender::sliding::RollingSender>,
    /// Number of cumulatively acknowledged payload bytes (not SYN/FIN).
    ack_offset: Option<u64>,
}
#[cfg(feature = "repair-fec-experiment")]
impl FecSendState {
    fn reset(&mut self) {
        self.batches.clear();
        if let Some(r) = self.rolling.as_mut() {
            r.reset();
        }
        self.ack_offset = None;
    }
    fn ack(&mut self, sent_syn: bool, payload_bytes: usize) {
        if sent_syn {
            self.ack_offset = Some(0);
        } else if payload_bytes != 0
            && let Some(base) = self.ack_offset
        {
            self.ack_offset = base.checked_add(payload_bytes as u64);
            if let Some(offset) = self.ack_offset {
                self.batches.prune_cumulative(offset);
                if let Some(r) = self.rolling.as_mut() {
                    r.prune_cumulative(offset);
                }
            } else {
                self.reset();
            }
        }
    }
    // Validate in one SND.UNA-relative coordinate. A mixed GSO train can
    // include retransmissions and genuinely new data; only exact on-wire
    // segments wholly below the prior sent frontier are repair sources.
    fn capture(
        &mut self,
        now: Instant,
        una: TcpSeqNumber,
        high: TcpSeqNumber,
        seq: TcpSeqNumber,
        payload: &[u8],
        wire_mss: usize,
        headers: usize,
        rtt_us: Option<u64>,
    ) -> bool {
        let Some(base) = self.ack_offset else {
            return false;
        };
        let Ok(start) = usize::try_from(seq.0.wrapping_sub(una.0)) else {
            return false;
        };
        let Ok(frontier) = usize::try_from(high.0.wrapping_sub(una.0)) else {
            return false;
        };
        let mut captured = false;
        for (index, bytes) in payload.chunks(wire_mss.max(1)).enumerate() {
            let Some(offset) = index
                .checked_mul(wire_mss.max(1))
                .and_then(|v| start.checked_add(v))
            else {
                break;
            };
            if offset
                .checked_add(bytes.len())
                .is_none_or(|end| end > frontier)
            {
                break;
            }
            let Some(absolute) = base.checked_add(offset as u64) else {
                break;
            };
            let Some(wire_bytes) = headers.checked_add(bytes.len()) else {
                break;
            };
            self.batches.record_sent_with_rtt(
                now.total_micros().max(0) as u64,
                absolute,
                bytes,
                wire_bytes,
                rtt_us,
            );
            captured = true;
        }
        captured
    }
}

/// A TCP socket may passively listen for connections or actively connect to another endpoint.
/// Note that, for listening sockets, there is no "backlog"; to be able to simultaneously
/// accept several connections, as many sockets must be allocated, or any new connection
/// attempts will be reset.
#[derive(Debug)]
pub struct Socket<'a> {
    state: State,
    timer: Timer,
    rtte: RttEstimator,
    assembler: Assembler,
    #[cfg(feature = "repair-fec-experiment")]
    fec_mss_override: Option<usize>,
    lab_rx_assembler_drops: u64,
    #[cfg(feature = "repair-fec-experiment")]
    lab_rx_hol: LabRxHol,
    #[cfg(feature = "std")]
    experimental_rx_age: Option<crate::storage::experimental_payload::age::AgeRanges>,
    #[cfg(feature = "std")]
    experimental_repair_reads: Option<crate::storage::experimental_payload::repair::RepairReads>,
    #[cfg(feature = "std")]
    experimental_tiered_tx: Option<crate::storage::experimental_payload::tx::TxQueue>,
    #[cfg(feature = "std")]
    experimental_tiered_rx: Option<crate::storage::experimental_payload::rx::RxQueue>,
    rx_buffer: SocketBuffer<'a>,
    rx_lifetime: rx_lifecycle::Lifecycle,
    tx_buffer: SocketBuffer<'a>,
    #[cfg(feature = "alloc")]
    lab_owned_tx: Option<LabOwnedTx>,
    #[cfg(feature = "alloc")]
    lab_sparse_tx: Option<lab_sparse_tx::Queue>,
    #[cfg(all(feature = "alloc", feature = "segmentation-offload"))]
    lab_sparse_gso_train: bool,
    #[cfg(all(feature = "alloc", feature = "segmentation-offload"))]
    lab_sparse_train_scratch: alloc::vec::Vec<u8>,
    /// Interval after which, if no inbound packets are received, the connection is aborted.
    timeout: Option<Duration>,
    /// Interval at which keep-alive packets will be sent.
    keep_alive: Option<Duration>,
    /// The time-to-live (IPv4) or hop limit (IPv6) value used in outgoing packets.
    hop_limit: Option<u8>,
    /// Address passed to listen(). Listen address is set when listen() is called and
    /// used every time the socket is reset back to the LISTEN state.
    listen_endpoint: IpListenEndpoint,
    /// Current 4-tuple (local and remote endpoints).
    tuple: Option<Tuple>,
    /// The sequence number corresponding to the beginning of the transmit buffer.
    /// I.e. an ACK(local_seq_no+n) packet removes n bytes from the transmit buffer.
    local_seq_no: TcpSeqNumber,
    /// The sequence number corresponding to the beginning of the receive buffer.
    /// I.e. userspace reading n bytes adds n to remote_seq_no.
    remote_seq_no: TcpSeqNumber,
    /// The send cursor, rewound on non-preserving RTO.
    remote_last_seq: TcpSeqNumber,
    /// Prior emitted high-water mark retained across cursor rewind, or a
    /// successful zero-window probe whose send cursor intentionally stays put.
    /// Cleared on ACK processing once the send cursor has caught up.
    tx_saved_high: Option<TcpSeqNumber>,
    /// Successful local SYN submission in this connection lifetime.
    local_syn_emitted: bool,
    /// The last acknowledgement number sent.
    /// I.e. in an idle socket, remote_seq_no+rx_buffer.len().
    remote_last_ack: Option<TcpSeqNumber>,
    /// The last window length sent.
    remote_last_win: u16,
    /// The sending window scaling factor advertised to remotes which support RFC 1323.
    /// It is zero if the window <= 64KiB and/or the remote does not support it.
    remote_win_shift: u8,
    /// The remote window size, relative to local_seq_no
    /// I.e. we're allowed to send octets until local_seq_no+remote_win_len
    remote_win_len: usize,
    /// The receive window scaling factor for remotes which support RFC 1323, None if unsupported.
    remote_win_scale: Option<u8>,
    /// Whether or not the remote supports selective ACK as described in RFC 2018.
    remote_has_sack: bool,
    #[cfg(feature = "alloc")]
    qtcp_sack_span: Option<usize>,
    /// The maximum number of data octets that the remote side may receive.
    remote_mss: usize,
    /// The timestamp of the last packet received.
    remote_last_ts: Option<Instant>,
    /// The sequence number of the last packet received, used for sACK
    local_rx_last_seq: Option<TcpSeqNumber>,
    /// The ACK number of the last packet received.
    local_rx_last_ack: Option<TcpSeqNumber>,
    /// The number of packets received directly after
    /// each other which have the same ACK number.
    local_rx_dup_acks: u8,
    /// If a fast retransmit needs to occur
    pending_fast_retransmit: bool,
    lab_sack_followup: bool,
    lab_sack_start: bool,
    lab_board_enabled: bool,
    lab_board: LabSackBoard,
    lab_board_extra: [u64; 2],
    lab_board_changed: [u64; 2],
    lab_tlp: LabTlp,
    lab_rack_enabled: bool,
    lab_rack: LabRack,
    lab_rack_repairs: u64,
    #[cfg(feature = "alloc")]
    lab_mature: Option<alloc::boxed::Box<lab_mature::Engine>>,
    #[cfg(feature = "alloc")]
    lab_delivery: Option<alloc::boxed::Box<lab_delivery::Sampler>>,
    #[cfg(feature = "alloc")]
    lab_bbr: Option<lab_bbr::Bbr>,
    #[cfg(feature = "alloc")]
    lab_brutal: Option<alloc::boxed::Box<lab_brutal::Brutal>>,
    #[cfg(feature = "alloc")]
    lab_bbr_copies: Option<alloc::boxed::Box<lab_brutal::RepairCopies>>,
    #[cfg(feature = "alloc")]
    lab_bbr_spare_copies: bool,
    #[cfg(feature = "alloc")]
    lab_bbr_head_credit: bool,
    #[cfg(feature = "alloc")]
    lab_bbr_head_credit_after: Option<Instant>,
    #[cfg(feature = "alloc")]
    lab_bbr_head_credit_sends: u64,
    lab_pacer: LabPacer,
    lab_sack_starts: u64,
    lab_window_update_evidence: u64,
    lab_recovery_end: Option<TcpSeqNumber>,
    lab_pending_repair: usize,
    #[cfg(feature = "repair-fec-experiment")]
    fec_send: Option<alloc::boxed::Box<FecSendState>>,
    #[cfg(feature = "repair-fec-experiment")]
    fec_carrier: Option<alloc::boxed::Box<fec_carrier::Carrier>>,
    #[cfg(feature = "repair-fec-experiment")]
    fec_ram_history: Option<FecRamHistory>,
    lab_recovery_counts: [u64; 3], // fast loss, timeout, follow-up sent

    /// Duration for Delayed ACK. If None no ACKs will be delayed.
    ack_delay: Option<Duration>,
    /// Delayed ack timer. If set, packets containing exclusively
    /// ACK or window updates (ie, no data) won't be sent until expiry.
    ack_delay_timer: AckDelayTimer,

    /// Used for rate-limiting: no challenge ACK until this signed microsecond
    /// deadline; None represents an unreachable future deadline.
    challenge_ack_timer: Option<i64>,

    /// Nagle's Algorithm enabled.
    nagle: bool,

    /// The congestion control algorithm.
    congestion_controller: congestion::AnyController,

    /// Application's reusable timestamp offer, independent of its negotiation.
    configured_tsval_generator: Option<TcpTimestampGenerator>,
    /// Active timestamp generator for the current/default connection.
    tsval_generator: Option<TcpTimestampGenerator>,

    /// 0 if not seen or timestamp not enabled
    last_remote_tsval: u32,

    #[cfg(feature = "async")]
    rx_waker: WakerRegistration,
    #[cfg(feature = "async")]
    tx_waker: WakerRegistration,

    /// If this is set, we will not send a SYN|ACK until this is unset.
    #[cfg(feature = "socket-tcp-pause-synack")]
    synack_paused: bool,
}

#[path="../verified/handshake.rs"]
mod handshake;
use handshake::DEFAULT_MSS;
#[cfg(test)]
use handshake::MIN_REMOTE_MSS;

impl<'a> Socket<'a> {
    #[allow(unused_comparisons)] // small usize platforms always pass rx_capacity check
    /// Create a socket using the given buffers.
    pub fn new<T>(rx_buffer: T, tx_buffer: T) -> Socket<'a>
    where
        T: Into<SocketBuffer<'a>>,
    {
        let (rx_buffer, tx_buffer) = (rx_buffer.into(), tx_buffer.into());
        let rx_capacity = rx_buffer.capacity();

        // From RFC 1323:
        // [...] the above constraints imply that 2 * the max window size must be less
        // than 2**31 [...] Thus, the shift count must be limited to 14 (which allows
        // windows of 2**30 = 1 Gbyte).
        #[cfg(not(target_pointer_width = "16"))] // Prevent overflow
        if rx_capacity > (1 << 30) {
            panic!("receiving buffer too large, cannot exceed 1 GiB")
        }
        let rx_cap_log2 = mem::size_of::<usize>() * 8 - rx_capacity.leading_zeros() as usize;

        Socket {
            state: State::Closed,
            timer: Timer::new(),
            rtte: RttEstimator::default(),
            assembler: Assembler::new(),
            #[cfg(feature = "repair-fec-experiment")]
            fec_mss_override: None,
            lab_rx_assembler_drops: 0,
            #[cfg(feature = "repair-fec-experiment")]
            lab_rx_hol: LabRxHol::default(),
            #[cfg(feature = "std")]
            experimental_rx_age: None,
            #[cfg(feature = "std")]
            experimental_repair_reads: None,
            #[cfg(feature = "std")]
            experimental_tiered_tx: None,
            #[cfg(feature = "std")]
            experimental_tiered_rx: None,
            tx_buffer,
            #[cfg(feature = "alloc")]
            lab_owned_tx: None,
            #[cfg(feature = "alloc")]
            lab_sparse_tx: None,
            #[cfg(all(feature = "alloc", feature = "segmentation-offload"))]
            lab_sparse_gso_train: false,
            #[cfg(all(feature = "alloc", feature = "segmentation-offload"))]
            lab_sparse_train_scratch: alloc::vec::Vec::new(),
            rx_buffer,
            rx_lifetime: rx_lifecycle::new(),
            timeout: None,
            keep_alive: None,
            hop_limit: None,
            listen_endpoint: IpListenEndpoint::default(),
            tuple: None,
            local_seq_no: TcpSeqNumber::default(),
            remote_seq_no: TcpSeqNumber::default(),
            remote_last_seq: TcpSeqNumber::default(),
            tx_saved_high: None,
            local_syn_emitted: false,
            remote_last_ack: None,
            remote_last_win: 0,
            remote_win_len: 0,
            remote_win_shift: handshake::receive_shift(rx_cap_log2),
            remote_win_scale: None,
            remote_has_sack: false,
            #[cfg(feature = "alloc")]
            qtcp_sack_span: None,
            remote_mss: DEFAULT_MSS,
            remote_last_ts: None,
            local_rx_last_ack: None,
            local_rx_last_seq: None,
            local_rx_dup_acks: 0,
            pending_fast_retransmit: false,
            lab_sack_followup: false,
            lab_sack_start: false,
            lab_board_enabled: false,
            lab_board: LabSackBoard::default(),
            lab_board_extra: [0; 2],
            lab_board_changed: [0; 2],
            lab_tlp: LabTlp::default(),
            lab_rack_enabled: false,
            lab_rack: LabRack::default(),
            lab_rack_repairs: 0,
            #[cfg(feature = "alloc")]
            lab_mature: None,
            #[cfg(feature = "alloc")]
            lab_delivery: None,
            #[cfg(feature = "alloc")]
            lab_bbr: None,
            #[cfg(feature = "alloc")]
            lab_brutal: None,
            #[cfg(feature = "alloc")]
            lab_bbr_copies: None,
            #[cfg(feature = "alloc")]
            lab_bbr_spare_copies: false,
            #[cfg(feature = "alloc")]
            lab_bbr_head_credit: false,
            #[cfg(feature = "alloc")]
            lab_bbr_head_credit_after: None,
            #[cfg(feature = "alloc")]
            lab_bbr_head_credit_sends: 0,
            lab_pacer: LabPacer::default(),
            lab_sack_starts: 0,
            lab_window_update_evidence: 0,
            lab_recovery_end: None,
            lab_pending_repair: 0,
            #[cfg(feature = "repair-fec-experiment")]
            fec_send: None,
            #[cfg(feature = "repair-fec-experiment")]
            fec_carrier: None,
            #[cfg(feature = "repair-fec-experiment")]
            fec_ram_history: None,
            lab_recovery_counts: [0; 3],
            ack_delay: Some(ACK_DELAY_DEFAULT),
            ack_delay_timer: AckDelayTimer::Idle,
            challenge_ack_timer: Some(0),
            nagle: false,
            configured_tsval_generator: None,
            tsval_generator: None,
            last_remote_tsval: 0,
            congestion_controller: congestion::AnyController::new(),

            #[cfg(feature = "async")]
            rx_waker: WakerRegistration::new(),
            #[cfg(feature = "async")]
            tx_waker: WakerRegistration::new(),

            #[cfg(feature = "socket-tcp-pause-synack")]
            synack_paused: false,
        }
    }

    /// Enable or disable TCP Timestamp.
    pub fn set_tsval_generator(&mut self, generator: Option<TcpTimestampGenerator>) {
        self.configured_tsval_generator = generator;
        self.tsval_generator = generator;
    }

    /// Return whether TCP Timestamp is enabled.
    pub fn timestamp_enabled(&self) -> bool {
        self.tsval_generator.is_some()
    }

    /// Set an algorithm for congestion control.
    ///
    /// `CongestionControl::None` indicates that no congestion control is applied.
    /// Options `CongestionControl::Cubic` and `CongestionControl::Reno` are also available.
    /// To use Reno and Cubic, please enable the `socket-tcp-reno` and `socket-tcp-cubic` features
    /// in the `smoltcp` crate, respectively.
    ///
    /// `CongestionControl::Reno` is a classic congestion control algorithm valued for its simplicity.
    /// Despite having a lower algorithmic complexity than `Cubic`,
    /// it is less efficient in terms of bandwidth usage.
    ///
    /// `CongestionControl::Cubic` represents a modern congestion control algorithm designed to
    /// be more efficient and fair compared to `CongestionControl::Reno`.
    /// It is the default choice for Linux, Windows, and macOS.
    /// `CongestionControl::Cubic` relies on double precision (`f64`) floating point operations, which may cause issues in some contexts:
    /// * Small embedded processors (such as Cortex-M0, Cortex-M1, and Cortex-M3) do not have an FPU, and floating point operations consume significant amounts of CPU time and Flash space.
    /// * Interrupt handlers should almost always avoid floating-point operations.
    /// * Kernel-mode code on desktop processors usually avoids FPU operations to reduce the penalty of saving and restoring FPU registers.
    ///
    /// In all these cases, `CongestionControl::Reno` is a better choice of congestion control algorithm.
    pub fn set_congestion_control(&mut self, congestion_control: CongestionControl) {
        use congestion::*;

        self.congestion_controller = match congestion_control {
            CongestionControl::None => AnyController::None(no_control::NoControl),

            #[cfg(feature = "socket-tcp-reno")]
            CongestionControl::Reno => AnyController::Reno(reno::Reno::new()),

            #[cfg(feature = "socket-tcp-cubic")]
            CongestionControl::Cubic => AnyController::Cubic(cubic::Cubic::new()),
        }
    }

    /// Return the current congestion control algorithm.
    pub fn congestion_control(&self) -> CongestionControl {
        use congestion::*;

        match self.congestion_controller {
            AnyController::None(_) => CongestionControl::None,

            #[cfg(feature = "socket-tcp-reno")]
            AnyController::Reno(_) => CongestionControl::Reno,

            #[cfg(feature = "socket-tcp-cubic")]
            AnyController::Cubic(_) => CongestionControl::Cubic,
        }
    }

    /// Register a waker for receive operations.
    ///
    /// The waker is woken on state changes that might affect the return value
    /// of `recv` method calls, such as receiving data, or the socket closing.
    ///
    /// Notes:
    ///
    /// - Only one waker can be registered at a time. If another waker was previously registered,
    ///   it is overwritten and will no longer be woken.
    /// - The Waker is woken only once. Once woken, you must register it again to receive more wakes.
    /// - "Spurious wakes" are allowed: a wake doesn't guarantee the result of `recv` has
    ///   necessarily changed.
    #[cfg(feature = "async")]
    pub fn register_recv_waker(&mut self, waker: &Waker) {
        self.rx_waker.register(waker)
    }

    /// Register a waker for send operations.
    ///
    /// The waker is woken on state changes that might affect the return value
    /// of `send` method calls, such as space becoming available in the transmit
    /// buffer, or the socket closing.
    ///
    /// Notes:
    ///
    /// - Only one waker can be registered at a time. If another waker was previously registered,
    ///   it is overwritten and will no longer be woken.
    /// - The Waker is woken only once. Once woken, you must register it again to receive more wakes.
    /// - "Spurious wakes" are allowed: a wake doesn't guarantee the result of `send` has
    ///   necessarily changed.
    #[cfg(feature = "async")]
    pub fn register_send_waker(&mut self, waker: &Waker) {
        self.tx_waker.register(waker)
    }

    /// Return the timeout duration.
    ///
    /// See also the [set_timeout](#method.set_timeout) method.
    pub fn timeout(&self) -> Option<Duration> {
        self.timeout
    }

    /// Return the ACK delay duration.
    ///
    /// See also the [set_ack_delay](#method.set_ack_delay) method.
    pub fn ack_delay(&self) -> Option<Duration> {
        self.ack_delay
    }

    /// Return the minimum retransmission timeout.
    ///
    /// See also the [set_min_rto](#method.set_min_rto) method.
    pub fn min_rto(&self) -> Duration {
        Duration::from_millis(self.rtte.min_rto as u64)
    }

    /// Return the retransmission timeout used before the first RTT measurement.
    ///
    /// See also the [set_initial_rto](#method.set_initial_rto) method.
    pub fn initial_rto(&self) -> Duration {
        Duration::from_millis(self.rtte.initial_rto as u64)
    }

    /// Return whether Nagle's Algorithm is enabled.
    ///
    /// See also the [set_nagle_enabled](#method.set_nagle_enabled) method.
    pub fn nagle_enabled(&self) -> bool {
        self.nagle
    }

    /// Pause sending of SYN|ACK packets.
    ///
    /// When this flag is set, the socket will get stuck in `SynReceived` state without sending
    /// any SYN|ACK packets back, until this flag is unset. This is useful for certain niche TCP
    /// proxy usecases.
    #[cfg(feature = "socket-tcp-pause-synack")]
    pub fn pause_synack(&mut self, pause: bool) {
        self.synack_paused = pause;
    }

    /// Return the current window field value, including scaling according to RFC 1323.
    ///
    /// Used in internal calculations as well as packet generation.
    #[inline]
    fn scaled_window(&self) -> u16 {
        u16::try_from(self.rx_window() >> self.remote_win_shift).unwrap_or(u16::MAX)
    }

    /// Return the last window field value, including scaling according to RFC 1323.
    ///
    /// Used in internal calculations as well as packet generation.
    ///
    /// Unlike `remote_last_win`, we take into account new packets received (but not acknowledged)
    /// since the last window update and adjust the window length accordingly. This ensures a fair
    /// comparison between the last window length and the new window length we're going to
    /// advertise.
    #[inline]
    fn last_scaled_window(&self) -> Option<u16> {
        let last_ack = self.remote_last_ack?;
        let next_ack = self.remote_seq_no + self.rx_len();

        let last_win = (self.remote_last_win as usize) << self.remote_win_shift;
        let last_win_adjusted = last_win.saturating_sub(next_ack - last_ack);

        Some(u16::try_from(last_win_adjusted >> self.remote_win_shift).unwrap_or(u16::MAX))
    }

    /// Set the timeout duration.
    ///
    /// A socket with a timeout duration set will abort the connection if either of the following
    /// occurs:
    ///
    ///   * After a [connect](#method.connect) call, the remote endpoint does not respond within
    ///     the specified duration;
    ///   * After establishing a connection, there is data in the transmit buffer and the remote
    ///     endpoint exceeds the specified duration between any two packets it sends;
    ///   * After enabling [keep-alive](#method.set_keep_alive), the remote endpoint exceeds
    ///     the specified duration between any two packets it sends.
    pub fn set_timeout(&mut self, duration: Option<Duration>) {
        self.timeout = duration
    }

    /// Set the ACK delay duration.
    ///
    /// By default, the ACK delay is set to 10ms.
    pub fn set_ack_delay(&mut self, duration: Option<Duration>) {
        self.ack_delay = duration;
        if duration.is_none_or(|d| d == Duration::ZERO) {
            self.ack_delay_timer = AckDelayTimer::Idle;
        }
    }

    /// Set the minimum retransmission timeout.
    ///
    /// The RTO computed from the RTT estimate is never allowed below this value.
    /// By default it is 1s, as recommended by RFC 6298 (2.4).
    ///
    /// On links whose round-trip time is far below a second, such as virtio, TAP, or a local
    /// Ethernet segment, this floor rather than the estimate determines the RTO, so a single lost
    /// segment costs a full second to recover.
    ///
    /// Setting this below the remote peer's delayed-ACK timer turns every delayed
    /// ACK into a spurious retransmission. [set_ack_delay](#method.set_ack_delay)
    /// delays ACKs by 10ms by default.
    ///
    /// The value is clamped to 1ms..=60s, and is preserved across [listen](#method.listen) and
    /// [connect](#method.connect). Raising it takes effect immediately.
    /// Lowering it takes effect at the next RTT measurement.
    pub fn set_min_rto(&mut self, duration: Duration) {
        self.rtte.min_rto = rto_millis(duration);
        self.rtte.rto = self.rtte.rto.max(self.rtte.min_rto);
    }

    /// Set the retransmission timeout used before the first RTT measurement.
    ///
    /// This is the RTO for the SYN, and for data sent before a round trip has been measured.
    /// By default it is 1s, as recommended by RFC 6298 (2.1).
    ///
    /// The value is clamped to 1ms..=60s, and is preserved across [listen](#method.listen) and
    /// [connect](#method.connect), so the usual place to call it is right after [new](#method.new).
    /// On a connected socket it takes effect only while no RTT measurement has been made and the
    /// retransmit timer has not backed off.
    pub fn set_initial_rto(&mut self, duration: Duration) {
        let initial_rto = rto_millis(duration);
        self.rtte.rto=tcp_time::initial_rto_change(self.rtte.rto,self.rtte.initial_rto,
            initial_rto,self.rtte.have_measurement,self.rtte.backed_off);
        self.rtte.initial_rto = initial_rto;
    }

    /// Enable or disable Nagle's Algorithm.
    ///
    /// Also known as "tinygram prevention". qtcp disables it by default to avoid
    /// waiting for acknowledgments before sending short writes.
    /// Disabling it is equivalent to Linux's TCP_NODELAY flag.
    ///
    /// When enabled, Nagle's Algorithm prevents sending segments smaller than MSS if
    /// there is data in flight (sent but not acknowledged). In other words, it ensures
    /// at most only one segment smaller than MSS is in flight at a time.
    ///
    /// It ensures better network utilization by preventing sending many very small packets,
    /// at the cost of increased latency in some situations, particularly when the remote peer
    /// has ACK delay enabled.
    pub fn set_nagle_enabled(&mut self, enabled: bool) {
        self.nagle = enabled
    }

    /// Return the keep-alive interval.
    ///
    /// See also the [set_keep_alive](#method.set_keep_alive) method.
    pub fn keep_alive(&self) -> Option<Duration> {
        self.keep_alive
    }

    /// Set the keep-alive interval.
    ///
    /// An idle socket with a keep-alive interval set will transmit a "keep-alive ACK" packet
    /// every time it receives no communication during that interval. As a result, three things
    /// may happen:
    ///
    ///   * The remote endpoint is fine and answers with an ACK packet.
    ///   * The remote endpoint has rebooted and answers with an RST packet.
    ///   * The remote endpoint has crashed and does not answer.
    ///
    /// The keep-alive functionality together with the timeout functionality allows to react
    /// to these error conditions.
    pub fn set_keep_alive(&mut self, interval: Option<Duration>) {
        self.keep_alive = interval;
        if self.keep_alive.is_some() {
            // If the connection is idle and we've just set the option, it would not take effect
            // until the next packet, unless we wind up the timer explicitly.
            self.timer.set_keep_alive();
        } else {
            self.timer.cancel_keep_alive();
        }
    }

    /// Return the time-to-live (IPv4) or hop limit (IPv6) value used in outgoing packets.
    ///
    /// See also the [set_hop_limit](#method.set_hop_limit) method
    pub fn hop_limit(&self) -> Option<u8> {
        self.hop_limit
    }

    /// Set the time-to-live (IPv4) or hop limit (IPv6) value used in outgoing packets.
    ///
    /// A socket without an explicitly set hop limit value uses the default [IANA recommended]
    /// value (64).
    ///
    /// # Panics
    ///
    /// This function panics if a hop limit value of 0 is given. See [RFC 1122 § 3.2.1.7].
    ///
    /// [IANA recommended]: https://www.iana.org/assignments/ip-parameters/ip-parameters.xhtml
    /// [RFC 1122 § 3.2.1.7]: https://tools.ietf.org/html/rfc1122#section-3.2.1.7
    pub fn set_hop_limit(&mut self, hop_limit: Option<u8>) {
        // A host MUST NOT send a datagram with a hop limit value of 0
        if let Some(0) = hop_limit {
            panic!("the time-to-live value of a packet must not be zero")
        }

        self.hop_limit = hop_limit
    }

    /// Return the listen endpoint
    #[inline]
    pub fn listen_endpoint(&self) -> IpListenEndpoint {
        self.listen_endpoint
    }

    /// Return the local endpoint, or None if not connected.
    #[inline]
    pub fn local_endpoint(&self) -> Option<IpEndpoint> {
        Some(self.tuple?.local)
    }

    /// Return the remote endpoint, or None if not connected.
    #[inline]
    pub fn remote_endpoint(&self) -> Option<IpEndpoint> {
        Some(self.tuple?.remote)
    }

    /// Return the connection state, in terms of the TCP state machine.
    #[inline]
    pub fn state(&self) -> State {
        self.state
    }

    fn reset(&mut self) {
        let rx_cap_log2 =
            mem::size_of::<usize>() * 8 - self.recv_capacity().leading_zeros() as usize;

        self.state = State::Closed;
        self.timer = Timer::new();
        self.rtte.reset();
        // Preserve the selected algorithm, not the old connection's cwnd,
        // recovery marks or learned remote flow-window state.
        let congestion_control=self.congestion_control();
        self.set_congestion_control(congestion_control);
        self.assembler = Assembler::new();
        self.lab_rx_assembler_drops = 0;
        #[cfg(feature = "repair-fec-experiment")]
        { self.lab_rx_hol = LabRxHol::default(); }
        #[cfg(feature = "std")]
        if self.experimental_rx_age.is_some() { self.experimental_rx_age = Some(Default::default()); }
        #[cfg(feature = "std")]
        if self.experimental_repair_reads.is_some() { self.experimental_repair_reads = Some(Default::default()); }
        #[cfg(feature = "std")]
        if let Some(q)=self.experimental_tiered_tx.take(){
            self.tx_buffer=SocketBuffer::new(alloc::vec![0;q.capacity()]);
        }
        self.tx_buffer.clear();
        #[cfg(feature = "alloc")]
        if let Some(q) = self.lab_owned_tx.as_mut() { *q = LabOwnedTx::default(); }
        #[cfg(feature = "alloc")]
        if let Some(q) = self.lab_sparse_tx.take() {
            #[cfg(feature = "segmentation-offload")]
            { self.lab_sparse_gso_train = false; }
            self.tx_buffer = SocketBuffer::new(alloc::vec![0; q.capacity()]);
        }
        #[cfg(feature = "alloc")]
        if let Some(q) = self.lab_bbr_copies.as_mut() { q.reset(); }
        #[cfg(feature = "alloc")]
        {
            self.lab_bbr_head_credit_after = None;
            self.lab_bbr_head_credit_sends = 0;
        }
        #[cfg(feature = "std")]
        if self.experimental_tiered_rx.as_ref().is_some_and(|q|!q.pristine()){
            let q=self.experimental_tiered_rx.take().unwrap();
            self.rx_buffer=SocketBuffer::new(alloc::vec![0;q.capacity()]);
        }
        self.rx_buffer.clear();
        #[cfg(feature = "repair-fec-experiment")]
        if let Some(h)=self.fec_ram_history.as_mut(){ *h=FecRamHistory::new(); }
        self.rx_lifetime = rx_lifecycle::new();
        self.local_rx_last_seq = None;
        self.local_rx_last_ack = None;
        self.local_rx_dup_acks = 0;
        self.tsval_generator = self.configured_tsval_generator;
        self.last_remote_tsval = 0;
        self.lab_recovery_end = None;
        self.lab_pending_repair = 0;
        #[cfg(feature = "repair-fec-experiment")]
        if let Some(fec) = self.fec_send.as_mut() {
            fec.reset();
        }
        #[cfg(feature = "repair-fec-experiment")]
        if let Some(c) = self.fec_carrier.as_mut() {
            c.reset();
        }
        self.lab_recovery_counts = [0; 3];
        self.lab_sack_starts = 0;
        self.lab_board_extra = [0; 2];
        self.lab_board_changed = [0; 2];
        self.lab_rack = LabRack::default();
        self.lab_rack_repairs = 0;
        #[cfg(feature = "alloc")]
        if let Some(m) = self.lab_mature.as_mut() {
            let renegable_replay_on_rto = m.renegable_replay_on_rto;
            let (preserve_on_rto, head_rescue, head_only, head_bounded) =
                (m.preserve_on_rto, m.head_rescue, m.rto_head_only, m.rto_head_bounded);
            let (rack_sack_threshold, rack_retrans_evidence) = (m.rack_sack_threshold, m.rack_retrans_evidence);
            let (rack_rto_age, rack_rto_zero_reo) = (m.rack_rto_age, m.rack_rto_zero_reo);
            let fast_head = m.fast_head;
            let provisioned_span = m.payload_span_budget.is_some();
            let cache_pipe = m.cached_pipe_enabled();
            let defer_ack_marks = m.defer_ack_marks;
            let indexed_rack = m.unsacked_index.is_some();
            let bitmap_rack = m.unsacked_bits.is_some();
            let sack_cursor = m.sack_cursor;
            let sack_delta = m.sack_history.is_some();
            let copy_loss_feedback = m.copy_loss_feedback.is_some();
            let (copy_stall_enabled, copy_stall_first_send) = (m.copy_stall_enabled, m.copy_stall_first_send);
            **m = lab_mature::Engine::default();
            if provisioned_span { m.provision_send_span(self.tx_buffer.capacity()); }
            if cache_pipe { m.enable_cached_pipe(); }
            m.defer_ack_marks = defer_ack_marks;
            m.unsacked_index = indexed_rack.then(alloc::boxed::Box::default);
            m.unsacked_bits = bitmap_rack.then(alloc::boxed::Box::default);
            m.sack_cursor = sack_cursor;
            m.sack_history = sack_delta.then(alloc::boxed::Box::default);
            m.copy_loss_feedback = copy_loss_feedback.then(alloc::boxed::Box::default);
            m.copy_stall_enabled = copy_stall_enabled;
            m.copy_stall_first_send = copy_stall_first_send;
            m.rack_rto_age = rack_rto_age;
            m.rack_rto_zero_reo = rack_rto_zero_reo;
            m.preserve_on_rto = preserve_on_rto;
            m.renegable_replay_on_rto = renegable_replay_on_rto;
            m.rto_head_only = head_only;
            m.rto_head_bounded = head_bounded;
            m.head_rescue = head_rescue;
            m.rack_sack_threshold = rack_sack_threshold;
            m.rack_retrans_evidence = rack_retrans_evidence;
            m.fast_head = fast_head;
        }
        self.lab_tlp = LabTlp {
            enabled: self.lab_tlp.enabled,
            ..LabTlp::default()
        };
        self.lab_pacer = LabPacer {
            mode: self.lab_pacer.mode,
            phase: self.lab_pacer.phase,
            phase_after_startup: self.lab_pacer.phase_after_startup,
            quantum_us: self.lab_pacer.quantum_us,
            lab_debt_cap_us: self.lab_pacer.lab_debt_cap_us,
            elapsed_credit: self.lab_pacer.elapsed_credit,
            short_spacing_us: self.lab_pacer.short_spacing_us,
            trace: self.lab_pacer.trace,
            ..LabPacer::default()
        };
        #[cfg(feature = "alloc")]
        if let Some(obs) = self.lab_delivery.as_mut() {
            let (large, skip, budget) = (obs.large_sack, obs.skip_full_sack, obs.journal_budget);
            let provisioned_span = obs.payload_span_budget.is_some();
            let fifo = obs.fifo_enabled;
            let train = obs.lab_fifo_train;
            **obs = lab_delivery::Sampler::default();
            if provisioned_span { obs.provision_send_span(self.tx_buffer.capacity()); }
            obs.journal_budget = budget;
            obs.select_fifo(fifo);
            if train { obs.enable_fifo_train(); }
            obs.large_sack = large;
            obs.skip_full_sack = skip;
        }
        #[cfg(feature = "alloc")]
        if let Some(b) = self.lab_bbr.as_mut() {
            let startup_window_gain = b.startup_window_gain;
            let rate_is_payload = b.rate_is_payload;
            let probe_bw_multiplier = b.probe_bw_multiplier;
            let probe_down_gain = b.probe_down_gain;
            let (ack_aggregation, conserve_recovery_window) =
                (b.ack_aggregation, b.conserve_recovery_window);
            let defer_loss_plateau = b.defer_loss_plateau;
            let startup_deferral_budget = b.startup_deferral_budget;
            let startup_delivery_watermark = b.startup_delivery_watermark;
            let bounded_probe_up = b.bounded_probe_up;
            let lab_bdp_floor_us = b.lab_bdp_floor_us;
            let (profile, ack_retime) = (b.profile, b.ack_retime);
            *b = lab_bbr::Bbr::default();
            b.profile = profile;
            b.ack_retime = ack_retime;
            b.lab_bdp_floor_us = lab_bdp_floor_us;
            b.defer_loss_plateau = defer_loss_plateau;
            b.startup_deferral_budget = startup_deferral_budget;
            b.startup_delivery_watermark = startup_delivery_watermark;
            b.bounded_probe_up = bounded_probe_up;
            b.ack_aggregation = ack_aggregation;
            b.conserve_recovery_window = conserve_recovery_window;
            b.startup_window_gain = startup_window_gain;
            b.rate_is_payload = rate_is_payload;
            b.probe_bw_multiplier = probe_bw_multiplier;
            b.probe_down_gain = probe_down_gain;
        }
        #[cfg(feature = "alloc")]
        if let Some(brutal) = self.lab_brutal.as_mut() {
            brutal.reset();
            self.lab_pacer.mode = LabPacing::Fixed(brutal.rate());
        }
        self.lab_board.clear();
        self.lab_window_update_evidence = 0;
        self.pending_fast_retransmit = false;
        self.listen_endpoint = IpListenEndpoint::default();
        self.tuple = None;
        self.local_seq_no = TcpSeqNumber::default();
        self.remote_seq_no = TcpSeqNumber::default();
        self.remote_last_seq = TcpSeqNumber::default();
        self.tx_saved_high = None;
        self.local_syn_emitted = false;
        self.remote_last_ack = None;
        self.remote_last_win = 0;
        self.remote_win_len = 0;
        self.remote_win_scale = None;
        self.remote_has_sack = false;
        self.remote_win_shift = handshake::receive_shift(rx_cap_log2);
        self.remote_mss = DEFAULT_MSS;
        self.remote_last_ts = None;
        self.ack_delay_timer = AckDelayTimer::Idle;
        self.challenge_ack_timer = Some(0);

        #[cfg(feature = "async")]
        {
            self.rx_waker.wake();
            self.tx_waker.wake();
        }
    }

    /// Negotiate every peer option afresh from this SYN and local policy.
    fn apply_syn_options(&mut self,repr:&TcpRepr<'_>) {
        let bits=mem::size_of::<usize>()*8-self.recv_capacity().leading_zeros() as usize;
        #[cfg(feature="alloc")]
        let controlled=self.qtcp_sack_span.is_some();
        #[cfg(not(feature="alloc"))]
        let controlled=false;
        let options=handshake::negotiate(repr.max_seg_size,repr.window_scale,
            handshake::receive_shift(bits),self.configured_tsval_generator.is_some(),
            repr.timestamp.is_some(),repr.sack_permitted,controlled);
        self.remote_mss=options.mss;
        self.congestion_controller.inner_mut().set_mss(options.mss);
        self.remote_win_scale=options.peer_scale;
        self.remote_win_shift=options.local_scale;
        self.remote_has_sack=options.sack;
        self.tsval_generator=if options.timestamps {self.configured_tsval_generator}else{None};
    }

    /// Start listening on the given endpoint.
    ///
    /// This function returns `Err(Error::InvalidState)` if the socket was already open
    /// (see [is_open](#method.is_open)), and `Err(Error::Unaddressable)`
    /// if the port in the given endpoint is zero.
    pub fn listen<T>(&mut self, local_endpoint: T) -> Result<(), ListenError>
    where
        T: Into<IpListenEndpoint>,
    {
        let local_endpoint = local_endpoint.into();
        if local_endpoint.port == 0 {
            return Err(ListenError::Unaddressable);
        }

        if self.is_open() {
            // If we were already listening to same endpoint there is nothing to do; exit early.
            //
            // In the past listening on an socket that was already listening was an error,
            // however this makes writing an acceptor loop with multiple sockets impossible.
            // Without this early exit, if you tried to listen on a socket that's already listening you'll
            // immediately get an error. The only way around this is to abort the socket first
            // before listening again, but this means that incoming connections can actually
            // get aborted between the abort() and the next listen().
            if matches!(self.state, State::Listen) && self.listen_endpoint == local_endpoint {
                return Ok(());
            } else {
                return Err(ListenError::InvalidState);
            }
        }

        self.reset();
        self.listen_endpoint = local_endpoint;
        self.tuple = None;
        self.set_state(State::Listen);
        Ok(())
    }

    /// Connect to a given endpoint.
    ///
    /// The local port must be provided explicitly. Assuming `fn get_ephemeral_port() -> u16`
    /// allocates a port between 49152 and 65535, a connection may be established as follows:
    ///
    /// ```no_run
    /// # #[cfg(all(
    /// #     feature = "medium-ethernet",
    /// #     feature = "proto-ipv4",
    /// # ))]
    /// # {
    /// # use smoltcp::socket::tcp::{Socket, SocketBuffer};
    /// # use smoltcp::iface::Interface;
    /// # use smoltcp::wire::IpAddress;
    /// #
    /// # fn get_ephemeral_port() -> u16 {
    /// #     49152
    /// # }
    /// #
    /// # let mut socket = Socket::new(
    /// #     SocketBuffer::new(vec![0; 1200]),
    /// #     SocketBuffer::new(vec![0; 1200])
    /// # );
    /// #
    /// # let mut iface: Interface = todo!();
    /// #
    /// socket.connect(
    ///     iface.context(),
    ///     (IpAddress::v4(10, 0, 0, 1), 80),
    ///     get_ephemeral_port()
    /// ).unwrap();
    /// # }
    /// ```
    ///
    /// The local address may optionally be provided.
    ///
    /// This function returns an error if the socket was open; see [is_open](#method.is_open).
    /// It also returns an error if the local or remote port is zero, or if the remote address
    /// is unspecified.
    pub fn connect<T, U>(
        &mut self,
        cx: &mut Context,
        remote_endpoint: T,
        local_endpoint: U,
    ) -> Result<(), ConnectError>
    where
        T: Into<IpEndpoint>,
        U: Into<IpListenEndpoint>,
    {
        let remote_endpoint: IpEndpoint = remote_endpoint.into();
        let local_endpoint: IpListenEndpoint = local_endpoint.into();

        if self.is_open() {
            return Err(ConnectError::InvalidState);
        }
        if remote_endpoint.port == 0 || remote_endpoint.addr.is_unspecified() {
            return Err(ConnectError::Unaddressable);
        }
        if local_endpoint.port == 0 {
            return Err(ConnectError::Unaddressable);
        }

        // If local address is not provided, choose it automatically.
        let local_endpoint = IpEndpoint {
            addr: match local_endpoint.addr {
                Some(addr) => {
                    if addr.is_unspecified() {
                        return Err(ConnectError::Unaddressable);
                    }
                    addr
                }
                None => cx
                    .get_source_address(&remote_endpoint.addr)
                    .ok_or(ConnectError::Unaddressable)?,
            },
            port: local_endpoint.port,
        };

        if local_endpoint.addr.version() != remote_endpoint.addr.version() {
            return Err(ConnectError::Unaddressable);
        }

        self.reset();
        self.tuple = Some(Tuple {
            local: local_endpoint,
            remote: remote_endpoint,
        });
        #[cfg(feature = "alloc")]
        self.seed_brutal_from_interface(cx);
        self.set_state(State::SynSent);

        let seq = Self::random_seq_no(cx);
        self.local_seq_no = seq;
        self.remote_last_seq = seq;
        Ok(())
    }

    #[cfg(test)]
    fn random_seq_no(_cx: &mut Context) -> TcpSeqNumber {
        TcpSeqNumber(10000)
    }

    #[cfg(not(test))]
    fn random_seq_no(cx: &mut Context) -> TcpSeqNumber {
        TcpSeqNumber(cx.rand().rand_u32() as i32)
    }

    /// Close the transmit half of the full-duplex connection.
    ///
    /// Note that there is no corresponding function for the receive half of the full-duplex
    /// connection; only the remote end can close it. If you no longer wish to receive any
    /// data and would like to reuse the socket right away, use [abort](#method.abort).
    pub fn close(&mut self) {
        let next=rx_lifecycle::close_transition(self.state);
        if next!=self.state {self.set_state(next);}

    }

    /// Aborts the connection, if any.
    ///
    /// This function instantly closes the socket. One reset packet will be sent to the remote
    /// endpoint.
    ///
    /// In terms of the TCP state machine, the socket may be in any state and is moved to
    /// the `CLOSED` state.
    pub fn abort(&mut self) {
        self.set_state(State::Closed);
    }

    /// Return whether the socket is passively listening for incoming connections.
    ///
    /// In terms of the TCP state machine, the socket must be in the `LISTEN` state.
    #[inline]
    pub fn is_listening(&self) -> bool {
        match self.state {
            State::Listen => true,
            _ => false,
        }
    }

    /// Return whether the socket is open.
    ///
    /// This function returns true if the socket will process incoming or dispatch outgoing
    /// packets. Note that this does not mean that it is possible to send or receive data through
    /// the socket; for that, use [can_send](#method.can_send) or [can_recv](#method.can_recv).
    ///
    /// In terms of the TCP state machine, the socket must not be in the `CLOSED`
    /// or `TIME-WAIT` states.
    #[inline]
    pub fn is_open(&self) -> bool {
        match self.state {
            State::Closed => false,
            State::TimeWait => false,
            _ => true,
        }
    }

    /// Return whether a connection is active.
    ///
    /// This function returns true if the socket is actively exchanging packets with
    /// a remote endpoint. Note that this does not mean that it is possible to send or receive
    /// data through the socket; for that, use [can_send](#method.can_send) or
    /// [can_recv](#method.can_recv).
    ///
    /// If a connection is established, [abort](#method.close) will send a reset to
    /// the remote endpoint.
    ///
    /// In terms of the TCP state machine, the socket must not be in the `CLOSED`, `TIME-WAIT`,
    /// or `LISTEN` state.
    #[inline]
    pub fn is_active(&self) -> bool {
        match self.state {
            State::Closed => false,
            State::TimeWait => false,
            State::Listen => false,
            _ => true,
        }
    }

    /// Return whether the transmit half of the full-duplex connection is open.
    ///
    /// This function returns true if it's possible to send data and have it arrive
    /// to the remote endpoint. However, it does not make any guarantees about the state
    /// of the transmit buffer, and even if it returns true, [send](#method.send) may
    /// not be able to enqueue any octets.
    ///
    /// In terms of the TCP state machine, the socket must be in the `ESTABLISHED` or
    /// `CLOSE-WAIT` state.
    #[inline]
    pub fn may_send(&self) -> bool {
        rx_lifecycle::may_send(self.state)
    }

    /// Return whether the receive half of the full-duplex connection is open.
    ///
    /// This function returns true if it's possible to receive data from the remote endpoint.
    /// It will return true while there is data in the receive buffer, and if there isn't,
    /// as long as the remote endpoint has not closed the connection.
    ///
    /// In terms of the TCP state machine, the socket must be in the `ESTABLISHED`,
    /// `FIN-WAIT-1`, or `FIN-WAIT-2` state, or have data in the receive buffer instead.
    #[inline]
    pub fn may_recv(&self) -> bool {
        self.receive_status() == rx_lifecycle::ReadStatus::Ready
    }

    #[inline]
    fn receive_status(&self) -> rx_lifecycle::ReadStatus {
        #[cfg(feature = "std")]
        if self.experimental_tiered_rx.as_ref().is_some_and(|q|q.failed()){return rx_lifecycle::ReadStatus::InvalidState}
        rx_lifecycle::read_status(&self.rx_lifetime, self.state, self.can_recv())
    }

    /// Readiness for a nonblocking stream adapter, including persistent EOF
    /// after transport retirement; valid buffered data precedes EOF or reset.
    pub fn stream_read_action(&self)->StreamReadAction {
        #[cfg(feature = "std")]
        if let Some(q)=&self.experimental_tiered_rx{
            if q.failed(){return StreamReadAction::Reset}
            if q.len()!=0 && !q.readable(){return StreamReadAction::Wait}
        }
        rx_lifecycle::stream_read_action(&self.rx_lifetime,self.state,self.can_recv())
    }

    /// Whether a nonblocking write can make progress, should wait, or failed
    /// because the transmit half is closed.
    pub fn stream_write_action(&self)->StreamWriteAction {
        rx_lifecycle::stream_write_action(self.state,self.send_room()!=0)
    }

    /// Readiness for a fresh write-half shutdown, independent of send room.
    pub fn stream_shutdown_action(&self)->StreamShutdownAction {
        rx_lifecycle::stream_shutdown_action(self.state)
    }

    /// A pending dial must wait for the TCP handshake unless canceled or failed.
    pub fn stream_dial_action(&self,canceled:bool)->DialAction {
        rx_lifecycle::dial_action(self.state,canceled)
    }

    /// True only when the CLOSED transport has no pending reset to dispatch.
    /// An owning reactor may now retire the socket and recycle its source port.
    pub fn transport_reclaimable(&self)->bool {
        rx_lifecycle::transport_reclaimable(self.state,self.tuple.is_some())
    }

    fn tx_queued(&self) -> usize {
        #[cfg(feature = "std")]
        if let Some(q)=&self.experimental_tiered_tx{return q.len()}
        #[cfg(feature = "alloc")]
        if let Some(q) = &self.lab_sparse_tx { return q.len(); }
        self.tx_buffer.len()
    }

    /// Check whether the transmit half of the full-duplex connection is open
    /// (see [may_send](#method.may_send)), and the transmit buffer is not full.
    #[inline]
    pub fn can_send(&self) -> bool {
        if !self.may_send() {
            return false;
        }

        #[cfg(feature = "std")]
        if let Some(q)=&self.experimental_tiered_tx{return q.room()!=0}
        #[cfg(feature = "alloc")]
        if let Some(q) = &self.lab_sparse_tx { return q.room() != 0; }
        #[cfg(feature = "alloc")]
        if let Some(q) = &self.lab_owned_tx {return tx_admission::available(q.end,self.tx_buffer.window())!=0;}
        !self.tx_buffer.is_full()
    }

    /// Return the maximum number of bytes inside the recv buffer.
    #[inline]
    pub fn recv_capacity(&self) -> usize {
        #[cfg(feature = "std")]
        if let Some(q)=&self.experimental_tiered_rx{return q.capacity()}
        self.rx_buffer.capacity()
    }
    #[inline]
    fn rx_len(&self)->usize{
        #[cfg(feature = "std")]
        if let Some(q)=&self.experimental_tiered_rx{return q.len()}
        self.rx_buffer.len()
    }
    #[inline]
    fn rx_window(&self)->usize{
        #[cfg(feature = "std")]
        if let Some(q)=&self.experimental_tiered_rx{return q.window()}
        self.rx_buffer.window()
    }


    /// Return the maximum number of bytes inside the transmit buffer.
    #[inline]
    pub fn send_capacity(&self) -> usize {
        #[cfg(feature = "std")]
        if let Some(q)=&self.experimental_tiered_tx{return q.capacity()}
        #[cfg(feature = "alloc")]
        if let Some(q) = &self.lab_sparse_tx { return q.capacity(); }
        self.tx_buffer.capacity()
    }

    /// Check whether the receive buffer is not empty.
    #[inline]
    pub fn can_recv(&self) -> bool {
        self.rx_len()!=0
    }

    fn send_impl<'b, F, R>(&'b mut self, f: F) -> Result<R, SendError>
    where
        F: FnOnce(&'b mut SocketBuffer<'a>) -> (usize, R),
    {
        if !self.may_send() {
            return Err(SendError::InvalidState);
        }
        let old_length = self.tx_queued();
        let (size, result) = f(&mut self.tx_buffer);
        #[cfg(feature = "repair-fec-experiment")]
        if size>0 && crate::rx_trace::phases_enabled() {
            let end=(self.local_seq_no+old_length.saturating_add(size)).0 as u32;
            if end>>16 != end.wrapping_sub(size as u32)>>16 {
                crate::rx_trace::phase_event('E',end,size,old_length.saturating_add(size));
            }
        }
        if size > 0 {
            Self::on_enqueued(old_length, self.remote_win_len, &self.rtte, &mut self.remote_last_ts, &mut self.timer);
        }
        Ok(result)
    }

    fn on_enqueued(old_length: usize, win: usize, rtte: &RttEstimator, last_ts: &mut Option<Instant>, timer: &mut Timer) {
        // New data after idle should not inherit an expired connection timestamp.
        if old_length == 0 { *last_ts = None; }
        if win == 0 && timer.is_idle() {
            // We lack the dispatch clock here; let the first probe run promptly.
            timer.set_for_zero_window_probe(Instant::ZERO, rtte.retransmission_timeout());
        }
    }

    /// Configure the mandatory irrevocable receipt contract for a controlled
    /// endpoint pair. No wire capability or stream preface is exchanged.
    /// Never use this for a standard TCP peer. Set before connect/listen;
    /// the qtcp Smart/fixed Brutal profiles already configure it.
    #[cfg(feature = "alloc")]
    pub fn set_controlled_peer_sack(&mut self, span_limit: usize) -> bool {
        if self.state != State::Closed || self.send_capacity()==0
            || span_limit < self.send_capacity() || span_limit > MAX_CONTROLLED_SEND_SPAN {
            return false;
        }
        self.qtcp_sack_span = Some(span_limit);
        true
    }

    /// Experimental storage comparison: retain transmitted payload until the
    /// cumulative ACK, and negotiate ordinary SACK. Call after configuring
    /// Smart/fixed Brutal and before opening the socket. A renegable SACK
    /// scoreboard must be discarded on an RTO, even when its head was not
    /// selectively acknowledged. No private wire option is introduced.
    #[cfg(feature = "alloc")]
    pub fn set_experimental_traditional_sack(&mut self) -> bool {
        if self.state != State::Closed || self.qtcp_sack_span.is_none()
            || self.lab_brutal.is_none() || self.tx_queued() != 0
        {
            return false;
        }
        let Some(recovery) = self.lab_mature.as_mut() else { return false; };
        self.qtcp_sack_span = None;
        recovery.preserve_on_rto = false;
        recovery.renegable_replay_on_rto = true;
        true
    }

    /// Hosted experiment: install a prepared asynchronous store after the
    /// connect/listen reset, before admitting application payload.
    #[cfg(feature = "std")]
    pub fn enable_experimental_tiered_tx(&mut self,q:crate::storage::experimental_payload::tx::TxQueue)->bool{
        if !matches!(self.state,State::Established|State::CloseWait)
            || self.tx_queued()!=0 || self.lab_sparse_tx.is_some() || self.lab_owned_tx.is_some()
            || self.experimental_tiered_tx.is_some() || q.capacity()!=self.tx_buffer.capacity()
            || !self.lab_mature.as_ref().is_some_and(|m|m.renegable_replay_on_rto)
        {return false}
        self.tx_buffer=SocketBuffer::new(alloc::vec::Vec::new());
        self.experimental_tiered_tx=Some(q);
        true
    }
    #[cfg(feature = "std")]
    pub fn experimental_tiered_tx_stats(&self)->Option<[u64;5]> {
        self.experimental_tiered_tx.as_ref().map(|q|q.stats())
    }
    /// Read operations, demand misses, hits on already pending prefetch,
    /// later-block prefetch submissions, total/max demand wait microseconds,
    /// and proactive reads at fresh RACK marks, respectively.
    #[cfg(feature = "std")]
    pub fn experimental_tiered_io_stats(&self)->Option<[u64;7]>{
        self.experimental_tiered_tx.as_ref().map(|q|q.io_stats())
    }


    /// Enable the hosted receive experiment before any network payload.
    #[cfg(feature = "std")]
    pub fn enable_experimental_tiered_rx(&mut self,q:crate::storage::experimental_payload::rx::RxQueue)->bool {
        if !matches!(self.state,State::Listen|State::SynSent|State::Established) || self.rx_len()!=0
            || !self.assembler.is_empty() || self.experimental_tiered_rx.is_some()
            || q.capacity()!=self.rx_buffer.capacity()
            || !self.lab_mature.as_ref().is_some_and(|m|m.renegable_replay_on_rto)
        {return false}
        self.rx_buffer=SocketBuffer::new(alloc::vec::Vec::new());
        self.experimental_tiered_rx=Some(q);true
    }
    #[cfg(feature = "std")]
    pub fn experimental_storage_gap_prefetch(&self)->[Option<[u64;2]>;2]{
        [self.experimental_tiered_tx.as_ref().map(|q|q.gap_prefetch_stats()),
         self.experimental_tiered_rx.as_ref().map(|q|q.gap_prefetch_stats())]
    }
    #[cfg(feature = "std")]
    pub fn experimental_storage_execution_peak(&self)->[Option<usize>;2]{
        [self.experimental_tiered_tx.as_ref().map(|q|q.execution_peak()),
         self.experimental_tiered_rx.as_ref().map(|q|q.execution_peak())]
    }
    #[cfg(feature = "std")]
    pub fn experimental_storage_priority_bypasses(&self)->[Option<usize>;2]{
        [self.experimental_tiered_tx.as_ref().map(|q|q.priority_bypasses()),
         self.experimental_tiered_rx.as_ref().map(|q|q.priority_bypasses())]
    }
    #[cfg(feature = "std")]
    pub fn experimental_storage_rx_head_wait(&self)->Option<[u64;3]>{
        self.experimental_tiered_rx.as_ref().map(|q|q.head_wait_stats())
    }
    #[cfg(feature = "std")]
    pub fn experimental_tiered_rx_stats(&self)->Option<[u64;6]>{self.experimental_tiered_rx.as_ref().map(|q|q.stats())}
    #[cfg(feature = "std")]
    pub fn experimental_rx_storage_failed(&self)->bool{self.experimental_tiered_rx.as_ref().is_some_and(|q|q.failed())}
    #[cfg(feature = "std")]
    pub fn experimental_rx_service_due(&self)->bool{self.experimental_tiered_rx.as_ref().is_some_and(|q|q.needs_read())}
    #[cfg(feature = "std")]
    pub fn service_experimental_rx(&mut self,now:Instant){
        if let Some(q)=self.experimental_tiered_rx.as_mut(){
            let before=q.readable();q.service(now.total_micros());
            #[cfg(feature = "async")]
            if !before && q.readable(){self.rx_waker.wake();}
            if q.failed(){self.abort();}
        }
    }
    /// Drain storage completions outside the packet dispatch loop as well.
    /// This preserves the same socket accounting and failure semantics.
    #[cfg(feature = "std")]
    pub fn service_experimental_tx(&mut self) {
        if self.experimental_tiered_tx.is_some() && self.state.payload_tx(){
            let emitted=(self.tx_sent_frontier()-self.local_seq_no).min(self.tx_queued());
            let rtt=self.rtte.have_measurement.then_some(self.rtte.srtt as u64);
            let q=self.experimental_tiered_tx.as_mut().unwrap();
            let before=q.room();q.service(emitted,rtt);
            if q.gap_prefetch_enabled() {
                let ack=self.local_seq_no;
                let evidence_end=if self.lab_board.ack==Some(ack) {
                    self.lab_board.spans[..self.lab_board.len].last()
                        .map(|&(_,hi)|hi as usize).unwrap_or(0).min(emitted)
                } else {0};
                if let Some(m)=self.lab_mature.as_ref(){
                    q.prime_gap(evidence_end,|lo,hi|m.storage_read_ranges(ack,lo,hi,true));
                }
            }
            #[cfg(feature = "async")]
            if q.room()>before {self.tx_waker.wake();}
            if q.failed(){self.abort();}
        }
    }
    #[cfg(feature = "std")]
    fn storage_can_bypass_repair(&self)->bool{
        matches!(self.state,State::Established|State::CloseWait)
            && !self.pending_fast_retransmit && self.lab_pending_repair==0
            && self.experimental_tiered_tx.as_ref().is_some_and(|q|q.nonblocking_repair())
            && self.lab_mature_head()
            && self.lab_mature.as_ref().is_some_and(|m|m.storage_regular_recovery())
            && self.lab_recovery_window().is_some()
    }
    #[cfg(feature = "std")]
    fn storage_has_resident_repair(&self)->bool{
        if !self.storage_can_bypass_repair(){return false}
        let (Some(m),Some(q),Some(window))=(self.lab_mature.as_ref(),self.experimental_tiered_tx.as_ref(),self.lab_recovery_window()) else{return false;};
        let ack=self.local_seq_no;
        m.next_resident_with_credit(ack,self.remote_win_len,window.saturating_sub(m.pipe()),|seq,len|
            q.bytes(seq-ack,len).is_some_and(|bytes|bytes.len()==len)).is_some()
    }
    #[cfg(feature = "std")]
    pub fn experimental_storage_bypassed_repair(&self)->Option<[u64;2]>{
        self.experimental_tiered_tx.as_ref().map(|q|q.bypassed_repair_stats())
    }
    #[inline]
    fn rx_reserve_experimental(&mut self,offset:usize,len:usize)->bool{
        #[cfg(feature = "std")]
        if let Some(q)=self.experimental_tiered_rx.as_mut(){return q.reserve(offset,len)}
        let _=(offset,len);true
    }

    /// Whether early SACK-based send-cache reclamation is active on this connection.
    #[cfg(feature = "alloc")]
    pub fn controlled_peer_sack_active(&self) -> bool {
        self.lab_sparse_tx.as_ref().is_some_and(|queue| queue.enabled)
    }

    /// Bytes that can be enqueued without discarding any source data.
    pub fn send_room(&self) -> usize {
        if !self.may_send() { return 0; }
        #[cfg(feature = "std")]
        if let Some(q)=&self.experimental_tiered_tx{return q.room()}
        #[cfg(feature = "alloc")]
        if let Some(q) = &self.lab_sparse_tx { return q.room(); }
        #[cfg(feature = "alloc")]
        if let Some(q) = &self.lab_owned_tx {return tx_admission::available(q.end,self.tx_buffer.window());}
        self.tx_buffer.window()
    }

    #[cfg(feature = "alloc")]
    fn activate_controlled_peer_sack(&mut self, cx: &Context, ip: &IpRepr) -> bool {
        // A listener may have been created before another connection learned
        // the path. Import the latest prior before any application bytes send.
        if self.tx_queued() == 0 {
            self.seed_brutal_from_interface(cx);
        }
        let Some(span) = self.qtcp_sack_span else { return true; };
        if self.controlled_peer_sack_active() {return true}
        if self.lab_confirm_irrevocable_sack(self.tx_buffer.capacity(),span,true) {
            let mss = self.remote_mss.min(cx.ip_mtu().saturating_sub(ip.header_len() + TCP_HEADER_LEN))
                .saturating_sub(if self.tsval_generator.is_some() { 12 } else { 0 });
            if let Some(q) = self.lab_sparse_tx.as_mut() {
                q.set_block_size(mss);
                // Activation occurs before the SYN acknowledgment advances
                // SND.UNA. Payload starts one coordinate after that SYN.
                q.bind_receipt_base(self.local_seq_no+1);
            }
            #[cfg(feature = "segmentation-offload")]
            {
                let caps = cx.segmentation_caps();
                let capable = match ip {
                    #[cfg(feature = "proto-ipv4")]
                    IpRepr::Ipv4(_) => caps.tcpv4.is_some(),
                    #[cfg(feature = "proto-ipv6")]
                    IpRepr::Ipv6(_) => caps.tcpv6.is_some(),
                };
                if capable && self.set_lab_sparse_gso_train(true) {
                    self.lab_pacer.kernel_timing = self.lab_pacer.elapsed_credit && caps.kernel_txtime;
                    self.set_lab_pacing_quantum(1600);
                    if !self.lab_pacer.elapsed_credit {
                        self.set_lab_pacing_debt_cap(3200);
                    }
                }
            }
            true
        } else {
            // A configured qtcp connection must never silently send using
            // a different cache/receipt contract.
            self.abort();
            false
        }
    }

    /// Low-level laboratory entry point for a locally configured controlled
    /// peer; not a capability negotiation. Both endpoints must use the
    /// irrevocable receipt contract before any acknowledged payload.
    #[cfg(feature = "alloc")]
    pub fn lab_confirm_irrevocable_sack(&mut self, budget: usize, span_limit: usize, reclaim: bool) -> bool {
        if !matches!(self.state,State::Established|State::CloseWait) || !self.remote_has_sack
            || !self.lab_board_enabled || (self.lab_brutal.is_none() && self.lab_bbr.is_none())
            || self.tx_queued() != 0
            || self.lab_owned_tx.is_some() || self.lab_sparse_tx.is_some()
            || budget == 0 || budget != self.tx_buffer.capacity()
            || span_limit < budget || span_limit > (i32::MAX as usize) / 2
            || !self.lab_mature.as_ref().is_some_and(|m| m.preserve_on_rto && m.rack_rto_age)
        {
            return false;
        }
        if reclaim {
            self.lab_mature.as_mut().unwrap().provision_send_span(span_limit);
            if self.lab_brutal.is_some() && let Some(obs) = self.lab_delivery.as_mut() {
                obs.provision_send_span(span_limit);
            }
        }
        let mut q = lab_sparse_tx::Queue::new(budget, span_limit);
        q.enabled = reclaim;
        q.bind_receipt_base(self.local_seq_no);
        self.tx_buffer = SocketBuffer::new(alloc::vec::Vec::new());
        self.lab_sparse_tx = Some(q);
        true
    }

    #[cfg(feature = "alloc")]
    pub fn lab_sparse_summary(&self) -> Option<(bool, usize, usize)> {
        self.lab_sparse_tx.as_ref().map(|q| (q.enabled, q.peak, q.early))
    }

    /// Build GSO trains from small, individually reclaimable sparse blocks.
    /// A device without segmentation offload retains the normal path.
    #[cfg(all(feature = "alloc", feature = "segmentation-offload"))]
    pub fn set_lab_sparse_gso_train(&mut self, enable: bool) -> bool {
        if self.lab_brutal.is_none() || !self.lab_sparse_tx.as_ref().is_some_and(|q| q.enabled)
            || self.tx_queued() != 0 { return false; }
        self.lab_sparse_gso_train = enable;
        true
    }

    /// Lab diagnostic only: remaining physical payload budget, remaining
    /// sequence span, and whether recovery has repairs queued.
    #[cfg(feature = "alloc")]
    pub fn lab_sparse_gate(&self) -> Option<([usize; 2], bool)> {
        let q = self.lab_sparse_tx.as_ref()?;
        Some((q.budgets(), self.lab_mature.as_ref().is_some_and(|m| m.has_loss())))
    }

    /// Set an experiment-only journal budget after controlled-peer negotiation,
    /// before sending any payload. Does not allocate records up front.
    #[cfg(feature = "alloc")]
    pub fn lab_set_sparse_rack_record_budget(&mut self, records: usize) -> bool {
        if !self.lab_sparse_tx.as_ref().is_some_and(|queue| queue.peak == 0) || records == 0 {
            return false;
        }
        let Some(engine) = self.lab_mature.as_mut() else {
            return false;
        };
        engine.lab_track_limit = Some(records);
        true
    }

    /// Use an unsacked-record index for RACK, without changing its decisions.
    #[cfg(feature = "alloc")]
    pub fn lab_enable_indexed_rack(&mut self) -> bool {
        if self.state != State::Closed { return false; }
        let Some(m) = self.lab_mature.as_mut() else { return false };
        if m.unsacked_bits.is_some() || m.sack_cursor { return false; }
        m.unsacked_index = Some(alloc::boxed::Box::default());
        true
    }

    /// Lab optimization: skip SACKed records using a packed per-record bitmap.
    #[cfg(feature = "alloc")]
    pub fn lab_enable_bitmap_rack(&mut self) -> bool {
        if self.state != State::Closed { return false; }
        let Some(m) = self.lab_mature.as_mut() else { return false };
        if m.unsacked_index.is_some() { return false; }
        m.unsacked_bits = Some(alloc::boxed::Box::default());
        true
    }

    /// Lab-only: traverse current receipt ranges in sequence order.
    #[cfg(feature = "alloc")]
    pub fn lab_enable_sack_cursor(&mut self) -> bool {
        if self.state != State::Closed { return false; }
        let Some(m) = self.lab_mature.as_mut() else { return false };
        // retain() on the separate tree index need not be part of this experiment.
        if m.unsacked_index.is_some() { return false; }
        m.sack_cursor = true;
        true
    }

    /// Lab-only: revisit only records touched by new scoreboard coverage.
    #[cfg(feature = "alloc")]
    pub fn lab_enable_sack_delta(&mut self) -> bool {
        if self.state != State::Closed { return false; }
        let Some(m) = self.lab_mature.as_mut() else { return false };
        if !m.sack_cursor || m.unsacked_bits.is_none() { return false; }
        m.sack_history = Some(alloc::boxed::Box::default());
        true
    }

    /// Lab optimization for unchanged RACK pipe accounting.
    #[cfg(feature = "alloc")]
    pub fn lab_enable_cached_rack_pipe(&mut self) -> bool {
        if self.state != State::Closed { return false; }
        if let Some(m) = self.lab_mature.as_mut() {
            m.enable_cached_pipe();
            true
        } else { false }
    }

    /// Call `f` with the largest contiguous slice of octets in the transmit buffer,
    /// and enqueue the amount of elements returned by `f`.
    ///
    /// This function returns `Err(Error::Illegal)` if the transmit half of
    /// the connection is not open; see [may_send](#method.may_send).
    pub fn send<'b, F, R>(&'b mut self, f: F) -> Result<R, SendError>
    where
        F: FnOnce(&'b mut [u8]) -> (usize, R),
    {
        #[cfg(feature = "std")]
        if self.experimental_tiered_tx.is_some(){return Err(SendError::InvalidState)}
        #[cfg(feature = "alloc")]
        if self.lab_owned_tx.is_some() || self.lab_sparse_tx.is_some() { return Err(SendError::InvalidState); }
        self.send_impl(|tx_buffer| tx_buffer.enqueue_many_with(f))
    }

    /// Enqueue a sequence of octets to be sent, and fill it from a slice.
    ///
    /// This function returns the amount of octets actually enqueued, which is limited
    /// by the amount of free space in the transmit buffer; down to zero.
    ///
    /// See also [send](#method.send).
    pub fn send_slice(&mut self, data: &[u8]) -> Result<usize, SendError> {
        #[cfg(feature = "std")]
        if let Some(q)=self.experimental_tiered_tx.as_mut(){
            if !matches!(self.state,State::Established|State::CloseWait) {return Err(SendError::InvalidState)}
            let old_length=q.len();
            let n=q.append(data);
            if n!=0 {Self::on_enqueued(old_length,self.remote_win_len,&self.rtte,&mut self.remote_last_ts,&mut self.timer);}
            return Ok(n)
        }
        #[cfg(feature = "alloc")]
        if self.lab_owned_tx.is_some() { return Err(SendError::InvalidState); }
        #[cfg(feature = "alloc")]
        if self.lab_sparse_tx.is_some() {
            if !self.may_send() { return Err(SendError::InvalidState); }
            let old_length = self.tx_queued();
            let n = self.lab_sparse_tx.as_mut().unwrap().append(data);
            if n != 0 {
                Self::on_enqueued(old_length, self.remote_win_len, &self.rtte, &mut self.remote_last_ts, &mut self.timer);
            }
            return Ok(n);
        }
        self.send_impl(|tx_buffer| {
            let size = tx_buffer.enqueue_slice(data);
            (size, size)
        })
    }

    /// Enqueue the longest prefix of a scatter/gather write that fits.
    /// Controlled-SACK storage packs across slice boundaries, avoiding
    /// gratuitous short segments at TLS record or application frame boundaries.
    /// The returned byte count has the same semantics as send_slice.
    /// Once full, no further whole input slice is pulled from the iterator;
    /// the caller still owns and retries the suffix of a partially accepted slice.
    pub fn send_slices<'b>(&mut self, slices: impl IntoIterator<Item = &'b [u8]>) -> Result<usize, SendError> {
        #[cfg(feature = "std")]
        if self.experimental_tiered_tx.is_some(){
            if !self.may_send(){return Err(SendError::InvalidState)}
            let mut total=0;
            for data in slices{
                if self.send_room()==0{break}
                let n=self.send_slice(data)?;total+=n;
                if n<data.len(){break}
            }
            return Ok(total)
        }
        #[cfg(feature = "alloc")]
        if self.lab_owned_tx.is_some() { return Err(SendError::InvalidState); }
        #[cfg(feature = "alloc")]
        if self.lab_sparse_tx.is_some() {
            if !self.may_send() { return Err(SendError::InvalidState); }
            let old_length = self.tx_queued();
            let n = self.lab_sparse_tx.as_mut().unwrap().append_slices(slices);
            if n != 0 {
                Self::on_enqueued(old_length, self.remote_win_len, &self.rtte, &mut self.remote_last_ts, &mut self.timer);
            }
            return Ok(n);
        }
        self.send_impl(|tx_buffer| {
            let mut total = 0;
            let mut slices=slices.into_iter();
            while tx_buffer.window()!=0 {
                let Some(slice)=slices.next() else {break};
                let n = tx_buffer.enqueue_slice(slice);
                total += n;
                if n < slice.len() { break; }
            }
            (total, total)
        })
    }

    #[cfg(feature = "alloc")]
    pub fn lab_enable_owned_tx(&mut self) -> bool {
        #[cfg(feature = "std")]
        if self.experimental_tiered_tx.is_some(){return false}
        if self.tx_queued() != 0 || self.lab_sparse_tx.is_some() { return false; }
        self.lab_owned_tx = Some(LabOwnedTx::default());
        true
    }

    /// Borrow a bounded range of shared immutable application storage until it is ACKed.
    /// The caller keeps ownership of its Arc. Retransmissions see the original range.
    #[cfg(feature = "alloc")]
    pub fn lab_send_owned(&mut self, bytes: &alloc::sync::Arc<[u8]>, start: usize, len: usize) -> Result<usize, SendError> {
        let Some(q)=self.lab_owned_tx.as_ref() else {return Err(SendError::InvalidState)};
        if tx_admission::source_end(bytes.len(),start,len).is_none() {return Err(SendError::InvalidState)}
        let len=tx_admission::available(q.end,len);
        let count = self.send_impl(|tx_buffer| {
            let count = len.min(tx_buffer.window());
            tx_buffer.enqueue_unallocated(count);
            (count,count)
        })?;
        if count != 0 { self.lab_owned_tx.as_mut().unwrap().append(bytes.clone(),start,count); }
        Ok(count)
    }

    fn recv_error_check(&mut self) -> Result<(), RecvError> {
        match self.receive_status() {
            rx_lifecycle::ReadStatus::Ready => Ok(()),
            rx_lifecycle::ReadStatus::Finished => Err(RecvError::Finished),
            rx_lifecycle::ReadStatus::InvalidState => Err(RecvError::InvalidState),
        }
    }

    fn recv_impl<'b, F, R>(&'b mut self, f: F) -> Result<R, RecvError>
    where
        F: FnOnce(&'b mut SocketBuffer<'a>) -> (usize, R),
    {
        self.recv_error_check()?;

        let _old_length = self.rx_len();
        let (size, result) = f(&mut self.rx_buffer);
        self.remote_seq_no = self.remote_seq_no.after_receive_read(_old_length, size);
        #[cfg(feature = "repair-fec-experiment")]
        if size>0 && crate::rx_trace::phases_enabled() {
            let end=self.remote_seq_no.0 as u32;
            if end>>16 != end.wrapping_sub(size as u32)>>16 {
                crate::rx_trace::phase_event('Q',end,size,_old_length.saturating_sub(size));
            }
        }
        #[cfg(feature = "repair-fec-experiment")]
        if let Some(c) = self.fec_carrier.as_mut() {
            c.read(size);
        }
        #[cfg(feature = "repair-fec-experiment")]
        if let Some(h)=self.fec_ram_history.as_mut(){h.consume(size);}
        #[cfg(feature = "std")]
        if let Some(age) = &mut self.experimental_rx_age { age.consume(size); }
        if size > 0 {
            #[cfg(any(test, feature = "verbose"))]
            tcp_trace!(
                "rx buffer: dequeueing {} octets (now {})",
                size,
                _old_length - size
            );
        }
        Ok(result)
    }

    /// Call `f` with the largest contiguous slice of octets in the receive buffer,
    /// and dequeue the amount of elements returned by `f`.
    ///
    /// This function errors if the receive half of the connection is not open.
    ///
    /// If the receive half has been gracefully closed (with a FIN packet), `Err(Error::Finished)`
    /// is returned. In this case, the previously received data is guaranteed to be complete.
    ///
    /// In all other cases, `Err(Error::Illegal)` is returned and previously received data (if any)
    /// may be incomplete (truncated).
    pub fn recv<'b, F, R>(&'b mut self, f: F) -> Result<R, RecvError>
    where
        F: FnOnce(&'b mut [u8]) -> (usize, R),
    {
        // A mutable reader can modify even bytes it leaves queued. No
        // retired RAM byte can be reused thereafter on this connection.
        #[cfg(feature = "repair-fec-experiment")]
        if let Some(h)=self.fec_ram_history.as_mut(){h.valid=false;}

        #[cfg(feature = "std")]
        if self.experimental_tiered_rx.is_some(){
            self.recv_error_check()?;
            let old = self.rx_len();
            let (n, result) = self
                .experimental_tiered_rx
                .as_mut()
                .unwrap()
                .dequeue_with(f);
            self.remote_seq_no = self.remote_seq_no.after_receive_read(old, n);
            #[cfg(feature = "repair-fec-experiment")]
            if n>0 && crate::rx_trace::phases_enabled() {
                let end=self.remote_seq_no.0 as u32;
                if end>>16 != end.wrapping_sub(n as u32)>>16 {
                    crate::rx_trace::phase_event('Q',end,n,old.saturating_sub(n));
                }
            }
            #[cfg(feature = "repair-fec-experiment")]
            if let Some(c) = self.fec_carrier.as_mut() {
                c.read(n);
            }
            if let Some(age) = &mut self.experimental_rx_age {
                age.consume(n);
            }
            return Ok(result);
        }
        self.recv_impl(|rx_buffer| rx_buffer.dequeue_many_with(f))
    }

    /// Read using an immutable view, preserving the exact admitted bytes
    /// in the RAM ring until they are physically overwritten.
    pub fn recv_readonly<'b, F, R>(&'b mut self, f: F) -> Result<R, RecvError>
    where F: FnOnce(&'b [u8]) -> (usize, R) {
        #[cfg(feature = "std")]
        if self.experimental_tiered_rx.is_some(){return self.recv(|buf|f(buf));}
        self.recv_impl(|rx_buffer|rx_buffer.dequeue_many_with(|buf|f(buf)))
    }

    /// Whether reading has made a standalone receive-window update due.
    /// An event-driven adapter can wake its reactor only when this is true:
    /// reading never advances the cumulative ACK (the bytes were acknowledged
    /// on receipt), and the ordinary delayed-ACK timer is already scheduled.
    pub fn receive_window_update_due(&self) -> bool {
        self.window_to_update()
    }

    /// Dequeue a sequence of received octets, and fill a slice from it.
    ///
    /// This function returns the amount of octets actually dequeued, which is limited
    /// by the amount of occupied space in the receive buffer; down to zero.
    ///
    /// See also [recv](#method.recv).
    pub fn recv_slice(&mut self, data: &mut [u8]) -> Result<usize, RecvError> {
        #[cfg(feature = "std")]
        if self.experimental_tiered_rx.is_some(){
            return self.recv(|buf|{let n=buf.len().min(data.len());data[..n].copy_from_slice(&buf[..n]);(n,n)})
        }
        self.recv_impl(|rx_buffer| {
            let size = rx_buffer.dequeue_slice(data);
            (size, size)
        })
    }

    /// Peek at a sequence of received octets without removing them from
    /// the receive buffer, and return a pointer to it.
    ///
    /// This function otherwise behaves identically to [recv](#method.recv).
    pub fn peek(&mut self, size: usize) -> Result<&[u8], RecvError> {
        self.recv_error_check()?;

        #[cfg(feature = "std")]
        if let Some(q)=&self.experimental_tiered_rx{return Ok(q.bytes(size))}
        let buffer = self.rx_buffer.get_allocated(0, size);
        if !buffer.is_empty() {
            #[cfg(any(test, feature = "verbose"))]
            tcp_trace!("rx buffer: peeking at {} octets", buffer.len());
        }
        Ok(buffer)
    }

    /// Peek at a sequence of received octets without removing them from
    /// the receive buffer, and fill a slice from it.
    ///
    /// This function otherwise behaves identically to [recv_slice](#method.recv_slice).
    pub fn peek_slice(&mut self, data: &mut [u8]) -> Result<usize, RecvError> {
        self.recv_error_check()?;
        #[cfg(feature = "std")]
        if let Some(q)=&self.experimental_tiered_rx{let b=q.bytes(data.len());data[..b.len()].copy_from_slice(b);return Ok(b.len())}
        Ok(self.rx_buffer.read_allocated(0, data))
    }

    /// Return the amount of octets queued in the transmit buffer.
    ///
    /// Note that the Berkeley sockets interface does not have an equivalent of this API.
    pub fn send_queue(&self) -> usize {
        self.tx_queued()
    }

    /// Number of octets transmitted but not yet ACKed.
    fn flight_size(&self) -> usize {
        self.remote_last_seq - self.local_seq_no
    }

    #[inline]
    fn tx_sent_frontier(&self) -> TcpSeqNumber {
        self.local_seq_no.sent_frontier(self.remote_last_seq, self.tx_saved_high)
    }

    /// Experimental sender staging. Set before connecting/listening. This
    /// only collects already-dispatched ordinary repair packets; no parity
    /// packet is emitted until the future authenticated carrier is attached.
    #[cfg(feature = "repair-fec-experiment")]
    pub fn set_lab_repair_fec_config(
        &mut self,
        config: qtcp_repair_fec_experiment::sender::Config,
    ) -> bool {
        if self.state != State::Closed {
            return false;
        }
        let Ok(mut batches) = qtcp_repair_fec_experiment::sender::Batcher::new(config) else {
            return false;
        };
        if std::env::var("QTCP_LAB_FEC_STAGE_TRACE").as_deref() == Ok("1") {
            batches.set_trace(crate::rx_trace::fec_stage);
        }
        self.fec_send = Some(alloc::boxed::Box::new(FecSendState {
            batches,
            rolling: None,
            ack_offset: None,
        }));
        true
    }

    /// Opt into the cumulative rolling sender rather than fixed batches.
    /// Only staging/preparation is implemented: a real authenticated carrier
    /// must supply the actual available wire budget and confirm each emit.
    #[cfg(feature = "repair-fec-experiment")]
    pub fn set_lab_sliding_repair_fec_config(
        &mut self,
        config: qtcp_repair_fec_experiment::sender::sliding::SlidingConfig,
    ) -> bool {
        use qtcp_repair_fec_experiment::sender::{Batcher, sliding::RollingSender};
        if self.state != State::Closed {
            return false;
        }
        let Ok(rolling) = RollingSender::new(config) else {
            return false;
        };
        let Ok(mut batches) = Batcher::new(config.batch) else {
            return false;
        };
        if std::env::var("QTCP_LAB_FEC_STAGE_TRACE").as_deref() == Ok("1") {
            batches.set_trace(crate::rx_trace::fec_stage);
        }
        self.fec_send = Some(alloc::boxed::Box::new(FecSendState {
            batches,
            rolling: Some(rolling),
            ack_offset: None,
        }));
        true
    }

    #[cfg(feature = "repair-fec-experiment")]
    pub fn take_lab_sliding_repair_fec_packets(
        &mut self,
        now: Instant,
        loss: f64,
        max_wire: usize,
        outer: usize,
        budget: qtcp_repair_fec_experiment::Budget,
    ) -> Result<
        Option<qtcp_repair_fec_experiment::sender::sliding::Prepared>,
        qtcp_repair_fec_experiment::sender::PrepareError,
    > {
        if !self.state.payload_tx() || self.tuple.is_none() {
            return Ok(None);
        }
        let Some(f) = self.fec_send.as_mut() else {
            return Ok(None);
        };
        let Some(rolling) = f.rolling.as_mut() else {
            return Ok(None);
        };
        let Some(batch) = f.batches.take_ready(now.total_micros().max(0) as u64) else {
            return Ok(None);
        };
        rolling
            .advance(batch, loss, max_wire, outer, budget)
            .map(Some)
    }

    /// The carrier calls this only when a parity packet is accepted by the
    /// device, never simply because a plan was prepared.
    #[cfg(feature = "repair-fec-experiment")]
    pub fn confirm_lab_sliding_repair_fec_parity(&mut self, generation: u64, index: u8) -> bool {
        self.fec_send
            .as_mut()
            .and_then(|f| f.rolling.as_mut())
            .is_some_and(|r| r.confirm_emitted(generation, index))
    }

    /// Caller drives this after the repair cohort is idle; no ordinary data
    /// or recovery packet waits for optional tail protection.
    #[cfg(feature = "repair-fec-experiment")]
    pub fn finish_lab_sliding_repair_fec_idle(
        &mut self,
        now: Instant,
        loss: f64,
        max_wire: usize,
        outer: usize,
        budget: qtcp_repair_fec_experiment::Budget,
    ) -> Result<
        Option<qtcp_repair_fec_experiment::sender::sliding::Prepared>,
        qtcp_repair_fec_experiment::sender::PrepareError,
    > {
        if !self.state.payload_tx() || self.tuple.is_none() {
            return Ok(None);
        }
        let Some(f) = self.fec_send.as_mut() else {
            return Ok(None);
        };
        if f.batches.pending_sources() != 0 {
            return Ok(None);
        }
        let Some(rolling) = f.rolling.as_mut() else {
            return Ok(None);
        };
        let now_us = now.total_micros().max(0) as u64;
        if rolling.idle_deadline_us().is_some_and(|d| now_us < d) {
            return Ok(None);
        }
        if rolling.close_idle_if_protected(loss) {
            return Ok(None);
        }
        rolling
            .finish_idle(now_us, loss, max_wire, outer, budget)
            .map(Some)
    }

    /// Take a sealed optional batch, without changing ordinary retry state.
    /// The future carrier owns the real pacing/flight budget and deadline.
    #[cfg(feature = "repair-fec-experiment")]
    pub fn take_lab_repair_fec_batch(
        &mut self,
        now: Instant,
    ) -> Option<qtcp_repair_fec_experiment::sender::Batch> {
        if !self.state.payload_tx() || self.tuple.is_none() {
            return None;
        }
        let f = self.fec_send.as_mut()?;
        if f.rolling.is_some() {
            return None;
        }
        f.batches.take_ready(now.total_micros().max(0) as u64)
    }

    /// Select opt-in pacing and clear the scheduling state.
    pub fn set_lab_pacing(&mut self, mode: LabPacing) {
        self.lab_pacer = LabPacer {
            mode,
            ..LabPacer::default()
        };
    }

    /// Limit the advertised laboratory MSS for paired storage comparisons.
    #[cfg(feature = "repair-fec-experiment")]
    pub fn set_lab_fec_mss_limit(&mut self, mss: usize) -> bool {
        if self.state != State::Closed || !(64..=u16::MAX as usize).contains(&mss) {
            return false;
        }
        self.fec_mss_override = Some(mss);
        true
    }
    /// Actual MSS from the peer's SYN after all experimental limits.
    #[cfg(feature = "repair-fec-experiment")]
    pub fn lab_peer_mss(&self) -> usize {
        self.remote_mss
    }

    #[cfg(feature = "repair-fec-experiment")]
    pub fn lab_rx_hol_stats(&self) -> [[u64; 11]; 2] { self.lab_rx_hol.resolved }
    #[cfg(feature = "repair-fec-experiment")]
    pub fn lab_repair_round_stats(&self) -> [[u64; 3]; 2] {
        self.lab_mature.as_ref().map_or([[0; 3]; 2], |m| m.repair_rounds)
    }
    #[cfg(feature = "repair-fec-experiment")]
    pub fn lab_fec_first_audit(&self) -> [u64; 8] {
        self.lab_mature.as_ref().map_or([0; 8], |m| m.fec_first_audit)
    }
    #[cfg(feature = "repair-fec-experiment")]
    pub fn lab_fec_retired_exposure(&self) -> [[u64; 5]; 2] {
        self.lab_mature.as_ref().map_or([[0;5];2], |m| m.fec_retired_exposure)
    }

    /// Receive segments dropped because the reassembly range table is full.
    pub fn lab_rx_assembler_drops(&self) -> u64 {
        self.lab_rx_assembler_drops
    }

    pub fn lab_pacing_counts(&self) -> [u64; 2] {
        [self.lab_pacer.packets, self.lab_pacer.wire_bytes]
    }

    /// Configure opt-in wake-up measurement and bounded slot-phase pacing.
    pub fn set_lab_pacing_clock(&mut self, phase: bool, trace: bool, after_startup: bool) {
        self.lab_pacer.phase_after_startup = after_startup;
        self.lab_pacer.phase = phase;
        if !phase {
            self.lab_pacer.elapsed_credit = false;
            self.lab_pacer.kernel_timing = false;
            self.lab_pacer.credit_idle = false;
        }
        self.lab_pacer.trace = trace;
    }

    pub fn set_lab_pacing_quantum(&mut self, micros: u16) {
        self.lab_pacer.quantum_us = micros.min(2500);
    }

    /// Lab-only: cap late pacing credit rather than fully resetting it.
    pub fn set_lab_pacing_debt_cap(&mut self, micros: u16) {
        self.lab_pacer.lab_debt_cap_us = micros;
    }

    /// Scheduled and discarded phase microseconds, and number of discards.
    pub fn lab_pacing_clock_ledger(&self) -> [u64; 3] {
        self.lab_pacer.lab_clock_ledger
    }

    /// Discarded pacing credit by the gate observed when entering an idle
    /// period: empty queue, both windows, congestion window, receiver
    /// window, journal full, other. Enabled only with pacing tracing.
    pub fn lab_pacing_idle_reasons(&self) -> [u64; 6] {
        self.lab_pacer.idle_discard_us
    }

    /// Subdivide legacy "other" pacing idle at the transition into idle, not
    /// continuously sampled time. These contexts are mutually exclusive in
    /// priority order: blocking storage, FEC flight credit, pending ordinary
    /// storage repair, Nagle enabled, other pre-dispatch, after dispatch.
    #[cfg(feature = "repair-fec-experiment")]
    pub fn lab_pacing_idle_other_reasons(&self) -> [u64; 6] {
        self.lab_pacer.idle_other_discard_us
    }
    /// Wall time between entering credit-idle and next physical send; unlike
    /// discarded virtual pacing credit this excludes debt accumulated earlier.
    #[cfg(feature = "repair-fec-experiment")]
    pub fn lab_pacing_idle_other_elapsed(&self) -> [u64; 6] {
        self.lab_pacer.idle_other_elapsed_us
    }

    #[cfg(feature = "repair-fec-experiment")]
    fn pacing_idle_other_reason(&self, storage_wait: bool, storage_special_blocked: bool) -> usize {
        if storage_wait { 0 }
        else if self.fec_carrier.as_ref().is_some_and(|c| c.flight_bytes != 0 && c.flight_bytes >= self.cwnd_remaining()) { 1 }
        else if storage_special_blocked { 2 }
        else if self.nagle { 3 }
        else { 4 }
    }

    /// Subset of discarded pacing time that started while RTO recovery
    /// awaited the cumulative ACK of the head segment.
    pub fn lab_pacing_rto_idle_us(&self) -> u64 {
        self.lab_pacer.idle_rto_head_us
    }

    fn pacing_idle_reason(&self) -> usize {
        let flight = self.flight_size();
        let cwnd = self.cwnd_remaining();
        let rwnd = self.remote_win_len.saturating_sub(flight);
        if self.tx_queued() <= flight { 0 }
        else if cwnd == 0 && rwnd == 0 { 1 }
        else if cwnd == 0 { 2 }
        else if rwnd == 0 { 3 }
        else if self.lab_sparse_new_segment_budget() == 0 { 4 }
        else { 5 }
    }

    #[cfg(feature = "alloc")]
    pub fn lab_set_bdp_floor(&mut self, us: u64) {
        if let Some(b) = self.lab_bbr.as_mut() { b.lab_bdp_floor_us = us; }
    }

    #[cfg(feature = "alloc")]
    pub fn set_lab_bbr_startup_window_gain(&mut self) {
        if let Some(b) = self.lab_bbr.as_mut() {
            b.startup_window_gain = true;
        }
    }

    #[cfg(feature = "alloc")]
    pub fn set_lab_bbr_wire_rate(&mut self) {
        if let Some(b) = self.lab_bbr.as_mut() {
            b.rate_is_payload = true;
        }
    }

    #[cfg(feature = "alloc")]
    pub fn set_lab_bbr_probe_multiplier(&mut self, multiplier: u16) {
        if let Some(b) = self.lab_bbr.as_mut() { b.probe_bw_multiplier = multiplier.clamp(990,1020); }
    }

    #[cfg(feature = "alloc")]
    pub fn set_lab_ack_aggregation(&mut self) {
        if let Some(b) = self.lab_bbr.as_mut() { b.ack_aggregation = true; }
    }

    #[cfg(feature = "alloc")]
    pub fn set_lab_conserve_recovery_window(&mut self) {
        if let Some(b) = self.lab_bbr.as_mut() { b.conserve_recovery_window = true; }
    }

    #[cfg(feature = "alloc")]
    pub fn set_lab_rack_loss_options(&mut self, threshold: bool, repair_evidence: bool) {
        if let Some(m) = self.lab_mature.as_mut() {
            m.rack_sack_threshold = threshold;
            m.rack_retrans_evidence = repair_evidence;
        }
    }

    /// With a live BBR recovery journal, leave fast loss detection to RACK.
    /// TLP, RTO and the legacy fallback for an unavailable journal are unchanged.
    #[cfg(feature = "alloc")]
    pub fn set_lab_bbr_rack_only_fast_head(&mut self) {
        if self.lab_bbr.is_some() && let Some(m) = self.lab_mature.as_mut() {
            m.fast_head = lab_mature::FastHead::Never;
        }
    }

    /// Experiment: permit the legacy fast-head shortcut during BBR Startup
    /// only; later, let the live recovery journal apply its RACK timer.
    #[cfg(feature = "alloc")]
    pub fn set_lab_bbr_fast_head_startup_only(&mut self) {
        if self.lab_bbr.is_some() && let Some(m) = self.lab_mature.as_mut() {
            m.fast_head = lab_mature::FastHead::StartupOnly;
        }
    }

    #[cfg(feature = "alloc")]
    pub fn lab_rack_loss_options(&self) -> [bool; 3] {
        let [threshold, evidence] = self.lab_mature.as_ref().map_or([false; 2], |m| [m.rack_sack_threshold, m.rack_retrans_evidence]);
        [threshold, evidence, self.lab_bbr.as_ref().is_some_and(|b| b.defer_loss_plateau)]
    }

    #[cfg(feature = "alloc")]
    pub fn set_lab_defer_loss_plateau(&mut self) {
        if let Some(b) = self.lab_bbr.as_mut() { b.defer_loss_plateau = true; }
    }

    /// Experiment: reset the Startup plateau only on unique delivery
    /// sustained over at least one RTT, instead of resetting on a max sample.
    #[cfg(feature = "alloc")]
    pub fn set_lab_bbr_startup_delivery_watermark(&mut self, enabled: bool) {
        assert_eq!(self.state, State::Closed);
        self.lab_bbr.as_mut().expect("enable BBR first").startup_delivery_watermark = enabled;
    }

    #[cfg(feature = "alloc")]
    pub fn lab_bbr_startup_delivery_bps(&self) -> Option<u64> {
        self.lab_bbr.as_ref()?.startup_delivery_interval_bps()
    }

    /// Optional whole-Startup recovery deferral budget. None preserves the
    /// original budget of two per bandwidth plateau, Some(0) disables rechecks.
    #[cfg(feature = "alloc")]
    pub fn set_lab_bbr_startup_deferral_budget(&mut self, rounds: Option<u64>) {
        assert_eq!(self.state, State::Closed);
        self.lab_bbr.as_mut().expect("enable BBR first").startup_deferral_budget = rounds;
    }

    /// Full-bandwidth watermark, flat rounds, deferrals since growth,
    /// total deferrals, and current recovery RTT (microseconds; 0 if absent).
    #[cfg(feature = "alloc")]
    pub fn lab_bbr_startup_snapshot(&self) -> Option<[u64; 5]> {
        self.lab_bbr.as_ref().map(|b| b.startup_snapshot())
    }

    #[cfg(feature = "alloc")]
    pub fn lab_startup_deferrals(&self) -> u64 {
        self.lab_bbr.as_ref().map_or(0, |b| b.startup_deferrals_total)
    }

    #[cfg(feature = "alloc")]
    pub fn set_lab_head_rescue(&mut self) {
        if self.lab_bbr.is_some() {
            if let Some(m) = self.lab_mature.as_mut() { m.head_rescue = true; }
        }
    }

    #[cfg(feature = "alloc")]
    pub fn lab_loss_options(&self) -> [bool; 4] {
        [
            self.lab_bbr.as_ref().is_some_and(|b| b.ack_aggregation),
            self.lab_bbr.as_ref().is_some_and(|b| b.conserve_recovery_window),
            self.lab_mature.as_ref().is_some_and(|m| m.preserve_on_rto),
            self.lab_mature.as_ref().is_some_and(|m| m.head_rescue),
        ]
    }

    #[cfg(feature = "alloc")]
    pub fn lab_head_rescues(&self) -> u64 {
        self.lab_mature.as_ref().map_or(0, |m| m.head_rescues)
    }

    #[cfg(feature = "alloc")]
    pub fn set_lab_preserve_on_rto(&mut self) {
        if let Some(m) = self.lab_mature.as_mut() { m.preserve_on_rto = true; }
    }

    /// Experimental Brutal policy: after a journal-preserving RTO, repair only
    /// SND.UNA until a cumulative ACK confirms the repaired segment.
    #[cfg(feature = "alloc")]
    pub fn set_lab_brutal_rto_head_only(&mut self) {
        assert!(self.lab_brutal.is_some(), "enable Brutal first");
        let m = self.lab_mature.as_mut().unwrap();
        m.preserve_on_rto = true;
        m.rack_rto_age = false; // An explicitly selected head-only experiment replaces age-based RTO.
        m.rto_head_only = true;
    }

    #[cfg(feature = "alloc")]
    pub fn lab_rto_head_probes(&self) -> u64 {
        self.lab_mature.as_ref().map_or(0, |m| m.rto_head_probes)
    }

    /// Lab-only: fall back to a paced batch if the first head repair stalls.
    #[cfg(feature = "alloc")]
    pub fn set_lab_brutal_rto_head_bounded(&mut self) {
        self.set_lab_brutal_rto_head_only();
        self.lab_mature.as_mut().unwrap().rto_head_bounded = true;
    }

    #[cfg(feature = "alloc")]
    pub fn lab_rto_head_escalations(&self) -> u64 {
        self.lab_mature.as_ref().map_or(0, |m| m.rto_head_escalations)
    }

    #[cfg(feature = "alloc")]
    pub fn set_lab_brutal_rack_rto(&mut self, zero_reo: bool) {
        assert!(self.lab_brutal.is_some() || self.lab_bbr.is_some());
        let m = self.lab_mature.as_mut().unwrap();
        m.preserve_on_rto = true;
        m.rack_rto_age = true;
        m.rack_rto_zero_reo = zero_reo;
    }

    #[cfg(feature = "alloc")]
    pub fn lab_rack_rto_counts(&self) -> [u64; 3] {
        self.lab_mature.as_ref().map_or([0; 3], |m| m.rack_rto_counts)
    }

    #[cfg(feature = "alloc")]
    pub fn lab_rack_rto_reo(&self) -> [u64; 3] {
        self.lab_mature.as_ref().map_or([0; 3], |m| m.rack_rto_reo)
    }

    fn lab_pending_rto_first(&self) -> bool {
        #[cfg(feature = "alloc")]
        if self.state.payload_tx() {
            return self.lab_mature.as_ref().is_some_and(|m| m.rto_first_repair.is_some());
        }
        false
    }

    fn lab_waiting_rto_head(&self) -> bool {
        if !self.state.payload_tx() {
            return false;
        }
        #[cfg(feature = "alloc")]
        if let Some(m) = self.lab_mature.as_ref() {
            return m.waiting_for_rto_head();
        }
        false
    }

    #[cfg(feature = "alloc")]
    pub fn lab_preserved_rtos(&self) -> u64 {
        self.lab_mature.as_ref().map_or(0, |m| m.preserved_rtos)
    }

    #[cfg(feature = "alloc")]
    pub fn set_lab_bbr_probe_down_gain(&mut self, gain: u16) {
        if let Some(b) = self.lab_bbr.as_mut() { b.probe_down_gain = gain.clamp(750,950); }
    }

    #[cfg(feature = "alloc")]
    pub fn set_lab_delivery_sack_policy(&mut self, large: bool, skip_full: bool) {
        if let Some(obs) = self.lab_delivery.as_mut() {
            obs.large_sack = large;
            obs.skip_full_sack = skip_full;
        }
    }

    #[cfg(feature = "alloc")]
    pub fn set_lab_delivery_journal(&mut self, enabled: bool) {
        if let Some(obs) = self.lab_delivery.as_mut() {
            if enabled {
                obs.configure_journal(self.tx_buffer.capacity());
            } else {
                obs.select_fifo(false);
                obs.journal_budget = None;
            }
        }
    }

    #[cfg(feature = "alloc")]
    pub fn set_lab_delivery_train(&mut self) {
        if let Some(obs) = self.lab_delivery.as_mut() { obs.enable_fifo_train(); }
    }

    #[cfg(feature = "alloc")]
    pub fn lab_delivery_train_count(&self) -> u64 {
        self.lab_delivery.as_ref().map_or(0, |obs| obs.fifo_trains)
    }

    #[cfg(feature = "alloc")]
    pub fn set_lab_delivery_fifo(&mut self) {
        if let Some(obs) = self.lab_delivery.as_mut() {
            obs.select_fifo(true);
        }
    }

    #[cfg(feature = "alloc")]
    pub fn lab_delivery_fifo_active(&self) -> bool {
        self.lab_delivery.as_ref().is_some_and(|obs| obs.fifo_active())
    }

    #[cfg(feature = "alloc")]
    pub fn lab_delivery_guard_snap(&self) -> [usize; 3] {
        self.lab_delivery.as_ref().map_or([0; 3], |obs| obs.guard_snap())
    }

    /// Isolated pacing ablation; keep the BBR model, bypass its pacing gate only after Startup.
    pub fn lab_bypass_pacing_after_startup(&mut self) {
        self.lab_pacer.bypass_lab_gate = true;
    }

    /// Isolated probe: amortize wake-up across one GSO record instead of a global time grid.
    pub fn lab_set_credit_train(&mut self) {
        self.lab_pacer.lab_credit_train = true;
    }

    /// Experiment only: track actual receive admission/consumption times.
    /// This instrumentation is intentionally independent of receipt semantics.
    #[cfg(feature = "std")]
    pub fn enable_experimental_rx_age(&mut self) -> bool {
        if self.state != State::Closed { return false; }
        self.experimental_rx_age = Some(Default::default());
        true
    }

    #[cfg(feature = "std")]
    pub fn enable_experimental_repair_reads(&mut self) -> bool {
        if self.state != State::Closed { return false; }
        self.experimental_repair_reads = Some(Default::default());
        true
    }

    #[cfg(feature = "std")]
    pub fn experimental_repair_reads(&self) -> Option<[[u64;4];4]> {
        self.experimental_repair_reads.as_ref().and_then(|r| r.snapshot())
    }

    /// Logical TX emitted span (not physical RAM under irrevocable SACK),
    /// measured RTT, actual contiguous/OOO RX bytes, and age-qualified
    /// receive bytes by delay [5,10,20]ms and min [16KiB,64KiB,256KiB,1MiB,4MiB].
    #[cfg(feature = "std")]
    pub fn experimental_storage_snapshot(&self, now: Instant)
        -> (usize, Option<u32>, usize, usize, usize, Option<[[u64;5];3]>) {
        let emitted = (self.tx_sent_frontier()-self.local_seq_no).min(self.tx_queued());
        let mut ranges=0;
        let mut ooo=0;
        for (lo,hi) in self.assembler.iter_data() { ranges+=1; ooo+=hi-lo; }
        let contiguous=self.rx_len();
        let age=self.experimental_rx_age.as_ref().and_then(|x|
            x.snapshot(now.total_micros(),contiguous+ooo));
        (emitted,self.rtte.have_measurement.then_some(self.rtte.srtt),contiguous,ooo,ranges,age)
    }

    /// Bytes queued by the application but not yet emitted by TCP.
    /// Async adapters with Nagle disabled need to wake their reactor when
    /// this transitions from zero to nonzero; existing unsent work already
    /// has a pacing, receive-window or retransmission wakeup scheduled.
    pub fn unsent_bytes(&self) -> usize {
        self.tx_queued().saturating_sub(self.flight_size())
    }

    /// Compatibility accessor for the lab sender.
    pub fn lab_tx_unsent(&self) -> usize { self.unsent_bytes() }

    /// Benchmark-only wait classification. Credits are measured after the current service pass.
    pub fn lab_tx_gate(&self, now: Instant) -> ([usize; 4], usize) {
        let flight = self.flight_size();
        let unsent = self.tx_queued().saturating_sub(flight);
        let cwnd = self.cwnd_remaining();
        let rwnd = self.remote_win_len.saturating_sub(flight);
        let paced = self.lab_pace_data_deadline().is_some_and(|x| x > now);
        let bin = if unsent == 0 { 0 } else if cwnd == 0 && rwnd == 0 { 1 }
             else if cwnd == 0 { 2 } else if rwnd == 0 { 3 }
             else if paced { 4 } else { 5 };
        ([flight, unsent, cwnd, rwnd], bin)
    }

    pub fn lab_pacing_lateness(&self) -> [u64; 9] {
        self.lab_pacer.late_us
    }

    // Submit at most one device train ahead, bounded by the measured RTT.
    // This is queue lookahead, not a rate limit or a congestion window change.
    #[cfg(feature = "segmentation-offload")]
    fn kernel_pacing_lookahead(&self) -> Duration {
        if !self.lab_pacer.kernel_timing { return Duration::ZERO; }
        let LabPacing::Fixed(rate) = self.lab_pacer.mode else { return Duration::ZERO; };
        #[cfg(feature = "alloc")]
        let bytes = lab_sparse_tx::TRAIN_BYTES as u64;
        #[cfg(not(feature = "alloc"))]
        let bytes = 0u64;
        let train_us = bytes.saturating_mul(8_000_000).div_ceil(rate.max(1));
        // If the recovery reordering budget cannot accommodate a whole train,
        // there is no useful lookahead; use the established user-space path.
        // Keeping the launch lead inside this budget avoids making short-RTT
        // measurements depend on an artificially long kernel queue.
        if train_us == 0 || train_us > u64::from(self.rtte.srtt) * 250 {
            return Duration::ZERO;
        }
        Duration::from_micros(train_us)
    }

    // Control-only timers (SYN, FIN-only, zero-window probe) are not paced.
    fn lab_pace_data_deadline(&self) -> Option<Instant> {
        if self.tx_queued() != 0
            && matches!(
                self.state,
                State::Established
                    | State::FinWait1
                    | State::Closing
                    | State::CloseWait
                    | State::LastAck
            )
        {
            #[cfg(feature = "alloc")]
            let startup = self.lab_bbr.as_ref().is_some_and(|b| b.startup());
            #[cfg(not(feature = "alloc"))]
            let startup = false;
            #[cfg(feature = "segmentation-offload")]
            if self.kernel_pacing_lookahead() != Duration::ZERO {
                return self.lab_pacer.next.map(|next| next - self.kernel_pacing_lookahead());
            }
            self.lab_pacer.deadline(startup)
        } else {
            None
        }
    }

    fn lab_pace_fin_only(&self) -> bool {
        matches!(
            self.state,
            State::FinWait1 | State::Closing | State::LastAck
        ) && self.remote_last_seq == self.local_seq_no + self.tx_queued()
            && !self.pending_fast_retransmit
            && self.lab_pending_repair == 0
    }

    // Once SACKed payload has been released, the retransmission journal
    // cannot fall back to a contiguous go-back-N buffer. At a full journal,
    // only hold *new* data; cumulative ACKs and repairs still run normally.
    fn lab_sparse_new_segment_budget(&self) -> usize {
        #[cfg(feature = "alloc")]
        if self.state.payload_tx()
            && self.lab_sparse_tx.as_ref().is_some_and(|q| q.enabled)
            && let Some(m) = self.lab_mature.as_ref()
        {
            return m.record_room();
        }
        usize::MAX
    }

    fn cwnd_remaining(&self) -> usize {
        if self.lab_waiting_rto_head() {
            return 0;
        }
        #[cfg(feature = "alloc")]
        if let Some(window) = self.lab_recovery_window() {
            if self.lab_mature_head() {
                let m = self.lab_mature.as_ref().unwrap();
                if m.in_recovery() || m.waiting_to_enter() {
                    // Dispatch selects eligible repairs before new data. The
                    // same in-flight budget applies to both; pending loss alone
                    // does not make remaining window credit unavailable.
                    return window.saturating_sub(m.pipe());
                }
            }
            let flight = self.lab_delivery.as_ref().map_or(self.flight_size(), |s| {
                self.flight_size().min(s.feedback().1 as usize)
            });
            return window.saturating_sub(flight);
        }
        #[cfg(feature = "alloc")]
        if let Some(credit) = self.lab_mature.as_ref().and_then(|m| m.new_data_budget()) {
            return credit;
        }
        self.congestion_controller
            .inner()
            .window()
            .saturating_sub(self.flight_size())
    }

    /// Return the amount of octets queued in the receive buffer. This value can be larger than
    /// the slice read by the next `recv` or `peek` call because it includes all queued octets,
    /// and not only the octets that may be returned as a contiguous slice.
    ///
    /// Note that the Berkeley sockets interface does not have an equivalent of this API.
    pub fn recv_queue(&self) -> usize {
        self.rx_len()
    }

    /// Cooperative scheduling hint: there is a receive reassembly gap or
    /// an active send recovery episode. Hosts should prioritize callbacks
    /// and repair scheduling rather than batching application wakeups in
    /// this state. This does not itself declare loss or change TCP state.
    pub fn recovery_work_pending(&self) -> bool {
        if !self.assembler.is_empty() || self.pending_fast_retransmit {
            return true;
        }
        #[cfg(feature = "alloc")]
        if let Some(recovery) = &self.lab_mature {
            return recovery.in_recovery() || recovery.has_loss();
        }
        false
    }

    fn set_state(&mut self, state: State) {
        if self.state != state {
            tcp_trace!("state={}=>{}", self.state, state);
        }

        self.state = state;

        #[cfg(feature = "async")]
        {
            // Wake all tasks waiting. Even if we haven't received/sent data, this
            // is needed because return values of functions may change depending on the state.
            // For example, a pending read has to fail with an error if the socket is closed.
            self.rx_waker.wake();
            self.tx_waker.wake();
        }
    }

    /// End wire processing without throwing away already accepted data or
    /// its EOF indication. The explicit listen/connect reset starts a new
    /// stream; expiry of TIME-WAIT is not such a reset.
    fn retire_transport(&mut self) {
        self.tuple = None;
        self.timer = Timer::new();
        self.set_state(State::Closed);
    }

    #[inline]
    fn finish_receive(&mut self) {
        self.remote_seq_no.0 = rx_lifecycle::finish(&mut self.rx_lifetime, self.remote_seq_no.0);
    }

    pub(crate) fn reply(ip_repr: &IpRepr, repr: &TcpRepr) -> (IpRepr, TcpRepr<'static>) {
        let reply_repr = TcpRepr {
            src_port: repr.dst_port,
            dst_port: repr.src_port,
            control: TcpControl::None,
            seq_number: TcpSeqNumber(0),
            ack_number: None,
            window_len: 0,
            window_scale: None,
            max_seg_size: None,
            sack_permitted: false,
            sack_ranges: [None, None, None],
            timestamp: None,
            payload: &[],
        };
        let ip_reply_repr = IpRepr::new(
            ip_repr.dst_addr(),
            ip_repr.src_addr(),
            IpProtocol::Tcp,
            reply_repr.buffer_len(),
            64,
        );
        (ip_reply_repr, reply_repr)
    }

    pub(crate) fn rst_reply(ip_repr: &IpRepr, repr: &TcpRepr) -> (IpRepr, TcpRepr<'static>) {
        debug_assert!(repr.control != TcpControl::Rst);

        let (ip_reply_repr, mut reply_repr) = Self::reply(ip_repr, repr);

        // See https://www.snellman.net/blog/archive/2016-02-01-tcp-rst/ for explanation
        // of why we sometimes send an RST and sometimes an RST|ACK
        reply_repr.control = TcpControl::Rst;
        reply_repr.seq_number = repr.ack_number.unwrap_or_default();
        if repr.control == TcpControl::Syn && repr.ack_number.is_none() {
            reply_repr.ack_number = Some(repr.seq_number + repr.segment_len());
        }

        (ip_reply_repr, reply_repr)
    }

    fn ack_reply(&mut self, ip_repr: &IpRepr, repr: &TcpRepr) -> (IpRepr, TcpRepr<'static>) {
        let (mut ip_reply_repr, mut reply_repr) = Self::reply(ip_repr, repr);
        reply_repr.timestamp = repr
            .timestamp
            .and_then(|tcp_ts| tcp_ts.generate_reply(self.tsval_generator));

        // From RFC 793:
        // [...] an empty acknowledgment segment containing the current send-sequence number
        // and an acknowledgment indicating the next sequence number expected
        // to be received.
        reply_repr.seq_number = self.remote_last_seq;
        reply_repr.ack_number = Some(self.remote_seq_no + self.rx_len());
        self.remote_last_ack = reply_repr.ack_number;
        // An immediate ACK (gap, gap-fill, or challenge) also services the
        // pending cumulative ACK, just like the normal dispatch path.
        self.ack_delay_timer = AckDelayTimer::Idle;

        // From RFC 1323:
        // The window field [...] of every outgoing segment, with the exception of SYN
        // segments, is right-shifted by [advertised scale value] bits[...]
        reply_repr.window_len = self.scaled_window();
        self.remote_last_win = reply_repr.window_len;

        // If the remote supports selective acknowledgement, add the option to the outgoing
        // segment.
        if self.remote_has_sack && !self.rx_lifetime.finished {
            net_debug!("sending SACK option with current assembler ranges");
            // The first report describes the half-open interval containing
            // the triggering sequence byte, or the earliest admitted block.
            // Select in ACK-relative coordinates before encoding on the wire.
            let ack = reply_repr.ack_number.unwrap_or(TcpSeqNumber(0));
            reply_repr.sack_ranges[0] = self.assembler.sack_report(
                ack.0 as u32,
                self.local_rx_last_seq.map(|seq| seq.0 as u32),
                self.rx_window(),
            );
        }

        #[cfg(feature = "repair-fec-experiment")]
        {
            let (lo, hi) = reply_repr.sack_ranges[0].unwrap_or_default();
            crate::rx_trace::event(
                'A',
                reply_repr.ack_number.unwrap().0 as u32,
                lo as usize,
                hi as usize,
            );
        }
        // Since the sACK option may have changed the length of the payload, update that.
        ip_reply_repr.set_payload_len(reply_repr.buffer_len());
        (ip_reply_repr, reply_repr)
    }

    fn challenge_ack_reply(
        &mut self,
        cx: &mut Context,
        ip_repr: &IpRepr,
        repr: &TcpRepr,
    ) -> Option<(IpRepr, TcpRepr<'static>)> {
        let (allowed,next) = tcp_time::challenge_ack_step(
            self.challenge_ack_timer,cx.now().total_micros());
        self.challenge_ack_timer = next;
        if allowed {Some(self.ack_reply(ip_repr, repr))} else {None}
    }

    pub(crate) fn accepts(&self, _cx: &mut Context, ip_repr: &IpRepr, repr: &TcpRepr) -> bool {
        if self.state == State::Closed {
            return false;
        }

        // If we're still listening for SYNs and the packet has an ACK or a RST,
        // it cannot be destined to this socket, but another one may well listen
        // on the same local endpoint.
        if self.state == State::Listen
            && (repr.ack_number.is_some() || repr.control == TcpControl::Rst)
        {
            return false;
        }

        if let Some(tuple) = &self.tuple {
            // Reject packets not matching the 4-tuple
            ip_repr.dst_addr() == tuple.local.addr
                && repr.dst_port == tuple.local.port
                && ip_repr.src_addr() == tuple.remote.addr
                && repr.src_port == tuple.remote.port
        } else {
            // We're listening, reject packets not matching the listen endpoint.
            let addr_ok = match self.listen_endpoint.addr {
                Some(addr) => ip_repr.dst_addr() == addr,
                None => true,
            };
            addr_ok && repr.dst_port != 0 && repr.dst_port == self.listen_endpoint.port
        }
    }

    /// The Linux GRO fast path is deliberately restricted to a complete,
    /// in-order train on a controlled Brutal connection. The same cumulative
    /// ACK carried by its data packets is applied once (data-bearing packets
    /// do not count as duplicate ACKs). SACK, out-of-order, overlapping-window
    /// and control traffic retain the per-segment path.
    #[cfg(feature = "alloc")]
    pub(crate) fn accepts_coalesced_data(&self, repr: &TcpRepr) -> bool {
        let next = self.remote_seq_no + self.rx_len();
        let Some(last_ack) = self.remote_last_ack else { return false; };
        let end = last_ack + ((self.remote_last_win as usize) << self.remote_win_shift);
        self.state == State::Established
            && self.controlled_peer_sack_active()
            && self.lab_brutal.is_some()
            && self.assembler.is_empty()
            && repr.ack_number.is_some_and(|ack| self.local_seq_no <= ack && ack <= self.remote_last_seq)
            && repr.sack_ranges.iter().all(Option::is_none)
            && matches!(repr.control, TcpControl::None | TcpControl::Psh)
            && !repr.payload.is_empty()
            && repr.seq_number == next
            && next.receive_clip(end, repr.seq_number, repr.payload.len())
                .is_some_and(|(lo, hi, offset, _)| lo == 0 && hi == repr.payload.len() && offset == 0)
            && repr.payload.len() <= self.rx_window()
    }

    /// Lab-only: try one oldest-hole repair per advancing ACK during fast recovery.
    pub fn set_lab_sack_followup(&mut self, enabled: bool) {
        self.lab_sack_followup = enabled;
    }

    /// Lab-only: permit SACK evidence to trigger the initial fast retransmit.
    pub fn set_lab_sack_start(&mut self, enabled: bool) {
        self.lab_sack_start = enabled;
    }

    pub fn set_lab_board(&mut self, enabled: bool) {
        self.lab_board_enabled = enabled;
        self.lab_board.clear();
    }

    pub fn lab_board_extra(&self) -> [u64; 2] {
        self.lab_board_extra
    }

    pub fn lab_board_changed(&self) -> [u64; 2] {
        self.lab_board_changed
    }

    pub fn set_lab_rack(&mut self, enabled: bool) {
        self.lab_rack_enabled = enabled;
        self.lab_rack = LabRack::default();
    }

    pub fn lab_rack_counts(&self) -> [u64; 2] {
        [self.lab_rack_repairs, self.lab_rack.overflow]
    }

    #[cfg(feature = "alloc")]
    pub fn set_lab_mature(&mut self, enabled: bool) {
        // Replacing the recovery engine invalidates all optional snapshots.
        // Keep already transmitted duplicate flight accounting intact.
        self.lab_tlp.recovery_probes.clear();
        if let Some(q)=self.lab_bbr_copies.as_mut() {q.discard_pending();}
        if let Some(q)=self.lab_brutal.as_mut().and_then(|b|b.repair_copies.as_mut()) {q.discard_pending();}
        self.lab_mature = enabled.then(|| alloc::boxed::Box::new(lab_mature::Engine::default()));
    }

    /// Benchmark-only sampling clock. It is called once per timestamp on
    /// 1 in 64 ACKs and does not affect recovery decisions.
    #[cfg(feature = "alloc")]
    pub fn lab_enable_ack_profile(&mut self, clock: fn() -> u64) -> bool {
        if self.state != State::Established { return false; }
        let Some(m) = self.lab_mature.as_mut() else { return false };
        m.ack_profile = Some(alloc::boxed::Box::new(lab_mature::AckProfile::new(clock)));
        true
    }

    #[cfg(feature = "alloc")]
    pub fn lab_ack_profile(&self) -> Option<(u64, u64, [u64; 3])> {
        let profile = self.lab_mature.as_ref()?.ack_profile.as_ref()?;
        Some((profile.seen, profile.samples, profile.ns))
    }

    /// Coalesce Brutal's RACK scans across ACKs already queued in one poll.
    /// No ACK is dropped: window, delivery and SACK evidence still update immediately.
    /// Set before sending; the next egress always settles pending loss first.
    #[cfg(feature = "alloc")]
    pub fn set_lab_brutal_defer_ack_marks(&mut self, enabled: bool) -> bool {
        if !enabled || self.lab_brutal.is_none() || self.lab_bbr.is_some() || self.tx_queued() != 0 {
            return false;
        }
        let Some(m) = self.lab_mature.as_mut() else { return false; };
        m.defer_ack_marks = true;
        true
    }

    #[cfg(feature = "alloc")]
    pub fn lab_ack_mark_counts(&self) -> [u64; 2] {
        self.lab_mature.as_ref().map_or([0; 2], |m| m.ack_mark_counts)
    }

    /// Trace RACK marks in the lab, after the handshake and before sending data.
    #[cfg(feature = "alloc")]
    pub fn lab_enable_loss_trace(&mut self) -> bool {
        if self.state != State::Established || self.tx_queued() != 0 {
            return false;
        }
        let Some(m) = self.lab_mature.as_mut() else { return false };
        m.loss_trace = Some(alloc::boxed::Box::default());
        true
    }

    /// Rows contain monotonic mark time, [lo, hi) TCP sequence, prior send
    /// time, and cause (1 RACK, 2 RTO, 3 RTO escalation, 4 head rescue).
    #[cfg(feature = "alloc")]
    pub fn lab_loss_trace(&self) -> Option<(&[[i64; 5]], usize)> {
        let trace = self.lab_mature.as_ref()?.loss_trace.as_ref()?;
        Some((&trace.events, trace.dropped))
    }

    #[cfg(feature = "alloc")]
    pub fn lab_mature_counts(&self) -> [u64; 7] {
        self.lab_mature.as_ref().map_or([0; 7], |m| m.counts)
    }

    #[cfg(feature = "alloc")]
    pub fn lab_mature_first_fallback(&self) -> Option<[i64;9]> {
        self.lab_mature.as_ref().and_then(|m| m.first_fallback)
    }

    #[cfg(feature = "alloc")]
    pub fn lab_mature_first_rto_refusal(&self) -> Option<[i64;10]> {
        self.lab_mature.as_ref().and_then(|m| m.first_rto_refusal)
    }

    #[cfg(feature = "alloc")]
    pub fn lab_rack_late_retries(&self) -> [u64; 2] {
        self.lab_mature.as_ref().map_or([0; 2], |m| m.rack_late_retries)
    }

    #[cfg(feature = "alloc")]
    pub fn set_lab_bbr(&mut self, enabled: bool) {
        self.lab_bbr_copies = None;
        self.lab_bbr_spare_copies = false;
        self.lab_bbr_head_credit = false;
        self.lab_bbr_head_credit_after = None;
        self.lab_bbr = enabled.then(lab_bbr::Bbr::default);
        if enabled {
            self.lab_brutal = None;
            self.set_lab_delivery(true);
            self.set_congestion_control(CongestionControl::None);
            self.set_lab_pacing(LabPacing::Fixed(1));
        }
    }
    /// Opt in to bounded short-flight pacing for a high-RTT BBR connection.
    /// Configure after choosing BBR, before connect/listen. Zero disables it.
    /// Does not change bandwidth estimates, retransmits or either flow-control window.
    #[cfg(feature = "alloc")]
    pub fn set_lab_bbr_short_spacing_ms(&mut self, spacing_ms: u16) {
        assert!(self.state == State::Closed && self.lab_bbr.is_some());
        assert!(spacing_ms == 0 || (5..=40).contains(&spacing_ms));
        self.lab_pacer.short_spacing_us = u32::from(spacing_ms) * 1000;
    }

    /// Opt into the experimental BBR candidate before connect or listen.
    /// Compared with the original BBRv1 model, give batched ACKs window
    /// headroom (not more pacing rate), defer loss-limited Startup exit at
    /// most twice when there is little queueing, and bound ProbeBW's up phase.
    /// Irrevocable SACK and repair copies remain independent opt-ins.
    #[cfg(feature = "alloc")]
    pub fn set_lab_bbr_next(&mut self) {
        assert_eq!(self.state, State::Closed);
        self.set_lab_bbr(true);
        self.lab_enable_bbr_next_policy();
    }

    #[cfg(feature = "alloc")]
    fn lab_enable_bbr_next_policy(&mut self) {
        self.set_lab_mature(true);
        self.set_lab_board(true);
        self.set_lab_tlp(true);
        self.set_lab_rack_loss_options(true, false);
        self.set_lab_brutal_rack_rto(false);
        self.lab_bbr.as_mut().unwrap().enable_next_policy();
    }

    /// Promote a BBRv1 socket after a verified receiver offer on this
    /// connection, only before sending any data in this direction.
    /// Configure BBRv1 before connect/listen. An absent, unknown or late
    /// offer leaves the selected profile unchanged. Does not enable any
    /// separate receiver commitment, or add TCP options or stream bytes.
    /// If the application has already sent its own negotiation payload on
    /// this connection, keep V1 here or use pre-connect selection on a new flow.
    #[cfg(feature = "alloc")]
    pub fn negotiate_lab_bbr_next(&mut self, verified_peer_version: Option<u8>) -> Option<LabBbrProfile> {
        let current = self.lab_bbr_profile()?;
        if current == LabBbrProfile::V1
            && verified_peer_version == Some(LAB_BBR_NEXT_V1)
            && self.state == State::Established
            && matches!(self.lab_pacer.mode, LabPacing::Fixed(_))
            && self.lab_pacer.packets == 0
            && self.tx_queued() == 0
            && self.local_seq_no == self.remote_last_seq
            && self.lab_sparse_tx.is_none()
            && self.lab_bbr_copies.is_none()
        {
            self.lab_enable_bbr_next_policy();
            Some(LabBbrProfile::Next)
        } else {
            Some(current)
        }
    }

    /// Select a BBR profile before connect/listen using a verified result
    /// from the application's capability negotiation. Unknown or absent
    /// offers select the unchanged local BBRv1 model.
    ///
    /// A sender-only congestion controller needs no TCP peer negotiation on
    /// its own. This policy is for applications that want a compatible
    /// fallback before enabling a suite of coordinated extensions. The
    /// library does not send negotiation bytes or negotiate SACK here.
    #[cfg(feature = "alloc")]
    pub fn set_lab_bbr_negotiated(&mut self, verified_peer_version: Option<u8>) -> LabBbrProfile {
        assert_eq!(self.state, State::Closed);
        if verified_peer_version == Some(LAB_BBR_NEXT_V1) {
            self.set_lab_bbr_next();
            LabBbrProfile::Next
        } else {
            self.set_lab_bbr(true);
            LabBbrProfile::V1
        }
    }

    #[cfg(feature = "alloc")]
    pub fn lab_bbr_profile(&self) -> Option<LabBbrProfile> {
        self.lab_bbr.as_ref().map(|b| b.profile)
    }

    /// Disable ACK retiming for an A/B run (Next only).
    #[cfg(feature = "alloc")]
    pub fn set_lab_bbr_ack_retime(&mut self, enabled: bool) {
        if let Some(b) = self.lab_bbr.as_mut().filter(|b| b.profile == LabBbrProfile::Next) {
            b.ack_retime = enabled;
        }
    }

    /// ACK rate accelerations and total pacing wait removed, in µs.
    #[cfg(feature = "alloc")]
    pub fn lab_bbr_ack_retimes(&self) -> [u64; 2] {
        self.lab_pacer.ack_retimes
    }

    /// Optional feedback-based repair copies with either BBR profile.
    /// All copies use the BBR pacer and its model-window budget. Does not
    /// enable Brutal or change the ordinary retransmission order.
    #[cfg(feature = "alloc")]
    pub fn set_lab_bbr_repair_feedback(&mut self, target_ppm: u32, spacing_ms: u64, lifetime_ms: u64) {
        assert!(self.state == State::Closed && self.lab_bbr.is_some() && self.lab_board_enabled);
        assert!((1..=1_000_000).contains(&target_ppm) && (1..=100).contains(&spacing_ms));
        assert!(lifetime_ms > spacing_ms * 5 && lifetime_ms <= 700);
        let mut q = lab_brutal::RepairCopies::new(0, Duration::from_millis(spacing_ms),
            Duration::from_millis(lifetime_ms));
        q.feedback_target = Some(target_ppm);
        self.lab_bbr_copies = Some(alloc::boxed::Box::new(q));
        self.lab_mature.as_mut().unwrap().copy_loss_feedback = Some(alloc::boxed::Box::default());
    }

    /// Experimental BBR copy admission: reserve model-window credit for
    /// normal data and recovery, and bound the outstanding duplicate load.
    /// Does not affect normal retransmissions or pacing configuration.
    #[cfg(feature = "alloc")]
    pub fn set_lab_bbr_copy_spare_only(&mut self, enabled: bool) {
        assert!(self.state == State::Closed && self.lab_bbr_copies.is_some());
        self.lab_bbr_spare_copies = enabled;
    }

    #[cfg(feature = "alloc")]
    fn lab_bbr_spare_copy_credit(window: usize, mss: usize, flight: usize, copies: usize) -> usize {
        let reserve = (window / 8).max(mss.saturating_mul(4));
        let cap = (window / 16).max(mss);
        lab_brutal::repair_budget::copy_credit(window,flight,copies)
            .saturating_sub(reserve)
            .min(cap.saturating_sub(copies))
    }

    /// Lab-only: allow a known lost SND.UNA to temporarily exceed BBR's
    /// ordinary model window by at most one MSS, once per measured RTT.
    #[cfg(feature = "alloc")]
    pub fn set_lab_bbr_head_credit(&mut self) {
        assert_eq!(self.state, State::Closed);
        assert!(self.lab_bbr.is_some());
        self.lab_bbr_head_credit = true;
    }

    #[cfg(feature = "alloc")]
    pub fn lab_bbr_head_credit_sends(&self) -> u64 {
        self.lab_bbr_head_credit_sends
    }

    /// Enable experimental per-connection Brutal. Configure before connect/listen.
    /// The target is IP-layer data wire bits/s, including TCP/IP headers,
    /// original packets, retransmissions and repair copies. No loss gross-up.
    /// Pure ACKs and connection-control packets are not delayed by data pacing.
    #[cfg(feature = "alloc")]
    pub fn set_lab_brutal(&mut self, target_bps: u64, gain_tenths: u16) {
        assert_eq!(self.state, State::Closed);
        self.lab_bbr_copies = None;
        self.lab_bbr_spare_copies = false;
        self.lab_bbr_head_credit = false;
        self.lab_bbr_head_credit_after = None;
        self.lab_brutal = Some(alloc::boxed::Box::new(lab_brutal::Brutal::new(target_bps, gain_tenths)));
        self.lab_bbr = None;
        self.set_lab_delivery(true);
        self.set_lab_mature(true);
        self.set_lab_board(true);
        self.set_lab_tlp(true);
        self.set_congestion_control(CongestionControl::None);
        self.set_lab_pacing(LabPacing::Fixed(target_bps));
    }

    /// Apply the qtcp Smart Brutal profile without changing generic TCP defaults.
    /// Returns false for invalid input or a socket that is no longer closed.
    #[cfg(feature = "alloc")]
    pub fn set_smart_brutal(&mut self, config: SmartBrutalConfig) -> bool {
        self.configure_brutal(config, None)
    }

    /// Apply the same qtcp recovery, buffers and pacing as Smart Brutal, but
    /// use an explicit useful payload delivery target instead of auto control.
    /// Measured wire cost covers headers, retransmissions and FEC; path history
    /// never overrides the fixed payload target. This is not a line-rate cap.
    #[cfg(feature = "alloc")]
    pub fn set_fixed_brutal(&mut self, target_bps: u64, config: SmartBrutalConfig) -> bool {
        self.configure_brutal(config, Some(target_bps))
    }

    #[cfg(feature = "alloc")]
    fn configure_brutal(&mut self, config: SmartBrutalConfig, fixed_bps: Option<u64>) -> bool {
        let capacity = self.send_capacity();
        let span = config.controlled_send_span.unwrap_or_else(|| default_controlled_send_span(capacity,self.recv_capacity()));
        if capacity==0 || span<capacity || span>MAX_CONTROLLED_SEND_SPAN {
            return false;
        }
        if let Some(rate) = fixed_bps {
            if self.state != State::Closed || rate == 0 || !(5..=100).contains(&config.window_gain_tenths) {
                return false;
            }
            self.set_lab_brutal(rate, config.window_gain_tenths);
            self.lab_brutal.as_mut().unwrap().enable_fixed_goodput();
            self.configure_brutal_bookkeeping();
        } else if !self.set_lab_brutal_auto(config.historical_bps, config.fallback_bps, config.window_gain_tenths) {
            return false;
        }

        // The count shortcut has two entry points: eliminating the REO
        // window after three SACKed segments, and forcing the missing head
        // on duplicate ACKs. Disable both for the production time-based RACK
        // profile, without removing the fallback for unavailable recovery.
        // Time-based repair evidence is independent of legacy packet shortcuts.
        self.set_lab_rack_loss_options(config.rack_packet_shortcuts, true);
        self.lab_mature.as_mut().unwrap().fast_head = if config.rack_packet_shortcuts {
            lab_mature::FastHead::Always
        } else {
            lab_mature::FastHead::Never
        };
        self.set_lab_brutal_rack_rto(false);
        self.set_lab_pacing_clock(config.phase_pacing, false, false);
        self.lab_pacer.elapsed_credit = config.phase_pacing;
        if config.repair_copies {
            // Bootstrap the plan, then derive the number of extras from ACK/SACK
            // feedback. The online budget already has a five-extra maximum.
            assert!(self.set_brutal_repair_copy_policy(SmartBrutalConfig::DEFAULT_REPAIR_TARGET_PPM,
                SmartBrutalConfig::DEFAULT_REPAIR_SPACING_MS, SmartBrutalConfig::DEFAULT_REPAIR_MAX_EXTRA));
        }
        assert!(self.set_controlled_peer_sack(span));
        true
    }

    /// Configure online second-and-later retransmission copies before opening
    /// a Brutal socket. The maximum counts extras beyond the ordinary retry.
    /// Feedback is measured from ACK/SACK, never from a configured loss rate.
    #[cfg(feature = "alloc")]
    pub fn set_brutal_repair_copy_policy(&mut self, target_ppm: u32,
        spacing_ms: u64, max_extra: u8) -> bool {
        if self.state != State::Closed || !(1..=1_000_000).contains(&target_ppm)
            || !(1..=100).contains(&spacing_ms) || !(1..=5).contains(&max_extra) {
            return false;
        }
        if self.lab_brutal.is_none() || self.lab_mature.is_none() { return false; }
        if !self.set_lab_second_copy_target(100_000, target_ppm, spacing_ms, None) { return false; }
        self.set_lab_every_repair_feedback();
        self.lab_brutal.as_mut().unwrap().repair_copies.as_mut().unwrap()
            .configure_feedback(target_ppm, max_extra, Duration::from_millis(spacing_ms));
        true
    }

    /// Enable automatic Brutal; the fallback and pacing targets are IP-layer wire bits/s.
    /// The historical hint remains measured payload delivery bits/s.
    /// A prior is optional, and application code owns path identity and storage.
    #[cfg(feature = "alloc")]
    pub fn set_lab_brutal_auto(
        &mut self, historical_bps: Option<u64>, fallback_bps: u64, gain_tenths: u16
    ) -> bool {
        let floor = 1_000_000;
        if self.state!=State::Closed || fallback_bps < floor
            || !(5..=100).contains(&gain_tenths) || historical_bps==Some(0) {
            return false;
        }
        let initial=lab_brutal_auto::smart_math::warm_start(fallback_bps,historical_bps.unwrap_or(0));
        self.set_lab_brutal(initial,gain_tenths);
        self.lab_brutal.as_mut().unwrap().auto=Some(alloc::boxed::Box::new(lab_brutal_auto::AutoRate::new(
            lab_brutal_auto::Config { initial, floor, historical_bps: historical_bps.unwrap_or(0) }
        )));
        self.configure_brutal_bookkeeping();
        true
    }

    #[cfg(feature = "alloc")]
    fn configure_brutal_bookkeeping(&mut self) {
        // Share optimized ACK/SACK bookkeeping across fixed and automatic modes.
        // The ordinary peer's logical flight is bounded by our send buffer;
        // private negotiation may expand it later but is not required for
        // correctly sized recovery or delivery metadata.
        let span = self.send_capacity();
        let mature = self.lab_mature.as_mut().expect("Brutal initializes mature recovery");
        mature.provision_send_span(span);
        self.lab_delivery.as_mut().unwrap().provision_send_span(span);
        mature.unsacked_bits = Some(alloc::boxed::Box::default());
        mature.sack_cursor = true;
        mature.sack_history = Some(alloc::boxed::Box::default());
        mature.enable_cached_pipe();
        mature.defer_ack_marks = true;
    }

    #[cfg(feature = "alloc")]
    fn seed_brutal_from_interface(&mut self, cx: &Context) {
        let Some(tuple) = self.tuple else { return; };
        let Some(bps) = cx.brutal_path_starting_bandwidth(tuple.local.addr, tuple.remote.addr) else { return; };
        let Some(b) = self.lab_brutal.as_mut() else { return; };
        let Some(auto) = b.auto.as_mut() else { return; };
        auto.seed_path(bps);
        if let Some(peak) = cx.brutal_path_bandwidth(tuple.local.addr, tuple.remote.addr) {
            auto.remember_path_peak(peak);
        }
        self.lab_pacer.mode = LabPacing::Fixed(b.rate());
    }

    /// Prime an established Smart Brutal connection with an independently
    /// verified path history before any payload is queued. This lets listeners
    /// use current history rather than a snapshot taken when they were opened.
    #[cfg(feature = "alloc")]
    pub fn prime_brutal_path_history(&mut self, verified_bps: u64) -> bool {
        let delivered=self.lab_delivery.as_ref().map_or(0,|obs|obs.feedback().0);
        if !lab_brutal_auto::smart_math::can_prime(self.state==State::Established,
            self.tx_queued(),self.flight_size(),self.lab_pacer.packets,delivered,verified_bps) {
            return false;
        }
        let Some(b) = self.lab_brutal.as_mut() else { return false; };
        let Some(auto) = b.auto.as_mut() else { return false; };
        // This is per-path, per-connection evidence; a reused socket must
        // return to the original configured prior, not this connection.
        if !auto.prime_path(verified_bps) { return false; }
        self.lab_pacer.mode = LabPacing::Fixed(b.rate());
        true
    }

    /// Whether the configured Brutal profile uses incremental WAN ACK/SACK bookkeeping.
    #[cfg(feature = "alloc")]
    pub fn lab_brutal_ack_fast_path(&self) -> bool {
        self.lab_brutal.is_some()
            && self.lab_mature.as_ref().is_some_and(|m| {
                m.unsacked_bits.is_some() && m.sack_cursor && m.sack_history.is_some()
                    && m.cached_pipe_enabled() && m.defer_ack_marks
            })
    }

    /// Bandwidth estimate, history-eligible measured peak, valid samples, rises and cuts.
    #[cfg(feature = "alloc")]
    pub fn lab_brutal_auto_stats(&self) -> Option<[u64;5]> {
        self.lab_brutal.as_ref()?.auto.as_ref().map(|x|x.stats())
    }

    /// Measured unique dispatched payload and charged IP-wire bytes in
    /// Smart Brutal's recent send-cost intervals; both zero until qualified.
    #[cfg(feature = "alloc")]
    pub fn lab_brutal_auto_wire_cost(&self) -> Option<[u64;2]> {
        self.lab_brutal.as_ref()?.auto.as_ref().map(|x|x.wire_cost_stats())
    }

    /// Experimental: enable a single budgeted extra copy of a head recovery segment.
    #[cfg(feature = "alloc")]
    pub fn set_lab_brutal_head_copy(&mut self) {
        self.lab_brutal.as_mut().expect("enable Brutal first").head_copy.enable();
    }

    /// Lab-only: stage copies after the second and third repairs of the
    /// current head, using the same pacing and congestion budget.
    #[cfg(feature = "alloc")]
    pub fn set_lab_staged_head_copy(&mut self, spacing_ms: u64) {
        assert!(self.state == State::Closed && (1..=100).contains(&spacing_ms));
        self.lab_brutal.as_mut().expect("enable Brutal first").head_copy
            .enable_staged(Duration::from_millis(spacing_ms));
    }

    /// Lab-only: use an explicit IID loss estimate to budget copies for the
    /// second retransmission of the current head. No on-wire format changes.
    #[cfg(feature = "alloc")]
    pub fn set_lab_second_head_copy(&mut self, loss_ppm: u32, spacing_ms: u64) -> bool {
        self.set_lab_second_head_copy_lifetime(loss_ppm, spacing_ms, None)
    }

    /// Lab-only: pin the expiry to a fixed time after the ordinary repair.
    #[cfg(feature = "alloc")]
    pub fn set_lab_second_head_copy_lifetime(
        &mut self, loss_ppm: u32, spacing_ms: u64, lifetime_ms: Option<u64>,
    ) -> bool {
        self.set_lab_second_copy_target(loss_ppm, 1, spacing_ms, lifetime_ms)
    }

    /// Lab-only: separate the loss input and the whole-train residual target.
    /// Both arguments are in ppm. This does not measure on-path loss.
    #[cfg(feature = "alloc")]
    pub fn set_lab_second_copy_target(
        &mut self, loss_ppm: u32, target_ppm: u32, spacing_ms: u64, lifetime_ms: Option<u64>,
    ) -> bool {
        assert!(self.state == State::Closed && (1..=100).contains(&spacing_ms));
        assert!(lifetime_ms.is_none_or(|ms| (1..=700).contains(&ms)));
        self.lab_brutal.as_mut().expect("enable Brutal first").head_copy
            .enable_second_plan(loss_ppm, target_ppm, Duration::from_millis(spacing_ms),
                                lifetime_ms.map(Duration::from_millis))
    }

    #[cfg(feature = "alloc")]
    pub fn lab_second_copy_probability_inputs(&self) -> Option<[u32; 2]> {
        self.lab_brutal.as_ref()?.head_copy.plan_target()
    }

    /// Lab-only: reduce the number of extras without changing eligibility.
    #[cfg(feature = "alloc")]
    pub fn set_lab_second_copy_cap(&mut self, cap: u8) {
        assert!(self.state == State::Closed);
        self.lab_brutal.as_mut().expect("enable Brutal first").head_copy.cap_second_plan_extras(cap);
    }

    /// Lab-only: try once on the first eligible ordinary repair as head,
    /// even if the exact second repair happened before this range was head.
    #[cfg(feature = "alloc")]
    pub fn set_lab_second_copy_late_head(&mut self) {
        assert!(self.state == State::Closed);
        self.lab_brutal.as_mut().expect("enable Brutal first").head_copy.enable_late_head();
    }

    /// Lab-only: give each journaled ordinary retry numbered 2 or higher
    /// a fresh copy train, including ranges beyond the cumulative head.
    #[cfg(feature = "alloc")]
    pub fn set_lab_every_repair_copy(&mut self) {
        assert!(self.state == State::Closed);
        self.lab_brutal.as_mut().expect("enable Brutal first").enable_every_repair_copy();
    }

    /// Lab-only: derive new copy budgets from the ordinary ACK/SACK
    /// journal without changing the receiver or TCP wire format.
    #[cfg(feature = "alloc")]
    pub fn set_lab_every_repair_feedback(&mut self) {
        assert!(self.state == State::Closed);
        self.lab_brutal.as_mut().expect("enable Brutal first").enable_online_repair_loss();
        self.lab_mature.as_mut().expect("enable mature recovery").copy_loss_feedback =
            Some(alloc::boxed::Box::default());
    }

    #[cfg(feature = "alloc")]
    pub fn lab_copy_loss_feedback(&self, now: Instant) -> Option<(Option<u32>, [u64; 4], [u64; 4])> {
        Some(self.lab_mature.as_ref()?.copy_loss_feedback.as_ref()?.snapshot(now))
    }

    #[cfg(feature = "alloc")]
    pub fn lab_feedback_copy_budgets(&self) -> Option<[u64; 8]> {
        let q = self.lab_bbr_copies.as_ref().or_else(|| self.lab_brutal.as_ref()?.repair_copies.as_ref())?;
        q.feedback_target.map(|_| q.feedback_budgets)
    }

    #[cfg(feature = "alloc")]
    pub fn lab_every_repair_copy_stats(&self) -> Option<[u64; 7]> {
        Some(self.lab_bbr_copies.as_ref().or_else(|| self.lab_brutal.as_ref()?.repair_copies.as_ref())?.stats)
    }

    #[cfg(feature = "alloc")]
    pub fn lab_second_copy_late_head_counts(&self) -> Option<[u64; 2]> {
        self.lab_brutal.as_ref()?.head_copy.late_head_counts()
    }

    #[cfg(feature = "alloc")]
    pub fn lab_second_head_copy_stats(&self) -> Option<[u64; 5]> {
        self.lab_brutal.as_ref()?.head_copy.second_plan_stats()
    }

    #[cfg(feature = "alloc")]
    pub fn lab_staged_head_copies(&self) -> [u64; 2] {
        self.lab_brutal.as_ref().map_or([0; 2], |b| b.head_copy.staged_counts())
    }

    /// Lab-only: copy only a repeated repair of an old head with fresh SACK progress.
    #[cfg(feature = "alloc")]
    pub fn set_lab_brutal_stalled_head_copy(&mut self, first_send: bool) {
        self.set_lab_brutal_head_copy();
        let m = self.lab_mature.as_mut().unwrap();
        m.copy_stall_enabled = true;
        m.copy_stall_first_send = first_send;
    }

    #[cfg(feature = "alloc")]
    pub fn lab_copy_stall_counts(&self) -> [u64; 2] {
        self.lab_mature.as_ref().map_or([0; 2], |m| m.copy_stall_counts)
    }

    #[cfg(feature = "alloc")]
    pub fn lab_copy_clock_counts(&self) -> [u64; 2] {
        self.lab_mature.as_ref().map_or([0; 2], |m| m.copy_clock_counts)
    }

    /// Extra packets and their IP-layer wire bytes (included in the common pacer totals).
    #[cfg(feature = "alloc")]
    pub fn lab_brutal_head_copies(&self) -> [u64; 2] {
        if let Some(q) = &self.lab_bbr_copies { return [q.stats[4], q.stats[5]]; }
        self.lab_brutal.as_ref().map_or([0; 2], |b| {
            if let Some(q) = &b.repair_copies { [q.stats[4],q.stats[5]] }
            else { b.head_copy.counts() }
        })
    }

    #[cfg(feature = "alloc")]
    fn tx_readable_len(&self,offset:usize,len:usize)->usize{
        #[cfg(feature = "std")]
        if let Some(q)=&self.experimental_tiered_tx{return q.available(offset,len)}
        lab_tx_payload!(self,offset,len).len()
    }
    #[cfg(feature = "alloc")]
    fn lab_pending_repair_copy(&self, now: Instant, max_len: usize) -> Option<lab_brutal::RepairTrain> {
        if !self.lab_mature_head() || self.pending_fast_retransmit ||
            self.lab_waiting_rto_head() || self.lab_pacer.mode == LabPacing::Disabled {
            return None;
        }
        let q = self.lab_bbr_copies.as_ref().or_else(|| self.lab_brutal.as_ref()?.repair_copies.as_ref())?;
        let m = self.lab_mature.as_ref()?;
        let t = *q.pending.front()?;
        if t.expired(now) ||
            !self.local_seq_no.rack_window(t.seq,t.len,self.remote_win_len.min(self.tx_queued())) ||
            !m.repair_record_matches(t.seq,t.len,t.record_id) {
            // Dispatch prunes acknowledged or expired work before selecting.
            return None;
        }
        let offset = t.seq - self.local_seq_no;
        let raw_window = self.lab_bbr.as_ref().map(|b| b.window(self.remote_mss));
        let window = raw_window.or_else(|| self.lab_recovery_window())?;
        let copies = q.outstanding(now);
        let credit = if raw_window.is_some() && self.lab_bbr_spare_copies {
            Self::lab_bbr_spare_copy_credit(window, self.remote_mss, m.pipe(), copies)
        } else {
            lab_brutal::repair_budget::copy_credit(window,m.pipe(),copies)
        };
        if t.len > max_len || t.len > credit ||
            self.tx_readable_len(offset,t.len) != t.len {
            return None;
        }
        Some(t)
    }

    #[cfg(feature = "alloc")]
    fn lab_brutal_head_copy(&self, now: Instant) -> Option<(usize, Instant)> {
        if !self.state.payload_tx() || self.pending_fast_retransmit
            || self.lab_waiting_rto_head() || !self.lab_mature_head() || self.lab_pacer.mode == LabPacing::Disabled
        {
            return None;
        }
        let b = self.lab_brutal.as_ref()?;
        if b.repair_copies.is_some() { return None; }
        let (len, at) = b.head_copy.pending(self.local_seq_no, now)?;
        let recovery = self.lab_mature.as_ref()?;
        let window = self.lab_recovery_window()?;
        // Fill the same sequence range within the peer's existing window. Do not
        // reserve extra traffic if the model has no space for another in-flight copy.
        if len > self.remote_win_len || len > self.tx_queued()
            || len > window.saturating_sub(recovery.pipe()) || !recovery.in_recovery()
        {
            return None;
        }
        Some((len, at))
    }

    /// Target wire bits/s, pacing wire bits/s, observed ACK percentage, declared lost bytes.
    #[cfg(feature = "alloc")]
    pub fn lab_brutal_snap(&self) -> Option<[u64; 4]> {
        self.lab_brutal.as_deref().map(lab_brutal::Brutal::snapshot)
    }

    /// Age in µs, repeat count, marked lost, SACKed segments, next loss timer
    /// in µs, and whether the journal is in recovery.
    #[cfg(feature = "alloc")]
    pub fn lab_recovery_head_snapshot(&self, now: Instant) -> Option<[u64; 6]> {
        self.lab_mature.as_ref()?.head_snapshot(self.local_seq_no, now)
    }

    #[cfg(feature = "alloc")]
    fn lab_recovery_window(&self) -> Option<usize> {
        if let Some(b) = self.lab_bbr.as_ref() {
            Some(b.window(self.remote_mss).saturating_sub(self.lab_bbr_copies.as_ref().map_or(0, |q| q.cached_outstanding())))
        } else {
            self.lab_brutal.as_ref().map(|b| {
                b.window_from_rtt_evidence(self.remote_mss,self.rtte.srtt,self.rtte.min_sample_us,
                    self.lab_mature.as_ref().and_then(|m|m.model_rtt()))
                    .saturating_sub(b.head_copy.outstanding(self.local_seq_no))
            })
        }
    }

    #[cfg(feature = "alloc")]
    fn lab_recovery_window_at(&self,now:Instant)->Option<usize> {
        if let Some(b)=self.lab_bbr.as_ref() {
            Some(b.window(self.remote_mss).saturating_sub(
                self.lab_bbr_copies.as_ref().map_or(0,|q|q.outstanding(now))))
        } else {
            self.lab_recovery_window()
        }
    }

    #[cfg(feature = "alloc")]
    pub fn lab_bbr_snap(&self) -> Option<[u64; 13]> {
        self.lab_bbr
            .as_ref()
            .map(|b| b.snap(self.remote_mss, self.rtte.srtt))
    }
    fn lab_bbr_loss(&mut self, flight: usize, timeout: bool) {
        #[cfg(feature = "alloc")]
        if let Some(b) = self.lab_bbr.as_mut() {
            b.loss(flight, self.remote_mss, timeout);
        }
        #[cfg(not(feature = "alloc"))]
        let _ = (flight, timeout);
    }

    #[cfg(feature = "alloc")]
    pub fn set_lab_delivery(&mut self, enabled: bool) {
        self.lab_delivery =
            enabled.then(|| alloc::boxed::Box::new(lab_delivery::Sampler::default()));
    }

    /// Unique payload bytes credited by the delivery sampler. Repeated ACKs,
    /// duplicate SACKs and local transmission alone do not advance this value.
    #[cfg(feature = "alloc")]
    pub fn lab_delivered_bytes(&self) -> u64 {
        self.lab_delivery.as_ref().map_or(0, |obs| obs.feedback().0)
    }

    #[cfg(feature = "alloc")]
    pub fn lab_delivery_report(&mut self) -> Option<[[u64; 10]; 2]> {
        self.lab_delivery.as_mut().map(|obs| obs.report())
    }

    #[cfg(feature = "alloc")]
    pub fn lab_delivery_workload(&mut self, app_ready: bool) {
        if !self.state.payload_tx() || self.lab_delivery.is_none() {
            return;
        }
        let flight = self.flight_size();
        let rwnd = flight >= self.remote_win_len;
        let cwnd = self.cwnd_remaining() == 0;
        let empty = self.tx_queued() <= flight;
        let reliable = !self.pending_fast_retransmit
            && self.lab_pending_repair == 0
            && self.lab_recovery_end.is_none()
            && !self.lab_mature_in_recovery()
            && self.lab_board.len == 0;
        let obs = self.lab_delivery.as_mut().unwrap();
        obs.limit(!empty && rwnd, !empty && cwnd);
        if !app_ready && empty && !rwnd && !cwnd && reliable {
            obs.mark_app();
        }
    }

    fn lab_mature_head(&self) -> bool {
        #[cfg(feature = "alloc")]
        if let Some(m) = self.lab_mature.as_ref() {
            return self.state.payload_tx()
                && self.remote_has_sack
                && self.lab_board_enabled
                && self.remote_win_len > 0
                && m.has_head(self.local_seq_no);
        }
        false
    }

    // The journal owns recovery while it tracks SND.UNA in model-window modes.
    // A fresh hint can mark the head, but must not re-arm/clear the legacy
    // timer for each SACK. Ignore duplicates for a repair already in flight.
    fn lab_model_mature_fast_head(&mut self) -> bool {
        #[cfg(feature = "alloc")]
        if (self.lab_bbr.is_some() || self.lab_brutal.is_some()) && self.lab_mature_head() {
            let m = self.lab_mature.as_mut().unwrap();
            if m.fast_head.allows(self.lab_bbr.as_ref().is_some_and(|b| b.startup())) && m.force_head() {
                self.lab_sack_starts += 1;
            }
            return true;
        }
        false
    }

    fn lab_mature_in_recovery(&self) -> bool {
        #[cfg(feature = "alloc")]
        if let Some(m) = self.lab_mature.as_ref() {
            return m.in_recovery();
        }
        false
    }

    #[cfg(feature = "alloc")]
    fn lab_head_credit_pick(
        m: &lab_mature::Engine, ack: TcpSeqNumber, rwnd: usize, window: usize,
        mss: usize, now: Instant, after: Option<Instant>,
    ) -> Option<(TcpSeqNumber, usize)> {
        if after.is_some_and(|deadline| now < deadline) {
            return None;
        }
        let credit = window.saturating_add(mss).saturating_sub(m.pipe()).min(mss);
        m.lost_head_with_credit(ack, rwnd, credit)
    }

    fn lab_mature_poll(&self, _now: Instant) -> PollAt {
        #[cfg(feature = "alloc")]
        if self.lab_mature_head() {
            let m = self.lab_mature.as_ref().unwrap();
            let next = if !m.in_recovery() || !m.has_loss() {
                None
            } else if let Some(window) = self.lab_recovery_window_at(_now) {
                m.next_with_credit(self.local_seq_no, self.remote_win_len, window.saturating_sub(m.pipe()))
                    .or_else(|| {
                        if !self.lab_bbr_head_credit || self.lab_bbr.is_none() { return None; }
                        Self::lab_head_credit_pick(m, self.local_seq_no, self.remote_win_len, window,
                            self.remote_mss, _now, self.lab_bbr_head_credit_after)
                    })
            } else {
                m.next(self.local_seq_no, self.remote_win_len)
            };
            if m.waiting_to_enter() || next.is_some() {
                return PollAt::Now;
            }
            let due = m.due();
            if self.lab_bbr_head_credit && m.in_recovery()
                && let (Some(after), Some(window)) = (self.lab_bbr_head_credit_after, self.lab_recovery_window_at(_now))
                && after > _now
                && Self::lab_head_credit_pick(m, self.local_seq_no, self.remote_win_len, window,
                    self.remote_mss, after, None).is_some()
            {
                return PollAt::Time(due.map_or(after, |at| at.min(after)));
            }
            return due.map_or(PollAt::Ingress, PollAt::Time);
        }
        PollAt::Ingress
    }

    pub fn set_lab_tlp(&mut self, enabled: bool) {
        self.lab_tlp = LabTlp {
            enabled,
            ..LabTlp::default()
        };
    }

    pub fn lab_tlp_counts(&self) -> [u64; 3] {
        [
            self.lab_tlp.new_probes,
            self.lab_tlp.retrans_probes,
            self.lab_tlp.loss_signals,
        ]
    }

    #[cfg(feature = "alloc")]
    fn lab_recovery_probe_delay(&self) -> Option<Duration> {
        tcp_time::recovery_probe_delay_us(self.rtte.have_measurement,self.rtte.srtt,
            self.rtte.min_sample_us,self.lab_mature.as_ref().and_then(|m|m.model_min_rtt()))
            .map(Duration::from_micros)
    }

    // When the application has finished its current flight, RACK may no
    // longer receive later-send evidence for a lost repair. Probe the actual
    // outstanding head once after two measured RTTs, not the SACKed tail.
    // The ordinary RTO remains armed and ordinary repairs always have priority.
    fn lab_recovery_tail_probe(&self) -> Option<(TcpSeqNumber, usize, Instant)> {
        #[cfg(feature = "alloc")]
        {
            let Timer::Retransmit { expires_at } = self.timer else { return None; };
            if !self.lab_tlp.enabled || self.lab_brutal.is_none() || !self.lab_mature_head()
                || self.pending_fast_retransmit
                || self.lab_pending_repair != 0 || self.lab_tx_unsent() != 0 {
                return None;
            }
            let delay = self.lab_recovery_probe_delay()?;
            let m = self.lab_mature.as_ref()?;
            if m.has_loss() || m.waiting_for_rto_head() { return None; }
            if let Some(p) = self.lab_tlp.recovery_probes.front() {
                return transport_before_rto(p.due,expires_at).then_some((p.seq,p.len,p.due));
            }
            if self.lab_tlp.recovery_probe_head == Some(self.local_seq_no) { return None; }
            let (seq, len, sent) = m.recovery_tail_head(self.local_seq_no, self.remote_win_len)?;
            let at=transport_deadline(sent,delay)?;
            return transport_before_rto(at,expires_at).then_some((seq,len,at));
        }
        #[cfg(not(feature = "alloc"))]
        None
    }

    /// A FIN that is the sole outstanding sequence number should not wait
    /// for a payload RTO that has backed off repeatedly on a lossy path.
    /// Send one additional control-only probe per ordinary FIN transmission;
    /// the original retransmit timer remains armed and takes precedence.
    fn lab_fin_probe_deadline(&self) -> Option<Instant> {
        #[cfg(feature = "alloc")]
        if self.lab_tlp.enabled && self.lab_brutal.is_some()
            && self.controlled_peer_sack_active()
            && matches!(self.state, State::FinWait1 | State::Closing | State::LastAck)
            && self.tx_queued() == 0
            && self.flight_size() == 1
            && self.remote_win_len != 0
        {
            return self.lab_tlp.fin_probe_at;
        }
        None
    }

    fn lab_tlp_deadline(&self) -> Option<Instant> {
        if let Some((_, _, at)) = self.lab_recovery_tail_probe() {
            return Some(at);
        }
        if self.lab_waiting_rto_head() {
            return None;
        }
        let t = &self.lab_tlp;
        let Timer::Retransmit { expires_at } = self.timer else {
            return None;
        };
        if !t.enabled
            || !self.state.payload_tx()
            || !self.remote_has_sack
            || self.pending_fast_retransmit
            || self.lab_pending_repair != 0
            || self.lab_recovery_end.is_some()
            || self.lab_mature_in_recovery()
            || t.recovery_end.is_some()
            || t.sacked_end.is_some()
            || self.lab_board.len != 0
            || t.probe.is_some()
            || !self.rtte.have_measurement
            || self.rtte.sample_count <= t.last_sample
            || self.remote_win_len == 0
            || self.local_seq_no >= self.remote_last_seq
        {
            return None;
        }
        let (last_start, last_end) = t.tail?;
        if last_end != self.remote_last_seq.min(self.local_seq_no + self.tx_queued()) {
            return None;
        }
        let in_flight = self.flight_size();
        let have_new = self.tx_queued() > in_flight && self.remote_win_len > in_flight
            && self.lab_sparse_new_segment_budget() != 0;
        if !have_new && self.remote_win_len < in_flight {
            return None; // do not probe outside a shrunken receive window
        }
        let mut delay = Duration::from_millis((u64::from(self.rtte.srtt) * 2).max(1));
        if self.local_seq_no >= last_start {
            delay += LAB_TLP_ACK_DELAY;
        }
        let at=transport_deadline(t.anchor?,delay)?;
        // Preserve this stack's RTO at ties / until a valid RTT exists.
        transport_before_rto(at,expires_at).then_some(at)
    }

    fn lab_rack_deadline(&self) -> Option<(Instant, usize)> {
        if self.lab_waiting_rto_head() {
            return None;
        }
        if self.lab_mature_head() {
            return None;
        }
        if self.lab_rack_enabled
            && self.lab_board_enabled
            && self.remote_has_sack
            && self.state.payload_tx()
            && self.remote_win_len > 0
            && self.tx_queued() != 0
            && !self.pending_fast_retransmit
            && self.lab_pending_repair == 0
            && matches!(self.timer, Timer::Retransmit { .. })
        {
            self.lab_rack.deadline(self.local_seq_no)
        } else {
            None
        }
    }

    fn lab_sack_hint(
        &mut self,
        ack: TcpSeqNumber,
        end: TcpSeqNumber,
        ranges: [Option<(u32, u32)>; 3],
        slot: usize,
    ) -> usize {
        if self.lab_board_enabled {
            let size = self.lab_board.oldest_hole(ack, end, self.remote_mss);
            let snapshot = lab_oldest_hole(ack, end, ranges, self.remote_mss);
            if size != snapshot {
                self.lab_board_changed[slot] += 1;
            }
            if size != 0 && snapshot == 0 {
                self.lab_board_extra[slot] += 1;
            }
            size
        } else {
            lab_oldest_hole(ack, end, ranges, self.remote_mss)
        }
    }

    pub fn lab_sack_start_counts(&self) -> [u64; 2] {
        [self.lab_sack_starts, self.lab_window_update_evidence]
    }

    pub fn lab_recovery_counts(&self) -> [u64; 3] {
        self.lab_recovery_counts
    }

    pub(crate) fn process(
        &mut self,
        cx: &mut Context,
        ip_repr: &IpRepr,
        repr: &TcpRepr,
    ) -> Option<(IpRepr, TcpRepr<'static>)> {
        debug_assert!(self.accepts(cx, ip_repr, repr));
        #[cfg(feature = "repair-fec-experiment")]
        if repr.control == TcpControl::Fec {
            return self.fec_receive(cx, ip_repr, repr);
        }

        #[cfg(feature = "repair-fec-experiment")]
        if crate::rx_trace::enabled() && self.state.payload_tx() && let Some(ack)=repr.ack_number {
            let mut any=false;
            for (lo,hi) in repr.sack_ranges.iter().flatten(){any=true;crate::rx_trace::event('L',ack.0 as u32,*lo as usize,*hi as usize);}
            if !any{crate::rx_trace::event('L',ack.0 as u32,0,0);}
        }
        let was_payload_tx = self.state.payload_tx();
        // Consider how much the sequence number space differs from the transmit buffer space.
        let (sent_syn, sent_fin) = match self.state {
            // In SYN-SENT or SYN-RECEIVED, we've just sent a SYN.
            State::SynSent | State::SynReceived => (true, false),
            // In FIN-WAIT-1, LAST-ACK, or CLOSING, we've just sent a FIN.
            State::FinWait1 | State::LastAck | State::Closing => (false, true),
            // In all other states we've already got acknowledgements for
            // all of the control flags we sent.
            _ => (false, false),
        };
        let mut ack_len = 0;
        let mut ack_of_fin = false;
        let mut ack_all = false;
        let mut old_ack = false;

        // Reject unacceptable acknowledgements before any cache, receipt,
        // congestion-control, or connection state can be mutated.
        match (self.state, repr.control, repr.ack_number) {
            // An RST received in response to initial SYN is acceptable if it acknowledges
            // the initial SYN.
            (State::SynSent, TcpControl::Rst, None) => {
                net_debug!("unacceptable RST (expecting RST|ACK) in response to initial SYN");
                return None;
            }
            (State::SynSent, TcpControl::Rst, Some(ack_number)) => {
                if !handshake::syn_ack_admitted(self.local_syn_emitted,self.local_seq_no.0,ack_number.0) {
                    net_debug!("unacceptable RST|ACK in response to initial SYN");
                    return None;
                }
            }
            // Any other RST need only have a valid sequence number.
            (_, TcpControl::Rst, _) => (),
            // The initial SYN cannot contain an acknowledgement.
            (State::Listen, _, None) => (),
            // This case is handled in `accepts()`.
            (State::Listen, _, Some(_)) => unreachable!(),
            // SYN|ACK in the SYN-SENT state must have the exact ACK number.
            (State::SynSent, TcpControl::Syn, Some(ack_number)) => {
                if !self.local_syn_emitted {return None;}
                if !handshake::syn_ack_admitted(self.local_syn_emitted,self.local_seq_no.0,ack_number.0) {
                    net_debug!("unacceptable SYN|ACK in response to initial SYN");
                    return Some(Self::rst_reply(ip_repr, repr));
                }
                ack_all = self.remote_last_seq <= ack_number;
            }
            // TCP simultaneous open.
            // This is required by RFC 9293, which states "A TCP implementation MUST support
            // simultaneous open attempts (MUST-10)."
            (State::SynSent, TcpControl::Syn, None) => (),
            // ACKs in the SYN-SENT state are invalid.
            (State::SynSent, TcpControl::None, Some(ack_number)) => {
                // If the sequence number matches, ignore it instead of RSTing.
                // I'm not sure why, I think it may be a workaround for broken TCP
                // servers, or a defense against reordering. Either way, if Linux
                // does it, we do too.
                if ack_number == self.local_seq_no + 1 {
                    net_debug!(
                        "expecting a SYN|ACK, received an ACK with the right ack_number, ignoring."
                    );
                    return None;
                }

                net_debug!(
                    "expecting a SYN|ACK, received an ACK with the wrong ack_number, sending RST."
                );
                return Some(Self::rst_reply(ip_repr, repr));
            }
            // Anything else in the SYN-SENT state is invalid.
            (State::SynSent, _, _) => {
                net_debug!("expecting a SYN|ACK");
                return None;
            }
            // Every packet after the initial SYN must be an acknowledgement.
            (_, _, None) => {
                net_debug!("expecting an ACK");
                return None;
            }
            // ACK in the SYN-RECEIVED state must have the exact ACK number, or we RST it.
            (State::SynReceived, _, Some(ack_number)) => {
                if !self.local_syn_emitted {return None;}
                if !handshake::syn_ack_admitted(self.local_syn_emitted,self.local_seq_no.0,ack_number.0) {
                    net_debug!("unacceptable ACK in response to SYN|ACK");
                    return Some(Self::rst_reply(ip_repr, repr));
                }
                ack_all = self.remote_last_seq <= ack_number;
            }
            // The queue includes unsent bytes. Only the actual sent
            // frontier, including a previously emitted RTO suffix or persist
            // probe, can authorize freeing the acknowledged prefix.
            (_, _, Some(ack_number)) => {
                let high = self.tx_sent_frontier();
                match self.local_seq_no.cumulative_ack(high, ack_number, self.tx_queued(), sent_fin) {
                    CumulativeAck::Old => {
                        net_debug!("old ACK {} below {}", ack_number, self.local_seq_no);
                        // The ACK concerns the reverse stream only. A reordered
                        // segment may still contain new in-window bytes in the
                        // forward stream. Ignore its stale ACK, SACK and window
                        // feedback, but preserve normal receive validation.
                        if matches!(self.state, State::Established | State::FinWait1 | State::FinWait2)
                            && matches!(repr.control, TcpControl::None | TcpControl::Psh | TcpControl::Fin)
                            && (!repr.payload.is_empty() || repr.control == TcpControl::Fin)
                        {
                            old_ack = true;
                        } else {
                            return None;
                        }
                    }
                    CumulativeAck::Invalid => {
                        net_debug!("unacceptable ACK {} outside sent range {}..{}", ack_number, self.local_seq_no, high);
                        return self.challenge_ack_reply(cx, ip_repr, repr);
                    }
                    CumulativeAck::Valid { bytes, fin, all } => {
                        ack_len = bytes;
                        ack_of_fin = fin;
                        ack_all = all;
                    }
                }
            }
        }

        #[cfg(feature="alloc")]
        if ack_len>0 && self.lab_sparse_tx.as_ref().is_some_and(|q|
            !q.cumulative_origin_matches(self.local_seq_no))
        {
            self.abort();
            return None;
        }

        #[cfg(feature = "repair-fec-experiment")]
        if !repr.payload.is_empty() {
            crate::rx_trace::event(
                'R',
                repr.seq_number.0 as u32,
                repr.payload.len(),
                self.rx_window(),
            );
        }
        let window_start = self.remote_seq_no + self.rx_len();
        let window_end = if let Some(last_ack) = self.remote_last_ack {
            last_ack + ((self.remote_last_win as usize) << self.remote_win_shift)
        } else {
            window_start
        };
        // RFC 5961 §3.2: only the exact cumulative receive edge authorizes
        // a synchronized reset. Challenge an in-window nonexact sequence;
        // never consider payload overlap or mutate receipt history first.
        if repr.control == TcpControl::Rst && !matches!(self.state, State::Listen | State::SynSent) {
            match window_start.reset_admission(window_end, repr.seq_number) {
                ResetAdmission::Drop => return None,
                ResetAdmission::Challenge => return self.challenge_ack_reply(cx, ip_repr, repr),
                ResetAdmission::Accept => (),
            }
        }
        let (payload, payload_offset, fin_eligible) = match self.state {
            // In LISTEN and SYN-SENT states, we have not yet synchronized with the remote end.
            State::Listen | State::SynSent => (&[][..], 0, false),
            _ if repr.control == TcpControl::Rst => (&[][..], 0, false),
            _ => {
                // Compare in one ACK-relative sequence coordinate system.
                // In particular, never advance FIN over a clipped suffix.
                if let Some((lo, hi, offset, fin)) =
                    window_start.receive_clip(window_end, repr.seq_number, repr.payload.len())
                {
                    #[cfg(feature = "repair-fec-experiment")]
                    if lo != 0 || hi != repr.payload.len() {
                        crate::rx_trace::event(
                            'C',
                            repr.seq_number.0 as u32,
                            lo,
                            repr.payload.len() - hi,
                        );
                    }
                    self.local_rx_last_seq = Some(repr.seq_number);
                    (&repr.payload[lo..hi], offset, fin)
                } else {
                    #[cfg(feature = "repair-fec-experiment")]
                    if !repr.payload.is_empty() {
                        crate::rx_trace::event(
                            'O',
                            repr.seq_number.0 as u32,
                            repr.payload.len(),
                            window_start.0 as u32 as usize,
                        );
                    }
                    net_debug!("segment {} outside receive window {}..{}, will send ACK",
                        repr.seq_number, window_start, window_end);
                    // If we're in the TIME-WAIT state, restart the TIME-WAIT timeout, since
                    // the remote end may not have realized we've closed the connection.
                    if self.state == State::TimeWait {
                        self.timer.set_for_close(cx.now());
                    }

                    // Segments carrying data are exempt from challenge ACK rate
                    // limiting: an out-of-window data segment is a retransmission
                    // whose ACK was lost, or a window probe, and per RFC 9293
                    // (3.10.7.4, 3.8.6.1) it should elicit an ACK so the remote
                    // can make progress. Withholding these ACKs strands the
                    // remote in retransmission backoff or persist state. The
                    // rate limit exists to break ACK loops between desynced
                    // peers, and exempting data segments cannot sustain such a
                    // loop: the remote paces them with its retransmission and
                    // persist timers, and the data it may send in response to a
                    // duplicate ACK of ours (fast recovery) is bounded by its
                    // send window, which never advances during a desync.
                    //
                    // The exemption covers FIN (a retransmitted final segment is
                    // the same lost-ACK situation) but not SYN: a SYN in a
                    // synchronized state is a challenge ACK situation (RFC 5961
                    // 4.2), and challenge ACKs should be throttled (RFC 5961 7).
                    // One per second is ample for a restarted peer to complete
                    // the challenge exchange, since it retransmits its SYN on
                    // its own timer.
                    if !repr.payload.is_empty()
                        && matches!(
                            repr.control,
                            TcpControl::None | TcpControl::Psh | TcpControl::Fin
                        )
                    {
                        return Some(self.ack_reply(ip_repr, repr));
                    }

                    return self.challenge_ack_reply(cx, ip_repr, repr);
                }
            }
        };

        // Disregard control flags we don't care about or shouldn't act on yet.
        let mut control = repr.control;
        control = control.quash_psh();

        // Capture the receive admission decision BEFORE a FIN changes the
        // state. Its own payload may complete the stream, but later packets
        // must never extend it. Keep processing the incoming ACK independently
        // so the reverse direction can continue after a half-close.
        let requested_fin = control == TcpControl::Fin;
        let eligible_fin = requested_fin
            && fin_eligible
            && receive_fits(self.rx_window(), payload_offset, payload.len())
            && !self.assembler.has_data_after(payload.len())
            && self.rx_reserve_experimental(payload_offset,payload.len());
        let (admit_payload, accept_fin) =
            rx_lifecycle::plan(&self.rx_lifetime, requested_fin, eligible_fin);
        if requested_fin && !accept_fin {
            tcp_trace!("ignoring FIN without complete in-window payload, or after EOF");
            control = TcpControl::None;
        }

        // Validate and update the state.
        match (self.state, control) {
            // RSTs are not accepted in the LISTEN state.
            (State::Listen, TcpControl::Rst) => return None,

            // RSTs in SYN-RECEIVED flip the socket back to the LISTEN state.
            // Here we need to additionally check `listen_endpoint`, because we want to make sure
            // that SYN-RECEIVED was actually converted from the LISTEN state (another possible
            // reason is TCP simultaneous open).
            (State::SynReceived, TcpControl::Rst) if self.listen_endpoint.port != 0 => {
                tcp_trace!("received RST");
                let endpoint=self.listen_endpoint;
                self.reset();
                self.listen_endpoint=endpoint;
                self.set_state(State::Listen);
                return None;
            }

            // RSTs in any other state close the socket.
            (_, TcpControl::Rst) => {
                tcp_trace!("received RST");
                self.retire_transport();
                return None;
            }

            // SYN packets in the LISTEN state change it to SYN-RECEIVED.
            (State::Listen, TcpControl::Syn) => {
                tcp_trace!("received SYN");
                self.apply_syn_options(repr);

                self.tuple = Some(Tuple {
                    local: IpEndpoint::new(ip_repr.dst_addr(), repr.dst_port),
                    remote: IpEndpoint::new(ip_repr.src_addr(), repr.src_port),
                });
                #[cfg(feature = "alloc")]
                self.seed_brutal_from_interface(cx);
                self.local_seq_no = Self::random_seq_no(cx);
                self.remote_seq_no = repr.seq_number + 1;
                self.remote_last_seq = self.local_seq_no;
                self.tx_saved_high = None;
                self.set_state(State::SynReceived);
                self.timer.set_for_idle(cx.now(), self.keep_alive);
            }

            // ACK packets in the SYN-RECEIVED state change it to ESTABLISHED.
            (State::SynReceived, TcpControl::None) => {
                self.set_state(State::Established);
                #[cfg(feature = "alloc")]
                if !self.activate_controlled_peer_sack(cx, ip_repr) {return None;}
            }

            // SYN|ACK packets in the SYN-SENT state change it to ESTABLISHED.
            // SYN packets in the SYN-SENT state change it to SYN-RECEIVED.
            (State::SynSent, TcpControl::Syn) => {
                if repr.ack_number.is_some() {
                    tcp_trace!("received SYN|ACK");
                } else {
                    tcp_trace!("received SYN");
                }
                self.apply_syn_options(repr);

                self.remote_seq_no = repr.seq_number + 1;
                self.remote_last_seq = if self.local_syn_emitted {self.local_seq_no+1} else {self.local_seq_no};
                self.remote_last_ack = Some(repr.seq_number);
                if repr.ack_number.is_some() {
                    self.set_state(State::Established);
                    #[cfg(feature = "alloc")]
                    if !self.activate_controlled_peer_sack(cx, ip_repr) {return None;}
                } else {
                    self.set_state(State::SynReceived);
                }
            }

            (State::Established, TcpControl::None) => {}

            // These are the four receive-open states in which a FIN can
            // complete the incoming stream. The executable transition table
            // also distinguishes simultaneous close with or without ACK of
            // our own FIN.
            (state @ (State::SynReceived | State::Established | State::FinWait1 | State::FinWait2), TcpControl::Fin) => {
                let next = rx_lifecycle::fin_transition(state, ack_of_fin);
                self.finish_receive();
                self.set_state(next);
                #[cfg(feature="alloc")]
                if state==State::SynReceived && !self.activate_controlled_peer_sack(cx,ip_repr) {return None;}
                if next == State::TimeWait {
                    self.timer.set_for_close(cx.now());
                }
            }

            // ACK packets in FIN-WAIT-1 state change it to FIN-WAIT-2, if we've already
            // sent everything in the transmit buffer. If not, they reset the retransmit timer.
            (State::FinWait1, TcpControl::None) => {
                if ack_of_fin {
                    self.set_state(State::FinWait2);
                }
            }

            (State::FinWait2, TcpControl::None) => {}

            // ACK packets in CLOSING state change it to TIME-WAIT.
            (State::Closing, TcpControl::None) => {
                if ack_of_fin {
                    self.set_state(State::TimeWait);
                    self.timer.set_for_close(cx.now());
                }
            }

            (State::CloseWait, TcpControl::None) => {}

            (State::TimeWait, TcpControl::None) if !admit_payload
                && (!repr.payload.is_empty() || requested_fin) =>
            {
                return Some(self.ack_reply(ip_repr, repr));
            }

            // ACK packets in LAST-ACK state change it to CLOSED.
            (State::LastAck, TcpControl::None) => {
                if ack_of_fin {
                    // Clear the remote endpoint, or we'll send an RST there.
                    self.set_state(State::Closed);
                    self.tuple = None;
                } else if ack_len == 0 && self.tx_queued() == 0 {
                    // FIN-only duplicate ACK; there is no payload left to recover.
                    // Per RFC 9293 (3.10.7.4), send a challenge ACK.
                    return self.challenge_ack_reply(cx, ip_repr, repr);
                }
                // Partial ACK: fall through to advance SND.UNA normally.
            }

            _ => {
                net_debug!("unexpected packet {}", repr);
                return None;
            }
        }

        // FIN consumes sequence space, not payload. Finish the journal even
        // when this ACK changes FIN-WAIT-1 to FIN-WAIT-2 or CLOSING to TIME-WAIT.
        let payload_tx = was_payload_tx || self.state.payload_tx();
        let payload_end = self.remote_last_seq.min(self.local_seq_no + self.tx_queued());
        #[cfg(feature="alloc")]
        let emitted_payload_end=self.tx_sent_frontier().min(self.local_seq_no+self.tx_queued());
        // Share a single bounded receipt admission decision. Use the
        // retransmit cursor's payload edge (conservative across non-preserving
        // RTO, where the recovery journal may have been discarded). A
        // cumulative ACK may still validly advance beyond this cursor.
        let accepted_ack = if old_ack { None } else { repr.ack_number };
        let data_ack = accepted_ack.map(|ack| ack - usize::from(ack_of_fin));
        let (receipts, receipt_offsets) = if self.remote_has_sack && payload_tx && !sent_syn {
            data_ack.map_or(([None; 3], [None; 3]),
                |ack| ack.filter_receipts(payload_end, repr.sack_ranges))
        } else { ([None; 3], [None; 3]) };
        #[cfg(feature = "repair-fec-experiment")]
        if crate::rx_trace::enabled() && payload_tx && !sent_syn && let Some(ack)=data_ack {
            let mut any=false;
            for (lo,hi) in receipts.iter().flatten() {any=true;crate::rx_trace::event('K',ack.0 as u32,*lo as usize,*hi as usize);}
            if !any {crate::rx_trace::event('K',ack.0 as u32,0,0);}
        }
        // Only a valid first-block D-SACK is additional recovery evidence;
        // it is deliberately absent from the delivery and release inputs.
        let mut recovery_reports = receipts;
        if self.remote_has_sack && let (Some(ack), Some((lo, hi))) = (data_ack, repr.sack_ranges[0])
            && ack.duplicate_offsets(lo, hi).is_some()
        {
            recovery_reports[0] = Some((lo, hi));
        }
        #[cfg(feature = "alloc")]
        let mut brutal_delivered = ack_len as u64;
        #[cfg(feature = "alloc")]
        let mut auto_feedback = None;

        // Update remote state.
        self.remote_last_ts = Some(cx.now());

        // RFC 1323: The window field (SEG.WND) in the header of every incoming segment, with the
        // exception of SYN segments, is left-shifted by Snd.Wind.Scale bits before updating SND.WND.
        let scale = match repr.control {
            TcpControl::Syn => 0,
            _ => self.remote_win_scale.unwrap_or(0),
        };
        let new_remote_win_len = (repr.window_len as usize) << (scale as usize);
        let is_window_update = !old_ack && new_remote_win_len != self.remote_win_len;
        if !old_ack {
            self.remote_win_len = new_remote_win_len;
            self.congestion_controller
                .inner_mut()
                .set_remote_window(new_remote_win_len);
        }

        #[cfg(feature = "alloc")]
        if payload_tx && !sent_syn {
            if let (Some(obs), Some(ack)) = (self.lab_delivery.as_mut(), data_ack) {
                let (before, prior_flight, _) = obs.feedback();
                obs.ack(ack, receipts, cx.now());
                brutal_delivered = obs.feedback().0.saturating_sub(before);
                if self.lab_brutal.as_ref().is_some_and(|b| b.has_wire_cost()) {
                    let (delivered, flight, sample) = obs.feedback();
                    if sample.is_some() || delivered > before || ack_len > 0 {
                        let prior_flight = self.lab_mature.as_ref()
                            .filter(|m| m.has_head(self.local_seq_no))
                            .map_or(prior_flight, |m| m.pipe() as u64);
                        auto_feedback = Some((delivered, sample, prior_flight, flight));
                    }
                }
                if let Some(b) = self.lab_bbr.as_mut() {
                    let (delivered, mut flight, sample) = obs.feedback();
                    if b.defer_loss_plateau {
                        b.startup_repair_rtt = self.lab_mature.as_ref().and_then(|m| m.repair_rtt());
                    }
                    if b.conserve_recovery_window {
                        if let Some(m) = self.lab_mature.as_ref()
                            .filter(|m| m.in_recovery() && m.has_head(self.local_seq_no))
                        {
                            flight = flight.min((m.pipe() as u64).saturating_sub(delivered.saturating_sub(before)));
                        }
                    }
                    b.ack(
                        cx.now(),
                        delivered,
                        delivered.saturating_sub(before),
                        sample,
                        flight as usize,
                        self.remote_mss,
                        self.rtte.srtt,
                    );
                    if b.ack_retime && delivered > before {
                        self.lab_pacer.accelerate_on_ack(cx.now(), b.rate(self.remote_mss, self.rtte.srtt), self.rtte.srtt);
                    }
                    if b.snap(self.remote_mss, self.rtte.srtt)[0] == 3 {
                        obs.probe_limited();
                    }
                }
            }
        }
        if ack_len > 0 {
            #[cfg(feature = "std")]
            if let Some(r) = &mut self.experimental_repair_reads { r.acknowledge(ack_len); }
            // Dequeue acknowledged octets.
            debug_assert!(self.tx_queued() >= ack_len);
            tcp_trace!(
                "tx buffer: dequeueing {} octets (now {})",
                ack_len,
                self.tx_queued() - ack_len
            );
            #[cfg(feature = "std")]
            let tiered_retired=if let Some(q)=self.experimental_tiered_tx.as_mut(){q.retire(ack_len);true}else{false};
            #[cfg(not(feature = "std"))]
            let tiered_retired=false;
            #[cfg(feature = "alloc")]
            if let Some(q) = self.lab_sparse_tx.as_mut() { q.release(ack_len); }
            else if !tiered_retired { self.tx_buffer.dequeue_allocated(ack_len); }
            #[cfg(not(feature = "alloc"))]
            self.tx_buffer.dequeue_allocated(ack_len);
            #[cfg(feature = "alloc")]
            if let Some(q) = self.lab_owned_tx.as_mut() { q.release(ack_len); }

            // There's new room available in tx_buffer, wake the waiting task if any.
            #[cfg(feature = "async")]
            self.tx_waker.wake();
        }

        if let Some(ack_number) = accepted_ack {
            if self.lab_tlp.enabled
                && payload_tx
                && self.lab_tlp.ack(
                    cx.now(),
                    self.local_seq_no,
                    self.remote_last_seq,
                    ack_number,
                    repr,
                    recovery_reports,
                    is_window_update,
                )
            {
                let in_flight = self.flight_size();
                self.congestion_controller
                    .inner_mut()
                    .on_loss(cx.now(), in_flight);
                self.lab_bbr_loss(in_flight, false);
            }
            // TODO: When flow control is implemented,
            // refractor the following block within that implementation

            match self.local_rx_last_ack {
                // Duplicate ACK if payload empty and ACK doesn't move send window ->
                // Increment duplicate ACK count, notify congestion controller and
                // set for retransmit if we just received the third duplicate ACK
                Some(last_rx_ack)
                    if repr.payload.is_empty()
                        && last_rx_ack == ack_number
                        && ack_number < self.remote_last_seq
                        && !is_window_update =>
                {
                    // Increment duplicate ACK count
                    self.local_rx_dup_acks = self.local_rx_dup_acks.saturating_add(1);

                    net_debug!(
                        "received duplicate ACK for seq {} (duplicate nr {}{})",
                        ack_number,
                        self.local_rx_dup_acks,
                        if self.local_rx_dup_acks == u8::MAX {
                            "+"
                        } else {
                            ""
                        }
                    );

                    if self.local_rx_dup_acks == 3 && !self.lab_model_mature_fast_head() {
                        self.timer.set_for_fast_retransmit();
                        net_debug!("started fast retransmit");
                    }

                    // Notify of duplicate ACK
                    let in_flight = self.flight_size();
                    self.congestion_controller.inner_mut().on_dup_ack(
                        cx.now(),
                        self.remote_mss,
                        in_flight,
                    );
                }

                // No duplicate ACK means we reset the duplicate ACK count
                // and notify the congestion controller of the fresh ACK
                _ => {
                    if self.local_rx_dup_acks > 0 {
                        self.local_rx_dup_acks = 0;
                        net_debug!("reset duplicate ACK count");
                    }
                    self.local_rx_last_ack = Some(ack_number);

                    // Notify of fresh ACK
                    self.rtte.on_ack(cx.now(), ack_number);
                    let new_flight_size = self.flight_size().saturating_sub(ack_len);
                    self.congestion_controller.inner_mut().on_ack(
                        cx.now(),
                        ack_len,
                        new_flight_size,
                        &self.rtte,
                    );
                }
            };

            // We've processed everything in the incoming segment, so advance the local
            // sequence number past it.
            if self.lab_board_enabled && payload_tx && !sent_syn && self.remote_has_sack {
                let data_ack = ack_number - usize::from(ack_of_fin);
                self.lab_board
                    .observe_offsets(data_ack, payload_end, receipt_offsets);
                #[cfg(feature="alloc")]
                if self.lab_sparse_tx.as_ref().is_some_and(|q|
                    !q.receipt_board_matches(&self.lab_board,data_ack,emitted_payload_end))
                {
                    // An inconsistent origin cannot authorize release or
                    // recovery evidence. Fail this connection, not another.
                    self.abort();
                    return None;
                }
                #[cfg(feature = "alloc")]
                if let Some(m) = self.lab_mature.as_mut() {
                    if m.head_rescue {
                        m.rwnd_stall = self.remote_win_len != 0
                            && (self.remote_last_seq - ack_number.min(self.remote_last_seq))
                                >= self.remote_win_len * 9 / 10;
                    }
                    m.acknowledge_shared(
                        data_ack,
                        self.local_seq_no,
                        cx.now(),
                        &self.lab_board,
                        recovery_reports,
                        self.remote_mss,
                        self.lab_delivery.as_deref().filter(|obs| !m.renegable_replay_on_rto && obs.shares_receipts()),
                        self.tsval_generator.is_none() && repr.timestamp.is_none(),
                    );
                }
                #[cfg(feature = "alloc")]
                if let Some(q) = self.lab_sparse_tx.as_mut().filter(|q|q.enabled) {
                    let action=self.lab_mature.as_ref().map_or(
                        if q.has_freed_holes() {lab_mature::ReceiptRecovery::Abort}
                        else {lab_mature::ReceiptRecovery::Keep},
                        |m|m.receipt_recovery(data_ack,emitted_payload_end,q.has_freed_holes()));
                    match action {
                        lab_mature::ReceiptRecovery::Abort=>{
                            self.abort();
                            return None;
                        }
                        lab_mature::ReceiptRecovery::Keep=>(),
                        lab_mature::ReceiptRecovery::Reclaim=>{
                            if q.selective_release(&self.lab_board) {
                                #[cfg(feature = "async")]
                                self.tx_waker.wake();
                            }
                        }
                    }
                }
                if self.lab_rack_enabled {
                    self.lab_rack.ack(
                        cx.now(),
                        data_ack,
                        &self.lab_board,
                        receipts.iter().any(Option::is_some),
                    );
                }
            }
            if (self.lab_sack_followup || self.lab_sack_start) && ack_len > 0 {
                self.lab_pending_repair = 0;
                if let Some(end) = self.lab_recovery_end {
                    if ack_number >= end {
                        self.lab_recovery_end = None;
                    } else if self.lab_sack_followup
                        && !self.lab_mature_head()
                        && payload_tx
                        && self.remote_has_sack
                        && self.remote_win_len > 0
                    {
                        self.lab_pending_repair =
                            self.lab_sack_hint(ack_number, end, receipts, 1);
                    }
                }
            }
            #[cfg(feature = "alloc")]
            if let (Some(b), Some(m)) = (self.lab_brutal.as_mut(), self.lab_mature.as_ref()) {
                if let Some((delivered, _, _, sampled_flight)) = auto_feedback {
                    let rtt=self.rtte.min_sample_us.or_else(||m.model_min_rtt()).unwrap_or(0);
                    b.observe_fixed_wire_cost(cx.now(), delivered.saturating_add(sampled_flight),
                        self.lab_pacer.wire_bytes, rtt, self.remote_mss);
                }
                if let (Some(auto), Some((delivered, sample, prior_flight, sampled_flight))) =
                    (b.auto.as_mut(), auto_feedback)
                {
                    // The recovery journal now includes this ACK and excludes
                    // declared losses. The sampler's unique-sent minus delivered
                    // still includes holes awaiting repair, so it is only a fallback.
                    let flight = if ack_number >= self.remote_last_seq {
                        0
                    } else if m.has_head(ack_number) {
                        m.pipe() as u64
                    } else {
                        sampled_flight
                    };
                    let before = auto.history_state();
                    let auto_rtt=self.rtte.min_sample_us.or_else(||m.model_min_rtt()).unwrap_or(0);
                    // unique sent = uniquely delivered + outstanding unique bytes.
                    // The pacer counter includes all charged data/repair/parity
                    // wire bytes even when they do not consume sequence space.
                    auto.observe_wire_cost(cx.now(), delivered.saturating_add(sampled_flight),
                        self.lab_pacer.wire_bytes, auto_rtt, self.remote_mss);
                    if let Some(sample) = sample {
                        auto.observe(cx.now(), lab_brutal_auto::Feedback {
                            delivered, sample, prior_flight, flight, transport_rtt_us: auto_rtt,
                            lost: m.declared_loss_bytes,
                        });
                    } else {
                        auto.drain_on_ack(cx.now(), flight, auto_rtt, m.declared_loss_bytes);
                    }
                    let after = auto.history_state();
                    if let Some(tuple) = self.tuple {
                        if after.0 != before.0 && after.1 != 0 {
                            cx.remember_brutal_path_bandwidth(tuple.local.addr, tuple.remote.addr, after.1);
                        }
                        if after.0 != before.0
                            && let Some(shared) = cx.brutal_path_bandwidth(tuple.local.addr, tuple.remote.addr)
                        {
                            auto.remember_path_peak(shared);
                        }
                    }
                }
                b.observe(cx.now(), brutal_delivered, m.declared_loss_bytes, self.remote_mss);
                if b.has_wire_cost() && matches!(self.lab_pacer.mode, LabPacing::Fixed(_)) {
                    // Apply the new target before selecting the next data or repair.
                    // Kernel-scheduled bytes already own their previous slots.
                    if self.lab_pacer.kernel_timing {
                        self.lab_pacer.mode = LabPacing::Fixed(b.rate());
                    } else {
                        self.lab_pacer.update_wire_rate(cx.now(), b.rate());
                    }
                }
                b.head_copy.on_cumulative_ack(ack_number, cx.now());
            }
            // Keep the actual sent high-water mark across RTO cursor
            // rewinds. Never retransmit a prefix just released by this ACK.
            if sent_syn {
                // SYN acknowledgments retain the exact handshake rule.
                self.remote_last_seq = self.remote_last_seq.max(ack_number);
                self.tx_saved_high = None;
            } else {
                (self.remote_last_seq, self.tx_saved_high) = self.local_seq_no.advance_tx_cursor(
                    self.remote_last_seq, self.tx_saved_high, ack_number,
                );
            }
            #[cfg(feature = "repair-fec-experiment")]
            self.fec_refresh_loss(cx.now());
            #[cfg(feature = "repair-fec-experiment")]
            if let Some(fec) = self.fec_send.as_mut() {
                fec.ack(sent_syn, ack_len);
            }
            #[cfg(feature = "repair-fec-experiment")]
            if sent_syn && self.state == State::Established {
                if let Some(c) = self.fec_carrier.as_mut() {
                    c.start(ack_number, self.remote_seq_no);
                }
            }
            #[cfg(feature = "repair-fec-experiment")]
            if !sent_syn && ack_len>0 && (ack_number.0 as u32)>>16 != (self.local_seq_no.0 as u32)>>16
                && crate::rx_trace::phases_enabled() {
                crate::rx_trace::phase_event('A',ack_number.0 as u32,ack_len,self.tx_queued());
            }
            self.local_seq_no = ack_number;
        }

        // update last remote tsval
        if let Some(timestamp) = repr.timestamp {
            self.last_remote_tsval = timestamp.tsval;
        }

        // update timers.
        match self.timer {
            Timer::Retransmit { .. } | Timer::FastRetransmit => {
                if ack_all {
                    // RFC 6298: (5.2) ACK of all outstanding data turn off the retransmit timer.
                    self.timer.set_for_idle(cx.now(), self.keep_alive);
                } else if ack_len > 0 {
                    // (5.3) ACK of new data in ESTABLISHED state restart the retransmit timer.
                    let rto = self.rtte.retransmission_timeout();
                    self.timer.set_for_retransmit(cx.now(), rto);
                }
            }
            Timer::Idle { .. } => {
                // any packet on idle refresh the keepalive timer.
                self.timer.set_for_idle(cx.now(), self.keep_alive);
            }
            _ => {}
        }

        // Preserve duplicate-ACK accounting, but do not let a window change hide
        // an explicit report with sufficient data above SND.UNA.
        if payload_tx
            && self.remote_has_sack
            && self.remote_win_len > 0
            && !self.pending_fast_retransmit
            && self.lab_recovery_end.is_none()
            && matches!(self.timer, Timer::Retransmit { .. })
            && accepted_ack.is_some()
            && self.lab_sack_hint(self.local_seq_no, self.remote_last_seq, receipts, 0) > 0
        {
            if is_window_update {
                self.lab_window_update_evidence += 1;
            }
            if self.lab_sack_start && !self.lab_model_mature_fast_head() {
                self.lab_sack_starts += 1;
                self.timer.set_for_fast_retransmit();
            }
        }

        // start/stop the Zero Window Probe timer.
        if self.remote_win_len == 0
            && self.tx_queued() != 0
            && (self.timer.is_idle() || ack_len > 0)
            // In-flight data is handled by the retransmission timer.
            && self.flight_size() == 0
        {
            let delay = self.rtte.retransmission_timeout();
            tcp_trace!("starting zero-window-probe timer for t+{}", delay);
            self.timer.set_for_zero_window_probe(cx.now(), delay);
        }
        if self.remote_win_len != 0 && self.timer.is_zero_window_probe() {
            tcp_trace!("stopping zero-window-probe timer");
            self.timer.set_for_idle(cx.now(), self.keep_alive);
        }

        if !admit_payload {
            // ACK any discarded sequence-consuming input without giving it
            // receipt credit. A pure ACK needs no reply, and a LAST-ACK that
            // just retired the connection no longer has a peer to reply to.
            if self.tuple.is_some() && (!repr.payload.is_empty() || requested_fin) {
                return Some(self.ack_reply(ip_repr, repr));
            }
            return None;
        }

        let payload_len = payload.len();
        if payload_len == 0 {
            return None;
        }

        // Receipt must never precede storage admission. In normal operation
        // the advertised receive window already imposes this bound, but use
        // the actual current storage as the last authority before modifying
        // the assembler (and advertising any SACK blocks).
        if !receive_fits(self.rx_window(), payload_offset, payload_len)
            || !self.rx_reserve_experimental(payload_offset,payload_len) {
            #[cfg(feature = "repair-fec-experiment")]
            crate::rx_trace::event('X', repr.seq_number.0 as u32, payload_len, payload_offset);
            return Some(self.ack_reply(ip_repr, repr));
        }

        // Capture the clipped range before enqueue advances RCV.NXT.
        #[cfg(feature = "repair-fec-experiment")]
        let admitted = self.rx_len() + payload_offset;
        let assembler_was_empty = self
            .admit_clipped_payload(cx.now(), payload_offset, payload, false)
            .ok()?;
        #[cfg(feature = "repair-fec-experiment")]
        if let Some(reply) = self.fec_refresh(cx, ip_repr, repr, admitted, payload_len) {
            return Some(reply);
        }

        // In a Brutal connection, a contiguous data-only batch may carry a
        // cumulative ACK for the whole sub-millisecond interval. Cumulative ACK
        // scheduling is independent of whether selective ACKs may be revoked.
        // Never delay a gap, a gap fill, a control packet or a window update.
        // Derive the interval from measured RTT, at most 500 us, so short
        // paths do not inherit a WAN batching delay.
        #[cfg(feature = "alloc")]
        let ack_batch = (self.lab_brutal.is_some()
            && self.rtte.have_measurement
            && assembler_was_empty && self.assembler.is_empty()
            && matches!(repr.control, TcpControl::None | TcpControl::Psh)
            && payload_len > 0)
            .then(|| Duration::from_micros((u64::from(self.rtte.srtt) * 1000 / 256).min(500)));
        #[cfg(not(feature = "alloc"))]
        let ack_batch: Option<Duration> = None;
        // Handle delayed acks
        if let Some(ack_delay) = self.ack_delay
            && self.ack_to_transmit()
        {
            let immediate = !ack_batch.is_some_and(|d|d != Duration::ZERO)
                && self.ack_delay_timer != AckDelayTimer::Immediate
                && self.immediate_ack_to_transmit();
            self.ack_delay_timer = tcp_time::schedule_ack(
                self.ack_delay_timer,cx.now().total_micros(),ack_delay.total_micros(),
                ack_batch.map(|d|d.total_micros()), immediate);
        }

        // Per RFC 5681, we should send an immediate ACK when either:
        //  1) an out-of-order segment is received, or
        //  2) a segment arrives that fills in all or part of a gap in sequence space.
        if !self.assembler.is_empty() || !assembler_was_empty {
            // Note that we change the transmitter state here.
            // This is fine because smoltcp assumes that it can always transmit zero or one
            // packets for every packet it receives.
            tcp_trace!("ACKing incoming segment");
            Some(self.ack_reply(ip_repr, repr))
        } else {
            None
        }
    }

    /// Both callers clip to the advertised window and reserve storage first.
    fn admit_clipped_payload(
        &mut self,
        now: Instant,
        payload_offset: usize,
        payload: &[u8],
        recovered: bool,
    ) -> Result<bool, ()> {
        #[cfg(not(feature = "std"))]
        let _ = now;
        #[cfg(not(feature = "alloc"))]
        let _ = recovered;
        let payload_len = payload.len();
        let assembler_was_empty = self.assembler.is_empty();
        #[cfg(feature = "std")]
        let tiered_rx = self.experimental_tiered_rx.is_some();
        #[cfg(not(feature = "std"))]
        let tiered_rx = false;
        #[cfg(feature = "std")]
        let mut tiered_holes = Vec::new();
        #[cfg(feature = "repair-fec-experiment")]
        let cache_gap = self.fec_gap_cache_needs_holes(payload_offset);
        #[cfg(all(feature = "std", not(feature = "repair-fec-experiment")))]
        let cache_gap = false;
        #[cfg(feature = "std")]
        if tiered_rx || cache_gap {
            self.assembler
                .visit_missing(payload_offset, payload_offset + payload_len, |lo, hi| {
                    tiered_holes.push((lo, hi))
                });
        }

        // Track the possible overwriting extent before ANY write (including
        // a failed assembler admission); recovered admission may temporarily
        // detach the FEC carrier, so history belongs to the socket itself.
        #[cfg(feature = "repair-fec-experiment")]
        if !tiered_rx && self.fec_ram_history.is_some() {
            let queued=self.rx_len(); let capacity=self.rx_buffer.capacity();
            self.fec_ram_history.as_mut().unwrap()
                .potential_write(queued,payload_offset,payload_len,capacity);
        }

        // The controlled receipt contract preserves the actual accepted
        // bytes, not merely their sequence positions. Write only old holes
        // before committing the updated assembler; a rejected new range
        // never becomes readable or SACKed even if its free slots were written.
        #[cfg(feature = "alloc")]
        let preserve_receipts =
            (recovered || self.controlled_peer_sack_active()) && !assembler_was_empty;
        #[cfg(not(feature = "alloc"))]
        let preserve_receipts = false;
        if preserve_receipts && !tiered_rx {
            let rx = &mut self.rx_buffer;
            self.assembler
                .visit_missing(payload_offset, payload_offset + payload_len, |lo, hi| {
                    let written = rx
                        .write_unallocated(lo, &payload[lo - payload_offset..hi - payload_offset]);
                    debug_assert_eq!(written, hi - lo);
                });
        }

        // Try adding payload octets to the assembler.
        let Ok(contig_len) = self
            .assembler
            .add_then_remove_front(payload_offset, payload_len)
        else {
            #[cfg(feature = "std")]
            if let Some(q) = self.experimental_tiered_rx.as_mut() {
                q.discard_empty();
            }
            #[cfg(feature = "repair-fec-experiment")]
            crate::rx_trace::event(
                'D',
                (self.remote_seq_no + self.rx_len() + payload_offset).0 as u32,
                payload_len,
                payload_offset,
            );
            self.lab_rx_assembler_drops += 1;
            net_debug!(
                "assembler: too many holes to add {} octets at offset {}",
                payload_len,
                payload_offset
            );
            return Err(());
        };

        #[cfg(feature = "std")]
        {
            let offset = self.rx_len() + payload_offset;
            if let Some(age) = &mut self.experimental_rx_age {
                age.admit(offset, payload_len, now.total_micros());
            }
        }

        // Place payload octets into the buffer.
        tcp_trace!(
            "rx buffer: receiving {} octets at offset {}",
            payload_len,
            payload_offset
        );
        #[cfg(feature = "std")]
        if tiered_rx {
            let q = self.experimental_tiered_rx.as_mut().unwrap();
            for &(lo, hi) in &tiered_holes {
                if !q.write_missing(
                    lo,
                    &payload[lo - payload_offset..hi - payload_offset],
                    now.total_micros(),
                ) {
                    self.abort();
                    return Err(());
                }
            }
        }
        if !tiered_rx && !preserve_receipts {
            let len_written = self.rx_buffer.write_unallocated(payload_offset, payload);
            debug_assert!(len_written == payload_len);
        }
        #[cfg(feature = "repair-fec-experiment")]
        self.fec_note_admission(now, payload_offset, payload, &tiered_holes);

        #[cfg(feature = "repair-fec-experiment")]
        if crate::rx_trace::enabled() {
            let seq=(self.remote_seq_no+self.rx_len()+payload_offset).0 as u32;
            if recovered {crate::rx_trace::event('F',seq,payload_len,0);}
            // Counting all assembler ranges is diagnostic work, and must
            // not run on every ingress packet with tracing disabled.
            let ranges = if crate::rx_trace::detail_enabled() { self.assembler.iter_data().count() } else { 0 };
            crate::rx_trace::event('I',seq,payload_len,ranges);
        }
        if contig_len != 0 {
            // Enqueue the contiguous data octets in front of the buffer.
            tcp_trace!(
                "rx buffer: enqueueing {} octets (now {})",
                contig_len,
                self.rx_len() + contig_len
            );
            #[cfg(feature = "std")]
            if let Some(q) = self.experimental_tiered_rx.as_mut() {
                q.enqueue(contig_len);
            } else {
                self.rx_buffer.enqueue_unallocated(contig_len);
            }
            #[cfg(not(feature = "std"))]
            self.rx_buffer.enqueue_unallocated(contig_len);

            // There's new data in rx_buffer, notify waiting task if any.
            #[cfg(feature = "async")]
            self.rx_waker.wake();
        }

        if !self.assembler.is_empty() {
            // Print the ranges recorded in the assembler.
            tcp_trace!("assembler: {}", self.assembler);
        }

        #[cfg(feature = "repair-fec-experiment")]
        {
            let end=(self.remote_seq_no+self.rx_len()).0 as u32;
            if contig_len>0 && crate::rx_trace::phases_enabled()
                && end>>16 != end.wrapping_sub(contig_len as u32)>>16 {
                crate::rx_trace::phase_event('N',end,contig_len,self.rx_len());
            }
            self.lab_rx_hol.admission(now, contig_len != 0, !self.assembler.is_empty(), recovered,end);
        }
        Ok(assembler_was_empty)
    }

    #[cfg(feature = "repair-fec-experiment")]
    fn fec_sack_active(&self) -> bool {
        self.controlled_peer_sack_active()
            || (self.remote_has_sack
                && self
                    .lab_mature
                    .as_ref()
                    .is_some_and(|m| m.renegable_replay_on_rto))
    }

    #[cfg(all(feature = "repair-fec-experiment", test))]
    fn fec_rx_source(&mut self, seq: TcpSeqNumber, len: usize) -> Option<alloc::vec::Vec<u8>> {
        self.fec_rx_source_detailed(seq, len).ok()
    }
    #[cfg(feature = "repair-fec-experiment")]
    fn fec_rx_source_detailed(&mut self, seq: TcpSeqNumber, len: usize) -> Result<alloc::vec::Vec<u8>, FecSourceMiss> {
        if !self.fec_sack_active() || self.rx_lifetime.finished || len == 0 {
            return Err(FecSourceMiss::Invalid);
        }
        // Caller resolves the unwrapped stream position against this live
        // connection first. The ring itself fits in the TCP half-space.
        let offset = usize::try_from(seq.0.wrapping_sub(self.remote_seq_no.0)).map_err(|_| FecSourceMiss::Invalid)?;
        let end = offset.checked_add(len).ok_or(FecSourceMiss::Invalid)?;
        if end > self.recv_capacity() {
            return Err(FecSourceMiss::Invalid);
        }
        let queued = self.rx_len();
        let lo = offset.saturating_sub(queued);
        let hi = end.saturating_sub(queued);
        if hi > lo {
            let mut missing = false;
            self.assembler.visit_missing(lo, hi, |_, _| missing = true);
            if missing {
                return Err(FecSourceMiss::Gap);
            }
        }
        if let Some(q) = &self.experimental_tiered_rx {
            return q.copy_resident(offset, len).ok_or(FecSourceMiss::Nonresident);
        }
        let mut bytes = alloc::vec![0; len];
        let allocated = queued.saturating_sub(offset).min(len);
        if allocated > 0
            && self
                .rx_buffer
                .read_allocated(offset, &mut bytes[..allocated])
                != allocated
        {
            return Err(FecSourceMiss::Invalid);
        }
        let mut copied = allocated;
        while copied < len {
            let chunk = self
                .rx_buffer
                .get_unallocated(lo + copied - allocated, len - copied);
            if chunk.is_empty() {
                return Err(FecSourceMiss::Invalid);
            }
            bytes[copied..copied + chunk.len()].copy_from_slice(chunk);
            copied += chunk.len();
        }
        Ok(bytes)
    }

    /// Accept only the still-missing part of an authenticated repair.
    #[cfg(feature = "repair-fec-experiment")]
    fn admit_fec_recovered_range(
        &mut self,
        now: Instant,
        ip: &IpRepr,
        control: &TcpRepr,
        seq: TcpSeqNumber,
        bytes: &[u8],
    ) -> Option<usize> {
        if !matches!(
            self.state,
            State::Established | State::FinWait1 | State::FinWait2
        ) || self.rx_lifetime.finished
            || !self.fec_sack_active()
            || bytes.is_empty()
        {
            return None;
        }
        let tuple = self.tuple?;
        if ip.src_addr() != tuple.remote.addr
            || ip.dst_addr() != tuple.local.addr
            || control.src_port != tuple.remote.port
            || control.dst_port != tuple.local.port
        {
            return None;
        }
        let next = self.remote_seq_no + self.rx_len();
        let right =
            self.remote_last_ack? + ((self.remote_last_win as usize) << self.remote_win_shift);
        let (lo, hi, offset, _) = next.receive_clip(right, seq, bytes.len())?;
        let payload = &bytes[lo..hi];
        if payload.is_empty() || !receive_fits(self.rx_window(), offset, payload.len()) {
            return None;
        }
        let mut missing = 0;
        self.assembler
            .visit_missing(offset, offset + payload.len(), |lo, hi| missing += hi - lo);
        if missing == 0 {
            return None;
        }
        if !self.rx_reserve_experimental(offset, payload.len()) {
            return None;
        }
        self.admit_clipped_payload(now, offset, payload, true)
            .ok()?;
        self.local_rx_last_seq = Some(seq + lo);
        // Do not advance the last advertised ACK/window until the single
        // actual reply is constructed. Other recovered ranges from the same
        // parity remain clipped against the same advertised right edge.
        Some(missing)
    }

    #[cfg(all(feature = "repair-fec-experiment", test))]
    fn admit_fec_recovered(&mut self, now: Instant, ip: &IpRepr, control: &TcpRepr,
        seq: TcpSeqNumber, bytes: &[u8]) -> Option<(IpRepr,TcpRepr<'static>,usize)> {
        let missing = self.admit_fec_recovered_range(now,ip,control,seq,bytes)?;
        let (ip,ack) = self.ack_reply(ip,control);
        Some((ip,ack,missing))
    }

    fn timeout_deadline(&self) -> Option<i64> {
        tcp_time::inactivity_deadline(self.remote_last_ts.map(|t|t.total_micros()),
            self.timeout.map(|d|d.total_micros()))
    }

    fn timed_out(&self, timestamp: Instant) -> bool {
        tcp_time::deadline_due(timestamp.total_micros(),self.timeout_deadline())
    }

    fn seq_to_transmit(&self, cx: &mut Context) -> bool {
        // Fast retransmits should always send, even if later congestion checks would disallow
        if self.lab_pending_repair > 0
            && self.state.payload_tx()
            && self.remote_win_len > 0
            && self.tx_queued() != 0
        {
            return true;
        }
        if self.pending_fast_retransmit && self.tx_queued() != 0 {
            return true;
        }

        let ip_header_len = match self.tuple.unwrap().local.addr {
            #[cfg(feature = "proto-ipv4")]
            IpAddress::Ipv4(_) => crate::wire::IPV4_HEADER_LEN,
            #[cfg(feature = "proto-ipv6")]
            IpAddress::Ipv6(_) => crate::wire::IPV6_HEADER_LEN,
        };

        // The effective max segment size, taking into account the options and the local and remote limits.
        let options_len = if self.tsval_generator.is_some() {
            12
        } else {
            0
        };

        let local_mss = cx.ip_mtu() - ip_header_len - TCP_HEADER_LEN;
        let effective_mss = local_mss.min(self.remote_mss).saturating_sub(options_len);

        // Have we sent data that hasn't been ACKed yet?
        let data_in_flight = self.remote_last_seq != self.local_seq_no;

        // If we want to send a SYN and we haven't done so, do it!
        if matches!(self.state, State::SynSent | State::SynReceived) && !data_in_flight {
            return true;
        }

        // max sequence number we can send.
        let max_send_seq =
            self.local_seq_no + core::cmp::min(self.remote_win_len, self.tx_queued());

        // Max amount of octets we can send.
        let capped_send_seq = if max_send_seq >= self.remote_last_seq {
            max_send_seq - self.remote_last_seq
        } else {
            0
        };

        // compare max bytes allowed by cwnd with max bytes allowed by remote
        let new_credit = self.cwnd_remaining();
        #[cfg(feature = "repair-fec-experiment")]
        let new_credit =
            new_credit.saturating_sub(self.fec_carrier.as_ref().map_or(0, |c| c.flight_bytes));
        let max_send = capped_send_seq.min(new_credit).min(
            self.lab_sparse_new_segment_budget()
                .saturating_mul(effective_mss),
        );

        // Can we send at least 1 octet?
        let mut can_send = max_send != 0;
        // Can we send at least 1 full segment?
        let can_send_full = max_send >= effective_mss;

        // Do we have to send a FIN?
        let want_fin = match self.state {
            State::FinWait1 => true,
            State::Closing => true,
            State::LastAck => true,
            _ => false,
        };

        // If we're applying the Nagle algorithm we don't want to send more
        // until one of:
        // * There's no data in flight
        // * We can send a full packet
        // * We have all the data we'll ever send (we're closing send)
        if self.nagle && data_in_flight && !can_send_full && !want_fin {
            can_send = false;
        }

        // Can we actually send the FIN? We can send it if:
        // 1. We have unsent data that fits in the remote window.
        // 2. We have no unsent data.
        // This condition matches only if #2, because #1 is already covered by can_data and we're ORing them.
        let can_fin = want_fin && self.remote_last_seq == self.local_seq_no + self.tx_queued();

        can_send || can_fin
    }

    fn delayed_ack_expired(&self, timestamp: Instant) -> bool {
        tcp_time::ack_ready(self.ack_delay_timer,timestamp.total_micros())
    }

    fn ack_to_transmit(&self) -> bool {
        if let Some(remote_last_ack) = self.remote_last_ack {
            remote_last_ack < self.remote_seq_no + self.rx_len()
        } else {
            false
        }
    }

    /// Return whether to send ACK immediately due to the amount of unacknowledged data.
    ///
    /// RFC 9293 states "An ACK SHOULD be generated for at least every second full-sized segment or
    /// 2*RMSS bytes of new data (where RMSS is the MSS specified by the TCP endpoint receiving the
    /// segments to be acknowledged, or the default value if not specified) (SHLD-19)."
    ///
    /// Note that the RFC above only says "at least 2*RMSS bytes", which is not a hard requirement.
    /// In practice, we follow the Linux kernel's empirical value of sending an ACK for every RMSS
    /// byte of new data. For details, see
    /// <https://elixir.bootlin.com/linux/v6.11.4/source/net/ipv4/tcp_input.c#L5747>.
    fn immediate_ack_to_transmit(&self) -> bool {
        if let Some(remote_last_ack) = self.remote_last_ack {
            remote_last_ack + self.remote_mss < self.remote_seq_no + self.rx_len()
        } else {
            false
        }
    }

    /// Return whether we should send ACK immediately due to significant window updates.
    ///
    /// ACKs with significant window updates should be sent immediately to let the sender know that
    /// more data can be sent. According to the Linux kernel implementation, "significant" means
    /// doubling the receive window. The Linux kernel implementation can be found at
    /// <https://elixir.bootlin.com/linux/v6.9.9/source/net/ipv4/tcp.c#L1472>.
    fn window_to_update(&self) -> bool {
        match self.state {
            State::SynSent
            | State::SynReceived
            | State::Established
            | State::FinWait1
            | State::FinWait2 => {
                let new_win = self.scaled_window();
                if let Some(last_win) = self.last_scaled_window() {
                    new_win > 0 && new_win / 2 >= last_win
                } else {
                    false
                }
            }
            _ => false,
        }
    }

    pub(crate) fn dispatch<F, E>(&mut self, cx: &mut Context, emit: F) -> Result<(), E>
    where
        F: FnOnce(&mut Context, PacketMeta, (IpRepr, TcpRepr)) -> Result<(), E>,
    {
        #[cfg(all(feature = "alloc", feature = "segmentation-offload"))]
        if self.lab_sparse_gso_train {
            return self.dispatch_with_sparse_train(cx, emit);
        }
        self.dispatch_inner(cx, emit, #[cfg(all(feature = "alloc", feature = "segmentation-offload"))] None)
    }

    // Keep the bounded scratch space off the stack of conventional sockets.
    #[cfg(all(feature = "alloc", feature = "segmentation-offload"))]
    #[inline(never)]
    fn dispatch_with_sparse_train<F, E>(&mut self, cx: &mut Context, emit: F) -> Result<(), E>
    where
        F: FnOnce(&mut Context, PacketMeta, (IpRepr, TcpRepr)) -> Result<(), E>,
    {
        // Reuse the storage across sends. A device with a native aggregate
        // capability can use larger trains without clearing a 64KiB stack
        // buffer on every small send or changing the software default.
        let mut scratch = mem::take(&mut self.lab_sparse_train_scratch);
        let result = self.dispatch_inner(cx, emit, Some(&mut scratch));
        self.lab_sparse_train_scratch = scratch;
        result
    }

    fn dispatch_inner<F, E>(
        &mut self, cx: &mut Context, emit: F,
        #[cfg(all(feature = "alloc", feature = "segmentation-offload"))]
        sparse_scratch: Option<&mut alloc::vec::Vec<u8>>,
    ) -> Result<(), E>
    where
        F: FnOnce(&mut Context, PacketMeta, (IpRepr, TcpRepr)) -> Result<(), E>,
    {
        #[cfg(feature = "std")]
        self.service_experimental_rx(cx.now());
        if self.tuple.is_none() {
            return Ok(());
        }
        #[cfg(feature = "std")]
        self.service_experimental_tx();
        #[cfg(feature = "std")]
        let storage_wait=self.experimental_tiered_tx.as_ref().is_some_and(|q|q.waiting()) && self.state.payload_tx();
        #[cfg(not(feature = "std"))]
        let storage_wait=false;

        #[cfg(feature = "alloc")]
        if let (Some(b), Some(m)) = (self.lab_brutal.as_mut(), self.lab_mature.as_mut()) {
            if m.flush_ack_mark(cx.now()) {
                b.observe(cx.now(), 0, m.declared_loss_bytes, self.remote_mss);
                #[cfg(feature = "std")]
                if let Some(q)=self.experimental_tiered_tx.as_mut(){
                    let ack=self.local_seq_no;
                    if let Some(offset)=m.storage_first_loss(ack){
                        q.prime_loss(offset,|lo,hi|m.storage_repair_ranges(ack,lo,hi));
                    }
                }
            }
        }

        // NOTE(unwrap): we check tuple is not None above.
        let tuple = self.tuple.unwrap();

        // Check if the interface still has our source IP address.
        // If not (e.g. the interface's IP changed), retire the transport
        // without sending a reset using the invalid source IP. Preserve
        // the readable prefix just as for a received RST.
        if !cx.has_ip_addr(tuple.local.addr) {
            net_debug!("source IP address no longer available, closing socket");
            self.retire_transport();
            return Ok(());
        }

        if self.remote_last_ts.is_none() {
            // We get here in exactly two cases:
            //  1) This socket just transitioned into SYN-SENT.
            //  2) This socket had an empty transmit buffer and some data was added there.
            // Both are similar in that the socket has been quiet for an indefinite
            // period of time, it isn't anymore, and the local endpoint is talking.
            // So, we start counting the timeout not from the last received packet
            // but from the first transmitted one.
            self.remote_last_ts = Some(cx.now());
        }

        self.congestion_controller
            .inner_mut()
            .pre_transmit(cx.now());

        #[cfg(feature = "repair-fec-experiment")]
        if let Some(c) = self.fec_carrier.as_mut() {
            c.expire_flight(cx.now());
        }
        let pace_hold = self
            .lab_pace_data_deadline()
            .is_some_and(|at| at > cx.now());

        // Check if any state needs to be changed because of a timer.
        if self.timed_out(cx.now()) {
            // If a timeout expires, we should abort the connection.
            net_debug!("timeout exceeded");
            self.set_state(State::Closed);
        } else if !pace_hold && self.timer.should_retransmit(cx.now()) {
            if let Timer::Retransmit { .. } = self.timer {
                // If a retransmit timer expired, we should resend data starting at the last ACK.
                net_debug!("retransmitting after rto");
                self.lab_recovery_counts[1] += 1;
                #[cfg(feature = "alloc")]
                let payload_high = self.tx_sent_frontier().min(self.local_seq_no + self.tx_queued());
                #[cfg(feature = "alloc")]
                let preserve = (self.lab_bbr.is_some() || self.lab_brutal.is_some())
                    && self.lab_mature_head()
                    && self.lab_mature.as_mut().unwrap().preserve_rto(
                        self.local_seq_no,
                        payload_high,
                        self.remote_win_len,
                        self.lab_bbr.is_some(),
                        cx.now(),
                        (self.rtte.have_measurement && self.rtte.srtt != 0)
                            .then(|| Duration::from_millis(u64::from(self.rtte.srtt))),
                    );
                #[cfg(not(feature = "alloc"))]
                let preserve = false;
                #[cfg(feature = "alloc")]
                let replay = !preserve && self.lab_brutal.is_some() && self.lab_mature_head()
                    && self.lab_mature.as_mut().unwrap().replay_renegable_rto(self.local_seq_no,payload_high,self.remote_win_len);
                #[cfg(not(feature = "alloc"))]
                let replay = false;
                #[cfg(feature = "alloc")]
                if !preserve && !replay {
                    if let Some(m) = self.lab_mature.as_mut() {
                        // SYN and FIN consume serial space, not payload
                        // records. A SYN retransmit must not poison the first
                        // data flight with a phantom untracked prefix.
                        if payload_high > self.local_seq_no {
                            m.note_rto_refusal(self.local_seq_no,payload_high,self.remote_win_len,cx.now());
                        }
                        m.rto(self.local_seq_no, payload_high);
                    }
                }
                if self.lab_tlp.enabled {
                    self.lab_tlp.enter_recovery(self.remote_last_seq);
                }
                if self.lab_rack_enabled {
                    self.lab_rack
                        .on_rto(self.local_seq_no, self.remote_last_seq);
                }
                if !preserve { self.lab_board.clear(); }
                self.lab_recovery_end = None;
                self.lab_pending_repair = 0;

                // Inform the congestion controller that we're retransmitting and should enter the slow start state
                let in_flight = self.flight_size();
                self.congestion_controller
                    .inner_mut()
                    .on_rto(cx.now(), in_flight);
                self.lab_bbr_loss(in_flight, true);

                // Rewind "last sequence number sent", as if we never
                // had sent them. This will cause all data in the queue
                // to be sent again.
                if !preserve && !replay {
                    #[cfg(feature = "alloc")]
                    if self.lab_sparse_tx.as_ref().is_some_and(|q| q.has_freed_holes()) {
                        // Losing the recovery journal must not turn retained SACKed
                        // holes into bogus bytes or silently skip unacknowledged data.
                        self.abort();
                        return Ok(());
                    }
                    let high = self.tx_sent_frontier();
                    self.tx_saved_high = (high != self.local_seq_no).then_some(high);
                    self.remote_last_seq = self.local_seq_no;
                }

                // Inform RTTE, so that it can can handle RTO backoff
                self.rtte.on_rto();
            } else if self.lab_mature_head() {
                #[cfg(feature = "alloc")]
                self.lab_mature.as_mut().unwrap().force_head();
                self.lab_pending_repair = 0;
            } else {
                // If a fast rentrasmit timer expired, we should resend only the earliest unAcked segment
                net_debug!("retransmitting for fast-retransmit");

                // Inform the congestion controller that we're doing a fast retransmit and should enter the fast recovery state
                let in_flight = self.flight_size();
                self.congestion_controller
                    .inner_mut()
                    .on_loss(cx.now(), in_flight);
                self.lab_bbr_loss(in_flight, false);

                self.lab_recovery_counts[0] += 1;
                if self.lab_tlp.enabled {
                    self.lab_tlp.enter_recovery(self.remote_last_seq);
                }
                self.pending_fast_retransmit = true;
                self.lab_pending_repair = 0;
                if (self.lab_sack_followup || self.lab_sack_start)
                    && self.state.payload_tx()
                {
                    self.lab_recovery_end.get_or_insert(self.remote_last_seq);
                }
            }

            if self.remote_win_len == 0 && self.tx_queued() != 0 {
                // Start a zero-window probe timer, it will fire in the future and always send something
                // so there is no infinite polling concern.
                let delay = self.rtte.retransmission_timeout();
                tcp_trace!("starting zero-window-probe timer for t+{}", delay);
                self.timer.set_for_zero_window_probe(cx.now(), delay);
            } else if self.lab_waiting_rto_head() || self.lab_pending_rto_first() {
                // Keep the backed-off RTO armed even if the device cannot emit
                // the repair now, or a window update temporarily blocks it.
                self.timer.set_for_retransmit(cx.now(), self.rtte.retransmission_timeout());
            } else {
                // Clear the `should_retransmit` state. If we can't retransmit right
                // now for whatever reason, this avoids an infinite polling loop where
                // `poll_at` returns `Now` but `dispatch` can't actually do anything.
                self.timer.set_for_idle(cx.now(), self.keep_alive);
            }

            // Inform RTTE, so that it can avoid bogus measurements.
            self.rtte.on_retransmit();
        }

        #[cfg(feature = "socket-tcp-pause-synack")]
        if matches!(self.state, State::SynReceived) && self.synack_paused {
            return Ok(());
        }

        #[cfg(feature = "std")]
        let storage_async=self.storage_can_bypass_repair();
        #[cfg(not(feature = "std"))]
        let storage_async=false;
        let storage_pending=storage_wait;
        let storage_wait=storage_wait && !storage_async;
        let data_gated = storage_wait || pace_hold
            && !self.lab_pace_fin_only()
            && !self.timer.should_zero_window_probe(cx.now());
        // Retire elapsed copy flight before computing ordinary recovery
        // credit, so a redundant copy never holds a newly eligible repair.
        #[cfg(feature = "alloc")]
        if let (Some(q), Some(m)) = (self.lab_bbr_copies.as_mut().or_else(|| self.lab_brutal.as_mut().and_then(|b| b.repair_copies.as_mut())),
                                     self.lab_mature.as_ref()) {
            let ack = self.local_seq_no;
            q.prune(cx.now(), |t| t.seq >= ack && m.repair_record_matches(t.seq,t.len,t.record_id));
        }
        #[cfg(feature = "alloc")]
        let model_window = (!pace_hold && self.lab_mature_head())
            .then(|| self.lab_recovery_window()).flatten();
        #[cfg(feature = "alloc")]
        let mut borrowed_head = false;
        #[cfg(feature = "alloc")]
        let mut multi = if !pace_hold && self.lab_mature_head() {
            let data_end = self.remote_last_seq.min(self.local_seq_no + self.tx_queued());
            let m = self.lab_mature.as_mut().unwrap();
            if m.due().is_some_and(|due| due <= cx.now()) {
                m.mark(cx.now());
            }
            if m.waiting_to_enter() {
                if let Some(b) = self.lab_bbr.as_mut() {
                    b.loss(m.pipe(), self.remote_mss, false);
                    m.enter_model_window(data_end);
                } else if self.lab_brutal.is_some() {
                    m.enter_model_window(data_end);
                } else {
                    let flight = self.remote_last_seq - self.local_seq_no;
                    self.congestion_controller.inner_mut().on_loss(cx.now(), flight);
                    // CUBIC supplies its own PRR target.
                    m.enter(
                        self.remote_last_seq,
                        (flight * 7 / 10).max(self.remote_mss * 2),
                        self.remote_mss,
                    );
                }
                if self.lab_tlp.enabled {
                    self.lab_tlp.enter_recovery(self.remote_last_seq);
                }
            }
            if !m.in_recovery() || !m.has_loss() {
                None
            } else if let Some(window) = model_window {
                m.next_with_credit(
                    self.local_seq_no,
                    self.remote_win_len,
                    window.saturating_sub(m.pipe()),
                ).or_else(|| {
                    if !self.lab_bbr_head_credit { return None; }
                    let current = self.lab_bbr.as_ref()?.window(self.remote_mss)
                        .saturating_sub(self.lab_bbr_copies.as_ref().map_or(0, |q| q.outstanding(cx.now())));
                    let repair = Self::lab_head_credit_pick(m, self.local_seq_no, self.remote_win_len,
                        window.min(current), self.remote_mss, cx.now(), self.lab_bbr_head_credit_after)?;
                    borrowed_head = true;
                    Some(repair)
                })
            } else {
                m.next(self.local_seq_no, self.remote_win_len)
            }
        } else {
            None
        };
        #[cfg(not(feature = "alloc"))]
        let multi: Option<(TcpSeqNumber, usize)> = None;

        // A cold ordinary RACK candidate requests its payload immediately,
        // but does not exclude other resident repairs or new data that fit
        // the same model credit and remote window. Keep special recovery
        // (RTO head/legacy/TLP) on its established path.
        #[cfg(feature = "std")]
        let mut skipped_storage_repair=false;
        #[cfg(not(feature = "std"))]
        let skipped_storage_repair=false;
        #[cfg(feature = "std")]
        if storage_async && let Some((seq,len))=multi {
            let ack=self.local_seq_no;
            let offset=seq-ack;
            let q=self.experimental_tiered_tx.as_mut().unwrap();
            if !q.bytes(offset,len).is_some_and(|bytes|bytes.len()==len) {
                let m=self.lab_mature.as_ref().unwrap();
                if !q.waiting() {
                    q.trim_resolved_blocks(|lo,hi|m.storage_resolved_ranges(ack,lo,hi));
                    q.request_batch(offset,len,|lo,hi,unconfirmed|m.storage_read_ranges(ack,lo,hi,unconfirmed));
                }
                skipped_storage_repair=true;
                borrowed_head=false;
                multi=model_window.and_then(|window|
                    m.next_resident_with_credit(ack,self.remote_win_len,window.saturating_sub(m.pipe()),|seq,len|
                        q.bytes(seq-ack,len).is_some_and(|bytes|bytes.len()==len)));
            }
        }

        // A read still pending must not invite optional copies or tail
        // probes to supersede an ordinary lost record.
        let storage_special_blocked=skipped_storage_repair || (storage_async && storage_pending);
        let rack_repair = self
            .lab_rack_deadline()
            .filter(|_| !storage_special_blocked)
            .filter(|_| !pace_hold)
            .filter(|&(at, _)| at <= cx.now())
            .map(|(_, len)| len);

        #[cfg(feature = "alloc")]
        let head_copy = (!storage_special_blocked && !data_gated && multi.is_none() && rack_repair.is_none())
            .then(|| self.lab_brutal_head_copy(cx.now())).flatten()
            .filter(|&(_, at)| at <= cx.now()).map(|(len, _)| len);
        #[cfg(not(feature = "alloc"))]
        let head_copy: Option<usize> = None;

        // Retire stale queued probes (ACK or a normal repair won), and
        // snapshot the other missing ranges when the tail probe is first due.
        // Normal marked losses are still transmitted before these probes.
        #[cfg(feature = "alloc")]
        if let Some(m) = self.lab_mature.as_ref() {
            while self.lab_tlp.recovery_probes.front().is_some_and(|p|
                !m.recovery_tail_candidate_valid(*p, self.local_seq_no, self.remote_win_len))
            {
                self.lab_tlp.recovery_probes.pop_front();
            }
            if !storage_special_blocked && !pace_hold && multi.is_none() && rack_repair.is_none()
                && self.lab_tlp.recovery_probes.is_empty()
                && let Some((seq, _, at)) = self.lab_recovery_tail_probe()
                && at <= cx.now()
                && let Some(delay) = self.lab_recovery_probe_delay()
            {
                self.lab_tlp.recovery_probes = m.recovery_tail_candidates(
                    self.local_seq_no, self.remote_win_len, delay);
                self.lab_tlp.recovery_probe_head = Some(seq);
            }
        }

        // Decide whether we're sending a packet.
        let tlp_due = !storage_special_blocked && !pace_hold
            && multi.is_none()
            && rack_repair.is_none()
            && self.lab_tlp_deadline().is_some_and(|at| at <= cx.now());
        #[cfg(feature = "alloc")]
        let repair_copy = lab_brutal::repair_budget::may_select_copy(
            data_gated || storage_special_blocked, multi.is_some(), rack_repair.is_some(), tlp_due, self.lab_pending_repair,
        )
            .then(|| self.lab_pending_repair_copy(cx.now(), self.remote_mss)).flatten()
            .filter(|t| t.due <= cx.now()).map(|t| (t.seq, t.len));
        #[cfg(not(feature = "alloc"))]
        let repair_copy: Option<(TcpSeqNumber, usize)> = None;
        let fin_probe = self.lab_fin_probe_deadline().is_some_and(|at| at <= cx.now())
            && !self.timer.should_retransmit(cx.now());
        #[cfg(feature = "repair-fec-experiment")]
        let fec_allowed = (!storage_special_blocked
                || (storage_async && self.fec_storage_idle_enabled()
                    && !self.lab_pending_rto_first() && !self.lab_waiting_rto_head()))
            && !storage_wait
            && !pace_hold
            && !fin_probe
            && ((multi.is_none() && rack_repair.is_none())
                || (self.fec_interleave_due() && !self.lab_pending_rto_first() && !self.lab_waiting_rto_head()))
            && head_copy.is_none()
            && repair_copy.is_none()
            && !tlp_due
            && !self.pending_fast_retransmit
            && self.lab_pending_repair == 0
            && !(self.ack_to_transmit() && self.delayed_ack_expired(cx.now()))
            && !self.window_to_update()
            && !self.timer.should_zero_window_probe(cx.now());
        #[cfg(feature = "repair-fec-experiment")]
        if fec_allowed {
            let mut ip = IpRepr::new(
                tuple.local.addr,
                tuple.remote.addr,
                IpProtocol::Tcp,
                0,
                self.hop_limit.unwrap_or(64),
            );
            if let Some(out) = self.fec_next(cx, ip.header_len()) {
                self.fec_schedule_observe(cx.now(), 8);
                let repr = TcpRepr {
                    src_port: tuple.local.port,
                    dst_port: tuple.remote.port,
                    control: if out.parity {
                        TcpControl::Fec
                    } else {
                        TcpControl::None
                    },
                    seq_number: out.seq,
                    ack_number: (!out.parity).then(|| self.remote_seq_no + self.rx_len()),
                    window_len: if out.parity { 0 } else { self.scaled_window() },
                    window_scale: None,
                    max_seg_size: None,
                    sack_permitted: false,
                    sack_ranges: [None, None, None],
                    timestamp: None,
                    payload: &out.payload,
                };
                ip.set_payload_len(repr.buffer_len());
                emit(cx, PacketMeta::default(), (ip, repr))?;
                self.fec_emitted(cx.now(), &out);
                return Ok(());
            }
            self.fec_schedule_observe(cx.now(), 7);
        } else {
            let gate = if storage_special_blocked || storage_wait { 1 }
                else if pace_hold { 2 }
                else if multi.is_some() || rack_repair.is_some() || head_copy.is_some()
                    || repair_copy.is_some() || tlp_due || self.pending_fast_retransmit
                    || self.lab_pending_repair != 0 { 3 }
                else { 4 };
            self.fec_schedule_observe(cx.now(), gate);
        }
        let data_ready = !storage_wait
            && (fin_probe
                || multi.is_some()
                || head_copy.is_some()
                || repair_copy.is_some()
                || rack_repair.is_some()
                || tlp_due
                || (!data_gated && self.seq_to_transmit(cx)));
        #[cfg(feature = "repair-fec-experiment")]
        if !data_ready && !(self.ack_to_transmit() && self.delayed_ack_expired(cx.now()))
            && !self.window_to_update() && !self.timer.should_keep_alive(cx.now())
            && !self.timer.should_zero_window_probe(cx.now()) {
            if let Some((ip,ack))=self.fec_service_async_rx(cx.now()) {
                emit(cx,PacketMeta::default(),(ip,ack))?;return Ok(());
            }
            if let Some((ip,ack))=self.fec_service_deferred_rx(cx.now()) {
                emit(cx,PacketMeta::default(),(ip,ack))?;return Ok(());
            }
        }
        if !data_ready && !pace_hold {
            if self.lab_pacer.trace && !self.lab_pacer.credit_idle {
                self.lab_pacer.idle_reason = self.pacing_idle_reason();
                #[cfg(feature = "repair-fec-experiment")]
                if self.lab_pacer.idle_reason == 5 {
                    self.lab_pacer.idle_other_reason = self.pacing_idle_other_reason(storage_wait, storage_special_blocked);
                    self.lab_pacer.idle_other_enter = Some(cx.now());
                }
                self.lab_pacer.idle_rto_head = self.lab_waiting_rto_head();
            }
            self.lab_pacer.mark_credit_idle();
        }
        if data_ready {
            // If we have data to transmit and it fits into partner's window, do it.
            tcp_trace!("outgoing segment will send data or flags");
        } else if self.ack_to_transmit() && self.delayed_ack_expired(cx.now()) {
            // If we have data to acknowledge, do it.
            tcp_trace!("outgoing segment will acknowledge");
        } else if self.window_to_update() {
            // If we have window length increase to advertise, do it.
            tcp_trace!("outgoing segment will update window");
        } else if self.state == State::Closed {
            // If we need to abort the connection, do it.
            tcp_trace!("outgoing segment will abort connection");
        } else if self.timer.should_keep_alive(cx.now()) {
            // If we need to transmit a keep-alive packet, do it.
            tcp_trace!("keep-alive timer expired");
        } else if !storage_wait && self.timer.should_zero_window_probe(cx.now()) {
            tcp_trace!("sending zero-window probe");
        } else if self.timer.should_close(cx.now()) {
            // If we have spent enough time in the TIME-WAIT state, close the socket.
            tcp_trace!("TIME-WAIT timer expired");
            self.retire_transport();
            return Ok(());
        } else {
            return Ok(());
        }

        let mut sent_lab_repair = false;
        let mut sent_lab_rack = false;
        let mut sent_lab_tlp = None;
        let mut sent_recovery_tail_probe = false;
        // Construct the lowered IP representation.
        // We might need this to calculate the MSS, so do it early.
        let mut ip_repr = IpRepr::new(
            tuple.local.addr,
            tuple.remote.addr,
            IpProtocol::Tcp,
            0,
            self.hop_limit.unwrap_or(64),
        );

        #[cfg(feature = "std")]
        let trace_high = self.experimental_repair_reads.as_ref().map(|_|
            (self.tx_sent_frontier()-self.local_seq_no).min(self.tx_queued()));
        // Construct the basic TCP representation, an empty ACK packet.
        // We'll adjust this to be more specific as needed.
        let mut repr = TcpRepr {
            src_port: tuple.local.port,
            dst_port: tuple.remote.port,
            control: TcpControl::None,
            seq_number: self.remote_last_seq,
            ack_number: Some(self.remote_seq_no + self.rx_len()),
            window_len: self.scaled_window(),
            window_scale: None,
            max_seg_size: None,
            sack_permitted: false,
            sack_ranges: [None, None, None],
            timestamp: TcpTimestampRepr::generate_reply_with_tsval(
                self.tsval_generator,
                self.last_remote_tsval,
            ),
            payload: &[],
        };

        let mut is_zero_window_probe = false;

        #[cfg_attr(
            not(any(feature = "segmentation-offload", feature = "packetmeta-id")),
            expect(
                unused_mut,
                reason = "Only optional packet metadata changes the default."
            )
        )]
        let mut packet_meta = PacketMeta::default();

        match self.state {
            // We transmit an RST in the CLOSED state. If we ended up in the CLOSED state
            // with a specified endpoint, it means that the socket was aborted.
            State::Closed => {
                repr.control = TcpControl::Rst;
            }

            // We never transmit anything in the LISTEN state.
            State::Listen => return Ok(()),

            // We transmit a SYN in the SYN-SENT state.
            // We transmit a SYN|ACK in the SYN-RECEIVED state.
            State::SynSent | State::SynReceived => {
                repr.control = TcpControl::Syn;
                repr.seq_number = self.local_seq_no;
                // window len must NOT be scaled in SYNs.
                repr.window_len = u16::try_from(self.rx_window()).unwrap_or(u16::MAX);
                if self.state == State::SynSent {
                    repr.ack_number = None;
                    repr.window_scale = Some(self.remote_win_shift);
                    repr.sack_permitted = true;
                } else {
                    repr.sack_permitted = self.remote_has_sack;
                    repr.window_scale = self.remote_win_scale.map(|_| self.remote_win_shift);
                }

            }

            State::FinWait1 | State::Closing | State::LastAck if fin_probe => {
                repr.control = TcpControl::Fin;
                repr.seq_number = self.local_seq_no;
            }

            // An ACK/window update remains eligible while queued payload is paced.
            State::Established
            | State::FinWait1
            | State::Closing
            | State::CloseWait
            | State::LastAck
                if data_gated => {}

            // We transmit data in all states where we may have data in the buffer,
            // or the transmit half of the connection is still open.
            State::Established
            | State::FinWait1
            | State::Closing
            | State::CloseWait
            | State::LastAck => {
                // Extract as much data as the remote side can receive in this packet
                // from the transmit buffer.

                // Maximum size we're allowed to send. This can be limited by 4 factors:
                // 1. remote window
                // 2. MSS the remote is willing to accept, probably determined by their MTU
                // 3. MSS we can send, determined by our MTU.
                // 4. Our congestion window
                let options_len = repr.header_len() - TCP_HEADER_LEN;
                let local_mss = cx.ip_mtu() - ip_repr.header_len() - TCP_HEADER_LEN;
                let effective_mss = local_mss.min(self.remote_mss).saturating_sub(options_len);

                let offset = if self.pending_fast_retransmit {
                    let size = effective_mss.min(self.tx_queued());
                    // A fast retry can outlive its original ACK during a cold
                    // read. Respect the current journal boundary even when
                    // the advertised window disables model-based selection.
                    #[cfg(feature = "alloc")]
                    let size = self
                        .lab_mature
                        .as_ref()
                        .and_then(|m| m.tracked_head_len(self.local_seq_no))
                        .map_or(size, |len| size.min(len));
                    repr.seq_number = self.local_seq_no;
                    repr.payload = dispatch_tx_payload!(self, 0, size);

                    0
                } else if let Some((seq, len)) = multi {
                    let offset = seq - self.local_seq_no;
                    repr.seq_number = seq;
                    repr.payload = dispatch_tx_payload!(self, offset, len.min(effective_mss));
                    self.rtte.on_retransmit();
                    offset
                } else if let Some(len) = rack_repair {
                    let size = len
                        .min(effective_mss)
                        .min(self.remote_win_len)
                        .min(self.tx_queued());
                    repr.seq_number = self.local_seq_no;
                    repr.payload = dispatch_tx_payload!(self, 0, size);
                    sent_lab_rack = !repr.payload.is_empty();
                    0
                } else if let Some(len) = head_copy {
                    repr.seq_number = self.local_seq_no;
                    repr.payload = dispatch_tx_payload!(self, 0, len.min(effective_mss));
                    0
                } else if let Some((seq, len)) = repair_copy {
                    let offset = seq - self.local_seq_no;
                    // A path-MTU change must not convert a range into a copy
                    // of a different range or leave it spinning in the queue.
                    if len > effective_mss {
                        #[cfg(feature = "alloc")]
                        {
                            let q = self.lab_bbr_copies.as_mut().or_else(|| self.lab_brutal.as_mut().and_then(|b| b.repair_copies.as_mut())).unwrap();
                            q.prune(cx.now(), |t| t.len <= effective_mss);
                        }
                        return Ok(());
                    }
                    repr.seq_number = seq;
                    repr.payload = dispatch_tx_payload!(self, offset, len);
                    offset
                } else if tlp_due && let Some((seq, len, _)) = self.lab_recovery_tail_probe() {
                    if len > effective_mss {
                        // A PMTU reduction can make the exact journal range
                        // unrepresentable. Fall back to ordinary RTO without spinning.
                        self.lab_tlp.recovery_probe_head = Some(seq);
                        #[cfg(feature = "alloc")]
                        self.lab_tlp.recovery_probes.pop_front();
                        return Ok(());
                    }
                    repr.seq_number = seq;
                    repr.payload = dispatch_tx_payload!(self, seq - self.local_seq_no, len);
                    if repr.payload.len() == len {
                        sent_lab_tlp = Some(true);
                        sent_recovery_tail_probe = true;
                    } else {
                        self.lab_tlp.recovery_probe_head = Some(seq);
                        #[cfg(feature = "alloc")]
                        self.lab_tlp.recovery_probes.pop_front();
                        return Ok(());
                    }
                    seq - self.local_seq_no
                } else if tlp_due {
                    let in_flight = self.flight_size();
                    let new_len = self
                        .tx_queued()
                        .saturating_sub(in_flight)
                        .min(self.remote_win_len.saturating_sub(in_flight))
                        .min(effective_mss)
                        .min(self.lab_sparse_new_segment_budget().saturating_mul(effective_mss));
                    let (seq, offset, size, retransmitted) = if new_len > 0 {
                        (self.remote_last_seq, in_flight, new_len, false)
                    } else {
                        let start = self.lab_tlp.tail.unwrap().0.max(self.local_seq_no);
                        (
                            start,
                            start - self.local_seq_no,
                            self.remote_last_seq.min(self.local_seq_no + self.tx_queued()) - start,
                            true,
                        )
                    };
                    repr.seq_number = seq;
                    repr.payload = dispatch_tx_payload!(self, offset, size.min(effective_mss));
                    if !repr.payload.is_empty() && (!retransmitted || repr.payload.len() == size) {
                        sent_lab_tlp = Some(retransmitted);
                    } else {
                        // An exact tail retransmit is not representable (e.g. PMTU shrank).
                        // Skip on this RTT sample and let RTO proceed.
                        self.lab_tlp.last_sample = self.rtte.sample_count;
                        return Ok(());
                    }
                    offset
                } else if self.lab_pending_repair > 0
                    && self.state.payload_tx()
                    && self.remote_win_len > 0
                {
                    let size = self
                        .lab_pending_repair
                        .min(effective_mss)
                        .min(self.remote_win_len)
                        .min(self.tx_queued());
                    repr.seq_number = self.local_seq_no;
                    repr.payload = dispatch_tx_payload!(self, 0, size);
                    sent_lab_repair = !repr.payload.is_empty();
                    0
                } else {
                    // Right edge of window, ie the max sequence number we're allowed to send.
                    let win_right_edge = self.local_seq_no + self.remote_win_len;

                    // Max amount of octets we're allowed to send according to the remote window.
                    let mut win_limit = if win_right_edge >= self.remote_last_seq {
                        win_right_edge - self.remote_last_seq
                    } else {
                        // This can happen if we've sent some data and later the remote side
                        // has shrunk its window so that data is no longer inside the window.
                        // This should be very rare and is strongly discouraged by the RFCs,
                        // but it does happen in practice.
                        // http://www.tcpipguide.com/free/t_TCPWindowManagementIssues.htm
                        0
                    };

                    // To send a zero-window-probe, force the window limit to at least 1 byte.
                    if win_limit == 0 && self.timer.should_zero_window_probe(cx.now()) {
                        win_limit = 1;
                        is_zero_window_probe = true;
                    }

                    // Maximum size we're allowed to send. This can be limited by 4 factors:
                    // 1. remote window
                    // 2. congestion window
                    // 3. MSS the remote is willing to accept, probably determined by their MTU
                    // 4. MSS we can send, determined by our MTU.
                    //
                    // If the device supports its offload, segmentation that is needed
                    // to comply with the latter two will be handled by the device based on the
                    // metadata we provide.

                    #[cfg(all(feature = "alloc", feature = "segmentation-offload"))]
                    let train = sparse_scratch.is_some() && self.state.payload_tx()
                        && !is_zero_window_probe;
                    #[cfg(all(feature = "alloc", feature = "segmentation-offload"))]
                    let offload_mss = if train {
                        effective_mss.min(lab_sparse_tx::BLOCK_BYTES)
                    } else { effective_mss };
                    #[cfg(all(not(feature = "alloc"), feature = "segmentation-offload"))]
                    let offload_mss = effective_mss;

                    #[cfg(not(feature = "segmentation-offload"))]
                    let device_limit = effective_mss;

                    #[cfg(feature = "segmentation-offload")]
                    let device_limit = {
                        #[cfg(feature = "alloc")]
                        let startup = self.lab_bbr.as_ref().is_some_and(|b| b.startup());
                        #[cfg(not(feature = "alloc"))]
                        let startup = false;
                        // Charge and journal original wire segments, not the aggregate.
                        let aggr = if self.lab_pacer.mode == LabPacing::Disabled {
                            usize::MAX
                        } else {
                            offload_mss.saturating_mul(self.lab_pacer.segment_credit(
                                cx.now() + self.kernel_pacing_lookahead(),
                                offload_mss + ip_repr.header_len() + TCP_HEADER_LEN + options_len, startup))
                        };
                        let segmentation_caps = cx.segmentation_caps();
                        #[cfg(feature = "proto-ipv4")]
                        let aggr = if segmentation_caps.native_gso_txtime
                            && matches!(ip_repr.version(), crate::wire::IpVersion::Ipv4)
                            && self.kernel_pacing_lookahead() != Duration::ZERO
                            && let LabPacing::Fixed(rate) = self.lab_pacer.mode
                        {
                            let wire_segment = offload_mss + ip_repr.header_len() + TCP_HEADER_LEN + options_len;
                            let segments = crate::phy::timed_gso_segment_limit(rate, wire_segment);
                            // At low rates a GSO aggregate would span too
                            // much virtual wire time. Keep the existing
                            // multi-packet software batch in that case.
                            if segments > 1 {
                                aggr.min(offload_mss.saturating_mul(segments))
                            } else {
                                aggr
                            }
                        } else {
                            aggr
                        };
                        match ip_repr.version() {
                            #[cfg(feature = "proto-ipv4")]
                            crate::wire::IpVersion::Ipv4 => segmentation_caps.tcpv4,
                            #[cfg(feature = "proto-ipv6")]
                            crate::wire::IpVersion::Ipv6 => segmentation_caps.tcpv6,
                        }
                        .map(|buf_size| {
                            let pre_ip_header_len = cx.max_transmission_unit() - cx.ip_mtu();
                            buf_size.get()
                                - pre_ip_header_len
                                - ip_repr.header_len()
                                - TCP_HEADER_LEN
                                - options_len
                        })
                        .unwrap_or(effective_mss)
                        .min(aggr)
                    };

                    let size = if is_zero_window_probe {
                        // Zero-window probes are exempt from the congestion window: they
                        // are sent precisely when normal transmission is impossible, and
                        // an empty segment elicits no reply, so capping the probe to a
                        // zero length would stall the connection if a window update from
                        // the remote got lost.
                        win_limit.min(device_limit)
                    } else {
                        #[cfg(feature = "segmentation-offload")]
                        let journal_mss = offload_mss;
                        #[cfg(not(feature = "segmentation-offload"))]
                        let journal_mss = effective_mss;
                        win_limit
                            .min(device_limit)
                            .min({
                                let c = self.cwnd_remaining();
                                #[cfg(feature = "repair-fec-experiment")]
                                let c = c.saturating_sub(
                                    self.fec_carrier.as_ref().map_or(0, |f| f.flight_bytes),
                                );
                                c
                            })
                            .min(
                                self.lab_sparse_new_segment_budget()
                                    .saturating_mul(journal_mss),
                            )
                    };

                    let offset = self.flight_size();
                    repr.payload = dispatch_tx_payload!(self, offset, size);
                    #[cfg(all(feature = "alloc", feature = "segmentation-offload"))]
                    if train && offload_mss > 0 && size / offload_mss >= 2
                        && let (Some(q), Some(scratch)) = (self.lab_sparse_tx.as_ref(), sparse_scratch)
                    {
                        let train_limit = cx.segmentation_caps().sparse_train_bytes
                            .map_or(lab_sparse_tx::TRAIN_BYTES, |n| n.get());
                        let size = size.min(train_limit);
                        if scratch.len() < size {
                            scratch.resize(size, 0);
                        }
                        let count = q.copy_train(offset, size, offload_mss, scratch);
                        if count / offload_mss >= 2 {
                            repr.payload = &scratch[..count];
                        }
                    }

                    #[cfg(feature = "segmentation-offload")]
                    if repr.payload.len() > offload_mss {
                        packet_meta.segmentation_offload_size =
                            core::num::NonZeroU16::try_from(u16::try_from(offload_mss).unwrap())
                                .unwrap()
                                .into();
                    }

                    offset
                };

                // If we've sent everything we had in the buffer, follow it with the PSH or FIN
                // flags, depending on whether the transmit half of the connection is open.
                if offset + repr.payload.len() == self.tx_queued() && repair_copy.is_none() && head_copy.is_none() {
                    match self.state {
                        State::FinWait1 | State::LastAck | State::Closing => {
                            repr.control = TcpControl::Fin
                        }
                        State::Established | State::CloseWait if !repr.payload.is_empty() => {
                            repr.control = TcpControl::Psh
                        }
                        _ => (),
                    }
                }
            }

            // In FIN-WAIT-2 and TIME-WAIT states we may only transmit ACKs for incoming data or FIN
            State::FinWait2 | State::TimeWait => {}
        }

        // There might be more than one reason to send a packet. E.g. the keep-alive timer
        // has expired, and we also have data in transmit buffer. Since any packet that occupies
        // sequence space will elicit an ACK, we only need to send an explicit packet if we
        // couldn't fill the sequence space with anything.
        let is_keep_alive;
        if self.timer.should_keep_alive(cx.now()) && repr.is_empty() {
            repr.seq_number = repr.seq_number - 1;
            repr.payload = b"\x00"; // RFC 1122 says we should do this
            is_keep_alive = true;
        } else {
            is_keep_alive = false;
        }

        // Trace a summary of what will be sent.
        if is_keep_alive {
            tcp_trace!("sending a keep-alive");
        } else if !repr.payload.is_empty() {
            tcp_trace!(
                "tx buffer: sending {} octets at offset {}",
                repr.payload.len(),
                self.flight_size()
            );
        }
        if repr.control != TcpControl::None || repr.payload.is_empty() {
            let flags = match (repr.control, repr.ack_number) {
                (TcpControl::Syn, None) => "SYN",
                (TcpControl::Syn, Some(_)) => "SYN|ACK",
                (TcpControl::Fin, Some(_)) => "FIN|ACK",
                (TcpControl::Rst, Some(_)) => "RST|ACK",
                (TcpControl::Psh, Some(_)) => "PSH|ACK",
                #[cfg(feature = "repair-fec-experiment")]
                (TcpControl::Fec, _) => "FEC",
                (TcpControl::None, Some(_)) => "ACK",
                _ => "<unreachable>",
            };
            tcp_trace!("sending {}", flags);
        }

        if repr.control == TcpControl::Syn {
            // Fill the MSS option. See RFC 6691 for an explanation of this calculation.
            let max_segment_size = cx.ip_mtu() - ip_repr.header_len() - TCP_HEADER_LEN;
            #[cfg(feature = "repair-fec-experiment")]
            let max_segment_size = self
                .fec_mss(cx.ip_mtu(), ip_repr.header_len())
                .map_or(max_segment_size, |n| n.min(max_segment_size));
            #[cfg(feature = "repair-fec-experiment")]
            let max_segment_size =
                max_segment_size.min(self.fec_mss_override.unwrap_or(usize::MAX));
            repr.max_seg_size = Some(max_segment_size as u16);
        }

        // Actually send the packet. If this succeeds, it means the packet is in
        // the device buffer, and its transmission is imminent. If not, we might have
        // a number of problems, e.g. we need neighbor discovery.
        //
        // Bailing out if the packet isn't placed in the device buffer allows us
        // to not waste time waiting for the retransmit timer on packets that we know
        // for sure will not be successfully transmitted.
        ip_repr.set_payload_len(repr.buffer_len());
        let ip_header_len = ip_repr.header_len();
        #[cfg(feature = "segmentation-offload")]
        let wire_mss = packet_meta.segmentation_offload_size.map_or(repr.payload.len().max(1), |x| x.get() as usize);
        #[cfg(not(feature = "segmentation-offload"))]
        let wire_mss = repr.payload.len().max(1);
        // Metadata only; ordinary Device implementations ignore this trace hint.
        #[cfg(feature = "packetmeta-id")]
        if (head_copy.is_some() || repair_copy.is_some()) && !repr.payload.is_empty() {
            packet_meta.id = 0x5843;
        }
        #[cfg(feature = "segmentation-offload")]
        if self.kernel_pacing_lookahead() != Duration::ZERO && !repr.payload.is_empty()
            && !is_zero_window_probe && !is_keep_alive
            && let LabPacing::Fixed(rate) = self.lab_pacer.mode
        {
            let now = cx.now();
            let first = self.lab_pacer.next.unwrap_or(now);
            let first = verified_pacing::elapsed_base(first.total_micros(), now.total_micros(), self.lab_pacer.credit_idle);
            packet_meta.tx_pacing = Some((first, rate));
        }
        #[cfg(feature = "repair-fec-experiment")]
        let fec_capture = self.fec_send.is_some()
            && self.fec_sack_active()
            && self.state.payload_tx()
            && !is_zero_window_probe
            && !is_keep_alive
            && head_copy.is_none()
            && repair_copy.is_none()
            && matches!(repr.control, TcpControl::None | TcpControl::Psh)
            && !repr.payload.is_empty();
        #[cfg(feature = "repair-fec-experiment")]
        let fec_frontier = fec_capture.then(|| self.tx_sent_frontier());
        #[cfg(feature = "repair-fec-experiment")]
        let fec_rtt_us = if fec_capture && self.rtte.have_measurement {
            // SRTT is millisecond-resolution; preserve a measured sub-ms
            // path sample rather than imposing a 1ms RTT on a LAN.
            let srtt = u64::from(self.rtte.srtt) * 1000;
            if srtt <= 1000 {
                self.rtte
                    .min_sample_us
                    .filter(|&v| v != 0 && v < 1000)
                    .or(Some(srtt.max(1)))
            } else {
                Some(srtt)
            }
        } else {
            None
        };
        emit(cx, packet_meta, (ip_repr, repr))?;
        #[cfg(feature = "repair-fec-experiment")]
        if let Some(high) = fec_frontier {
            let headers = ip_header_len + repr.buffer_len() - repr.payload.len();
            if let Some(fec) = self.fec_send.as_mut() {
                if fec.capture(
                    cx.now(),
                    self.local_seq_no,
                    high,
                    repr.seq_number,
                    repr.payload,
                    wire_mss,
                    headers,
                    fec_rtt_us,
                ) && let Some(c) = self.fec_carrier.as_mut() { c.note_repair(); }
            }
        }
        #[cfg(feature = "std")]
        if skipped_storage_repair && !repr.payload.is_empty() && !is_keep_alive && !is_zero_window_probe {
            if let Some(q)=self.experimental_tiered_tx.as_ref(){
                let n=repr.payload.len();
                if multi.is_some(){q.note_bypassed_repair(0,n);} else{q.note_bypassed_repair(n,0);}
            }
        }
        #[cfg(feature = "std")]
        if let (Some(r), Some(high)) = (&mut self.experimental_repair_reads, trace_high) {
            if !is_keep_alive && !is_zero_window_probe && !repr.payload.is_empty()
                && repr.control != TcpControl::Syn && repr.seq_number >= self.local_seq_no {
                r.emitted(repr.seq_number-self.local_seq_no, repr.payload.len(), high, cx.now().total_micros());
            }
        }
        if repr.control==TcpControl::Syn {self.local_syn_emitted=true;}
        #[cfg(feature = "alloc")]
        if borrowed_head && repr.seq_number == self.local_seq_no && !repr.payload.is_empty()
            && multi.is_some() && !self.pending_fast_retransmit
        {
            self.lab_bbr_head_credit_after = Some(cx.now() + Duration::from_millis(self.rtte.srtt.max(1) as u64));
            self.lab_bbr_head_credit_sends += 1;
        }
        #[cfg(feature = "alloc")]
        if repair_copy.is_some() {
            let bytes = ip_header_len + repr.buffer_len();
            self.lab_pacer.sent(cx.now(), bytes, 0, self.rtte.srtt, false);
            self.lab_bbr_copies.as_mut().or_else(|| self.lab_brutal.as_mut().and_then(|b| b.repair_copies.as_mut())).unwrap().sent(
                repr.payload.len(), bytes, cx.now(), Duration::from_millis(self.rtte.srtt.max(1) as u64),
            );
            return Ok(());
        }
        #[cfg(feature = "alloc")]
        if head_copy.is_some() {
            if !repr.payload.is_empty() {
                let bytes = ip_header_len + repr.buffer_len();
                self.lab_pacer.sent(cx.now(), bytes, 0, self.rtte.srtt, false);
                self.lab_brutal.as_mut().unwrap().head_copy.sent(
                    repr.seq_number, repr.payload.len(), bytes, cx.now(),
                );
            }
            // Already sent this sequence as an ordinary repair. Don't reset its
            // recovery timestamp, count unique bytes twice, or re-arm RTO.
            return Ok(());
        }
        #[cfg(feature = "alloc")]
        if !self.pending_fast_retransmit && multi.is_some_and(|(seq, _)| seq == self.local_seq_no)
            && self.state.payload_tx() && repr.seq_number == self.local_seq_no
            && let Some(b) = self.lab_brutal.as_mut()
        {
            let m = self.lab_mature.as_mut().unwrap(); // multi is a journal repair.
            if b.repair_copies.is_some() {
                // All-range trains are armed by the exact retry journal below.
            } else if b.head_copy.is_staged() {
                if let Some(attempt) = m.next_head_retransmit_number(self.local_seq_no) {
                    b.head_copy.arm_staged(repr.seq_number, repr.payload.len(), cx.now(), attempt);
                }
            } else {
                let expires = if m.copy_stall_enabled {
                    m.copy_stall_expiry(self.local_seq_no, cx.now())
                } else {
                    None
                };
                if !m.copy_stall_enabled || expires.is_some() {
                    b.head_copy.arm(repr.seq_number, repr.payload.len(), cx.now(), expires);
                }
            }
        }
        #[cfg(feature = "alloc")]
        if self.state.payload_tx()
            && !is_keep_alive
            && !repr.payload.is_empty()
        {
            if let Some(obs) = self.lab_delivery.as_mut() {
                if is_zero_window_probe {
                    obs.sent_probe(repr.seq_number, repr.payload.len(), cx.now());
                } else if !obs.sent_train(repr.seq_number, repr.payload.len(), wire_mss, cx.now()) {
                    for (i, part) in repr.payload.chunks(wire_mss).enumerate() {
                        obs.sent(repr.seq_number + i * wire_mss, part.len(), cx.now());
                    }
                }
            }
        }
        #[cfg(feature = "alloc")]
        if self.state.payload_tx()
            && self.remote_has_sack
            && !is_zero_window_probe
            && !is_keep_alive
            && !repr.payload.is_empty()
        {
            if let Some(m) = self.lab_mature.as_mut() {
                if sent_recovery_tail_probe {
                    if let Some(probe) = self.lab_tlp.recovery_probes.pop_front() {
                        m.recovery_tail_probe_sent(probe);
                    }
                }
                if m.head_rescue_probe == Some(repr.seq_number) {
                    m.head_rescue_probe = None;
                    // Like a TLP, a sent rescue needs one fresh ACK window.
                    // Do this only once and only after successful emission.
                    self.timer.set_for_retransmit(cx.now(), self.rtte.retransmission_timeout());
                }
                for (i, part) in repr.payload.chunks(wire_mss).enumerate() {
                    let lo = repr.seq_number + i * wire_mss;
                    let frontier = self.remote_last_seq + i * wire_mss;
                    let q = self.lab_bbr_copies.as_mut().or_else(|| self.lab_brutal.as_mut().and_then(|b| b.repair_copies.as_mut()));
                    let prior = if q.is_some() && lo < frontier {
                        m.exact_repair_record(lo,part.len())
                    } else { None };
                    m.sent(lo, lo + part.len(), frontier, cx.now(), self.local_seq_no);
                    if m.recovery_identity_lost(self.lab_sparse_tx.as_ref().is_some_and(|q|q.has_freed_holes())) {
                        self.abort();
                        return Ok(());
                    }
                    if let (Some(q),Some((attempt,record_id)))=(q,prior) {
                        let feedback = if attempt >= 2 && q.feedback_target.is_some() {
                            m.copy_loss_feedback.as_ref().and_then(|f| f.snapshot(cx.now()).0)
                        } else { None };
                        q.arm_record(lo,part.len(),self.local_seq_no,attempt,record_id,cx.now(),feedback);
                    }
                }
            }
        }
        if !repr.payload.is_empty()
            && !is_zero_window_probe
            && !is_keep_alive
            && self.lab_pacer.mode != LabPacing::Disabled
        {
            let wire_headers = repr.buffer_len() + ip_header_len - repr.payload.len();
            #[cfg(feature = "alloc")]
            let short_flight = self.lab_pacer.short_spacing_us != 0
                && self.state.payload_tx()
                && matches!(repr.control, TcpControl::None | TcpControl::Psh)
                && repr.seq_number == self.remote_last_seq
                && repr.payload.len() <= wire_mss
                && self.flight_size().saturating_add(self.lab_tx_unsent()) <= 8usize.saturating_mul(wire_mss);
            #[cfg(feature = "alloc")]
            if let Some(b) = self.lab_bbr.as_mut() {
                let restarting = matches!(repr.control, TcpControl::None | TcpControl::Psh)
                    && repr.seq_number == self.remote_last_seq
                    && self.local_seq_no == self.remote_last_seq;
                let rate = if restarting {
                    b.note_idle_restart(self.remote_mss, self.rtte.srtt)
                } else {
                    b.rate(self.remote_mss, self.rtte.srtt)
                };
                let wire_rate = if b.rate_is_payload {
                    let headers = wire_headers;
                    let mss = self.remote_mss.min(cx.ip_mtu().saturating_sub(headers)).max(1) as u64;
                    if b.ack_retime {
                        self.lab_pacer.ack_retime_basis = Some((mss, headers as u64));
                    }
                    LabPacer::bbr_wire_rate(rate, mss, headers as u64)
                } else {
                    rate
                };
                self.lab_pacer.mode = LabPacing::Fixed(wire_rate);
                if short_flight && b.allows_short_pacing() {
                    self.lab_pacer.allow_short_packet(cx.now(), self.rtte.srtt,
                        wire_headers + repr.payload.len(), wire_headers + wire_mss);
                }
            } else if let Some(b) = self.lab_brutal.as_mut() {
                let lost = self.lab_mature.as_ref().map_or(0, |m| m.declared_loss_bytes);
                b.observe(cx.now(), 0, lost, self.remote_mss);
                // Every IP/TCP header and data copy is charged by the common
                // pacer. The selected profile supplies its wire budget.
                let wire_rate = b.rate();
                #[cfg(feature = "segmentation-offload")]
                let scheduled = packet_meta.tx_pacing.is_some();
                #[cfg(not(feature = "segmentation-offload"))]
                let scheduled = false;
                if scheduled {
                    // The device already accepted slots at the previous rate.
                    // Do not reprice them as though they were unsent credit.
                    self.lab_pacer.mode = LabPacing::Fixed(wire_rate);
                } else {
                    self.lab_pacer.update_wire_rate(cx.now(), wire_rate);
                }
            }
            #[cfg(feature = "alloc")]
            let startup = self.lab_bbr.as_ref().is_some_and(|b| b.startup());
            #[cfg(not(feature = "alloc"))]
            let startup = false;
            let (segments, wire_bytes) = verified_pacing::wire_charge(repr.payload.len(), wire_headers, wire_mss);
            #[cfg(feature = "segmentation-offload")]
            let next_mode = {
                let mode = self.lab_pacer.mode;
                if let Some((_, rate)) = packet_meta.tx_pacing {
                    self.lab_pacer.mode = LabPacing::Fixed(rate);
                }
                mode
            };
            self.lab_pacer.sent(
                cx.now(), wire_bytes,
                self.congestion_controller.inner().window(), self.rtte.srtt, startup,
            );
            #[cfg(feature = "segmentation-offload")]
            { self.lab_pacer.mode = next_mode; }
            self.lab_pacer.packets += (segments - 1) as u64;
        }
        if sent_lab_rack {
            if self.lab_tlp.enabled {
                self.lab_tlp.enter_recovery(self.remote_last_seq);
            }
            if self.lab_recovery_end.is_none() {
                let in_flight = self.flight_size();
                self.congestion_controller
                    .inner_mut()
                    .on_loss(cx.now(), in_flight);
                #[cfg(feature = "alloc")]
                if let Some(b) = self.lab_bbr.as_mut() {
                    b.loss(in_flight, self.remote_mss, false);
                }
                self.lab_recovery_end = Some(self.remote_last_seq);
            }
            self.lab_rack_repairs += 1;
            self.rtte.on_retransmit();
        }
        if self.lab_rack_enabled
            && self.lab_board_enabled
            && self.state.payload_tx()
            && !is_zero_window_probe
            && !is_keep_alive
            && !repr.payload.is_empty()
        {
            self.lab_rack.sent(
                repr.seq_number,
                repr.seq_number + repr.payload.len(),
                cx.now(),
                self.remote_last_seq,
            );
        }
        if sent_lab_repair {
            self.lab_pending_repair = 0;
            self.lab_recovery_counts[2] += 1;
            self.rtte.on_retransmit();
        }

        if self.lab_tlp.enabled
            && self.state.payload_tx()
            && !is_zero_window_probe
            && !is_keep_alive
            && !repr.payload.is_empty()
        {
            let end = repr.seq_number + repr.payload.len();
            if repr.seq_number == self.remote_last_seq {
                // An offloaded send can contain several wire segments.
                // The loss probe must retransmit just the final one.
                let last_wire_offset = (repr.payload.len() - 1) / wire_mss * wire_mss;
                self.lab_tlp.tail = Some((repr.seq_number + last_wire_offset, end));
                self.lab_tlp.anchor = Some(cx.now());
            }
            if let Some(retransmitted) = sent_lab_tlp {
                // Recovery-tail batches track each missing record separately.
                // Karn's rule may suppress fresh RTT samples for several
                // repairs; do not consume ordinary TLP's sample or state.
                if !sent_recovery_tail_probe {
                    self.lab_tlp.probe = Some((repr.seq_number, end, retransmitted));
                    self.lab_tlp.last_sample = self.rtte.sample_count;
                }
                if retransmitted {
                    self.lab_tlp.retrans_probes += 1;
                    self.rtte.on_retransmit();
                } else {
                    self.lab_tlp.new_probes += 1;
                }
                if !sent_recovery_tail_probe {
                    self.timer.set_for_retransmit(cx.now(), self.rtte.retransmission_timeout());
                }
            }
        }

        // We have successfully emitted, if this was a fast retransmission it is not pending anymore
        self.pending_fast_retransmit = false;

        #[cfg(feature = "alloc")]
        if repr.control == TcpControl::Fin {
            if fin_probe {
                self.lab_tlp.fin_probe_at = None;
                // Karn: a later ACK cannot identify which FIN arrived.
                self.rtte.on_retransmit();
            } else if self.lab_tlp.enabled && self.lab_brutal.is_some()
                && self.controlled_peer_sack_active() && self.rtte.have_measurement
            {
                self.lab_tlp.fin_probe_at=transport_deadline(cx.now(),
                    Duration::from_millis(u64::from(self.rtte.srtt).max(1)*2));
            }
        }

        // We've sent something, whether useful data or a keep-alive packet, so rewind
        // the keep-alive timer.
        self.timer.rewind_keep_alive(cx.now(), self.keep_alive);

        // Reset delayed-ack timer
        match self.ack_delay_timer {
            AckDelayTimer::Idle => {}
            AckDelayTimer::Waiting(_) => {
                tcp_trace!("stop delayed ack timer")
            }
            AckDelayTimer::Immediate => {
                tcp_trace!("stop delayed ack timer (was force-expired)")
            }
        }
        self.ack_delay_timer = AckDelayTimer::Idle;

        // Leave the rest of the state intact if sending a zero-window probe.
        if is_zero_window_probe {
            if repr.segment_len() != 0 {
                let high = self.local_seq_no.sent_frontier(
                    self.tx_sent_frontier(), Some(repr.seq_number + repr.segment_len()),
                );
                self.tx_saved_high = (high != self.remote_last_seq).then_some(high);
            }
            self.timer.rewind_zero_window_probe(cx.now());
            return Ok(());
        }

        // Leave the rest of the state intact if sending a keep-alive packet, since those
        // carry a fake segment.
        if is_keep_alive {
            return Ok(());
        }

        // We've sent a packet successfully, so we can update the internal state now.
        // Use max() so a fast-retransmit segment (whose seq_number is local_seq_no, well
        // behind the current frontier) doesn't rewind the tracked "highest sent" sequence.
        self.remote_last_seq = self
            .remote_last_seq
            .max(repr.seq_number + repr.segment_len());
        if repr.segment_len() > 0 && self.lab_pacer.elapsed_credit
            && (self.tx_queued() <= self.flight_size()
                || self.remote_win_len <= self.flight_size()
                || self.cwnd_remaining() == 0)
        {
            #[cfg(feature = "alloc")]
            let repair_pending = self.lab_mature.as_ref().is_some_and(|m| m.has_loss());
            #[cfg(not(feature = "alloc"))]
            let repair_pending = false;
            if !repair_pending {
                if self.lab_pacer.trace && !self.lab_pacer.credit_idle {
                    self.lab_pacer.idle_reason = self.pacing_idle_reason();
                    #[cfg(feature = "repair-fec-experiment")]
                    if self.lab_pacer.idle_reason == 5 {
                        self.lab_pacer.idle_other_reason = 5;
                        self.lab_pacer.idle_other_enter = Some(cx.now());
                    }
                    self.lab_pacer.idle_rto_head = self.lab_waiting_rto_head();
                }
                self.lab_pacer.mark_credit_idle();
            }
        }
        self.remote_last_ack = repr.ack_number;
        self.remote_last_win = repr.window_len;

        if repr.segment_len() > 0 {
            self.rtte
                .on_send(cx.now(), repr.seq_number + repr.segment_len());
            self.congestion_controller
                .inner_mut()
                .post_transmit(cx.now(), repr.segment_len());
        }

        if repr.segment_len() > 0 && !self.timer.is_retransmit() {
            // RFC 6298 (5.1) Every time a packet containing data is sent (including a
            // retransmission), if the timer is not running, start it running
            // so that it will expire after RTO seconds.
            let rto = self.rtte.retransmission_timeout();
            self.timer.set_for_retransmit(cx.now(), rto);
        }

        if self.state == State::Closed {
            // When aborting a connection, forget about it after sending a single RST packet.
            self.tuple = None;
            #[cfg(feature = "async")]
            {
                // Wake tx now so that async users can wait for the RST to be sent
                self.tx_waker.wake();
            }
        }

        Ok(())
    }

    #[allow(clippy::if_same_then_else)]
    pub(crate) fn poll_at(&self, cx: &mut Context) -> PollAt {
        #[cfg(feature = "std")]
        let storage_poll=self.experimental_tiered_rx.as_ref().and_then(|q|q.service_deadline(cx.now().total_micros()))
            .map_or(PollAt::Ingress,|at|if at<=cx.now().total_micros(){PollAt::Now}else{PollAt::Time(Instant::from_micros(at))});
        #[cfg(not(feature = "std"))]
        let storage_poll=PollAt::Ingress;
        // The logic here mirrors the beginning of dispatch() closely.
        #[cfg(feature = "alloc")]
        if self.tuple.is_some() && self.lab_mature.as_ref().is_some_and(|m| m.ack_mark_pending()) {
            return PollAt::Now;
        }
        #[cfg(feature = "std")]
        if self.tuple.is_some() && self.state.payload_tx() && self.experimental_tiered_tx.as_ref().is_some_and(|q| q.waiting()){
            if self.window_to_update() || (self.ack_to_transmit() && self.delayed_ack_expired(cx.now())) {return PollAt::Now;}
            let ack=if self.ack_to_transmit(){match self.ack_delay_timer {
                AckDelayTimer::Waiting(at)=>at.map_or(PollAt::Ingress,|t|PollAt::Time(Instant::from_micros(t))),
                _=>PollAt::Ingress,
            }}else{PollAt::Ingress};
            let rto=if self.timer.is_retransmit(){
                let pace=self.lab_pace_data_deadline().filter(|&at|at>cx.now());
                match (pace,self.timer.poll_at()){
                    (Some(at),PollAt::Now)=>PollAt::Time(at),
                    (Some(at),PollAt::Time(t))=>PollAt::Time(t.max(at)),
                    (_,p)=>p,
                }
            }else{PollAt::Ingress};
            let send=if self.storage_can_bypass_repair() && (self.seq_to_transmit(cx)||self.storage_has_resident_repair()){
                self.lab_pace_data_deadline().filter(|&t|t>cx.now()).map_or(PollAt::Now,PollAt::Time)
            }else{PollAt::Ingress};
            let result=storage_poll.min(send.min(ack.min(rto).min(self.timeout_deadline().map_or(PollAt::Ingress,|t|PollAt::Time(Instant::from_micros(t))))));
            #[cfg(feature = "repair-fec-experiment")]
            let result=if self.storage_can_bypass_repair() {
                result.min(self.fec_flight_poll(cx.now()))
            } else { result };
            return result;
        }
        let pace_hold = self.lab_pace_data_deadline().filter(|&at| at > cx.now());
        let ordinary=if self.tuple.is_none() {
            // No one to talk to, nothing to transmit.
            PollAt::Ingress
        } else if self.remote_last_ts.is_none() {
            // Socket stopped being quiet recently, we need to acquire a timestamp.
            PollAt::Now
        } else if self.state == State::Closed {
            // Socket was aborted, we have an RST packet to transmit.
            PollAt::Now
        } else if (pace_hold.is_none() || self.lab_pace_fin_only()) && self.seq_to_transmit(cx) {
            // We have a data or flag packet to transmit.
            PollAt::Now
        } else if self.window_to_update() {
            // The receive window has been raised significantly.
            PollAt::Now
        } else {
            let want_ack = self.ack_to_transmit();

            let delayed_ack_poll_at = match (want_ack, self.ack_delay_timer) {
                (false, _) => PollAt::Ingress,
                (true, AckDelayTimer::Idle) => PollAt::Now,
                (true, AckDelayTimer::Waiting(at)) => at.map_or(PollAt::Ingress,|t|PollAt::Time(Instant::from_micros(t))),
                (true, AckDelayTimer::Immediate) => PollAt::Now,
            };

            let timeout_poll_at = self.timeout_deadline()
                .map_or(PollAt::Ingress,|t|PollAt::Time(Instant::from_micros(t)));

            // We wait for the earliest of our timers to fire.
            let rack_poll_at = self.lab_rack_deadline().map_or(PollAt::Ingress, |(at, _)| {
                PollAt::Time(pace_hold.map_or(at, |pace| pace.max(at)))
            });
            let (pace_poll_at, timer_poll_at) = if let Some(pace) = pace_hold {
                let pace_poll_at = if self.seq_to_transmit(cx) {
                    PollAt::Time(pace)
                } else {
                    PollAt::Ingress
                };
                let timer_poll_at = match (self.timer.is_retransmit(), self.timer.poll_at()) {
                    (true, PollAt::Now) => PollAt::Time(pace),
                    (true, PollAt::Time(at)) => PollAt::Time(at.max(pace)),
                    (_, at) => at,
                };
                (pace_poll_at, timer_poll_at)
            } else {
                (PollAt::Ingress, self.timer.poll_at())
            };
            let gated = |at: PollAt| match (pace_hold, at) {
                (Some(pace), PollAt::Now) => PollAt::Time(pace),
                (Some(pace), PollAt::Time(t)) => PollAt::Time(t.max(pace)),
                (_, at) => at,
            };
            *[
                timer_poll_at,
                pace_poll_at,
                timeout_poll_at,
                delayed_ack_poll_at,
                rack_poll_at,
                self.lab_fin_probe_deadline().map_or(PollAt::Ingress, PollAt::Time),
                gated(self.lab_mature_poll(cx.now())),
                #[cfg(feature = "repair-fec-experiment")]
                gated(self.fec_poll(cx.now())),
                #[cfg(feature = "alloc")]
                gated(self.lab_brutal_head_copy(cx.now()).map_or(PollAt::Ingress, |(_, at)| PollAt::Time(at))),
                #[cfg(feature = "alloc")]
                gated(self.lab_pending_repair_copy(cx.now(), self.remote_mss)
                      .map_or(PollAt::Ingress, |t| PollAt::Time(t.due))),
                #[cfg(feature = "alloc")]
                gated(self.lab_bbr_copies.as_ref().and_then(|q|q.next_flight_expiry())
                    .map_or(PollAt::Ingress,PollAt::Time)),
                gated(
                    self.lab_tlp_deadline()
                        .map_or(PollAt::Ingress, PollAt::Time),
                ),
            ]
            .iter()
            .min()
            .unwrap_or(&PollAt::Ingress)
        };
        let result=ordinary.min(storage_poll);
        #[cfg(feature = "repair-fec-experiment")]
        let result=result.min(self.fec_rx_poll(cx.now()));
        result
    }
}

#[cfg(feature = "alloc")]
#[path = "lab_bbr.rs"]
mod lab_bbr;
#[cfg(feature = "alloc")]
#[path = "lab_brutal.rs"]
mod lab_brutal;
#[cfg(feature = "alloc")]
#[path = "lab_brutal_auto.rs"]
mod lab_brutal_auto;
#[cfg(feature = "alloc")]
#[path = "lab_delivery.rs"]
mod lab_delivery;
#[cfg(feature = "alloc")]
#[path = "lab_mature.rs"]
mod lab_mature;
#[cfg(feature = "alloc")]
#[path = "../verified/record_budget.rs"]
mod record_budget;

#[derive(Debug)]
struct LabRackTx {
    start: TcpSeqNumber,
    end: TcpSeqNumber,
    sent: Instant,
    selective: bool,
    retransmitted: bool,
}

// Head-only RFC 8985 experiment. A bounded timestamp queue is scanned only
// on SACK input. No TLP and no timestamp-based retransmit of retransmissions.
#[derive(Debug, Default)]
struct LabRack {
    tx: heapless::Deque<LabRackTx, 256>,
    delivered: Option<(Instant, TcpSeqNumber, Duration)>,
    min_rtt: Option<Duration>,
    busy_until: Option<TcpSeqNumber>,
    overflow: u64,
}

impl LabRack {
    fn restart(&mut self) {
        self.tx.clear();
        self.delivered = None;
        self.busy_until = None;
    }

    fn on_rto(&mut self, ack: TcpSeqNumber, high: TcpSeqNumber) {
        let prior = self.busy_until;
        self.restart();
        self.busy_until = [prior, Some(high)]
            .into_iter()
            .flatten()
            .filter(|&end| end > ack)
            .reduce(|a, b| a.max(b));
    }

    fn sent(
        &mut self,
        start: TcpSeqNumber,
        end: TcpSeqNumber,
        now: Instant,
        frontier: TcpSeqNumber,
    ) {
        if self.busy_until.is_some() {
            return;
        }
        if start != frontier {
            // Never use ambiguous RTT samples from a segment overlapped by a retransmit.
            for tx in self.tx.iter_mut() {
                if tx.start < end && tx.end > start {
                    tx.retransmitted = true;
                }
            }
        } else if self
            .tx
            .push_back(LabRackTx {
                start,
                end,
                sent: now,
                selective: false,
                retransmitted: false,
            })
            .is_err()
        {
            self.restart();
            self.busy_until = Some(end);
            self.overflow += 1;
        }
    }

    fn sample(&mut self, sent: Instant, end: TcpSeqNumber, now: Instant) {
        let Some(us)=tcp_time::elapsed_us(now.total_micros(),sent.total_micros()) else {return};
        if us==0 {return}
        let rtt=Duration::from_micros(us);
        self.min_rtt = tcp_time::minimum_sample(self.min_rtt.map(|v|v.total_micros()),us)
            .map(Duration::from_micros);
        if self
            .delivered
            .is_none_or(|(ts, seq, _)| sent > ts || (sent == ts && end > seq))
        {
            self.delivered = Some((sent, end, rtt));
        }
    }

    fn ack(&mut self, now: Instant, ack: TcpSeqNumber, board: &LabSackBoard, has_report: bool) {
        if let Some(until) = self.busy_until {
            if ack >= until {
                self.busy_until = None;
            }
            return;
        }
        let mut newest: Option<(Instant, TcpSeqNumber)> = None;
        while self.tx.front().is_some_and(|tx| tx.end <= ack) {
            let tx = self.tx.pop_front().unwrap();
            if !tx.selective && !tx.retransmitted {
                newest = Some((tx.sent, tx.end));
            }
        }
        if has_report && board.ack == Some(ack) {
            for tx in self.tx.iter_mut() {
                if tx.selective || tx.start <= ack {
                    continue;
                }
                let (left, right) = ((tx.start - ack) as u32, (tx.end - ack) as u32);
                let i = board.spans[..board.len].partition_point(|&(_, b)| b < right);
                if i < board.len && board.spans[i].0 <= left {
                    tx.selective = true;
                    if !tx.retransmitted {
                        newest = Some((tx.sent, tx.end));
                    }
                }
            }
        }
        if let Some((sent, end)) = newest {
            self.sample(sent, end, now);
        }
    }

    fn deadline(&self, ack: TcpSeqNumber) -> Option<(Instant, usize)> {
        let tx = self.tx.front()?;
        let (sent, end, rtt) = self.delivered?;
        if tx.start > ack
            || tx.end <= ack
            || tx.selective
            || tx.retransmitted
            || !(sent > tx.sent || (sent == tx.sent && end > tx.end))
        {
            return None;
        }
        // Fixed conservative initial reordering allowance; no DSACK adaptation yet.
        let at=tcp_time::legacy_rack_deadline(tx.sent.total_micros(),rtt.total_micros(),
            self.min_rtt?.total_micros())?;
        Some((Instant::from_micros(at),tx.end - ack))
    }
}

#[cfg(test)]
#[test]
fn lab_rack_ignores_ambiguous_samples_until_the_old_flight_drains() {
    let start = TcpSeqNumber(-3);
    let t = Instant::from_millis(10);
    let mut rack = LabRack::default();
    let mut board = LabSackBoard::default();
    rack.sent(start, start + 4, t, start);
    rack.sent(start + 4, start + 8, t, start + 4);
    let u = |n: usize| (start + n).0 as u32;
    board.observe(start, start + 8, [Some((u(4), u(8))), None, None]);
    rack.ack(Instant::from_millis(310), start, &board, true);
    assert_eq!(rack.deadline(start), Some((Instant::from_millis(385), 4)));
    rack.on_rto(start, start + 8);
    rack.sent(start, start + 4, t, start);
    rack.ack(Instant::from_millis(1010), start + 4, &board, true);
    assert!(rack.tx.is_empty());
    assert_eq!(rack.busy_until, Some(start + 8));
    rack.ack(Instant::from_millis(1011), start + 8, &board, false);
    rack.sent(start + 8, start + 12, t, start + 8);
    assert_eq!(rack.tx.len(), 1);
    assert!(rack.deadline(start + 8).is_none());
    for i in 3..=258 {
        rack.sent(start + i * 4, start + (i + 1) * 4, t, start + i * 4);
    }
    assert_eq!(rack.overflow, 1);
    assert_eq!(rack.busy_until, Some(start + 1036));
    assert!(rack.tx.is_empty());
}

#[path = "../verified/sack_board.rs"]
mod verified_sack_board;

const LAB_SACK_RANGE_CAPACITY: usize = 32;

// Bounded SACK scoreboard. Endpoints are offsets from the last cumulative ACK.
// The data send buffer is intentionally independent: SACK never releases bytes.
#[derive(Debug, Default)]
struct LabSackBoard {
    ack: Option<TcpSeqNumber>,
    spans: [(u32, u32); LAB_SACK_RANGE_CAPACITY],
    len: usize,
}

impl LabSackBoard {
    fn clear(&mut self) {
        self.ack = None;
        self.len = 0;
    }

    #[cfg(test)]
    fn observe(&mut self, ack: TcpSeqNumber, high: TcpSeqNumber, reports: [Option<(u32, u32)>; 3]) {
        let (_, offsets) = ack.filter_receipts(high, reports);
        self.observe_offsets(ack, high, offsets);
    }

    fn observe_offsets(&mut self, ack: TcpSeqNumber, high: TcpSeqNumber, offsets: [Option<(u32, u32)>; 3]) {
        if let Some(prev) = self.ack {
            if ack < prev {
                return;
            }
            if ack > prev {
                let n = (ack - prev) as u32;
                // A partially cumulatively acknowledged block is conservatively
                // discarded: standard SACK can renege.
                self.len = verified_sack_board::rebase(&mut self.spans, self.len, n);
            }
        }
        self.ack = Some(ack);
        if high <= ack {
            self.len = 0;
            return;
        }
        for (a, b) in offsets.into_iter().flatten() {
            self.insert(a, b);
        }
    }

    fn insert(&mut self, left: u32, right: u32) {
        self.len = verified_sack_board::insert(&mut self.spans, self.len, left, right);
    }

    fn oldest_hole(&self, ack: TcpSeqNumber, end: TcpSeqNumber, mss: usize) -> usize {
        if mss == 0 || self.ack != Some(ack) || end <= ack || self.len == 0 {
            return 0;
        }
        let end = (end - ack) as u32;
        let mut blocks = 0;
        let mut bytes = 0;
        for &(left, right) in &self.spans[..self.len] {
            if left >= end {
                break;
            }
            blocks += 1;
            bytes += (right.min(end) - left) as usize;
            if blocks >= 3 || bytes > mss.saturating_mul(2) {
                return mss.min(self.spans[0].0 as usize);
            }
        }
        0
    }
}

#[cfg(test)]
#[test]
fn lab_scoreboard_accumulates_bounded_ranges_without_double_counting() {
    let mut board = LabSackBoard::default();
    let ack = TcpSeqNumber(-5);
    let high = ack + 1000;
    let u = |n: usize| (ack + n).0 as u32;
    board.observe(ack, high, [Some((u(4), u(8))), None, None]);
    board.observe(ack, high, [Some((u(12), u(16))), Some((u(4), u(8))), None]);
    assert_eq!(board.oldest_hole(ack, high, 4), 0);
    board.observe(ack, high, [Some((u(20), u(24))), None, None]);
    assert_eq!(board.oldest_hole(ack, high, 4), 4);
    assert_eq!(board.oldest_hole(ack, ack + 16, 4), 0);
    board.observe(ack + 8, high, [None; 3]);
    assert_eq!(board.spans[..board.len], [(4, 8), (12, 16)]);
    board.observe(ack, high, [Some((u(28), u(32))), None, None]);
    assert_eq!(board.len, 2);
    board.clear();
    assert_eq!(board.oldest_hole(ack + 8, high, 4), 0);
    for l in (100..=400).step_by(3) {
        board.observe(ack, high, [Some((u(l), u(l + 1))), None, None]);
    }
    assert_eq!(board.len, 32);
    board.observe(ack, high, [Some((u(3), u(101))), None, None]);
    assert_eq!(board.spans[0], (3, 101));
    assert_eq!(board.oldest_hole(ack, high, 4), 3);
    board.observe(ack, high, [Some((u(101), u(103))), None, None]);
    assert_eq!(board.spans[0], (3, 104));
    assert_eq!(board.len, 31);
}

// Validate the entire report against one bounded flight before comparing
// endpoints; raw serial ordering alone is not transitive over a 32-bit circle.
fn lab_sack_offsets(
    ack: TcpSeqNumber,
    high: TcpSeqNumber,
    (a, b): (u32, u32),
) -> Option<(u32, u32)> {
    ack.sack_offsets(high, a, b)
}

// A narrow RFC 6675-inspired check, not a full scoreboard. Ignore DSACK,
// duplicate/overlapping bytes and reports outside the original recovery flight.
fn lab_oldest_hole(
    ack: TcpSeqNumber,
    end: TcpSeqNumber,
    reports: [Option<(u32, u32)>; 3],
    mss: usize,
) -> usize {
    let mut spans = [(usize::MAX, usize::MAX); 3];
    for (slot, range) in spans
        .iter_mut()
        .zip(reports)
        .filter_map(|(s, r)| Some((s, r?)))
    {
        if let Some((a, b)) = lab_sack_offsets(ack, end, range) {
            *slot = (a as usize, b as usize);
        }
    }
    spans.sort_unstable();
    let mut right = 0;
    let mut bytes = 0;
    let mut runs = 0;
    for (left, hi) in spans.into_iter().take_while(|(l, _)| *l != usize::MAX) {
        if left > right {
            runs += 1;
        }
        bytes += hi.saturating_sub(left.max(right));
        right = right.max(hi);
    }
    if mss > 0 && (runs >= 3 || bytes > 2 * mss) {
        spans[0].0.min(mss)
    } else {
        0
    }
}

#[cfg(test)]
#[test]
fn lab_sack_followup_uses_unique_evidence() {
    let ack = TcpSeqNumber(10);
    let end = TcpSeqNumber(1000);
    assert_eq!(
        lab_oldest_hole(ack, end, [Some((30, 90)), None, None], 25),
        20
    );
    assert_eq!(
        lab_oldest_hole(ack, end, [Some((30, 55)), Some((35, 60)), None], 25),
        0
    );
    assert_eq!(
        lab_oldest_hole(ack, end, [Some((1, 8)), Some((500, 1001)), None], 25),
        0
    );
    let ack = TcpSeqNumber(-8);
    assert_eq!(
        lab_oldest_hole(ack, TcpSeqNumber(80), [Some((0, 31)), None, None], 12),
        8
    );
}

impl<'a> fmt::Write for Socket<'a> {
    fn write_str(&mut self, slice: &str) -> fmt::Result {
        let slice = slice.as_bytes();
        if self.send_slice(slice) == Ok(slice.len()) {
            Ok(())
        } else {
            Err(fmt::Error)
        }
    }
}

// TODO: TCP should work for all features. For now, we only test with the IP feature. We could do
// it for other features as well with rstest, however, this means we have to modify a lot of the
// tests in here, which I didn't had the time for at the moment.
#[cfg(all(test, feature = "medium-ip"))]
mod test {
    #[cfg(feature = "alloc")]
    #[test]
    fn loss_candidate_configuration_survives_connection_reset() {
        let mut s = socket();
        s.set_lab_bbr(true);
        s.set_lab_mature(true);
        s.set_lab_ack_aggregation();
        s.set_lab_conserve_recovery_window();
        s.set_lab_preserve_on_rto();
        s.set_lab_head_rescue();
        s.set_lab_rack_loss_options(true, true);
        s.set_lab_defer_loss_plateau();
        assert_eq!(s.lab_loss_options(), [true; 4]);
        s.reset();
        assert_eq!(s.lab_loss_options(), [true; 4]);
        assert_eq!(s.lab_rack_loss_options(), [true; 3]);
        assert_eq!(s.lab_head_rescues(), 0);
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn brutal_is_opt_in_and_keeps_its_config_after_reset() {
        let mut s = socket();
        assert_eq!(s.lab_brutal_snap(), None);
        s.set_lab_brutal(80_000_000, 15);
        assert!(s.lab_mature.is_some() && s.lab_board_enabled && s.lab_tlp.enabled);
        let b = s.lab_brutal.as_mut().unwrap();
        b.observe(Instant::ZERO, 90_000, 10_000, 1000);
        assert_eq!(b.snapshot()[2], 90);
        s.reset();
        assert_eq!(s.lab_brutal_snap(), Some([80_000_000, 80_000_000, 100, 0]));
        assert_eq!(s.lab_pacer.mode, LabPacing::Fixed(80_000_000));
        s.set_lab_bbr(true);
        assert_eq!(s.lab_brutal_snap(), None);
        assert!(s.lab_bbr_snap().is_some());
    }

    use super::*;
    use crate::config::IFACE_MAX_ADDR_COUNT;
    use crate::wire::{IpCidr, IpRepr};
    use std::ops::{Deref, DerefMut};
    use std::vec::Vec;

    // =========================================================================================//
    // Constants
    // =========================================================================================//

    const LOCAL_PORT: u16 = 80;
    const REMOTE_PORT: u16 = 49500;
    const LISTEN_END: IpListenEndpoint = IpListenEndpoint {
        addr: None,
        port: LOCAL_PORT,
    };
    const TUPLE: Tuple = Tuple {
        local: LOCAL_END,
        remote: REMOTE_END,
    };
    const LOCAL_SEQ: TcpSeqNumber = TcpSeqNumber(10000);
    const REMOTE_SEQ: TcpSeqNumber = TcpSeqNumber(-10001);

    cfg_if::cfg_if! {
        if #[cfg(feature = "proto-ipv4")] {
            use crate::wire::Ipv4Address as IpvXAddress;
            use crate::wire::Ipv4Repr as IpvXRepr;
            use IpRepr::Ipv4 as IpReprIpvX;

            const LOCAL_ADDR: IpvXAddress = IpvXAddress::new(192, 168, 1, 1);
            const REMOTE_ADDR: IpvXAddress = IpvXAddress::new(192, 168, 1, 2);
            const OTHER_ADDR: IpvXAddress = IpvXAddress::new(192, 168, 1, 3);

            const BASE_MSS: u16 = 1460;

            const LOCAL_END: IpEndpoint = IpEndpoint {
                addr: IpAddress::Ipv4(LOCAL_ADDR),
                port: LOCAL_PORT,
            };
            const REMOTE_END: IpEndpoint = IpEndpoint {
                addr: IpAddress::Ipv4(REMOTE_ADDR),
                port: REMOTE_PORT,
            };
        } else {
            use crate::wire::Ipv6Address as IpvXAddress;
            use crate::wire::Ipv6Repr as IpvXRepr;
            use IpRepr::Ipv6 as IpReprIpvX;

            const LOCAL_ADDR: IpvXAddress = IpvXAddress::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);
            const REMOTE_ADDR: IpvXAddress = IpvXAddress::new(0xfe80, 0, 0, 0, 0, 0, 0, 2);
            const OTHER_ADDR: IpvXAddress = IpvXAddress::new(0xfe80, 0, 0, 0, 0, 0, 0, 3);

            const BASE_MSS: u16 = 1440;

            const LOCAL_END: IpEndpoint = IpEndpoint {
                addr: IpAddress::Ipv6(LOCAL_ADDR),
                port: LOCAL_PORT,
            };
            const REMOTE_END: IpEndpoint = IpEndpoint {
                addr: IpAddress::Ipv6(REMOTE_ADDR),
                port: REMOTE_PORT,
            };
        }
    }

    const SEND_IP_TEMPL: IpRepr = IpReprIpvX(IpvXRepr {
        src_addr: LOCAL_ADDR,
        dst_addr: REMOTE_ADDR,
        next_header: IpProtocol::Tcp,
        payload_len: 20,
        hop_limit: 64,
    });
    const SEND_TEMPL: TcpRepr<'static> = TcpRepr {
        src_port: REMOTE_PORT,
        dst_port: LOCAL_PORT,
        control: TcpControl::None,
        seq_number: TcpSeqNumber(0),
        ack_number: Some(TcpSeqNumber(0)),
        window_len: 256,
        window_scale: None,
        max_seg_size: None,
        sack_permitted: false,
        sack_ranges: [None, None, None],
        timestamp: None,
        payload: &[],
    };
    const _RECV_IP_TEMPL: IpRepr = IpReprIpvX(IpvXRepr {
        src_addr: LOCAL_ADDR,
        dst_addr: REMOTE_ADDR,
        next_header: IpProtocol::Tcp,
        payload_len: 20,
        hop_limit: 64,
    });
    const RECV_TEMPL: TcpRepr<'static> = TcpRepr {
        src_port: LOCAL_PORT,
        dst_port: REMOTE_PORT,
        control: TcpControl::None,
        seq_number: TcpSeqNumber(0),
        ack_number: Some(TcpSeqNumber(0)),
        window_len: 64,
        window_scale: None,
        max_seg_size: None,
        sack_permitted: false,
        sack_ranges: [None, None, None],
        timestamp: None,
        payload: &[],
    };

    // =========================================================================================//
    // Helper functions
    // =========================================================================================//

    struct TestSocket {
        socket: Socket<'static>,
        cx: Context,
    }

    impl Deref for TestSocket {
        type Target = Socket<'static>;
        fn deref(&self) -> &Self::Target {
            &self.socket
        }
    }

    impl DerefMut for TestSocket {
        fn deref_mut(&mut self) -> &mut Self::Target {
            &mut self.socket
        }
    }

    #[track_caller]
    fn send(
        socket: &mut TestSocket,
        timestamp: Instant,
        repr: &TcpRepr,
    ) -> Option<TcpRepr<'static>> {
        socket.cx.set_now(timestamp);

        let ip_repr = IpReprIpvX(IpvXRepr {
            src_addr: REMOTE_ADDR,
            dst_addr: LOCAL_ADDR,
            next_header: IpProtocol::Tcp,
            payload_len: repr.buffer_len(),
            hop_limit: 64,
        });
        net_trace!("send: {}", repr);

        assert!(socket.socket.accepts(&mut socket.cx, &ip_repr, repr));

        match socket.socket.process(&mut socket.cx, &ip_repr, repr) {
            Some((_ip_repr, repr)) => {
                net_trace!("recv: {}", repr);
                Some(repr)
            }
            None => None,
        }
    }

    #[track_caller]
    fn recv<F>(socket: &mut TestSocket, timestamp: Instant, mut f: F)
    where
        F: FnMut(Result<TcpRepr, ()>),
    {
        socket.cx.set_now(timestamp);

        let mut sent = 0;
        let result = socket
            .socket
            .dispatch(&mut socket.cx, |_, _, (ip_repr, tcp_repr)| {
                assert_eq!(ip_repr.next_header(), IpProtocol::Tcp);
                assert_eq!(ip_repr.src_addr(), LOCAL_ADDR.into());
                assert_eq!(ip_repr.dst_addr(), REMOTE_ADDR.into());
                assert_eq!(ip_repr.payload_len(), tcp_repr.buffer_len());

                net_trace!("recv: {}", tcp_repr);
                sent += 1;
                Ok(f(Ok(tcp_repr)))
            });
        match result {
            Ok(()) => assert_eq!(sent, 1, "Exactly one packet should be sent"),
            Err(e) => f(Err(e)),
        }
    }

    #[track_caller]
    fn recv_nothing(socket: &mut TestSocket, timestamp: Instant) {
        socket.cx.set_now(timestamp);

        let mut fail = false;
        let result: Result<(), ()> = socket.socket.dispatch(&mut socket.cx, |_, _, _| {
            fail = true;
            Ok(())
        });
        if fail {
            panic!("Should not send a packet")
        }

        assert_eq!(result, Ok(()))
    }

    #[collapse_debuginfo(yes)]
    macro_rules! send {
        ($socket:ident, $repr:expr) =>
            (send!($socket, time 0, $repr));
        ($socket:ident, $repr:expr, $result:expr) =>
            (send!($socket, time 0, $repr, $result));
        ($socket:ident, time $time:expr, $repr:expr) =>
            (send!($socket, time $time, $repr, None));
        ($socket:ident, time $time:expr, $repr:expr, $result:expr) =>
            (assert_eq!(send(&mut $socket, Instant::from_millis($time), &$repr), $result));
    }

    #[collapse_debuginfo(yes)]
    macro_rules! recv {
        ($socket:ident, [$( $repr:expr ),*]) => ({
            $( recv!($socket, Ok($repr)); )*
            recv_nothing!($socket)
        });
        ($socket:ident, time $time:expr, [$( $repr:expr ),*]) => ({
            $( recv!($socket, time $time, Ok($repr)); )*
            recv_nothing!($socket, time $time)
        });
        ($socket:ident, $result:expr) =>
            (recv!($socket, time 0, $result));
        ($socket:ident, time $time:expr, $result:expr) =>
            (recv(&mut $socket, Instant::from_millis($time), |result| {
                // Most of the time we don't care about the PSH flag.
                let result = result.map(|mut repr| {
                    repr.control = repr.control.quash_psh();
                    repr
                });
                assert_eq!(result, $result)
            }));
        ($socket:ident, time $time:expr, $result:expr, exact) =>
            (recv(&mut $socket, Instant::from_millis($time), |repr| assert_eq!(repr, $result)));
    }

    #[collapse_debuginfo(yes)]
    macro_rules! recv_nothing {
        ($socket:ident) => (recv_nothing!($socket, time 0));
        ($socket:ident, time $time:expr) => (recv_nothing(&mut $socket, Instant::from_millis($time)));
    }

    #[collapse_debuginfo(yes)]
    macro_rules! sanity {
        ($socket1:expr, $socket2:expr) => {{
            let (s1, s2) = ($socket1, $socket2);
            assert_eq!(s1.state, s2.state, "state");
            assert_eq!(s1.tuple, s2.tuple, "tuple");
            assert_eq!(s1.local_seq_no, s2.local_seq_no, "local_seq_no");
            assert_eq!(s1.remote_seq_no, s2.remote_seq_no, "remote_seq_no");
            assert_eq!(s1.remote_last_seq, s2.remote_last_seq, "remote_last_seq");
            assert_eq!(s1.remote_last_ack, s2.remote_last_ack, "remote_last_ack");
            assert_eq!(s1.remote_last_win, s2.remote_last_win, "remote_last_win");
            assert_eq!(s1.remote_win_len, s2.remote_win_len, "remote_win_len");
            assert_eq!(s1.timer, s2.timer, "timer");
        }};
    }

    fn socket() -> TestSocket {
        socket_with_buffer_sizes(64, 64)
    }

    fn socket_with_buffer_sizes(tx_len: usize, rx_len: usize) -> TestSocket {
        let (iface, _, _) = crate::tests::setup(crate::phy::Medium::Ip);

        let rx_buffer = SocketBuffer::new(vec![0; rx_len]);
        let tx_buffer = SocketBuffer::new(vec![0; tx_len]);
        let mut socket = Socket::new(rx_buffer, tx_buffer);
        socket.set_ack_delay(None);
        TestSocket {
            socket,
            cx: iface.inner,
        }
    }

    fn socket_syn_received_with_buffer_sizes(tx_len: usize, rx_len: usize) -> TestSocket {
        let mut s = socket_with_buffer_sizes(tx_len, rx_len);
        s.state = State::SynReceived;
        s.tuple = Some(TUPLE);
        s.local_seq_no = LOCAL_SEQ;
        s.remote_seq_no = REMOTE_SEQ + 1;
        s.remote_last_seq = LOCAL_SEQ;
        s.remote_win_len = 256;
        s
    }

    fn socket_syn_received() -> TestSocket {
        socket_syn_received_with_buffer_sizes(64, 64)
    }

    fn socket_syn_sent_with_buffer_sizes(tx_len: usize, rx_len: usize) -> TestSocket {
        let mut s = socket_with_buffer_sizes(tx_len, rx_len);
        s.state = State::SynSent;
        s.tuple = Some(TUPLE);
        s.local_seq_no = LOCAL_SEQ;
        s.remote_last_seq = LOCAL_SEQ;
        s
    }

    fn socket_syn_sent() -> TestSocket {
        socket_syn_sent_with_buffer_sizes(64, 64)
    }

    fn socket_established_with_buffer_sizes(tx_len: usize, rx_len: usize) -> TestSocket {
        let mut s = socket_syn_received_with_buffer_sizes(tx_len, rx_len);
        s.state = State::Established;
        s.local_seq_no = LOCAL_SEQ + 1;
        s.remote_last_seq = LOCAL_SEQ + 1;
        s.remote_last_ack = Some(REMOTE_SEQ + 1);
        s.remote_last_win = s.scaled_window();
        s
    }

    fn socket_established() -> TestSocket {
        socket_established_with_buffer_sizes(64, 64)
    }

    fn socket_fin_wait_1() -> TestSocket {
        let mut s = socket_established();
        s.state = State::FinWait1;
        s
    }

    fn socket_fin_wait_2() -> TestSocket {
        let mut s = socket_fin_wait_1();
        s.state = State::FinWait2;
        s.local_seq_no = LOCAL_SEQ + 1 + 1;
        s.remote_last_seq = LOCAL_SEQ + 1 + 1;
        s
    }

    fn socket_closing() -> TestSocket {
        let mut s = socket_fin_wait_1();
        s.state = State::Closing;
        s.remote_last_seq = LOCAL_SEQ + 1 + 1;
        s.remote_seq_no = REMOTE_SEQ + 1 + 1;
        s.timer = Timer::Retransmit {
            expires_at: Some(Instant::from_millis_const(1000)),
        };
        s
    }

    fn socket_time_wait(from_closing: bool) -> TestSocket {
        let mut s = socket_fin_wait_2();
        s.state = State::TimeWait;
        s.remote_seq_no = REMOTE_SEQ + 1 + 1;
        if from_closing {
            s.remote_last_ack = Some(REMOTE_SEQ + 1 + 1);
        }
        s.timer = Timer::Close {
            expires_at: Some(Instant::from_secs(1) + CLOSE_DELAY),
        };
        s
    }

    fn socket_close_wait() -> TestSocket {
        let mut s = socket_established();
        s.state = State::CloseWait;
        s.remote_seq_no = REMOTE_SEQ + 1 + 1;
        s.remote_last_ack = Some(REMOTE_SEQ + 1 + 1);
        s
    }

    fn socket_last_ack() -> TestSocket {
        let mut s = socket_close_wait();
        s.state = State::LastAck;
        s
    }

    fn socket_recved() -> TestSocket {
        let mut s = socket_established();
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"abcdef"[..],
                ..SEND_TEMPL
            }
        );
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 6),
                window_len: 58,
                ..RECV_TEMPL
            }]
        );
        s
    }

    // =========================================================================================//
    // Tests for the CLOSED state.
    // =========================================================================================//
    #[test]
    fn test_closed_reject() {
        let mut s = socket();
        assert_eq!(s.state, State::Closed);

        let tcp_repr = TcpRepr {
            control: TcpControl::Syn,
            ..SEND_TEMPL
        };
        assert!(!s.socket.accepts(&mut s.cx, &SEND_IP_TEMPL, &tcp_repr));
    }

    #[test]
    fn test_closed_reject_after_listen() {
        let mut s = socket();
        s.listen(LOCAL_END).unwrap();
        s.close();

        let tcp_repr = TcpRepr {
            control: TcpControl::Syn,
            ..SEND_TEMPL
        };
        assert!(!s.socket.accepts(&mut s.cx, &SEND_IP_TEMPL, &tcp_repr));
    }

    #[test]
    fn test_closed_close() {
        let mut s = socket();
        s.close();
        assert_eq!(s.state, State::Closed);
    }

    // =========================================================================================//
    // Tests for the LISTEN state.
    // =========================================================================================//
    fn socket_listen() -> TestSocket {
        let mut s = socket();
        s.state = State::Listen;
        s.listen_endpoint = LISTEN_END;
        s
    }

    #[test]
    fn test_listen_sack_option() {
        let mut s = socket_listen();
        send!(
            s,
            TcpRepr {
                control: TcpControl::Syn,
                seq_number: REMOTE_SEQ,
                ack_number: None,
                sack_permitted: false,
                ..SEND_TEMPL
            }
        );
        assert!(!s.remote_has_sack);
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Syn,
                seq_number: LOCAL_SEQ,
                ack_number: Some(REMOTE_SEQ + 1),
                max_seg_size: Some(BASE_MSS),
                ..RECV_TEMPL
            }]
        );

        let mut s = socket_listen();
        send!(
            s,
            TcpRepr {
                control: TcpControl::Syn,
                seq_number: REMOTE_SEQ,
                ack_number: None,
                sack_permitted: true,
                ..SEND_TEMPL
            }
        );
        assert!(s.remote_has_sack);
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Syn,
                seq_number: LOCAL_SEQ,
                ack_number: Some(REMOTE_SEQ + 1),
                max_seg_size: Some(BASE_MSS),
                sack_permitted: true,
                ..RECV_TEMPL
            }]
        );
    }

    #[test]
    fn test_listen_syn_win_scale_buffers() {
        for (buffer_size, shift_amt) in &[
            (64, 0),
            (128, 0),
            (1024, 0),
            (65535, 0),
            (65536, 1),
            (65537, 1),
            (131071, 1),
            (131072, 2),
            (524287, 3),
            (524288, 4),
            (655350, 4),
            (1048576, 5),
        ] {
            let mut s = socket_with_buffer_sizes(64, *buffer_size);
            s.state = State::Listen;
            s.listen_endpoint = LISTEN_END;
            assert_eq!(s.remote_win_shift, *shift_amt);
            send!(
                s,
                TcpRepr {
                    control: TcpControl::Syn,
                    seq_number: REMOTE_SEQ,
                    ack_number: None,
                    window_scale: Some(0),
                    ..SEND_TEMPL
                }
            );
            assert_eq!(s.remote_win_shift, *shift_amt);
            recv!(
                s,
                [TcpRepr {
                    control: TcpControl::Syn,
                    seq_number: LOCAL_SEQ,
                    ack_number: Some(REMOTE_SEQ + 1),
                    max_seg_size: Some(BASE_MSS),
                    window_scale: Some(*shift_amt),
                    window_len: u16::try_from(*buffer_size).unwrap_or(u16::MAX),
                    ..RECV_TEMPL
                }]
            );
        }
    }

    #[test]
    fn test_listen_syn_tiny_mss_is_clamped() {
        let mut s = socket_listen();
        send!(
            s,
            TcpRepr {
                control: TcpControl::Syn,
                seq_number: REMOTE_SEQ,
                ack_number: None,
                max_seg_size: Some(10),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::SynReceived);
        assert_eq!(s.remote_mss, MIN_REMOTE_MSS);
    }

    #[test]
    fn test_listen_syn_zero_mss_is_ignored() {
        let mut s = socket_listen();
        send!(
            s,
            TcpRepr {
                control: TcpControl::Syn,
                seq_number: REMOTE_SEQ,
                ack_number: None,
                max_seg_size: Some(0),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::SynReceived);
        assert_eq!(s.remote_mss, DEFAULT_MSS);
    }

    #[test]
    fn test_listen_sanity() {
        let mut s = socket();
        s.listen(LOCAL_PORT).unwrap();
        sanity!(s, socket_listen());
    }

    #[test]
    fn test_listen_validation() {
        let mut s = socket();
        assert_eq!(s.listen(0), Err(ListenError::Unaddressable));
    }

    #[test]
    fn test_listen_twice() {
        let mut s = socket();
        assert_eq!(s.listen(80), Ok(()));
        // multiple calls to listen are okay if its the same local endpoint and the state is still in listening
        assert_eq!(s.listen(80), Ok(()));
        s.set_state(State::SynReceived); // state change, simulate incoming connection
        assert_eq!(s.listen(80), Err(ListenError::InvalidState));
    }

    #[test]
    fn test_listen_syn() {
        let mut s = socket_listen();
        send!(
            s,
            TcpRepr {
                control: TcpControl::Syn,
                seq_number: REMOTE_SEQ,
                ack_number: None,
                ..SEND_TEMPL
            }
        );
        sanity!(s, socket_syn_received());
    }

    #[test]
    fn test_listen_syn_reject_ack() {
        let mut s = socket_listen();

        let tcp_repr = TcpRepr {
            control: TcpControl::Syn,
            seq_number: REMOTE_SEQ,
            ack_number: Some(LOCAL_SEQ),
            ..SEND_TEMPL
        };
        assert!(!s.socket.accepts(&mut s.cx, &SEND_IP_TEMPL, &tcp_repr));

        assert_eq!(s.state, State::Listen);
    }

    #[test]
    fn test_listen_rst() {
        let mut s = socket_listen();
        let tcp_repr = TcpRepr {
            control: TcpControl::Rst,
            seq_number: REMOTE_SEQ,
            ack_number: None,
            ..SEND_TEMPL
        };
        assert!(!s.socket.accepts(&mut s.cx, &SEND_IP_TEMPL, &tcp_repr));
        assert_eq!(s.state, State::Listen);
    }

    #[test]
    fn test_listen_close() {
        let mut s = socket_listen();
        s.close();
        assert_eq!(s.state, State::Closed);
    }

    // =========================================================================================//
    // Tests for the SYN-RECEIVED state.
    // =========================================================================================//

    #[test]
    fn test_syn_received_ack() {
        let mut s = socket_syn_received();
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Syn,
                seq_number: LOCAL_SEQ,
                ack_number: Some(REMOTE_SEQ + 1),
                max_seg_size: Some(BASE_MSS),
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::Established);
        sanity!(s, socket_established());
    }

    #[cfg(feature = "socket-tcp-pause-synack")]
    #[test]
    fn test_syn_paused_ack() {
        let mut s = socket_syn_received();

        s.pause_synack(true);
        recv_nothing!(s);
        assert_eq!(s.state, State::SynReceived);

        s.pause_synack(false);
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Syn,
                seq_number: LOCAL_SEQ,
                ack_number: Some(REMOTE_SEQ + 1),
                max_seg_size: Some(BASE_MSS),
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::Established);
    }

    #[test]
    fn test_syn_received_ack_too_low() {
        let mut s = socket_syn_received();
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Syn,
                seq_number: LOCAL_SEQ,
                ack_number: Some(REMOTE_SEQ + 1),
                max_seg_size: Some(BASE_MSS),
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ), // wrong
                ..SEND_TEMPL
            },
            Some(TcpRepr {
                control: TcpControl::Rst,
                seq_number: LOCAL_SEQ,
                ack_number: None,
                window_len: 0,
                ..RECV_TEMPL
            })
        );
        assert_eq!(s.state, State::SynReceived);
    }

    #[test]
    fn test_syn_received_ack_too_high() {
        let mut s = socket_syn_received();
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Syn,
                seq_number: LOCAL_SEQ,
                ack_number: Some(REMOTE_SEQ + 1),
                max_seg_size: Some(BASE_MSS),
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 2), // wrong
                ..SEND_TEMPL
            },
            Some(TcpRepr {
                control: TcpControl::Rst,
                seq_number: LOCAL_SEQ + 2,
                ack_number: None,
                window_len: 0,
                ..RECV_TEMPL
            })
        );
        assert_eq!(s.state, State::SynReceived);
    }

    #[test]
    fn test_syn_received_fin() {
        let mut s = socket_syn_received();
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Syn,
                seq_number: LOCAL_SEQ,
                ack_number: Some(REMOTE_SEQ + 1),
                max_seg_size: Some(BASE_MSS),
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            TcpRepr {
                control: TcpControl::Fin,
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"abcdef"[..],
                ..SEND_TEMPL
            }
        );
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 6 + 1),
                window_len: 58,
                ..RECV_TEMPL
            }]
        );
        assert_eq!(s.state, State::CloseWait);

        let mut s2 = socket_close_wait();
        s2.remote_last_ack = Some(REMOTE_SEQ + 1 + 6 + 1);
        s2.remote_last_win = 58;
        sanity!(s, s2);
    }

    fn interrupted_passive_syn(s:&mut TestSocket, syn:TcpRepr<'_>) {
        assert!(send(s,Instant::ZERO,&syn).is_none());
        assert_eq!(s.state(),State::SynReceived);
        recv(s,Instant::ZERO,|r|assert_eq!(r.unwrap().control,TcpControl::Syn));
        let reset=TcpRepr {control:TcpControl::Rst,seq_number:syn.seq_number+1,ack_number:None,..SEND_TEMPL};
        assert!(send(s,Instant::from_millis(5),&reset).is_none());
        assert_eq!(s.state(),State::Listen);
        assert_eq!(s.listen_endpoint,LISTEN_END);
    }

    #[test]
    fn handshake_reuse_regression_missing_mss_does_not_inherit_previous_peer() {
        let mut s=socket_listen();
        interrupted_passive_syn(&mut s,TcpRepr {
            control:TcpControl::Syn,seq_number:REMOTE_SEQ,ack_number:None,max_seg_size:Some(10),..SEND_TEMPL});
        send!(s,time 10,TcpRepr {control:TcpControl::Syn,seq_number:REMOTE_SEQ+500,
            ack_number:None,max_seg_size:None,..SEND_TEMPL});
        assert_eq!(s.remote_mss,DEFAULT_MSS);
    }

    #[test]
    fn handshake_reuse_regression_window_scaling_is_negotiated_fresh() {
        let mut s=socket_with_buffer_sizes(64,131072);
        s.listen(LISTEN_END).unwrap();
        interrupted_passive_syn(&mut s,TcpRepr {
            control:TcpControl::Syn,seq_number:REMOTE_SEQ,ack_number:None,window_scale:None,..SEND_TEMPL});
        send!(s,time 10,TcpRepr {control:TcpControl::Syn,seq_number:REMOTE_SEQ+500,
            ack_number:None,window_scale:Some(3),..SEND_TEMPL});
        assert_eq!(s.remote_win_scale,Some(3));
        assert_eq!(s.remote_win_shift,2);
    }

    #[test]
    fn handshake_reuse_regression_timestamp_policy_survives_previous_peer() {
        let mut s=socket_listen();
        s.set_tsval_generator(Some(||123));
        interrupted_passive_syn(&mut s,TcpRepr {
            control:TcpControl::Syn,seq_number:REMOTE_SEQ,ack_number:None,timestamp:None,..SEND_TEMPL});
        send!(s,time 10,TcpRepr {control:TcpControl::Syn,seq_number:REMOTE_SEQ+500,
            ack_number:None,timestamp:Some(TcpTimestampRepr::new(99,0)),..SEND_TEMPL});
        assert!(s.timestamp_enabled());
        recv(&mut s,Instant::from_millis(10),|r|assert_eq!(r.unwrap().timestamp,Some(TcpTimestampRepr::new(123,99))));
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn handshake_reuse_regression_canceled_peer_does_not_seed_other_path() {
        let mut s=socket_with_buffer_sizes(4096,4096);
        assert!(s.set_smart_brutal(SmartBrutalConfig::default()));
        let local:IpAddress=LOCAL_ADDR.into();
        let remote:IpAddress=REMOTE_ADDR.into();
        let other:IpAddress=OTHER_ADDR.into();
        s.cx.remember_brutal_path_bandwidth(local,remote,500_000_000);
        assert!(s.cx.brutal_path_starting_bandwidth(local,other).is_none());
        let configured_span=s.qtcp_sack_span;
        s.set_timeout(Some(Duration::from_secs(30)));
        s.listen(LISTEN_END).unwrap();
        interrupted_passive_syn(&mut s,TcpRepr {
            control:TcpControl::Syn,seq_number:REMOTE_SEQ,ack_number:None,..SEND_TEMPL});
        assert_eq!(s.qtcp_sack_span,configured_span);
        assert_eq!(s.timeout(),Some(Duration::from_secs(30)));
        assert_eq!(s.lab_brutal_snap().unwrap()[0],40_000_000);
        let repr=TcpRepr {control:TcpControl::Syn,seq_number:REMOTE_SEQ+500,
            ack_number:None,..SEND_TEMPL};
        let ip=IpReprIpvX(IpvXRepr {src_addr:OTHER_ADDR,dst_addr:LOCAL_ADDR,next_header:IpProtocol::Tcp,
            payload_len:repr.buffer_len(),hop_limit:64});
        s.cx.set_now(Instant::from_millis(10));
        assert!(s.socket.accepts(&mut s.cx,&ip,&repr));
        assert!(s.socket.process(&mut s.cx,&ip,&repr).is_none());
        assert_eq!(s.lab_brutal_snap().unwrap()[0],40_000_000);
    }

    #[test]
    fn handshake_reuse_regression_clears_previous_ack_evidence() {
        let mut s=socket_established();
        s.send_slice(b"abcdef").unwrap();
        recv(&mut s,Instant::ZERO,|r|assert_eq!(r.unwrap().payload,b"abcdef"));
        let ack=TcpRepr {seq_number:REMOTE_SEQ+1,ack_number:Some(LOCAL_SEQ+1),..SEND_TEMPL};
        send(&mut s,Instant::from_millis(1),&ack);
        send(&mut s,Instant::from_millis(2),&ack);
        assert!(s.local_rx_dup_acks>0);
        s.abort();
        s.listen(LISTEN_END).unwrap();
        assert_eq!(s.local_rx_last_ack,None);
        assert_eq!(s.local_rx_dup_acks,0);
    }

    #[test]
    fn handshake_reuse_regression_clears_old_timestamp_echo() {
        let mut s=socket_established();
        s.set_tsval_generator(Some(||1));
        send!(s,TcpRepr {seq_number:REMOTE_SEQ+1,ack_number:Some(LOCAL_SEQ+1),
            timestamp:Some(TcpTimestampRepr::new(999,0)),..SEND_TEMPL});
        assert_eq!(s.last_remote_tsval,999);
        s.abort();
        s.listen(LISTEN_END).unwrap();
        assert_eq!(s.last_remote_tsval,0);
        assert!(s.timestamp_enabled());
    }

    #[test]
    fn handshake_reuse_active_reconnect_restores_timestamp_offer() {
        let mut s=socket();
        s.set_tsval_generator(Some(||42));
        s.socket.connect(&mut s.cx,REMOTE_END,LOCAL_END.port).unwrap();
        recv(&mut s,Instant::ZERO,|r|assert!(r.unwrap().timestamp.is_some()));
        send!(s,time 1,TcpRepr {control:TcpControl::Syn,seq_number:REMOTE_SEQ,
            ack_number:Some(LOCAL_SEQ+1),timestamp:None,..SEND_TEMPL});
        assert_eq!(s.state(),State::Established);
        assert!(!s.timestamp_enabled());
        s.abort();
        s.socket.connect(&mut s.cx,REMOTE_END,LOCAL_END.port).unwrap();
        assert!(s.timestamp_enabled());
        recv(&mut s,Instant::from_millis(2),|r|assert_eq!(r.unwrap().timestamp,Some(TcpTimestampRepr::new(42,0))));
    }

    #[cfg(feature="socket-tcp-cubic")]
    #[test]
    fn handshake_reuse_cubic_reset_preserves_selected_algorithm() {
        let mut s=socket_established();
        s.set_congestion_control(CongestionControl::Cubic);
        let initial=s.congestion_controller.inner().window();
        s.congestion_controller.inner_mut().on_rto(Instant::ZERO,1000);
        assert_ne!(s.congestion_controller.inner().window(),initial);
        s.abort();
        s.listen(LISTEN_END).unwrap();
        assert_eq!(s.congestion_control(),CongestionControl::Cubic);
        assert_eq!(s.congestion_controller.inner().window(),initial);
    }

    #[cfg(feature="socket-tcp-reno")]
    #[test]
    fn handshake_reuse_regression_resets_reno_without_changing_selection() {
        let mut s=socket_established();
        s.set_congestion_control(CongestionControl::Reno);
        let initial=s.congestion_controller.inner().window();
        s.congestion_controller.inner_mut().on_rto(Instant::ZERO,1000);
        assert_ne!(s.congestion_controller.inner().window(),initial);
        s.abort();
        s.listen(LISTEN_END).unwrap();
        assert_eq!(s.congestion_control(),CongestionControl::Reno);
        assert_eq!(s.congestion_controller.inner().window(),initial);
    }

    #[test]
    fn test_syn_received_rst() {
        let mut s = socket_syn_received();
        s.listen_endpoint = LISTEN_END;
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Syn,
                seq_number: LOCAL_SEQ,
                ack_number: Some(REMOTE_SEQ + 1),
                max_seg_size: Some(BASE_MSS),
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            TcpRepr {
                control: TcpControl::Rst,
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::Listen);
        assert_eq!(s.listen_endpoint, LISTEN_END);
        assert_eq!(s.tuple, None);
    }

    #[test]
    fn test_syn_received_no_window_scaling() {
        let mut s = socket_listen();
        send!(
            s,
            TcpRepr {
                control: TcpControl::Syn,
                seq_number: REMOTE_SEQ,
                ack_number: None,
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state(), State::SynReceived);
        assert_eq!(s.tuple, Some(TUPLE));
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Syn,
                seq_number: LOCAL_SEQ,
                ack_number: Some(REMOTE_SEQ + 1),
                max_seg_size: Some(BASE_MSS),
                window_scale: None,
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                window_scale: None,
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.remote_win_shift, 0);
        assert_eq!(s.remote_win_scale, None);
    }

    #[test]
    fn test_syn_received_window_scaling() {
        for scale in 0..14 {
            let mut s = socket_listen();
            send!(
                s,
                TcpRepr {
                    control: TcpControl::Syn,
                    seq_number: REMOTE_SEQ,
                    ack_number: None,
                    window_scale: Some(scale),
                    ..SEND_TEMPL
                }
            );
            assert_eq!(s.state(), State::SynReceived);
            assert_eq!(s.tuple, Some(TUPLE));
            recv!(
                s,
                [TcpRepr {
                    control: TcpControl::Syn,
                    seq_number: LOCAL_SEQ,
                    ack_number: Some(REMOTE_SEQ + 1),
                    max_seg_size: Some(BASE_MSS),
                    window_scale: Some(0),
                    ..RECV_TEMPL
                }]
            );
            send!(
                s,
                TcpRepr {
                    seq_number: REMOTE_SEQ + 1,
                    ack_number: Some(LOCAL_SEQ + 1),
                    window_scale: None,
                    ..SEND_TEMPL
                }
            );
            assert_eq!(s.remote_win_scale, Some(scale));
        }
    }

    #[test]
    fn test_syn_received_close() {
        let mut s = socket_syn_received();
        s.close();
        assert_eq!(s.state, State::FinWait1);
    }

    // =========================================================================================//
    // Tests for the SYN-SENT state.
    // =========================================================================================//

    #[test]
    fn test_connect_validation() {
        let mut s = socket();
        assert_eq!(
            s.socket
                .connect(&mut s.cx, REMOTE_END, (IpvXAddress::UNSPECIFIED, 0)),
            Err(ConnectError::Unaddressable)
        );
        assert_eq!(
            s.socket
                .connect(&mut s.cx, REMOTE_END, (IpvXAddress::UNSPECIFIED, 1024)),
            Err(ConnectError::Unaddressable)
        );
        assert_eq!(
            s.socket
                .connect(&mut s.cx, (IpvXAddress::UNSPECIFIED, 0), LOCAL_END),
            Err(ConnectError::Unaddressable)
        );
        s.socket
            .connect(&mut s.cx, REMOTE_END, LOCAL_END)
            .expect("Connect failed with valid parameters");
        assert_eq!(s.tuple, Some(TUPLE));
    }

    #[test]
    fn test_connect() {
        let mut s = socket();
        s.local_seq_no = LOCAL_SEQ;
        s.socket
            .connect(&mut s.cx, REMOTE_END, LOCAL_END.port)
            .unwrap();
        assert_eq!(s.tuple, Some(TUPLE));
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Syn,
                seq_number: LOCAL_SEQ,
                ack_number: None,
                max_seg_size: Some(BASE_MSS),
                window_scale: Some(0),
                sack_permitted: true,
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            TcpRepr {
                control: TcpControl::Syn,
                seq_number: REMOTE_SEQ,
                ack_number: Some(LOCAL_SEQ + 1),
                max_seg_size: Some(BASE_MSS - 80),
                window_scale: Some(0),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.tuple, Some(TUPLE));
    }

    #[test]
    fn test_connect_synack_tiny_mss_is_clamped() {
        let mut s = socket();
        s.local_seq_no = LOCAL_SEQ;
        s.socket
            .connect(&mut s.cx, REMOTE_END, LOCAL_END.port)
            .unwrap();
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Syn,
                seq_number: LOCAL_SEQ,
                ack_number: None,
                max_seg_size: Some(BASE_MSS),
                window_scale: Some(0),
                sack_permitted: true,
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            TcpRepr {
                control: TcpControl::Syn,
                seq_number: REMOTE_SEQ,
                ack_number: Some(LOCAL_SEQ + 1),
                max_seg_size: Some(10),
                window_scale: Some(0),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::Established);
        assert_eq!(s.remote_mss, MIN_REMOTE_MSS);
    }

    #[test]
    fn test_connect_synack_zero_mss_is_ignored() {
        let mut s = socket();
        s.local_seq_no = LOCAL_SEQ;
        s.socket
            .connect(&mut s.cx, REMOTE_END, LOCAL_END.port)
            .unwrap();
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Syn,
                seq_number: LOCAL_SEQ,
                ack_number: None,
                max_seg_size: Some(BASE_MSS),
                window_scale: Some(0),
                sack_permitted: true,
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            TcpRepr {
                control: TcpControl::Syn,
                seq_number: REMOTE_SEQ,
                ack_number: Some(LOCAL_SEQ + 1),
                max_seg_size: Some(0),
                window_scale: Some(0),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::Established);
        assert_eq!(s.remote_mss, DEFAULT_MSS);
    }

    #[test]
    fn test_connect_unspecified_local() {
        let mut s = socket();
        assert_eq!(s.socket.connect(&mut s.cx, REMOTE_END, 80), Ok(()));
    }

    #[test]
    fn test_connect_specified_local() {
        let mut s = socket();
        assert_eq!(
            s.socket.connect(&mut s.cx, REMOTE_END, (REMOTE_ADDR, 80)),
            Ok(())
        );
    }

    #[test]
    fn test_connect_twice() {
        let mut s = socket();
        assert_eq!(s.socket.connect(&mut s.cx, REMOTE_END, 80), Ok(()));
        assert_eq!(
            s.socket.connect(&mut s.cx, REMOTE_END, 80),
            Err(ConnectError::InvalidState)
        );
    }

    #[test]
    fn test_syn_sent_sanity() {
        let mut s = socket();
        s.local_seq_no = LOCAL_SEQ;
        s.socket.connect(&mut s.cx, REMOTE_END, LOCAL_END).unwrap();
        sanity!(s, socket_syn_sent());
    }

    #[test]
    fn test_syn_sent_syn_ack() {
        let mut s = socket_syn_sent();
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Syn,
                seq_number: LOCAL_SEQ,
                ack_number: None,
                max_seg_size: Some(BASE_MSS),
                window_scale: Some(0),
                sack_permitted: true,
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            TcpRepr {
                control: TcpControl::Syn,
                seq_number: REMOTE_SEQ,
                ack_number: Some(LOCAL_SEQ + 1),
                max_seg_size: Some(BASE_MSS - 80),
                window_scale: Some(0),
                ..SEND_TEMPL
            }
        );
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                ..RECV_TEMPL
            }]
        );
        recv_nothing!(s, time 1000);
        assert_eq!(s.state, State::Established);
        sanity!(s, socket_established());
    }

    #[test]
    fn test_syn_sent_syn_received_ack() {
        let mut s = socket_syn_sent();
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Syn,
                seq_number: LOCAL_SEQ,
                ack_number: None,
                max_seg_size: Some(BASE_MSS),
                window_scale: Some(0),
                sack_permitted: true,
                ..RECV_TEMPL
            }]
        );

        // A SYN packet changes the SYN-SENT state to SYN-RECEIVED.
        send!(
            s,
            TcpRepr {
                control: TcpControl::Syn,
                seq_number: REMOTE_SEQ,
                ack_number: None,
                max_seg_size: Some(BASE_MSS - 80),
                window_scale: Some(0),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::SynReceived);

        // The socket will then send a SYN|ACK packet.
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Syn,
                seq_number: LOCAL_SEQ,
                ack_number: Some(REMOTE_SEQ + 1),
                max_seg_size: Some(BASE_MSS),
                window_scale: Some(0),
                ..RECV_TEMPL
            }]
        );
        recv_nothing!(s);

        // The socket may retransmit the SYN|ACK packet.
        recv!(
            s,
            time 1001,
            Ok(TcpRepr {
                control: TcpControl::Syn,
                seq_number: LOCAL_SEQ,
                ack_number: Some(REMOTE_SEQ + 1),
                max_seg_size: Some(BASE_MSS),
                window_scale: Some(0),
                ..RECV_TEMPL
            })
        );

        // An ACK packet changes the SYN-RECEIVED state to ESTABLISHED.
        send!(
            s,
            TcpRepr {
                control: TcpControl::None,
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::Established);
        sanity!(s, socket_established());
    }

    #[test]
    fn test_syn_sent_syn_ack_not_incremented() {
        let mut s = socket_syn_sent();
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Syn,
                seq_number: LOCAL_SEQ,
                ack_number: None,
                max_seg_size: Some(BASE_MSS),
                window_scale: Some(0),
                sack_permitted: true,
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            TcpRepr {
                control: TcpControl::Syn,
                seq_number: REMOTE_SEQ,
                ack_number: Some(LOCAL_SEQ), // WRONG
                max_seg_size: Some(BASE_MSS - 80),
                window_scale: Some(0),
                ..SEND_TEMPL
            },
            Some(TcpRepr {
                control: TcpControl::Rst,
                seq_number: LOCAL_SEQ,
                ack_number: None,
                window_len: 0,
                ..RECV_TEMPL
            })
        );
        assert_eq!(s.state, State::SynSent);
    }

    #[test]
    fn test_syn_sent_syn_received_rst() {
        let mut s = socket_syn_sent();
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Syn,
                seq_number: LOCAL_SEQ,
                ack_number: None,
                max_seg_size: Some(BASE_MSS),
                window_scale: Some(0),
                sack_permitted: true,
                ..RECV_TEMPL
            }]
        );

        // A SYN packet changes the SYN-SENT state to SYN-RECEIVED.
        send!(
            s,
            TcpRepr {
                control: TcpControl::Syn,
                seq_number: REMOTE_SEQ,
                ack_number: None,
                max_seg_size: Some(BASE_MSS - 80),
                window_scale: Some(0),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::SynReceived);

        // A RST packet changes the SYN-RECEIVED state to CLOSED.
        send!(
            s,
            TcpRepr {
                control: TcpControl::Rst,
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::Closed);
    }

    #[test]
    fn syn_ack_cannot_confirm_unsent_syn_or_synack() {
        for passive in [false,true] {
            let mut s=if passive { socket_syn_received() } else {socket_syn_sent()};
            let initial=s.state;
            let ack=TcpRepr {control:if passive {TcpControl::None}else{TcpControl::Syn},
                seq_number:if passive {REMOTE_SEQ+1}else{REMOTE_SEQ},ack_number:Some(LOCAL_SEQ+1),
                ..SEND_TEMPL};
            let _=send(&mut s,Instant::ZERO,&ack);
            assert_eq!(s.state,initial);
            // A failed device submission cannot authorize handshake completion.
            assert!(s.socket.dispatch(&mut s.cx,|_,_,_|Err::<(),()>(())).is_err());
            let _=send(&mut s,Instant::ZERO,&ack);
            assert_eq!(s.state,initial);
            recv(&mut s,Instant::ZERO,|r|assert_eq!(r.unwrap().control,TcpControl::Syn));
            let _=send(&mut s,Instant::ZERO,&ack);
            assert_eq!(s.state,State::Established);
        }
    }

    #[test]
    fn simultaneous_syn_before_local_submission_does_not_invent_flight() {
        let mut s=socket_syn_sent();
        s.local_seq_no=TcpSeqNumber(-1);
        s.remote_last_seq=s.local_seq_no;
        send!(s,TcpRepr {control:TcpControl::Syn,seq_number:REMOTE_SEQ,
            ack_number:None,..SEND_TEMPL});
        assert_eq!(s.state,State::SynReceived);
        assert_eq!(s.remote_last_seq,TcpSeqNumber(-1));
        assert!(!s.local_syn_emitted);
        let premature=TcpRepr {seq_number:REMOTE_SEQ+1,ack_number:Some(TcpSeqNumber(0)),..SEND_TEMPL};
        let _=send(&mut s,Instant::ZERO,&premature);
        assert_eq!(s.state,State::SynReceived);
        recv(&mut s,Instant::ZERO,|r|assert_eq!(r.unwrap().control,TcpControl::Syn));
        assert!(s.local_syn_emitted);
        let _=send(&mut s,Instant::ZERO,&premature);
        assert_eq!(s.state,State::Established);
    }

    #[test]
    fn rst_cannot_confirm_unsent_active_syn() {
        let mut s=socket_syn_sent();
        let rst=TcpRepr{control:TcpControl::Rst,seq_number:REMOTE_SEQ,
            ack_number:Some(LOCAL_SEQ+1),..SEND_TEMPL};
        let _=send(&mut s,Instant::ZERO,&rst);
        assert_eq!(s.state,State::SynSent);
        recv(&mut s,Instant::ZERO,|r|assert_eq!(r.unwrap().control,TcpControl::Syn));
        let _=send(&mut s,Instant::ZERO,&rst);
        assert_eq!(s.state,State::Closed);
    }

    #[test]
    fn test_syn_sent_rst() {
        let mut s = socket_syn_sent();
        recv(&mut s,Instant::ZERO,|r|assert_eq!(r.unwrap().control,TcpControl::Syn));
        send!(
            s,
            TcpRepr {
                control: TcpControl::Rst,
                seq_number: REMOTE_SEQ,
                ack_number: Some(LOCAL_SEQ + 1),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::Closed);
    }

    #[test]
    fn test_syn_sent_rst_no_ack() {
        let mut s = socket_syn_sent();
        send!(
            s,
            TcpRepr {
                control: TcpControl::Rst,
                seq_number: REMOTE_SEQ,
                ack_number: None,
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::SynSent);
    }

    #[test]
    fn test_syn_sent_rst_bad_ack() {
        let mut s = socket_syn_sent();
        send!(
            s,
            TcpRepr {
                control: TcpControl::Rst,
                seq_number: REMOTE_SEQ,
                ack_number: Some(TcpSeqNumber(1234)),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::SynSent);
    }

    #[test]
    fn test_syn_sent_bad_ack() {
        let mut s = socket_syn_sent();
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Syn,
                seq_number: LOCAL_SEQ,
                ack_number: None,
                max_seg_size: Some(BASE_MSS),
                window_scale: Some(0),
                sack_permitted: true,
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            TcpRepr {
                control: TcpControl::None, // Unexpected
                seq_number: REMOTE_SEQ,
                ack_number: Some(LOCAL_SEQ + 1), // Correct
                ..SEND_TEMPL
            }
        );

        // It should trigger no response and change no state
        recv!(s, []);
        assert_eq!(s.state, State::SynSent);
    }

    #[test]
    fn test_syn_sent_bad_ack_seq_1() {
        let mut s = socket_syn_sent();
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Syn,
                seq_number: LOCAL_SEQ,
                ack_number: None,
                max_seg_size: Some(BASE_MSS),
                window_scale: Some(0),
                sack_permitted: true,
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            TcpRepr {
                control: TcpControl::None,
                seq_number: REMOTE_SEQ,
                ack_number: Some(LOCAL_SEQ), // WRONG
                ..SEND_TEMPL
            },
            Some(TcpRepr {
                control: TcpControl::Rst,
                seq_number: LOCAL_SEQ, // matching the ack_number of the unexpected ack
                ack_number: None,
                window_len: 0,
                ..RECV_TEMPL
            })
        );

        // It should trigger a RST, and change no state
        assert_eq!(s.state, State::SynSent);
    }

    #[test]
    fn test_syn_sent_bad_ack_seq_2() {
        let mut s = socket_syn_sent();
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Syn,
                seq_number: LOCAL_SEQ,
                ack_number: None,
                max_seg_size: Some(BASE_MSS),
                window_scale: Some(0),
                sack_permitted: true,
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            TcpRepr {
                control: TcpControl::None,
                seq_number: REMOTE_SEQ,
                ack_number: Some(LOCAL_SEQ + 123456), // WRONG
                ..SEND_TEMPL
            },
            Some(TcpRepr {
                control: TcpControl::Rst,
                seq_number: LOCAL_SEQ + 123456, // matching the ack_number of the unexpected ack
                ack_number: None,
                window_len: 0,
                ..RECV_TEMPL
            })
        );

        // It should trigger a RST, and change no state
        assert_eq!(s.state, State::SynSent);
    }

    #[test]
    fn test_syn_sent_close() {
        let mut s = socket();
        s.close();
        assert_eq!(s.state, State::Closed);
    }

    #[test]
    fn test_syn_sent_sack_option() {
        let mut s = socket_syn_sent();
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Syn,
                seq_number: LOCAL_SEQ,
                ack_number: None,
                max_seg_size: Some(BASE_MSS),
                window_scale: Some(0),
                sack_permitted: true,
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            TcpRepr {
                control: TcpControl::Syn,
                seq_number: REMOTE_SEQ,
                ack_number: Some(LOCAL_SEQ + 1),
                max_seg_size: Some(BASE_MSS - 80),
                window_scale: Some(0),
                sack_permitted: true,
                ..SEND_TEMPL
            }
        );
        assert!(s.remote_has_sack);

        let mut s = socket_syn_sent();
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Syn,
                seq_number: LOCAL_SEQ,
                ack_number: None,
                max_seg_size: Some(BASE_MSS),
                window_scale: Some(0),
                sack_permitted: true,
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            TcpRepr {
                control: TcpControl::Syn,
                seq_number: REMOTE_SEQ,
                ack_number: Some(LOCAL_SEQ + 1),
                max_seg_size: Some(BASE_MSS - 80),
                window_scale: Some(0),
                sack_permitted: false,
                ..SEND_TEMPL
            }
        );
        assert!(!s.remote_has_sack);
    }

    #[test]
    fn test_syn_sent_win_scale_buffers() {
        for (buffer_size, shift_amt) in &[
            (64, 0),
            (128, 0),
            (1024, 0),
            (65535, 0),
            (65536, 1),
            (65537, 1),
            (131071, 1),
            (131072, 2),
            (524287, 3),
            (524288, 4),
            (655350, 4),
            (1048576, 5),
        ] {
            let mut s = socket_with_buffer_sizes(64, *buffer_size);
            s.local_seq_no = LOCAL_SEQ;
            assert_eq!(s.remote_win_shift, *shift_amt);
            s.socket.connect(&mut s.cx, REMOTE_END, LOCAL_END).unwrap();
            recv!(
                s,
                [TcpRepr {
                    control: TcpControl::Syn,
                    seq_number: LOCAL_SEQ,
                    ack_number: None,
                    max_seg_size: Some(BASE_MSS),
                    window_scale: Some(*shift_amt),
                    window_len: u16::try_from(*buffer_size).unwrap_or(u16::MAX),
                    sack_permitted: true,
                    ..RECV_TEMPL
                }]
            );
        }
    }

    #[test]
    fn test_syn_sent_syn_ack_no_window_scaling() {
        let mut s = socket_syn_sent_with_buffer_sizes(1048576, 1048576);
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Syn,
                seq_number: LOCAL_SEQ,
                ack_number: None,
                max_seg_size: Some(BASE_MSS),
                // scaling does NOT apply to the window value in SYN packets
                window_len: 65535,
                window_scale: Some(5),
                sack_permitted: true,
                ..RECV_TEMPL
            }]
        );
        assert_eq!(s.remote_win_shift, 5);
        send!(
            s,
            TcpRepr {
                control: TcpControl::Syn,
                seq_number: REMOTE_SEQ,
                ack_number: Some(LOCAL_SEQ + 1),
                max_seg_size: Some(BASE_MSS - 80),
                window_scale: None,
                window_len: 42,
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::Established);
        assert_eq!(s.remote_win_shift, 0);
        assert_eq!(s.remote_win_scale, None);
        assert_eq!(s.remote_win_len, 42);
    }

    #[test]
    fn test_syn_sent_syn_ack_window_scaling() {
        let mut s = socket_syn_sent();
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Syn,
                seq_number: LOCAL_SEQ,
                ack_number: None,
                max_seg_size: Some(BASE_MSS),
                window_scale: Some(0),
                sack_permitted: true,
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            TcpRepr {
                control: TcpControl::Syn,
                seq_number: REMOTE_SEQ,
                ack_number: Some(LOCAL_SEQ + 1),
                max_seg_size: Some(BASE_MSS - 80),
                window_scale: Some(7),
                window_len: 42,
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::Established);
        assert_eq!(s.remote_win_scale, Some(7));
        // scaling does NOT apply to the window value in SYN packets
        assert_eq!(s.remote_win_len, 42);
    }

    // =========================================================================================//
    // Tests for the ESTABLISHED state.
    // =========================================================================================//

    #[test]
    fn test_established_recv() {
        let mut s = socket_established();
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"abcdef"[..],
                ..SEND_TEMPL
            }
        );
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 6),
                window_len: 58,
                ..RECV_TEMPL
            }]
        );
        assert_eq!(s.rx_buffer.dequeue_many(6), &b"abcdef"[..]);
    }

    #[test]
    fn test_peek_slice() {
        const BUF_SIZE: usize = 10;

        let send_buf = b"0123456";

        let mut s = socket_established_with_buffer_sizes(BUF_SIZE, BUF_SIZE);

        // Populate the recv buffer
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &send_buf[..],
                ..SEND_TEMPL
            }
        );

        // Peek into the recv buffer
        let mut peeked_buf = [0u8; BUF_SIZE];
        let actually_peeked = s.peek_slice(&mut peeked_buf[..]).unwrap();
        let mut recv_buf = [0u8; BUF_SIZE];
        let actually_recvd = s.recv_slice(&mut recv_buf[..]).unwrap();
        assert_eq!(
            &mut peeked_buf[..actually_peeked],
            &mut recv_buf[..actually_recvd]
        );
    }

    #[test]
    fn test_peek_slice_buffer_wrap() {
        const BUF_SIZE: usize = 10;

        let send_buf = b"0123456789";

        let mut s = socket_established_with_buffer_sizes(BUF_SIZE, BUF_SIZE);

        let _ = s.rx_buffer.enqueue_slice(&send_buf[..8]);
        let _ = s.rx_buffer.dequeue_many(6);
        let _ = s.rx_buffer.enqueue_slice(&send_buf[..5]);

        let mut peeked_buf = [0u8; BUF_SIZE];
        let actually_peeked = s.peek_slice(&mut peeked_buf[..]).unwrap();
        let mut recv_buf = [0u8; BUF_SIZE];
        let actually_recvd = s.recv_slice(&mut recv_buf[..]).unwrap();
        assert_eq!(
            &mut peeked_buf[..actually_peeked],
            &mut recv_buf[..actually_recvd]
        );
    }

    fn setup_rfc2018_cases() -> (TestSocket, Vec<u8>) {
        // This is a utility function used by the tests for RFC 2018 cases. It configures a socket
        // in a particular way suitable for those cases.
        //
        // RFC 2018: Assume the left window edge is 5000 and that the data transmitter sends [...]
        // segments, each containing 500 data bytes.
        let mut s = socket_established_with_buffer_sizes(4000, 4000);
        s.remote_has_sack = true;

        // create a segment that is 500 bytes long
        let mut segment: Vec<u8> = Vec::with_capacity(500);

        // move the last ack to 5000 by sending ten of them
        for _ in 0..50 {
            segment.extend_from_slice(b"abcdefghij")
        }
        for offset in (0..5000).step_by(500) {
            send!(
                s,
                TcpRepr {
                    seq_number: REMOTE_SEQ + 1 + offset,
                    ack_number: Some(LOCAL_SEQ + 1),
                    payload: &segment,
                    ..SEND_TEMPL
                }
            );
            recv!(
                s,
                [TcpRepr {
                    seq_number: LOCAL_SEQ + 1,
                    ack_number: Some(REMOTE_SEQ + 1 + offset + 500),
                    window_len: 3500,
                    ..RECV_TEMPL
                }]
            );
            s.recv(|data| {
                assert_eq!(data.len(), 500);
                assert_eq!(data, segment.as_slice());
                (500, ())
            })
            .unwrap();
        }
        assert_eq!(s.remote_last_win, 3500);
        (s, segment)
    }

    #[test]
    fn test_established_rfc2018_cases() {
        // This test case verifies the exact scenarios described on pages 8-9 of RFC 2018. Please
        // ensure its behavior does not deviate from those scenarios.

        let (mut s, segment) = setup_rfc2018_cases();
        // RFC 2018:
        //
        // Case 2: The first segment is dropped but the remaining 7 are received.
        //
        // Upon receiving each of the last seven packets, the data receiver will return a TCP ACK
        // segment that acknowledges sequence number 5000 and contains a SACK option specifying one
        // block of queued data:
        //
        //   Triggering   ACK      Left Edge  Right Edge
        //   Segment
        //
        //   5000         (lost)
        //   5500         5000     5500       6000
        //   6000         5000     5500       6500
        //   6500         5000     5500       7000
        //   7000         5000     5500       7500
        //   7500         5000     5500       8000
        //   8000         5000     5500       8500
        //   8500         5000     5500       9000
        //
        for offset in (500..3500).step_by(500) {
            send!(
                s,
                TcpRepr {
                    seq_number: REMOTE_SEQ + 1 + offset + 5000,
                    ack_number: Some(LOCAL_SEQ + 1),
                    payload: &segment,
                    ..SEND_TEMPL
                },
                Some(TcpRepr {
                    seq_number: LOCAL_SEQ + 1,
                    ack_number: Some(REMOTE_SEQ + 1 + 5000),
                    window_len: 4000,
                    sack_ranges: [
                        Some((
                            REMOTE_SEQ.0 as u32 + 1 + 5500,
                            REMOTE_SEQ.0 as u32 + 1 + 5500 + offset as u32
                        )),
                        None,
                        None
                    ],
                    ..RECV_TEMPL
                })
            );
        }
    }

    #[test]
    fn clipped_fin_does_not_ack_unreceived_stream_end() {
        for base in [TcpSeqNumber(-3), TcpSeqNumber(i32::MAX - 2)] {
            let mut s = socket_established_with_buffer_sizes(64, 4);
            s.remote_seq_no = base;
            s.remote_last_ack = Some(base);
            s.remote_last_win = 4;
            let ack = Some(LOCAL_SEQ + 1);
            send(&mut s, Instant::from_millis(1), &TcpRepr {
                seq_number: base, ack_number: ack, control: TcpControl::Fin,
                payload: b"abcdef", ..SEND_TEMPL
            });
            assert_eq!(s.state(), State::Established);
            assert_eq!(s.remote_seq_no + s.rx_buffer.len(), base + 4);
            recv!(s, time 1, [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(base + 4),
                window_len: 0,
                ..RECV_TEMPL
            }]);
            let mut got = [0; 4];
            assert_eq!(s.recv_slice(&mut got).unwrap(), 4);
            assert_eq!(&got, b"abcd");
            assert_eq!(s.remote_seq_no + s.rx_buffer.len(), base + 4);
            // The window has reopened. The sender retransmits the missing
            // suffix, including the FIN at its actual sequence position.
            recv!(s, time 2, [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(base + 4),
                window_len: 4,
                ..RECV_TEMPL
            }]);
            send(&mut s, Instant::from_millis(3), &TcpRepr {
                seq_number: base + 4, ack_number: ack, control: TcpControl::Fin,
                payload: b"ef", ..SEND_TEMPL
            });
            assert_eq!(s.state(), State::CloseWait);
            assert_eq!(s.remote_seq_no + s.rx_buffer.len(), base + 7);
            recv!(s, time 3, [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(base + 7),
                window_len: 2,
                ..RECV_TEMPL
            }]);
            assert_eq!(s.recv_slice(&mut got).unwrap(), 2);
            assert_eq!(&got[..2], b"ef");
            assert_eq!(s.remote_seq_no + s.rx_buffer.len(), base + 7);
            assert_eq!(s.recv_slice(&mut got), Err(RecvError::Finished));
        }
    }

    #[test]
    fn fin_cannot_advance_ack_if_storage_rejects_payload() {
        let mut s = socket_established_with_buffer_sizes(64, 4);
        let base = REMOTE_SEQ + 1;
        // Fault injection: actual storage is smaller than the last advert.
        s.remote_last_win = 8;
        let reply = send(&mut s, Instant::from_millis(1), &TcpRepr {
            seq_number: base, ack_number: Some(LOCAL_SEQ + 1),
            control: TcpControl::Fin, payload: b"abcdef", ..SEND_TEMPL
        }).unwrap();
        assert_eq!(s.state(), State::Established);
        assert_eq!(reply.ack_number, Some(base));
        assert_eq!(s.recv_queue(), 0);
    }

    #[cfg(feature = "repair-fec-experiment")]
    #[test]
    fn rx_hol_counts_one_gap_lifetime_per_contiguous_advance() {
        let mut t=LabRxHol::default();
        t.admission(Instant::from_millis(10),false,true,false,0);
        t.admission(Instant::from_millis(50),false,true,false,0);
        t.admission(Instant::from_millis(320),true,true,true,0);
        t.admission(Instant::from_millis(940),true,false,false,0);
        assert_eq!(t.resolved[1], [1,310000,310000,1,1,1,1,1,0,0,0]);
        assert_eq!(t.resolved[0], [1,620000,620000,1,1,1,1,1,1,1,0]);
        assert_eq!(t.since,None);
    }
    #[cfg(all(feature = "std", feature = "repair-fec-experiment", unix))]
    #[test]
    fn fec_recent_gap_cache_observes_only_actual_tiered_admission_across_wrap() {
        check_fec_recent_gap_cache_observes_only_actual_admission_across_wrap(true);
    }

    #[cfg(all(feature = "std", feature = "repair-fec-experiment", unix))]
    #[test]
    fn fec_recent_gap_cache_observes_only_actual_ram_admission_across_wrap() {
        check_fec_recent_gap_cache_observes_only_actual_admission_across_wrap(false);
    }

    #[cfg(all(feature = "std", feature = "repair-fec-experiment", unix))]
    fn check_fec_recent_gap_cache_observes_only_actual_admission_across_wrap(tiered: bool) {
        use crate::storage::experimental_payload::{RamBackend,Store,rx::{Config,RxQueue},worker::{Worker,Pending}};
        let mut s=socket_established_with_buffer_sizes(64,64);
        s.state=State::Closed;
        assert!(s.set_fixed_brutal(80_000_000,SmartBrutalConfig::default()));
        assert!(s.set_experimental_traditional_sack());
        assert!(s.set_lab_fec_carrier(Default::default(), [17;32], 0.1));
        assert!(s.set_lab_fec_recent_gap_cache(32, 100_000, 0));
        s.listen(LISTEN_END).unwrap();
        if tiered {
            let worker=Worker::spawn(Store::new(RamBackend::new(72).unwrap()),Pending{ops:4,bytes:32}).unwrap();
            assert!(s.enable_experimental_tiered_rx(RxQueue::new(Config{logical_bytes:64,block_bytes:8,delay_ms:5},worker).unwrap()));
        }
        send!(s,TcpRepr{control:TcpControl::Syn,seq_number:REMOTE_SEQ,ack_number:None,sack_permitted:true,..SEND_TEMPL});
        recv(&mut s,Instant::ZERO,|r|assert_eq!(r.unwrap().control,TcpControl::Syn));
        send!(s,TcpRepr{seq_number:REMOTE_SEQ+1,ack_number:Some(LOCAL_SEQ+1),..SEND_TEMPL});
        let base=TcpSeqNumber(-4);
        s.remote_seq_no=base; s.remote_last_ack=Some(base);
        s.fec_carrier.as_mut().unwrap().start(LOCAL_SEQ+1,base);
        let ack=Some(LOCAL_SEQ+1);
        let _=send(&mut s,Instant::from_millis(1),&TcpRepr{seq_number:base+8,ack_number:ack,payload:b"abcdefgh",..SEND_TEMPL});
        assert_eq!(s.lab_fec_recent_gap_stats().unwrap().0[0],0);
        // Old admitted bytes in the overlap may not enter cache from a
        // conflicting retransmission. The gap itself is genuinely accepted.
        let _=send(&mut s,Instant::from_millis(2),&TcpRepr{seq_number:base,ack_number:ack,payload:if tiered {b"12345678XXXXXXXX"} else {b"12345678abcdefgh"},..SEND_TEMPL});
        assert_eq!(s.lab_fec_recent_gap_stats().unwrap().0[0],8);
        assert_eq!(s.fec_test_recent_gap_bytes(2000,0,8),Some(b"12345678".to_vec()));
        assert_eq!(s.fec_test_recent_gap_bytes(2000,8,8),None);
        let mut got=[0;16];
        let mut n=0;
        while n<got.len() { let k=s.recv_slice(&mut got[n..]).unwrap(); assert!(k>0); n+=k; }
        assert_eq!(&got,b"12345678abcdefgh");
        // The original admitted gap survives application consumption for
        // optional decoder lookups, but expires without protocol effects.
        assert_eq!(s.fec_test_recent_gap_bytes(3000,0,8),Some(b"12345678".to_vec()));
        assert_eq!(s.fec_test_recent_gap_bytes(103001,0,8),None);
    }

    #[cfg(feature = "repair-fec-experiment")]
    #[test]
    fn fec_ram_history_reuses_only_unoverwritten_readonly_bytes() {
        let mut s=socket_established_with_buffer_sizes(64,64);
        s.state=State::Closed;
        assert!(s.set_fixed_brutal(80_000_000,SmartBrutalConfig::default()));
        assert!(s.set_experimental_traditional_sack());
        assert!(s.set_lab_fec_carrier(Default::default(),[17;32],0.1));
        assert!(s.set_lab_fec_ram_history(true));
        s.listen(LISTEN_END).unwrap();
        send!(s,TcpRepr{control:TcpControl::Syn,seq_number:REMOTE_SEQ,ack_number:None,sack_permitted:true,..SEND_TEMPL});
        recv(&mut s,Instant::ZERO,|r|assert_eq!(r.unwrap().control,TcpControl::Syn));
        send!(s,TcpRepr{seq_number:REMOTE_SEQ+1,ack_number:Some(LOCAL_SEQ+1),..SEND_TEMPL});
        let base=TcpSeqNumber(-4);
        s.remote_seq_no=base;s.remote_last_ack=Some(base);
        s.fec_carrier.as_mut().unwrap().start(LOCAL_SEQ+1,base);
        assert!(s.admit_clipped_payload(Instant::ZERO,0,b"12345678abcdefgh",false).is_ok());
        assert_eq!(s.recv_readonly(|b|(b.len(),b.to_vec())).unwrap(),b"12345678abcdefgh");
        assert_eq!(s.fec_ram_history_source(16,0,16),Some(b"12345678abcdefgh".to_vec()));
        assert!(s.fec_ram_history_source(16,15,2).is_none()); // not all consumed
        assert!(s.fec_ram_history_source(15,0,8).is_none()); // wrong epoch
        // A recovered out-of-order write while the carrier is detached wraps
        // and overwrites only the oldest 8 retired bytes. Its new absolute
        // right edge is 72, so history floor must advance to 8 immediately.
        let carrier=s.fec_carrier.take();
        assert!(s.admit_clipped_payload(Instant::from_millis(1),48,b"QRSTUVWX",true).is_ok());
        s.fec_carrier=carrier;
        assert!(s.fec_ram_history_source(16,0,8).is_none());
        assert!(s.fec_ram_history_source(16,7,2).is_none());
        assert_eq!(s.fec_ram_history_source(16,8,8),Some(b"abcdefgh".to_vec()));
        assert!(s.admit_clipped_payload(Instant::from_millis(2),0,&[42;48],false).is_ok());
        let mut got=[0;56];
        assert_eq!(s.recv_slice(&mut got),Ok(56));
        assert_eq!(&got[..48],&[42;48]);assert_eq!(&got[48..],b"QRSTUVWX");
        // The physical ring wrapped. The floor never moves backward when the
        // application consumes new bytes; old overwritten bytes stay invalid.
        assert!(s.fec_ram_history_source(72,0,8).is_none());
        assert_eq!(s.fec_ram_history_source(72,8,8),Some(b"abcdefgh".to_vec()));
        assert_eq!(s.fec_ram_history_source(72,60,12),Some([vec![42;4],b"QRSTUVWX".to_vec()].concat()));
        assert!(s.admit_clipped_payload(Instant::from_millis(3),0,b"more",false).is_ok());
        // Even a mutable callback that consumes nothing might alter future
        // retired bytes, so conservatively invalidate the whole history.
        s.recv(|b|{b[0]=b'X';(0,())}).unwrap();
        assert!(s.fec_ram_history_source(72,64,8).is_none());
        let mut more=[0;4];assert_eq!(s.recv_slice(&mut more),Ok(4));assert_eq!(&more,b"Xore");
        assert!(s.fec_ram_history_source(76,72,4).is_none());
        assert!(!s.lab_fec_ram_history_stats().unwrap().2);
        s.reset();
        assert_eq!(s.lab_fec_ram_history_stats(),Some((0,0,true)));
        assert!(s.fec_ram_history_source(0,0,1).is_none());
    }

    #[cfg(feature = "repair-fec-experiment")]
    #[test]
    fn fec_ram_history_recovers_real_authenticated_gap_with_consumed_source() {
        use qtcp_repair_fec_experiment::wire::encode_group;
        for enabled in [false,true] {
            let key=[0x41;32];
            let mut r=socket_established_with_buffer_sizes(64,64);
            r.state=State::Closed;
            assert!(r.set_lab_fec_carrier(Default::default(),key,0.1));
            assert!(r.set_fixed_brutal(100_000_000,SmartBrutalConfig::default()));
            assert!(r.set_experimental_traditional_sack());
            assert!(r.set_lab_fec_peeling_receiver(true));
            assert!(r.set_lab_fec_ram_history(enabled));
            r.state=State::Established;r.remote_has_sack=true;
            let start=TcpSeqNumber(-4);let peer=LOCAL_SEQ+1;
            r.remote_seq_no=start;r.remote_last_ack=Some(start);r.remote_last_win=64;
            r.fec_carrier.as_mut().unwrap().start(peer,start);
            let _=send(&mut r,Instant::from_millis(1),&TcpRepr{
                seq_number:start,ack_number:Some(peer),payload:b"abcdefgh",..SEND_TEMPL});
            let mut first=[0;8];assert_eq!(r.recv_slice(&mut first),Ok(8));
            assert_eq!(&first,b"abcdefgh");
            let _=send(&mut r,Instant::from_millis(2),&TcpRepr{
                seq_number:start+16,ack_number:Some(peer),payload:b"qrstuvwx",..SEND_TEMPL});
            let frame=encode_group(1,&[(0,b"abcdefgh"),(8,b"ijklmnop"),(16,b"qrstuvwx")],1,1444).unwrap().remove(0);
            let mut authenticated=b"qtcp-fec-lab-v1".to_vec();
            authenticated.extend_from_slice(&start.0.to_be_bytes());
            authenticated.extend_from_slice(&peer.0.to_be_bytes());
            authenticated.extend_from_slice(&frame);
            let mac=ring::hmac::sign(&ring::hmac::Key::new(ring::hmac::HMAC_SHA256,&key),&authenticated);
            let mut payload=frame.clone();payload.extend_from_slice(mac.as_ref());
            let reply=send(&mut r,Instant::from_millis(3),&TcpRepr{
                control:TcpControl::Fec,seq_number:start,ack_number:None,window_len:0,payload:&payload,..SEND_TEMPL
            });
            if enabled {
                assert_eq!(reply.unwrap().ack_number,Some(start+24));
                assert_eq!(r.lab_fec_carrier_stats().unwrap()[4],8);
                assert_eq!(r.lab_fec_ram_history_stats().unwrap().0,1);
                let mut remaining=[0;16];assert_eq!(r.recv_slice(&mut remaining),Ok(16));
                assert_eq!(&remaining,b"ijklmnopqrstuvwx");
            } else {
                assert!(reply.is_none());
                assert_eq!(r.lab_fec_carrier_stats().unwrap()[4],0);
                assert_eq!(r.recv_queue(),0);
            }
        }
    }

    #[cfg(feature = "repair-fec-experiment")]
    #[test]
    fn fec_ram_history_floor_is_conservative_even_for_rejected_writes() {
        let mut h=FecRamHistory::new();h.consume(32);
        h.potential_write(0,48,8,64); // no assumption that these bytes were admitted
        assert_eq!(h.floor,24);
        assert_eq!(h.distance(32,24,8),Some(8));
        assert!(h.distance(32,23,8).is_none());
        h.consume(8);
        h.potential_write(0,0,1,64);
        assert_eq!(h.floor,24);
        assert!(h.distance(40,23,1).is_none());
    }

    #[cfg(all(feature="std",unix))]
    #[test]
    fn experimental_tiered_rx_spills_hole_tail_then_delivers_original_bytes_before_fin(){
        use crate::storage::experimental_payload::{FileBackend,Store,rx::{Config,RxQueue},worker::{Worker,Pending}};
        let mut s=socket_established_with_buffer_sizes(64,64);
        s.state=State::Closed;
        assert!(s.set_fixed_brutal(80_000_000,SmartBrutalConfig::default()));
        assert!(s.set_experimental_traditional_sack());
        s.listen(LISTEN_END).unwrap();
        let path=std::env::temp_dir().join(format!("qtcp-rx-test-{}-{}",std::process::id(),std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
        let worker=Worker::spawn(Store::new(FileBackend::create(&path,72).unwrap()),Pending{ops:4,bytes:32}).unwrap();
        assert!(s.enable_experimental_tiered_rx(RxQueue::new(Config{logical_bytes:64,block_bytes:8,delay_ms:5},worker).unwrap()));
        assert!(!path.exists());
        send!(s,TcpRepr{control:TcpControl::Syn,seq_number:REMOTE_SEQ,ack_number:None,sack_permitted:true,..SEND_TEMPL});
        recv(&mut s,Instant::ZERO,|r|assert_eq!(r.unwrap().control,TcpControl::Syn));
        send!(s,TcpRepr{seq_number:REMOTE_SEQ+1,ack_number:Some(LOCAL_SEQ+1),..SEND_TEMPL});
        let base=TcpSeqNumber(-8);
        s.remote_seq_no=base;s.remote_last_ack=Some(base);
        let ack=Some(LOCAL_SEQ+1);
        let _=send(&mut s,Instant::from_millis(1),&TcpRepr{seq_number:base+8,ack_number:ack,payload:b"abcdefgh",..SEND_TEMPL});
        assert_eq!(s.recv_queue(),0);
        assert_eq!(s.experimental_tiered_rx_stats().unwrap()[1],8);
        let deadline=std::time::Instant::now()+std::time::Duration::from_secs(2);
        while s.experimental_tiered_rx_stats().unwrap()[3]<8{
            s.service_experimental_rx(Instant::from_millis(20));
            assert!(std::time::Instant::now()<deadline);std::thread::yield_now();
        }
        assert_eq!(s.experimental_tiered_rx_stats().unwrap(),[0,0,8,8,0,8]);
        #[cfg(feature = "repair-fec-experiment")]
        {
            assert!(s.fec_rx_source(base + 8, 8).is_none());
            assert_eq!(s.experimental_tiered_rx_stats().unwrap()[4], 0);
        }
        // Duplicate conflicting data must not overwrite bytes on the SSD.
        let _=send(&mut s,Instant::from_millis(21),&TcpRepr{seq_number:base+8,ack_number:ack,payload:b"XXXXXXXX",..SEND_TEMPL});
        let _=send(&mut s,Instant::from_millis(22),&TcpRepr{seq_number:base,ack_number:ack,payload:b"12345678",..SEND_TEMPL});
        assert_eq!(s.recv_queue(),16);
        let _=send(&mut s,Instant::from_millis(23),&TcpRepr{control:TcpControl::Fin,seq_number:base+16,ack_number:ack,..SEND_TEMPL});
        assert_eq!(s.stream_read_action(),StreamReadAction::Data);
        let mut first=[0;8];
        assert_eq!(s.recv_slice(&mut first),Ok(8));assert_eq!(&first,b"12345678");
        assert_eq!(s.stream_read_action(),StreamReadAction::Wait);
        let mut second=[0;8];assert_eq!(s.recv_slice(&mut second),Ok(0));
        let deadline=std::time::Instant::now()+std::time::Duration::from_secs(2);
        while s.stream_read_action()==StreamReadAction::Wait{
            s.service_experimental_rx(Instant::from_millis(24));assert!(std::time::Instant::now()<deadline);std::thread::yield_now();
        }
        assert_eq!(s.stream_read_action(),StreamReadAction::Data);
        assert_eq!(s.recv_slice(&mut second),Ok(8));assert_eq!(&second,b"abcdefgh");
        assert_eq!(s.recv_queue(),0);
        assert_eq!(s.stream_read_action(),StreamReadAction::Eof);
        assert_eq!(s.recv_slice(&mut second),Err(RecvError::Finished));
    }

    #[cfg(feature = "std")]
    #[test]
    fn experimental_rx_age_follows_real_admission_and_read_across_wrap() {
        let mut s=socket_established_with_buffer_sizes(64,64);
        s.state=State::Closed;
        assert!(s.enable_experimental_rx_age());
        s.state=State::Established;
        let base=TcpSeqNumber(-4);
        s.remote_seq_no=base;
        s.remote_last_ack=Some(base);
        s.remote_has_sack=true;
        let ack=Some(LOCAL_SEQ+1);
        send(&mut s,Instant::from_millis(1),&TcpRepr{
            seq_number:base+4,ack_number:ack,payload:b"efgh",..SEND_TEMPL
        });
        let (_,_,ready,ooo,_,age)=s.experimental_storage_snapshot(Instant::from_millis(20));
        assert_eq!((ready,ooo),(0,4));
        assert!(age.is_some());
        send(&mut s,Instant::from_millis(21),&TcpRepr{
            seq_number:base+6,ack_number:ack,payload:b"ghij",..SEND_TEMPL
        });
        let (_,_,ready,ooo,_,age)=s.experimental_storage_snapshot(Instant::from_millis(22));
        assert_eq!((ready,ooo),(0,6));
        assert!(age.is_some());
        send(&mut s,Instant::from_millis(23),&TcpRepr{
            seq_number:base,ack_number:ack,payload:b"abcd",..SEND_TEMPL
        });
        let (_,_,ready,ooo,_,age)=s.experimental_storage_snapshot(Instant::from_millis(24));
        assert_eq!((ready,ooo),(10,0));
        assert!(age.is_some());
        let mut out=[0;7];
        assert_eq!(s.recv_slice(&mut out).unwrap(),7);
        assert_eq!(&out,b"abcdefg");
        let (_,_,ready,ooo,_,age)=s.experimental_storage_snapshot(Instant::from_millis(25));
        assert_eq!((ready,ooo),(3,0));
        assert!(age.is_some());
        s.reset();
        let (_,_,ready,ooo,_,age)=s.experimental_storage_snapshot(Instant::from_millis(26));
        assert_eq!((ready,ooo),(0,0));
        assert!(age.is_some());
    }

    #[test]
    fn conflicting_fin_cannot_shift_irrevocable_receipt() {
        let mut s = socket_established_with_buffer_sizes(64,64);
        s.remote_has_sack = true;
        let base = TcpSeqNumber(-5);
        s.remote_seq_no = base;
        s.remote_last_ack = Some(base);
        let ack = Some(LOCAL_SEQ+1);
        let saved = Some(((base+8).0 as u32,(base+10).0 as u32));
        let out = send(&mut s,Instant::from_millis(1),&TcpRepr {
            seq_number:base+8,ack_number:ack,payload:b"ij",..SEND_TEMPL
        }).unwrap();
        assert_eq!(out.sack_ranges[0],saved);
        // An inconsistent peer claims its stream ended before the bytes it
        // has already transmitted. Do not move the cumulative ACK past them.
        send(&mut s,Instant::from_millis(2),&TcpRepr {
            seq_number:base,ack_number:ack,control:TcpControl::Fin,..SEND_TEMPL
        });
        let report=send(&mut s,Instant::from_millis(3),&TcpRepr {
            seq_number:base-2,ack_number:ack,payload:b"x",..SEND_TEMPL
        }).unwrap();
        assert_eq!(report.ack_number,Some(base));
        assert_eq!(report.sack_ranges[0],saved);
        assert_eq!(s.state(),State::Established);
        send(&mut s,Instant::from_millis(4),&TcpRepr {
            seq_number:base,ack_number:ack,payload:b"abcdefgh",..SEND_TEMPL
        });
        let mut got=[0;10];
        assert_eq!(s.recv_slice(&mut got).unwrap(),10);
        assert_eq!(&got,b"abcdefghij");
        send(&mut s,Instant::from_millis(5),&TcpRepr {
            seq_number:base+10,ack_number:ack,control:TcpControl::Fin,..SEND_TEMPL
        });
        assert_eq!(s.state(),State::CloseWait);
    }

    #[test]
    fn receive_never_sacks_bytes_beyond_actual_storage() {
        let mut s = socket_established_with_buffer_sizes(64, 16);
        s.remote_has_sack = true;
        let base = REMOTE_SEQ + 1;
        // Fault-inject a stale advertised window larger than physical storage.
        // Normal socket window calculation must not create this state.
        s.remote_last_win = 32;
        let reply = send(&mut s, Instant::from_millis(1), &TcpRepr {
            seq_number: base+15,
            ack_number: Some(LOCAL_SEQ+1),
            payload: b"xy",
            ..SEND_TEMPL
        }).unwrap();
        assert_eq!(reply.ack_number, Some(base));
        assert_eq!(reply.sack_ranges, [None,None,None]);
        assert!(s.assembler.is_empty());
        assert_eq!(s.recv_queue(), 0);
        assert_eq!(reply.window_len, 16);
    }

    #[test]
    fn irrevocable_receive_retains_reported_bytes_through_full_assembler_and_wrap() {
        use crate::config::ASSEMBLER_MAX_SEGMENT_COUNT;
        let slots = ASSEMBLER_MAX_SEGMENT_COUNT;
        // Use a non-power-of-two ring to exercise physical wrap independently
        // of serial wrap. Unit tests use four ranges; the hosted integration
        // test exercises all 8192 production ranges.
        let cap = 2 * slots + 17;
        let mut s = socket_established_with_buffer_sizes(64, cap);
        s.remote_has_sack = true;
        s.set_ack_delay(None);
        let base = TcpSeqNumber(-9);
        s.remote_seq_no = base;
        s.remote_last_ack = Some(base);
        s.remote_last_win = s.scaled_window();
        assert!(s.remote_has_sack);
        let stream: Vec<u8> = (0..3 * cap).map(|i| ((i * 37 + i / 251) % 251) as u8).collect();
        let mut ts = 0;
        let mut receive = |s: &mut TestSocket, off: usize, n: usize| {
            ts += 1;
            send(s, Instant::from_millis(ts), &TcpRepr {
                seq_number: base + off,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &stream[off..off+n],
                ..SEND_TEMPL
            })
        };
        // Keep a few contiguous bytes unread, then make the assembler full
        // with isolated out-of-order bytes. Every one is actually SACKed.
        receive(&mut s, 0, 7);
        let mut delivered = vec![0; 5];
        assert_eq!(s.recv_slice(&mut delivered).unwrap(), 5);
        assert_eq!(delivered, stream[..5]);
        for i in 0..slots {
            let off = 8 + i * 2;
            let reply = receive(&mut s, off, 1).unwrap();
            assert_eq!(reply.sack_ranges[0], Some(((base+off).0 as u32, (base+off+1).0 as u32)));
        }
        let drops = s.lab_rx_assembler_drops();
        receive(&mut s, 8 + slots*2, 1);
        assert_eq!(s.lab_rx_assembler_drops(), drops+1);
        // Consume previously contiguous data while all SACKed bytes remain
        // out of order, then fill only the missing bytes; never retransmit
        // any SACKed byte. A lost promise would corrupt the read or stall it.
        let mut pair = [0; 2];
        assert_eq!(s.recv_slice(&mut pair).unwrap(), 2);
        assert_eq!(pair, stream[5..7]);
        for i in 0..slots {
            let off = 7 + i*2;
            receive(&mut s, off, 1);
            assert_eq!(s.recv_slice(&mut pair).unwrap(), 2);
            assert_eq!(pair, stream[off..off+2]);
        }
        assert!(s.assembler.is_empty());
        assert_eq!(s.recv_queue(), 0);
        // The next valid range crosses the physical ring boundary after
        // previous application reads, and serial numbers already wrapped.
        let off = 7 + slots*2;
        receive(&mut s, off+4, 8);
        receive(&mut s, off, 4);
        let mut rest = [0; 12];
        assert_eq!(s.recv_slice(&mut rest).unwrap(), 12);
        assert_eq!(rest, stream[off..off+12]);
    }

    #[test]
    fn test_established_sack_no_overflow_on_near_max_seqnumber() {
        let mut s = socket_established();
        s.remote_has_sack = true;
        s.remote_seq_no = TcpSeqNumber(-4);
        s.remote_last_ack = Some(TcpSeqNumber(-4));

        // Send an out-of-order segment 10 bytes past the expected sequence,
        // creating a 10-byte hole at the front of the assembler.
        send!(
            s,
            TcpRepr {
                seq_number: TcpSeqNumber(-4 + 10),
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"AAAAAAAAAA"[..],
                ..SEND_TEMPL
            },
            Some(TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(TcpSeqNumber(-4)),
                window_len: 64,
                sack_ranges: [
                    Some(((-4_i32 + 10) as u32, (-4_i32 + 20) as u32,)),
                    None,
                    None,
                ],
                ..RECV_TEMPL
            })
        );
    }

    #[test]
    fn test_established_sliding_window_recv() {
        let mut s = socket_established();
        // Update our scaling parameters for a TCP with a scaled buffer.
        assert_eq!(s.rx_buffer.len(), 0);
        s.rx_buffer = SocketBuffer::new(vec![0; 262143]);
        s.assembler = Assembler::new();
        s.remote_win_scale = Some(0);
        s.remote_last_win = 65535;
        s.remote_win_shift = 2;

        // Create a TCP segment that will mostly fill an IP frame.
        let mut segment: Vec<u8> = Vec::with_capacity(1400);
        for _ in 0..100 {
            segment.extend_from_slice(b"abcdefghijklmn")
        }
        assert_eq!(segment.len(), 1400);

        // Send the frame
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &segment,
                ..SEND_TEMPL
            }
        );

        // Ensure that the received window size is shifted right by 2.
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 1400),
                window_len: 65185,
                ..RECV_TEMPL
            }]
        );
    }

    #[test]
    fn tx_coordinate_regression_plain_vectored_does_not_pull_unaccepted_slices() {
        let mut s=socket_established_with_buffer_sizes(4,16);
        let mut input=[b"abcd".as_slice(),b"efgh"].into_iter();
        assert_eq!(s.send_slices(&mut input),Ok(4));
        assert_eq!(input.next(),Some(b"efgh".as_slice()));
        let mut input=[b"ij".as_slice()].into_iter();
        assert_eq!(s.send_slices(&mut input),Ok(0));
        assert_eq!(input.next(),Some(b"ij".as_slice()));
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn tx_coordinate_regression_owned_admission_before_ring_charge() {
        let mut s=socket_established();
        assert!(s.lab_enable_owned_tx());
        let q=s.lab_owned_tx.as_mut().unwrap();
        q.base=u64::MAX-3;
        q.end=q.base;
        let data:alloc::sync::Arc<[u8]>=alloc::sync::Arc::from(&b"abcdef"[..]);
        assert_eq!(s.lab_send_owned(&data,0,6),Ok(3));
        assert_eq!(s.send_queue(),3);
        assert_eq!(s.send_room(),0);
        assert!(!s.can_send());
        assert_eq!(lab_tx_payload!(s,0,999),b"abc");
        recv!(s, Ok(TcpRepr {seq_number:LOCAL_SEQ+1,ack_number:Some(REMOTE_SEQ+1),payload:b"abc",..RECV_TEMPL}));
        send!(s,TcpRepr {seq_number:REMOTE_SEQ+1,ack_number:Some(LOCAL_SEQ+4),..SEND_TEMPL});
        assert_eq!(s.send_queue(),0);
        assert_eq!(s.send_room(),s.send_capacity());
        assert_eq!(s.lab_send_owned(&data,3,3),Ok(3));
        assert_eq!(lab_tx_payload!(s,0,999),b"def");
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn lab_owned_tx_combines_only_adjacent_slices_with_identical_owner() {
        let a: alloc::sync::Arc<[u8]> = alloc::sync::Arc::from(&b"abcdef"[..]);
        let b: alloc::sync::Arc<[u8]> = alloc::sync::Arc::from(&b"uvwxyz"[..]);
        let mut q = LabOwnedTx::default();
        q.append(a.clone(), 0, 2);
        q.release(1);
        q.append(a.clone(), 2, 3);
        assert_eq!(q.bytes(0, 40), b"bcde");
        assert_eq!(q.ranges.len(), 1);
        q.append(a.clone(), 0, 2);
        q.append(b.clone(), 2, 2);
        assert_eq!(q.ranges.len(), 3);
        assert_eq!(q.bytes(4, 40), b"ab");
        assert_eq!(q.bytes(6, 40), b"wx");
        q.release(6);
        assert_eq!(q.bytes(0, 40), b"wx");
        q.release(2);
        assert!(q.bytes(0, 1).is_empty());
        assert!(q.ranges.is_empty());
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn model_recovery_retains_window_credit_and_prioritizes_repair() {
        for bbr in [false, true] {
            let mut s = socket_established();
            s.state = State::Closed;
            if bbr {
                s.set_lab_bbr_next();
            } else {
                assert!(s.set_smart_brutal(SmartBrutalConfig::default()));
            }
            s.set_lab_pacing(LabPacing::Disabled);
            s.set_lab_tlp(false);
            s.state = State::Established;
            s.remote_has_sack = true;
            s.remote_win_len = 64;
            s.remote_mss = 8;
            s.set_nagle_enabled(false);
            let base = s.local_seq_no;
            assert_eq!(s.send_slice(b"01234567abcdefgh").unwrap(), 16);
            recv!(s, time 0, Ok(TcpRepr {
                seq_number: base,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: b"01234567",
                ..RECV_TEMPL
            }));
            let m = s.lab_mature.as_mut().unwrap();
            assert!(m.force_head());
            assert!(m.waiting_to_enter());
            assert!(s.cwnd_remaining() > 0);
            let high = s.remote_last_seq;
            s.lab_mature.as_mut().unwrap().enter_model_window(high);
            let m = s.lab_mature.as_ref().unwrap();
            assert!(m.in_recovery() && m.has_loss());
            assert_eq!(s.cwnd_remaining(), s.lab_recovery_window().unwrap().saturating_sub(m.pipe()));
            // Even with positive new-data credit, the known lost head is sent first.
            recv!(s, time 1, Ok(TcpRepr {
                seq_number: base,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: b"01234567",
                ..RECV_TEMPL
            }));
            assert!(s.lab_mature.as_ref().unwrap().in_recovery());
            // No cumulative ACK of the retransmission is necessary to send new bytes.
            recv!(s, time 2, Ok(TcpRepr {
                seq_number: base + 8,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: b"abcdefgh",
                ..RECV_TEMPL
            }));
        }
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn bbr_rack_only_consumes_early_head_hint_without_forcing_loss() {
        for enabled in [false, true] {
            let mut s = socket();
            s.set_lab_bbr_next();
            if enabled { s.set_lab_bbr_rack_only_fast_head(); }
            s.reset();
            s.state = State::Established;
            s.remote_has_sack = true;
            s.remote_win_len = 64;
            let seq = s.local_seq_no;
            let m = s.lab_mature.as_mut().unwrap();
            assert_eq!(m.fast_head.allows(true), !enabled);
            m.sent(seq, seq + 10, seq, Instant::ZERO, seq);
            assert!(s.lab_model_mature_fast_head()); // no legacy timer fallback
            assert_eq!(s.lab_mature.as_ref().unwrap().has_loss(), !enabled);
            assert_eq!(s.lab_sack_start_counts()[0], u64::from(!enabled));
            s.remote_has_sack = false;
            assert!(!s.lab_model_mature_fast_head()); // journal cannot own this flow
        }
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn bbr_startup_only_fast_head_survives_reset_and_allows_only_startup() {
        let mut s = socket();
        s.set_lab_bbr_next();
        s.set_lab_bbr_fast_head_startup_only();
        s.reset();
        let policy = s.lab_mature.as_ref().unwrap().fast_head;
        assert!(policy.allows(true));
        assert!(!policy.allows(false));
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn bbr_ack_acceleration_reprices_remaining_wait_without_credit() {
        let mut p = LabPacer {
            mode: LabPacing::Fixed(10_000),
            next: Some(Instant::from_millis(2000)),
            ack_retime_basis: Some((1400, 40)),
            ..LabPacer::default()
        };
        let now = Instant::from_millis(300);
        p.accelerate_on_ack(now, 200_000, 300);
        let at = p.next.unwrap();
        assert_eq!(at, Instant::from_micros(382639));
        assert_eq!((p.packets, p.wire_bytes), (0, 0));
        p.accelerate_on_ack(now, 200_000, 300);
        p.accelerate_on_ack(now, 100_000, 300);
        assert_eq!(p.next, Some(at));
        let late = Instant::from_millis(500);
        p.accelerate_on_ack(late, 300_000, 300);
        assert_eq!(p.next, Some(at));
        assert_eq!(p.ack_retimes[0], 1);
        p.next = Some(Instant::from_millis(790)); // 290 ms < one RTT
        p.accelerate_on_ack(late, 300_000, 300);
        assert_eq!(p.next, Some(Instant::from_millis(790)));
        assert_eq!(p.ack_retimes[0], 1);
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn bbr_negotiated_profile_falls_back_to_v1_and_reset_keeps_policy() {
        for (offer, expected) in [
            (None, LabBbrProfile::V1),
            (Some(99), LabBbrProfile::V1),
            (Some(LAB_BBR_NEXT_V1), LabBbrProfile::Next),
        ] {
            let mut s = socket();
            assert_eq!(s.set_lab_bbr_negotiated(offer), expected);
            s.reset();
            assert_eq!(s.lab_bbr_profile(), Some(expected));
            assert_eq!(s.lab_bbr.as_ref().unwrap().ack_retime, expected == LabBbrProfile::Next);
            assert!(s.lab_sparse_summary().is_none());
            s.set_lab_bbr_ack_retime(true);
            assert_eq!(s.lab_bbr.as_ref().unwrap().ack_retime, expected == LabBbrProfile::Next);
        }
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn bbr_head_credit_waits_for_cooldown_and_bounds_window_overrun() {
        let seq = TcpSeqNumber(100);
        let mut e = lab_mature::Engine::default();
        let at = Instant::from_millis(0);
        e.sent(seq, seq + 100, seq, at, seq);
        e.sent(seq + 100, seq + 200, seq + 100, at, seq);
        e.enter_model_window(seq + 200);
        assert!(e.force_head());
        let pick = Socket::lab_head_credit_pick;
        let deadline = Instant::from_millis(300);
        assert_eq!(pick(&e, seq, 200, 100, 100, at, Some(deadline)), None);
        assert_eq!(pick(&e, seq, 200, 99, 100, deadline, Some(deadline)), None);
        assert_eq!(pick(&e, seq, 200, 100, 100, deadline, Some(deadline)), Some((seq, 100)));
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn bbr_expired_copy_flight_must_not_hold_normal_repair() {
        let mut s=socket_established();
        s.state=State::Closed;
        s.set_lab_bbr_next();
        s.set_lab_bbr_repair_feedback(10,8,56);
        s.set_lab_pacing(LabPacing::Disabled);
        s.set_lab_tlp(false);
        s.state=State::Established;
        s.remote_has_sack=true;
        s.remote_win_len=64;
        s.remote_mss=8;
        s.set_nagle_enabled(false);
        let base=s.local_seq_no;
        let peer=REMOTE_SEQ+1;
        s.send_slice(b"01234567").unwrap();
        recv!(s,time 0,Ok(TcpRepr{seq_number:base,ack_number:Some(peer),payload:b"01234567",..RECV_TEMPL}));
        let window=s.lab_bbr.as_ref().unwrap().window(s.remote_mss);
        let high=s.remote_last_seq;
        let m=s.lab_mature.as_mut().unwrap();
        assert!(m.force_head());
        m.enter_model_window(high);
        // Inject an already emitted duplicate flight occupying the model
        // window; the original record is now a known lost head.
        let q=s.lab_bbr_copies.as_mut().unwrap();
        q.arm(base,window,base,2,Instant::from_millis(0),Some(0));
        q.sent(window,window+40,Instant::from_millis(8),Duration::from_millis(300));
        assert_eq!(s.lab_mature_poll(Instant::from_millis(307)),PollAt::Ingress);
        s.cx.set_now(Instant::from_millis(307));
        assert_eq!(s.socket.poll_at(&mut s.cx),PollAt::Time(Instant::from_millis(308)));
        assert_eq!(s.lab_mature_poll(Instant::from_millis(308)),PollAt::Now);
        recv!(s,time 308,Ok(TcpRepr{seq_number:base,ack_number:Some(peer),payload:b"01234567",..RECV_TEMPL}));
        assert!(!s.lab_mature.as_ref().unwrap().has_loss());
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn bbr_spare_copy_credit_reserves_window_and_bounds_duplicate_flight() {
        let credit = Socket::lab_bbr_spare_copy_credit;
        assert_eq!(credit(64_000, 1_000, 40_000, 0), 4_000);
        assert_eq!(credit(64_000, 1_000, 52_000, 3_000), 1_000);
        assert_eq!(credit(64_000, 1_000, 55_100, 0), 900);
        assert_eq!(credit(64_000, 1_000, 40_000, 4_000), 0);
        assert_eq!(credit(4_000, 1_000, 0, 0), 0);
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn bbr_next_profile_is_opt_in_and_survives_reset_without_default_copies() {
        let mut s = socket();
        s.set_lab_bbr(true);
        assert!(!s.lab_bbr.as_ref().unwrap().bounded_probe_up);
        s.set_lab_bbr_next();
        s.reset();
        let b = s.lab_bbr.as_ref().unwrap();
        assert!(b.bounded_probe_up && b.ack_aggregation && b.defer_loss_plateau);
        assert!(s.lab_board_enabled && s.lab_tlp.enabled);
        assert!(s.lab_mature.as_ref().unwrap().rack_rto_age);
        assert!(s.lab_brutal_snap().is_none());
        assert!(s.lab_feedback_copy_budgets().is_none());
        assert!(s.lab_sparse_summary().is_none());
        s.set_lab_bbr_repair_feedback(10, 40, 280);
        s.reset();
        assert_eq!(s.lab_feedback_copy_budgets(), Some([0; 8]));
        s.set_lab_bbr(true);
        assert!(!s.lab_bbr.as_ref().unwrap().bounded_probe_up);
        assert!(s.lab_feedback_copy_budgets().is_none());
    }

    #[cfg(feature="alloc")]
    #[test]
    fn controlled_handshake_does_not_fall_back_when_local_contract_cannot_activate() {
        let mut s=socket();
        assert!(s.set_smart_brutal(SmartBrutalConfig::default()));
        s.listen(LISTEN_END).unwrap();
        send!(s,TcpRepr {control:TcpControl::Syn,seq_number:REMOTE_SEQ,ack_number:None,
            sack_permitted:false,..SEND_TEMPL});
        recv(&mut s,Instant::ZERO,|r|assert_eq!(r.unwrap().control,TcpControl::Syn));
        // Inject the failure of a local recovery prerequisite after SYN.
        s.lab_mature=None;
        send!(s,time 1,TcpRepr {seq_number:REMOTE_SEQ+1,ack_number:Some(LOCAL_SEQ+1),..SEND_TEMPL});
        assert_eq!(s.state(),State::Closed);
        assert_eq!(s.send_slice(b"not delivered"),Err(SendError::InvalidState));
        assert!(!s.controlled_peer_sack_active());
    }

    #[cfg(feature="alloc")]
    #[test]
    fn controlled_handshake_final_ack_and_fin_still_activate_contract() {
        let mut s=socket();
        assert!(s.set_smart_brutal(SmartBrutalConfig::default()));
        s.listen(LISTEN_END).unwrap();
        send!(s,TcpRepr {control:TcpControl::Syn,seq_number:REMOTE_SEQ,ack_number:None,
            sack_permitted:false,..SEND_TEMPL});
        recv(&mut s,Instant::ZERO,|r|assert_eq!(r.unwrap().control,TcpControl::Syn));
        send!(s,time 1,TcpRepr {control:TcpControl::Fin,seq_number:REMOTE_SEQ+1,
            ack_number:Some(LOCAL_SEQ+1),..SEND_TEMPL});
        assert_eq!(s.state(),State::CloseWait);
        assert!(s.controlled_peer_sack_active());
        assert!(s.send_slice(b"reverse data").is_ok());
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn sparse_receipts_are_per_connection_and_need_local_contract() {
        let mut s = socket();
        let cap = s.send_capacity();
        s.set_lab_brutal(80_000_000, 15);
        s.set_lab_brutal_rack_rto(true);
        assert!(!s.lab_confirm_irrevocable_sack(cap, cap * 2, true)); // before handshake
        s.state = State::Established;
        assert!(!s.lab_confirm_irrevocable_sack(cap, cap * 2, true)); // no peer SACK
        s.remote_has_sack = true;
        assert!(s.lab_sparse_summary().is_none()); // ordinary SACK alone is insufficient
        assert!(!s.lab_set_sparse_rack_record_budget(32768));
        assert!(s.lab_confirm_irrevocable_sack(cap, cap * 2, true));
        assert_eq!(s.lab_sparse_summary(), Some((true, 0, 0)));
        assert!(!s.lab_set_sparse_rack_record_budget(0));
        assert!(s.lab_set_sparse_rack_record_budget(32768));
        assert_eq!(s.send_slice(b"payload").unwrap(), 7);
        assert_eq!(s.send_queue(), 7);
        assert_eq!(lab_tx_payload!(s, 0, 7), b"payload");
        assert!(!s.lab_set_sparse_rack_record_budget(16384));
        s.reset();
        assert!(s.lab_sparse_summary().is_none());
        assert_eq!(s.send_capacity(), cap);
        assert_eq!(s.send_queue(), 0);
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn sparse_journal_full_keeps_head_repair_and_resumes_after_ack() {
        let mut s = socket_established();
        let cap = s.send_capacity();
        s.state = State::Closed;
        s.set_lab_brutal(80_000_000, 15);
        s.set_lab_brutal_rack_rto(false);
        s.set_lab_pacing(LabPacing::Disabled);
        s.set_lab_tlp(false);
        s.state = State::Established;
        s.remote_has_sack = true;
        s.remote_mss = 8;
        s.set_nagle_enabled(false);
        assert!(s.lab_confirm_irrevocable_sack(cap, cap * 2, true));
        assert!(s.lab_set_sparse_rack_record_budget(2));
        for chunk in b"0123456789abcdefghijklmn".chunks(8) {
            assert_eq!(s.send_slice(chunk).unwrap(), 8);
        }

        let base = LOCAL_SEQ + 1;
        let expect_payload = |s: &mut TestSocket, at: i64, seq, payload: &[u8]| {
            recv(s, Instant::from_millis(at), |r| {
                let r = r.unwrap();
                assert_eq!((r.seq_number, r.payload), (seq, payload));
            });
        };
        expect_payload(&mut s, 0, base, b"01234567");
        expect_payload(&mut s, 1, base + 8, b"89abcdef");
        recv_nothing!(s, time 2);
        assert_eq!(s.lab_sparse_new_segment_budget(), 0);

        send!(s, time 10, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(base),
            window_len: 256,
            sack_ranges: [Some(((base + 8).0 as u32, (base + 16).0 as u32)), None, None],
            ..SEND_TEMPL
        });
        assert_eq!(s.lab_sparse_summary().unwrap().2, 8);
        let repair_at = 10 + s.rtte.retransmission_timeout().total_millis() as i64;
        expect_payload(&mut s, repair_at, base, b"01234567");
        send!(s, time repair_at + 1, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(base + 16),
            window_len: 256,
            ..SEND_TEMPL
        });
        expect_payload(&mut s, repair_at + 2, base + 16, b"ghijklmn");
        assert_eq!(s.lab_mature_counts()[6], 0);
    }

    #[test]
    fn lab_owned_tx_keeps_bytes_until_ack_and_crosses_leases_without_corruption() {
        let mut s = socket_established();
        assert!(s.lab_enable_owned_tx());
        s.set_nagle_enabled(false);
        let first: alloc::sync::Arc<[u8]> = alloc::sync::Arc::from(&b"xabcdy"[..]);
        let second: alloc::sync::Arc<[u8]> = alloc::sync::Arc::from(&b"efg"[..]);
        assert_eq!(s.lab_send_owned(&first, 1, 4), Ok(4));
        assert_eq!(s.lab_send_owned(&second, 0, 3), Ok(3));
        drop(first); drop(second);
        assert_eq!(s.send_slice(b"not allowed"), Err(SendError::InvalidState));
        // Both leases can be dispatched back-to-back with Nagle disabled.
        // Only check for an empty dispatch after receiving both segments.
        recv!(s, [
            TcpRepr {
                seq_number: LOCAL_SEQ + 1, ack_number: Some(REMOTE_SEQ + 1),
                payload: b"abcd", control: TcpControl::None, ..RECV_TEMPL
            },
            TcpRepr {
                seq_number: LOCAL_SEQ + 5, ack_number: Some(REMOTE_SEQ + 1),
                payload: b"efg", ..RECV_TEMPL
            }
        ]);
        send!(s, TcpRepr {
            seq_number: REMOTE_SEQ + 1, ack_number: Some(LOCAL_SEQ + 3),
            ..SEND_TEMPL
        });
        assert_eq!(lab_tx_payload!(s, 0, 999), b"cd");
        assert_eq!(lab_tx_payload!(s, 2, 999), b"efg");
        assert_eq!(s.tx_buffer.len(), 5);
        send!(s, TcpRepr {
            seq_number: REMOTE_SEQ + 1, ack_number: Some(LOCAL_SEQ + 8),
            ..SEND_TEMPL
        });
        assert_eq!(s.tx_buffer.len(), 0);
        assert!(s.lab_owned_tx.as_ref().unwrap().ranges.is_empty());
        assert_eq!(s.lab_send_owned(&alloc::sync::Arc::from(&b"new"[..]), 0, 3), Ok(3));
        assert_eq!(lab_tx_payload!(s, 0, 999), b"new");
    }

    #[test]
    fn test_established_send() {
        let mut s = socket_established();
        // First roundtrip after establishing.
        s.send_slice(b"abcdef").unwrap();
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: &b"abcdef"[..],
                ..RECV_TEMPL
            }]
        );
        assert_eq!(s.tx_buffer.len(), 6);
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1 + 6),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.tx_buffer.len(), 0);
        // Second roundtrip.
        s.send_slice(b"foobar").unwrap();
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1 + 6,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: &b"foobar"[..],
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1 + 6 + 6),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.tx_buffer.len(), 0);
    }

    #[test]
    fn test_established_send_no_ack_send() {
        let mut s = socket_established();
        s.set_nagle_enabled(false);
        s.send_slice(b"abcdef").unwrap();
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: &b"abcdef"[..],
                ..RECV_TEMPL
            }]
        );
        s.send_slice(b"foobar").unwrap();
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1 + 6,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: &b"foobar"[..],
                ..RECV_TEMPL
            }]
        );
    }

    #[test]
    fn test_established_send_buf_gt_win() {
        let mut data = [0; 32];
        for (i, elem) in data.iter_mut().enumerate() {
            *elem = i as u8
        }

        let mut s = socket_established();
        s.remote_win_len = 16;
        s.send_slice(&data[..]).unwrap();
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: &data[0..16],
                ..RECV_TEMPL
            }]
        );
    }

    #[test]
    fn test_established_send_window_shrink() {
        let mut s = socket_established();

        // 6 octets fit on the remote side's window, so we send them.
        s.send_slice(b"abcdef").unwrap();
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: &b"abcdef"[..],
                ..RECV_TEMPL
            }]
        );
        assert_eq!(s.tx_buffer.len(), 6);

        println!(
            "local_seq_no={} remote_win_len={} remote_last_seq={}",
            s.local_seq_no, s.remote_win_len, s.remote_last_seq
        );

        // - Peer doesn't ack them yet
        // - Sends data so we need to reply with an ACK
        // - ...AND and sends a window announcement that SHRINKS the window, so data we've
        //   previously sent is now outside the window. Yes, this is allowed by TCP.
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                window_len: 3,
                payload: &b"xyzxyz"[..],
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.tx_buffer.len(), 6);

        println!(
            "local_seq_no={} remote_win_len={} remote_last_seq={}",
            s.local_seq_no, s.remote_win_len, s.remote_last_seq
        );

        // More data should not get sent since it doesn't fit in the window
        s.send_slice(b"foobar").unwrap();
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1 + 6,
                ack_number: Some(REMOTE_SEQ + 1 + 6),
                window_len: 64 - 6,
                ..RECV_TEMPL
            }]
        );
    }

    #[test]
    fn test_established_receive_partially_outside_window() {
        let mut s = socket_established();

        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"abc"[..],
                ..SEND_TEMPL
            }
        );

        s.recv(|data| {
            assert_eq!(data, b"abc");
            (3, ())
        })
        .unwrap();

        // Peer decides to retransmit (perhaps because the ACK was lost)
        // and also pushed data.
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"abcdef"[..],
                ..SEND_TEMPL
            }
        );

        s.recv(|data| {
            assert_eq!(data, b"def");
            (3, ())
        })
        .unwrap();
    }

    #[test]
    fn test_established_receive_partially_outside_window_fin() {
        let mut s = socket_established();

        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"abc"[..],
                ..SEND_TEMPL
            }
        );

        s.recv(|data| {
            assert_eq!(data, b"abc");
            (3, ())
        })
        .unwrap();

        // Peer decides to retransmit (perhaps because the ACK was lost)
        // and also pushed data, and sent a FIN.
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                control: TcpControl::Fin,
                payload: &b"abcdef"[..],
                ..SEND_TEMPL
            }
        );

        s.recv(|data| {
            assert_eq!(data, b"def");
            (3, ())
        })
        .unwrap();

        // We should accept the FIN, because even though the last packet was partially
        // outside the receive window, there is no hole after adding its data to the assembler.
        assert_eq!(s.state, State::CloseWait);
    }

    #[test]
    fn test_established_send_wrap() {
        let mut s = socket_established();
        let local_seq_start = TcpSeqNumber(i32::MAX - 1);
        s.local_seq_no = local_seq_start + 1;
        s.remote_last_seq = local_seq_start + 1;
        s.send_slice(b"abc").unwrap();
        recv!(s, time 1000, Ok(TcpRepr {
            seq_number: local_seq_start + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"abc"[..],
            ..RECV_TEMPL
        }));
    }

    #[test]
    fn test_established_no_ack() {
        let mut s = socket_established();
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: None,
                ..SEND_TEMPL
            }
        );
    }

    #[test]
    fn stale_reverse_ack_does_not_discard_fresh_receive_data_or_mutate_sender() {
        for base in [TcpSeqNumber(100), TcpSeqNumber(i32::MAX - 2)] {
            let mut s = socket_established();
            s.local_seq_no = base;
            s.remote_last_seq = base;
            s.remote_win_len = 6;
            s.remote_has_sack = true;
            s.set_lab_board(true);
            s.send_slice(b"abcdef").unwrap();
            recv!(s, [TcpRepr {
                seq_number: base, ack_number: Some(REMOTE_SEQ + 1),
                payload: b"abcdef", ..RECV_TEMPL
            }]);
            send!(s, time 2, TcpRepr {
                seq_number: REMOTE_SEQ + 1, ack_number: Some(base + 3),
                window_len: 1234, ..SEND_TEMPL
            });
            assert_eq!(s.local_seq_no, base + 3);
            assert_eq!(s.send_queue(), 3);
            let prev_ack = s.local_rx_last_ack;
            let prev_win = s.remote_win_len;
            let prev_cursor = s.remote_last_seq;
            let prev_board = (s.lab_board.ack, s.lab_board.len);
            send(&mut s, Instant::from_millis(3), &TcpRepr {
                seq_number: REMOTE_SEQ + 1, ack_number: Some(base),
                payload: b"fresh", window_len: 1,
                sack_ranges: [Some(((base+3).0 as u32, (base+6).0 as u32)), None, None],
                ..SEND_TEMPL
            });
            assert_eq!(s.local_seq_no, base + 3);
            assert_eq!(s.remote_last_seq, prev_cursor);
            assert_eq!(s.local_rx_last_ack, prev_ack);
            assert_eq!(s.remote_win_len, prev_win);
            assert_eq!((s.lab_board.ack, s.lab_board.len), prev_board);
            assert_eq!(s.send_queue(), 3);
            let mut data = [0; 5];
            assert_eq!(s.recv_slice(&mut data), Ok(5));
            assert_eq!(&data, b"fresh");
        }
    }

    #[test]
    fn cumulative_ack_cannot_release_queued_but_unsent_bytes() {
        for base in [TcpSeqNumber(-3), TcpSeqNumber(i32::MAX - 2)] {
            let mut s = socket_established();
            s.local_seq_no = base;
            s.remote_last_seq = base;
            s.remote_win_len = 3;
            s.send_slice(b"abcdef").unwrap();
            recv!(s, [TcpRepr {
                seq_number: base, ack_number: Some(REMOTE_SEQ + 1),
                payload: b"abc", ..RECV_TEMPL
            }]);
            let response = send(&mut s, Instant::from_millis(1), &TcpRepr {
                seq_number: REMOTE_SEQ + 1, ack_number: Some(base + 6), ..SEND_TEMPL
            });
            assert_eq!(s.local_seq_no, base);
            assert_eq!(s.send_queue(), 6);
            assert!(response.is_some());
            send!(s, time 2, TcpRepr {
                seq_number: REMOTE_SEQ + 1, ack_number: Some(base + 3), ..SEND_TEMPL
            });
            assert_eq!(s.send_queue(), 3);
            recv!(s, time 2, [TcpRepr {
                seq_number: base + 3, ack_number: Some(REMOTE_SEQ + 1),
                payload: b"def", ..RECV_TEMPL
            }]);
        }
    }

    #[test]
    fn cumulative_ack_cannot_ack_an_unsent_fin() {
        let mut s = socket_established();
        let base = s.local_seq_no;
        s.close();
        assert_eq!(s.state(), State::FinWait1);
        let reply = send(&mut s, Instant::from_millis(1), &TcpRepr {
            seq_number: REMOTE_SEQ + 1, ack_number: Some(base + 1), ..SEND_TEMPL
        });
        assert_eq!(s.local_seq_no, base);
        assert_eq!(s.state(), State::FinWait1);
        assert!(reply.is_some());
        recv!(s, time 2, [TcpRepr {
            seq_number: base, ack_number: Some(REMOTE_SEQ + 1),
            control: TcpControl::Fin, ..RECV_TEMPL
        }]);
        send!(s, time 3, TcpRepr {
            seq_number: REMOTE_SEQ + 1, ack_number: Some(base + 1), ..SEND_TEMPL
        });
        assert_eq!(s.state(), State::FinWait2);
    }

    #[test]
    fn cumulative_ack_uses_saved_frontier_after_rto_rewind() {
        let mut s = socket_established();
        let base = s.local_seq_no;
        s.remote_win_len = 3;
        s.send_slice(b"abcdef").unwrap();
        recv!(s, [TcpRepr {
            seq_number: base, ack_number: Some(REMOTE_SEQ + 1),
            payload: b"abc", ..RECV_TEMPL
        }]);
        // RTO rewinds the cursor, but failed emission must neither erase
        // evidence of the first 3 bytes nor authorize the unsent suffix.
        s.cx.set_now(Instant::from_millis(1000));
        assert_eq!(s.socket.dispatch(&mut s.cx, |_, _, (_, repr)| {
            assert_eq!(repr.payload, b"abc");
            Err::<(), ()>(())
        }), Err(()));
        assert_eq!(s.remote_last_seq, base);
        assert_eq!(s.tx_sent_frontier(), base + 3);
        send(&mut s, Instant::from_millis(1001), &TcpRepr {
            seq_number: REMOTE_SEQ + 1, ack_number: Some(base + 6), ..SEND_TEMPL
        });
        assert_eq!(s.send_queue(), 6);
        send!(s, time 1002, TcpRepr {
            seq_number: REMOTE_SEQ + 1, ack_number: Some(base + 3), ..SEND_TEMPL
        });
        assert_eq!(s.send_queue(), 3);
        assert_eq!(s.local_seq_no, base + 3);
        assert_eq!(s.remote_last_seq, base + 3);
        assert_eq!(s.tx_saved_high, None);
        recv!(s, time 1003, [TcpRepr {
            seq_number: base + 3, ack_number: Some(REMOTE_SEQ + 1),
            payload: b"def", ..RECV_TEMPL
        }]);
    }

    #[test]
    fn cumulative_ack_zero_window_probe_requires_successful_emit() {
        let mut s = socket_established();
        let base = s.local_seq_no;
        s.send_slice(b"abc").unwrap();
        send!(s, TcpRepr {
            seq_number: REMOTE_SEQ + 1, ack_number: Some(base),
            window_len: 0, ..SEND_TEMPL
        });
        s.cx.set_now(Instant::from_millis(1000));
        assert_eq!(s.socket.dispatch(&mut s.cx, |_, _, (_, repr)| {
            assert_eq!(repr.payload, b"a");
            Err::<(), ()>(())
        }), Err(()));
        send(&mut s, Instant::from_millis(1001), &TcpRepr {
            seq_number: REMOTE_SEQ + 1, ack_number: Some(base + 1),
            window_len: 0, ..SEND_TEMPL
        });
        assert_eq!(s.send_queue(), 3);
        assert_eq!(s.tx_sent_frontier(), base);
        recv!(s, time 1002, [TcpRepr {
            seq_number: base, ack_number: Some(REMOTE_SEQ + 1),
            payload: b"a", ..RECV_TEMPL
        }]);
        assert_eq!(s.remote_last_seq, base);
        assert_eq!(s.tx_sent_frontier(), base + 1);
        send!(s, time 1003, TcpRepr {
            seq_number: REMOTE_SEQ + 1, ack_number: Some(base + 1),
            window_len: 64, ..SEND_TEMPL
        });
        assert_eq!(s.send_queue(), 2);
        assert_eq!(s.tx_saved_high, None);
        recv!(s, time 1004, [TcpRepr {
            seq_number: base + 1, ack_number: Some(REMOTE_SEQ + 1),
            payload: b"bc", ..RECV_TEMPL
        }]);
    }

    #[cfg(feature="alloc")]
    #[test]
    fn controlled_receipts_cannot_be_overwritten_by_overlapping_payload() {
        for base in [REMOTE_SEQ+1,TcpSeqNumber(-3),TcpSeqNumber(i32::MAX-3)] {
            let mut s=socket_established();
            s.state=State::Closed;
            assert!(s.set_smart_brutal(SmartBrutalConfig::default()));
            s.state=State::Established;
            s.remote_has_sack=true;
            let cap=s.send_capacity();
            assert!(s.lab_confirm_irrevocable_sack(cap,cap*2,true));
            s.remote_seq_no=base;
            s.remote_last_ack=Some(base);
            let ack=s.local_seq_no;
            let reply=send(&mut s,Instant::ZERO,&TcpRepr{
                seq_number:base+4,ack_number:Some(ack),payload:b"efgh",..SEND_TEMPL
            }).unwrap();
            assert_eq!(reply.sack_ranges[0],Some(((base+4).0 as u32,(base+8).0 as u32)));
            // Conflicting retransmission includes both the hole and the
            // already acknowledged block; the earlier receipt must survive.
            let _=send(&mut s,Instant::from_millis(1),&TcpRepr{
                seq_number:base,ack_number:Some(ack),payload:b"abcdWXYZ",..SEND_TEMPL
            });
            let mut bytes=[0u8;8];
            assert_eq!(s.recv_slice(&mut bytes),Ok(8));
            assert_eq!(&bytes,b"abcdefgh");
        }
    }

    #[cfg(feature="alloc")]
    #[test]
    fn sparse_release_does_not_accept_mismatched_board_ack_coordinate() {
        let mut s=socket_established();
        let base=s.local_seq_no;
        s.state=State::Closed;
        s.set_lab_brutal(80_000_000,15);
        s.set_lab_brutal_rack_rto(true);
        s.set_lab_pacing(LabPacing::Disabled);
        s.state=State::Established;
        s.remote_has_sack=true;
        let cap=s.send_capacity();
        assert!(s.lab_confirm_irrevocable_sack(cap,cap*2,true));
        s.lab_sparse_tx.as_mut().unwrap().set_block_size(4);
        assert_eq!(s.send_slice(b"abcdefghijkl"),Ok(12));
        for i in 0..3 {
            recv(&mut s,Instant::from_millis(i),|r|assert_eq!(r.unwrap().payload.len(),4));
        }
        // Inject a stale/mismatched caller invariant; no claim that a peer can
        // ordinarily produce this state by sending valid wire reports.
        s.lab_board.ack=Some(base+4);
        s.lab_board.spans[0]=(4,8);
        s.lab_board.len=1;
        let _=send(&mut s,Instant::from_millis(10),&TcpRepr{
            seq_number:REMOTE_SEQ+1,ack_number:Some(base),..SEND_TEMPL
        });
        assert_eq!(lab_tx_payload!(s,4,4),b"efgh");
        assert_eq!(s.lab_sparse_summary().unwrap().2,0);
        assert_eq!(s.state,State::Closed);
    }

    #[cfg(feature="alloc")]
    #[test]
    fn sparse_cumulative_ack_does_not_retire_mismatched_cache_origin() {
        let mut s=socket_established();
        let base=s.local_seq_no;
        s.state=State::Closed;
        s.set_lab_brutal(80_000_000,15);
        s.set_lab_brutal_rack_rto(true);
        s.set_lab_pacing(LabPacing::Disabled);
        s.state=State::Established;
        s.remote_has_sack=true;
        let cap=s.send_capacity();
        assert!(s.lab_confirm_irrevocable_sack(cap,cap*2,true));
        // Fault-inject the independent cache origin before any enqueue.
        s.lab_sparse_tx.as_mut().unwrap().bind_receipt_base(base+1);
        assert_eq!(s.send_slice(b"abcd"),Ok(4));
        recv(&mut s,Instant::ZERO,|r|assert_eq!(r.unwrap().payload,b"abcd"));
        let _=send(&mut s,Instant::from_millis(1),&TcpRepr{
            seq_number:REMOTE_SEQ+1,ack_number:Some(base+4),..SEND_TEMPL
        });
        assert_eq!(s.state,State::Closed);
        assert_eq!(s.send_queue(),4);
        assert_eq!(lab_tx_payload!(s,0,4),b"abcd");
    }

    #[cfg(feature="alloc")]
    #[test]
    fn sparse_cache_does_not_release_while_rack_prefix_is_unknown() {
        for already_released in [false,true] {
            let mut s=socket_established();
            let base=s.local_seq_no;
            s.state=State::Closed;
            s.set_lab_brutal(80_000_000,15);
            s.set_lab_brutal_rack_rto(true);
            s.set_lab_pacing(LabPacing::Disabled);
            s.state=State::Established;
            s.remote_has_sack=true;
            let cap=s.send_capacity();
            assert!(s.lab_confirm_irrevocable_sack(cap,cap*2,true));
            s.lab_sparse_tx.as_mut().unwrap().set_block_size(4);
            assert_eq!(s.send_slice(b"abcdefghijkl"),Ok(12));
            for t in 0..3 {recv(&mut s,Instant::from_millis(t),|r|assert_eq!(r.unwrap().payload.len(),4));}
            let sack=TcpRepr{seq_number:REMOTE_SEQ+1,ack_number:Some(base),
                sack_ranges:[Some(((base+4).0 as u32,(base+8).0 as u32)),None,None],..SEND_TEMPL};
            if already_released {
                let _=send(&mut s,Instant::from_millis(9),&sack);
                assert!(s.lab_sparse_tx.as_ref().unwrap().has_freed_holes());
            }
            // Inject the actual recovery-fallback transition while the
            // cumulative head is outstanding. Ordinary wire reachability
            // of this exact timing is not assumed.
            s.lab_mature.as_mut().unwrap().rto(base,base+12);
            let _=send(&mut s,Instant::from_millis(10),&sack);
            if !already_released {
                assert_eq!(lab_tx_payload!(s,4,4),b"efgh");
                assert_eq!(s.state,State::Established);
            } else {
                assert_eq!(s.state,State::Closed);
            }
        }
    }

    #[cfg(feature="alloc")]
    #[test]
    fn sparse_send_does_not_continue_after_losing_released_record_identity() {
        let mut s=socket_established();
        let base=s.local_seq_no;
        s.state=State::Closed;
        s.set_lab_brutal(80_000_000,15);
        s.set_lab_brutal_rack_rto(true);
        s.set_lab_pacing(LabPacing::Disabled);
        s.state=State::Established;
        s.remote_has_sack=true;
        let cap=s.send_capacity();
        assert!(s.lab_confirm_irrevocable_sack(cap,cap*2,true));
        s.lab_sparse_tx.as_mut().unwrap().set_block_size(4);
        assert_eq!(s.send_slice(b"abcdefghijkl"),Ok(12));
        for t in 0..3 {recv(&mut s,Instant::from_millis(t),|r|assert_eq!(r.unwrap().payload.len(),4));}
        let _=send(&mut s,Instant::from_millis(9),&TcpRepr{
            seq_number:REMOTE_SEQ+1,ack_number:Some(base),
            sack_ranges:[Some(((base+4).0 as u32,(base+8).0 as u32)),None,None],..SEND_TEMPL});
        assert!(s.lab_sparse_tx.as_ref().unwrap().has_freed_holes());
        s.lab_mature.as_mut().unwrap().rto(base,base+12);
        assert_eq!(s.send_slice(b"mnop"),Ok(4));
        recv(&mut s,Instant::from_millis(10),|r|assert_eq!(r.unwrap().payload,b"mnop"));
        assert_eq!(s.state,State::Closed);
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn cumulative_ack_protects_owned_and_sparse_payload_storage() {
        for sparse in [false, true] {
            let mut s = socket_established_with_buffer_sizes(4096, 64);
            let base = s.local_seq_no;
            if sparse {
                s.state = State::Closed;
                s.set_lab_brutal(80_000_000, 15);
                s.set_lab_brutal_rack_rto(true);
                s.set_lab_pacing(LabPacing::Disabled);
                s.state = State::Established;
                s.remote_has_sack = true;
                assert!({let budget=s.send_capacity();s.lab_confirm_irrevocable_sack(budget,8192,true)});
                assert_eq!(s.send_slice(b"abcdef").unwrap(), 6);
            } else {
                assert!(s.lab_enable_owned_tx());
                let bytes = alloc::sync::Arc::from(&b"abcdef"[..]);
                assert_eq!(s.lab_send_owned(&bytes, 0, 6).unwrap(), 6);
            }
            s.remote_win_len = 3;
            recv(&mut s, Instant::ZERO, |r| assert_eq!(r.unwrap().payload, b"abc"));
            send(&mut s, Instant::from_millis(1), &TcpRepr {
                seq_number: REMOTE_SEQ + 1, ack_number: Some(base + 6), ..SEND_TEMPL
            });
            assert_eq!(s.local_seq_no, base);
            assert_eq!(s.send_queue(), 6);
            assert_eq!(lab_tx_payload!(s, 0, 6), b"abcdef");
            send!(s, time 2, TcpRepr {
                seq_number: REMOTE_SEQ + 1, ack_number: Some(base + 3), ..SEND_TEMPL
            });
            assert_eq!(s.send_queue(), 3);
            assert_eq!(lab_tx_payload!(s, 0, 3), b"def");
            recv(&mut s, Instant::from_millis(3), |r| assert_eq!(r.unwrap().payload, b"def"));
            send!(s, time 4, TcpRepr {
                seq_number: REMOTE_SEQ + 1, ack_number: Some(base + 6), ..SEND_TEMPL
            });
            assert_eq!(s.send_queue(), 0);
        }
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn ack_receipts_invalid_head_sack_cannot_poison_shared_journal() {
        let mut s = socket_established_with_buffer_sizes(4096,64);
        s.state = State::Closed;
        s.set_lab_brutal(80_000_000,15);
        s.set_lab_delivery_journal(true);
        s.set_lab_pacing(LabPacing::Disabled);
        s.set_lab_tlp(false);
        s.state = State::Established;
        s.remote_has_sack = true;
        s.remote_mss = 4;
        let base = s.local_seq_no;
        let wire = |n:usize| (base+n).0 as u32;
        s.send_slice(b"abcdefgh").unwrap();
        recv!(s, time 1, [
            TcpRepr { seq_number:base, ack_number:Some(REMOTE_SEQ+1), payload:b"abcd", ..RECV_TEMPL },
            TcpRepr { seq_number:base+4, ack_number:Some(REMOTE_SEQ+1), payload:b"efgh", ..RECV_TEMPL }
        ]);
        assert!(s.lab_delivery.as_ref().unwrap().shares_receipts());
        assert_eq!(s.lab_mature.as_ref().unwrap().pipe(),8);
        // A normal SACK may only start strictly above the cumulative ACK.
        // Poisoning byte coverage here could later mark the second record
        // completely received based on an otherwise valid one-byte SACK.
        send!(s, time 2, TcpRepr {
            seq_number:REMOTE_SEQ+1, ack_number:Some(base),
            sack_ranges:[Some((wire(0),wire(7))),None,None], ..SEND_TEMPL
        });
        let after_invalid=s.lab_delivery.as_ref().unwrap().feedback().0;
        assert_eq!(s.lab_board.len,0);
        send!(s, time 3, TcpRepr {
            seq_number:REMOTE_SEQ+1, ack_number:Some(base),
            sack_ranges:[Some((wire(7),wire(8))),None,None], ..SEND_TEMPL
        });
        assert_eq!(s.lab_mature.as_ref().unwrap().pipe(),8);
        assert_eq!(after_invalid,0);
        assert_eq!(s.lab_delivery.as_ref().unwrap().feedback().0,1);
        // A valid overlapping report now completes the second record.
        send!(s, time 4, TcpRepr {
            seq_number:REMOTE_SEQ+1, ack_number:Some(base),
            sack_ranges:[Some((wire(4),wire(7))),None,None], ..SEND_TEMPL
        });
        assert_eq!(s.lab_mature.as_ref().unwrap().pipe(),4);
        assert_eq!(s.lab_delivery.as_ref().unwrap().feedback().0,4);
        send!(s, time 5, TcpRepr {
            seq_number:REMOTE_SEQ+1, ack_number:Some(base+8), ..SEND_TEMPL
        });
        assert_eq!(s.lab_mature.as_ref().unwrap().pipe(),0);
        assert_eq!(s.lab_delivery.as_ref().unwrap().feedback().0,8);
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn ack_receipts_new_persist_byte_is_counted_without_rate_sample() {
        for journal in [false,true] {
            let mut s = socket_established_with_buffer_sizes(4096,64);
            s.set_lab_delivery(true);
            s.set_lab_delivery_journal(journal);
            if journal {s.set_lab_delivery_fifo();}
            let base=s.local_seq_no;
            s.send_slice(b"x").unwrap();
            recv!(s, time 1, [TcpRepr {
                seq_number:base, ack_number:Some(REMOTE_SEQ+1), payload:b"x", ..RECV_TEMPL
            }]);
            send!(s, time 2, TcpRepr {
                seq_number:REMOTE_SEQ+1, ack_number:Some(base+1), window_len:0, ..SEND_TEMPL
            });
            assert_eq!(s.lab_delivery.as_ref().unwrap().feedback().0,1);
            s.send_slice(b"abc").unwrap();
            let due=2+s.rtte.retransmission_timeout().total_millis() as i64;
            recv!(s, time due, [TcpRepr {
                seq_number:base+1, ack_number:Some(REMOTE_SEQ+1), payload:b"a", ..RECV_TEMPL
            }]);
            send!(s, time due+1, TcpRepr {
                seq_number:REMOTE_SEQ+1, ack_number:Some(base+2), window_len:64, ..SEND_TEMPL
            });
            let after_probe=s.lab_delivery.as_ref().unwrap().feedback();
            recv!(s, time due+2, [TcpRepr {
                seq_number:base+2, ack_number:Some(REMOTE_SEQ+1), payload:b"bc", ..RECV_TEMPL
            }]);
            assert_eq!(s.lab_delivery_guard_snap()[0],0);
            assert_eq!(after_probe.0,2);
            assert!(after_probe.2.is_none());
            if journal { assert!(s.lab_delivery_fifo_active()); }
            send!(s, time due+3, TcpRepr {
                seq_number:REMOTE_SEQ+1, ack_number:Some(base+4), ..SEND_TEMPL
            });
            assert_eq!(s.lab_delivery.as_ref().unwrap().feedback().0,4);
            assert_eq!(s.lab_delivery.as_ref().unwrap().feedback().1,0);
        }
    }

    #[test]
    fn test_established_bad_ack() {
        let mut s = socket_established();
        // Already acknowledged data.
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(TcpSeqNumber(LOCAL_SEQ.0 - 1)),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.local_seq_no, LOCAL_SEQ + 1);
        // Data not yet transmitted.
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 10),
                ..SEND_TEMPL
            },
            Some(TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                ..RECV_TEMPL
            })
        );
        assert_eq!(s.local_seq_no, LOCAL_SEQ + 1);
    }

    #[test]
    fn test_established_bad_seq() {
        let mut s = socket_established();
        // Data outside of receive window.
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1 + 256,
                ack_number: Some(LOCAL_SEQ + 1),
                ..SEND_TEMPL
            },
            Some(TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                ..RECV_TEMPL
            })
        );
        assert_eq!(s.remote_seq_no, REMOTE_SEQ + 1);

        // Challenge ACKs are rate-limited, we don't get a second one immediately.
        send!(
            s,
            time 100,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1 + 256,
                ack_number: Some(LOCAL_SEQ + 1),
                ..SEND_TEMPL
            }
        );

        // If we wait a bit, we do get a new one.
        send!(
            s,
            time 2000,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1 + 256,
                ack_number: Some(LOCAL_SEQ + 1),
                ..SEND_TEMPL
            },
            Some(TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                ..RECV_TEMPL
            })
        );
        assert_eq!(s.remote_seq_no, REMOTE_SEQ + 1);
    }

    #[test]
    fn test_old_data_ack_not_rate_limited() {
        let mut s = socket_established();
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"abcdef"[..],
                ..SEND_TEMPL
            }
        );
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 6),
                window_len: 58,
                ..RECV_TEMPL
            }]
        );
        s.recv(|data| {
            assert_eq!(data, b"abcdef");
            (6, ())
        })
        .unwrap();
        // The remote retransmits data we already acknowledged, e.g. because
        // the ACK above was lost. Each retransmission must elicit a duplicate
        // ACK, even within the challenge ACK rate limit window: withholding it
        // strands the remote in retransmission backoff.
        send!(
            s,
            time 100,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"abcdef"[..],
                ..SEND_TEMPL
            },
            Some(TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 6),
                ..RECV_TEMPL
            })
        );
        send!(
            s,
            time 200,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"abcdef"[..],
                ..SEND_TEMPL
            },
            Some(TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 6),
                ..RECV_TEMPL
            })
        );
    }

    #[test]
    fn test_bad_seq_rst_dropped_silently() {
        let mut s = socket_established();
        // Out-of-window RSTs are silently dropped, per RFC 9293 (3.10.7.4)
        // and RFC 5961 (3.2): no challenge ACK, no state change.
        send!(
            s,
            TcpRepr {
                control: TcpControl::Rst,
                seq_number: REMOTE_SEQ + 1 + 256,
                ack_number: Some(LOCAL_SEQ + 1),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::Established);

        // A payload doesn't make it eligible for the data segment exemption
        // from challenge ACK rate limiting either: still no reply.
        send!(
            s,
            time 100,
            TcpRepr {
                control: TcpControl::Rst,
                seq_number: REMOTE_SEQ + 1 + 256,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"abcdef"[..],
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::Established);
    }

    #[test]
    fn test_bad_seq_syn_with_data_rate_limited() {
        let mut s = socket_established();
        // An out-of-window SYN carrying data must not be exempt from challenge
        // ACK rate limiting: RFC 5961 (4.2) says challenge ACKs sent in
        // response to SYNs should be throttled.
        send!(
            s,
            TcpRepr {
                control: TcpControl::Syn,
                seq_number: REMOTE_SEQ + 1 + 256,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"abcdef"[..],
                ..SEND_TEMPL
            },
            Some(TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                ..RECV_TEMPL
            })
        );

        // The second one within the rate limit window gets no reply.
        send!(
            s,
            time 100,
            TcpRepr {
                control: TcpControl::Syn,
                seq_number: REMOTE_SEQ + 1 + 256,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"abcdef"[..],
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::Established);
    }

    #[test]
    fn test_established_options_reduce_payload_when_local_mss_limited() {
        const EFFECTIVE_MSS: usize = 64;

        // construct socket where remote MSS is less than local MSS
        let mut s = socket_established();
        s.set_tsval_generator(Some(|| 1));
        s.set_nagle_enabled(true);
        s.remote_mss = EFFECTIVE_MSS;

        // Payload should contain 12 bytes less due to timestamp
        s.send_slice(&[0; EFFECTIVE_MSS]).unwrap();
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: &[0; EFFECTIVE_MSS - 12],
                timestamp: Some(TcpTimestampRepr::new(1, 0)),
                ..RECV_TEMPL
            }]
        );
    }

    #[test]
    fn test_established_options_reduce_payload_when_remote_mss_limited() {
        const EFFECTIVE_MSS: usize = BASE_MSS as usize;

        // construct socket where remote MSS is more than local MSS
        let mut s = socket_established_with_buffer_sizes(EFFECTIVE_MSS, 64);
        s.set_tsval_generator(Some(|| 1));
        s.set_nagle_enabled(true);
        s.remote_mss = 9999;
        s.remote_win_len = 9999;

        // Payload should contain 12 bytes less due to timestamp
        s.send_slice(&[0; EFFECTIVE_MSS]).unwrap();
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: &[0; EFFECTIVE_MSS - 12],
                timestamp: Some(TcpTimestampRepr::new(1, 0)),
                ..RECV_TEMPL
            }]
        );
    }

    #[test]
    fn test_established_tiny_mss_with_options_makes_progress() {
        // Connect with timestamps enabled to a remote advertising an absurdly
        // small MSS. Without the MIN_SND_MSS clamp, an MSS smaller than the
        // options length would result in an effective MSS of zero, sending
        // empty segments in a loop without ever making progress.
        let mut s = socket();
        s.set_tsval_generator(Some(|| 1));
        s.set_nagle_enabled(true);
        s.local_seq_no = LOCAL_SEQ;
        s.socket
            .connect(&mut s.cx, REMOTE_END, LOCAL_END.port)
            .unwrap();
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Syn,
                seq_number: LOCAL_SEQ,
                ack_number: None,
                max_seg_size: Some(BASE_MSS),
                window_scale: Some(0),
                sack_permitted: true,
                timestamp: Some(TcpTimestampRepr::new(1, 0)),
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            TcpRepr {
                control: TcpControl::Syn,
                seq_number: REMOTE_SEQ,
                ack_number: Some(LOCAL_SEQ + 1),
                max_seg_size: Some(10),
                window_scale: Some(0),
                timestamp: Some(TcpTimestampRepr::new(500, 1)),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::Established);
        assert_eq!(s.remote_mss, MIN_REMOTE_MSS);

        s.send_slice(&[0; 64]).unwrap();
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: &[0; MIN_REMOTE_MSS - 12],
                timestamp: Some(TcpTimestampRepr::new(1, 500)),
                ..RECV_TEMPL
            }]
        );
    }

    #[test]
    fn test_established_fin() {
        let mut s = socket_established();
        send!(
            s,
            TcpRepr {
                control: TcpControl::Fin,
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                ..SEND_TEMPL
            }
        );
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 1),
                ..RECV_TEMPL
            }]
        );
        assert_eq!(s.state, State::CloseWait);
        sanity!(s, socket_close_wait());
    }

    #[test]
    fn test_established_fin_after_missing() {
        let mut s = socket_established();
        send!(
            s,
            TcpRepr {
                control: TcpControl::Fin,
                seq_number: REMOTE_SEQ + 1 + 6,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"123456"[..],
                ..SEND_TEMPL
            },
            Some(TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                ..RECV_TEMPL
            })
        );
        assert_eq!(s.state, State::Established);
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"abcdef"[..],
                ..SEND_TEMPL
            },
            Some(TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 6 + 6),
                window_len: 52,
                ..RECV_TEMPL
            })
        );
        assert_eq!(s.state, State::Established);
    }

    #[test]
    fn test_established_send_fin() {
        let mut s = socket_established();
        s.send_slice(b"abcdef").unwrap();
        send!(
            s,
            TcpRepr {
                control: TcpControl::Fin,
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::CloseWait);
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 1),
                payload: &b"abcdef"[..],
                ..RECV_TEMPL
            }]
        );
    }

    #[test]
    fn test_established_rst() {
        let mut s = socket_established();
        send!(
            s,
            TcpRepr {
                control: TcpControl::Rst,
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::Closed);
    }

    #[test]
    fn test_established_rst_no_ack() {
        let mut s = socket_established();
        send!(
            s,
            TcpRepr {
                control: TcpControl::Rst,
                seq_number: REMOTE_SEQ + 1,
                ack_number: None,
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::Closed);
    }

    #[test]
    fn test_established_close() {
        let mut s = socket_established();
        s.close();
        assert_eq!(s.state, State::FinWait1);
        sanity!(s, socket_fin_wait_1());
    }

    #[test]
    fn test_established_abort() {
        let mut s = socket_established();
        s.abort();
        assert_eq!(s.state, State::Closed);
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Rst,
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                ..RECV_TEMPL
            }]
        );
    }

    #[test]
    fn rst_window_admission_does_not_retire_nonexact_connection() {
        for base in [REMOTE_SEQ + 1,TcpSeqNumber(i32::MAX-2),TcpSeqNumber(-2)] {
            let mut s=socket_established();
            s.remote_seq_no=base;
            s.remote_last_ack=Some(base);
            s.remote_last_win=64;
            let prior=s.local_rx_last_seq;
            let rst=TcpRepr {control:TcpControl::Rst,seq_number:base+3,
                ack_number:None,..SEND_TEMPL};
            let reply=send(&mut s,Instant::from_millis(100),&rst);
            assert_eq!(s.state,State::Established);
            assert_eq!(reply.unwrap().ack_number,Some(base));
            assert_eq!(s.local_rx_last_seq,prior);
            assert!(send(&mut s,Instant::from_millis(101),&rst).is_none());
            // A payload beginning before the window must not turn an invalid
            // RST sequence into an accepted reset through payload clipping.
            let outside=TcpRepr {seq_number:base-1,payload:b"abc",..rst};
            assert!(send(&mut s,Instant::from_millis(2000),&outside).is_none());
            assert_eq!(s.state,State::Established);
            let exact=TcpRepr {seq_number:base,..rst};
            assert!(send(&mut s,Instant::from_millis(2001),&exact).is_none());
            assert_eq!(s.state,State::Closed);
        }
    }

    #[test]
    fn rst_exact_at_zero_window_and_nonexact_passive_syn() {
        let mut s=socket_established();
        s.remote_last_win=0;
        let rst=TcpRepr {control:TcpControl::Rst,seq_number:REMOTE_SEQ+2,
            ack_number:None,..SEND_TEMPL};
        assert!(send(&mut s,Instant::from_millis(0),&rst).is_none());
        assert_eq!(s.state,State::Established);
        assert!(send(&mut s,Instant::from_millis(1),&TcpRepr {
            seq_number:REMOTE_SEQ+1,..rst
        }).is_none());
        assert_eq!(s.state,State::Closed);

        let mut s=socket_syn_received();
        s.listen_endpoint=LISTEN_END;
        s.remote_last_ack=Some(REMOTE_SEQ+1);
        s.remote_last_win=64;
        let reply=send(&mut s,Instant::from_millis(0),&rst);
        assert_eq!(s.state,State::SynReceived);
        assert_eq!(reply.unwrap().ack_number,Some(REMOTE_SEQ+1));
    }

    #[test]
    fn test_established_rst_bad_seq() {
        let mut s = socket_established();
        // Out-of-window RSTs are dropped silently, per RFC 9293 (3.10.7.4)
        // and RFC 5961 (3.2).
        send!(
            s,
            TcpRepr {
                control: TcpControl::Rst,
                seq_number: REMOTE_SEQ, // Wrong seq
                ack_number: None,
                ..SEND_TEMPL
            }
        );

        assert_eq!(s.state, State::Established);

        // A reset with the exact expected sequence resets the connection.
        send!(
            s,
            time 2000,
            TcpRepr {
                control: TcpControl::Rst,
                seq_number: REMOTE_SEQ + 1, // Correct seq
                ack_number: None,
                ..SEND_TEMPL
            }
        );

        assert_eq!(s.state, State::Closed);
    }

    #[test]
    fn test_established_bad_seq_challenge_ack_updated() {
        let mut s = socket_established();
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ, // Wrong seq
                ack_number: Some(LOCAL_SEQ + 1),
                ..SEND_TEMPL
            },
            Some(TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                ..RECV_TEMPL
            })
        );

        assert_eq!(s.state, State::Established);

        // Send something to advance seq by 1
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1, // correct seq
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"a"[..],
                ..SEND_TEMPL
            }
        );

        // Send the wrong seq again, check that the challenge ack is correctly updated
        // The ack number must be updated even if we don't call dispatch on the socket
        // See https://github.com/smoltcp-rs/smoltcp/issues/338
        send!(
            s,
            time 2000,
            TcpRepr {
                seq_number: REMOTE_SEQ, // Wrong seq
                ack_number: Some(LOCAL_SEQ + 1),
                ..SEND_TEMPL
            },
            Some(TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 2), // this has changed
                window_len: 63,
                ..RECV_TEMPL
            })
        );
    }

    // =========================================================================================//
    // Tests for the FIN-WAIT-1 state.
    // =========================================================================================//

    #[test]
    fn test_fin_wait_1_fin_ack() {
        let mut s = socket_fin_wait_1();
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Fin,
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1 + 1),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::FinWait2);
        sanity!(s, socket_fin_wait_2());
    }

    #[test]
    fn test_fin_wait_1_fin_fin() {
        let mut s = socket_fin_wait_1();
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Fin,
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            TcpRepr {
                control: TcpControl::Fin,
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::Closing);
        sanity!(s, socket_closing());
    }

    #[test]
    fn test_fin_wait_1_fin_with_data_queued() {
        let mut s = socket_established();
        s.remote_win_len = 6;
        s.send_slice(b"abcdef123456").unwrap();
        s.close();
        recv!(
            s,
            Ok(TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: &b"abcdef"[..],
                ..RECV_TEMPL
            })
        );
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1 + 6),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::FinWait1);
    }

    #[test]
    fn test_fin_wait_1_recv() {
        let mut s = socket_fin_wait_1();
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"abc"[..],
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::FinWait1);
        s.recv(|data| {
            assert_eq!(data, b"abc");
            (3, ())
        })
        .unwrap();
    }

    #[test]
    fn test_fin_wait_1_close() {
        let mut s = socket_fin_wait_1();
        s.close();
        assert_eq!(s.state, State::FinWait1);
    }

    // =========================================================================================//
    // Tests for the FIN-WAIT-2 state.
    // =========================================================================================//

    #[test]
    fn test_fin_wait_2_fin() {
        let mut s = socket_fin_wait_2();
        send!(s, time 1_000, TcpRepr {
            control: TcpControl::Fin,
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1 + 1),
            ..SEND_TEMPL
        });
        assert_eq!(s.state, State::TimeWait);
        sanity!(s, socket_time_wait(false));
    }

    #[test]
    fn test_fin_wait_2_recv() {
        let mut s = socket_fin_wait_2();
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1 + 1),
                payload: &b"abc"[..],
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::FinWait2);
        s.recv(|data| {
            assert_eq!(data, b"abc");
            (3, ())
        })
        .unwrap();
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1 + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 3),
                ..RECV_TEMPL
            }]
        );
    }

    #[test]
    fn test_fin_wait_2_close() {
        let mut s = socket_fin_wait_2();
        s.close();
        assert_eq!(s.state, State::FinWait2);
    }

    // =========================================================================================//
    // Tests for the CLOSING state.
    // =========================================================================================//

    #[test]
    fn test_closing_ack_fin() {
        let mut s = socket_closing();
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1 + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 1),
                ..RECV_TEMPL
            }]
        );
        send!(s, time 1_000, TcpRepr {
            seq_number: REMOTE_SEQ + 1 + 1,
            ack_number: Some(LOCAL_SEQ + 1 + 1),
            ..SEND_TEMPL
        });
        assert_eq!(s.state, State::TimeWait);
        sanity!(s, socket_time_wait(true));
    }

    #[test]
    fn test_closing_close() {
        let mut s = socket_closing();
        s.close();
        assert_eq!(s.state, State::Closing);
    }

    // =========================================================================================//
    // Tests for the TIME-WAIT state.
    // =========================================================================================//

    #[test]
    fn test_time_wait_from_fin_wait_2_ack() {
        let mut s = socket_time_wait(false);
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1 + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 1),
                ..RECV_TEMPL
            }]
        );
    }

    #[test]
    fn test_time_wait_from_closing_no_ack() {
        let mut s = socket_time_wait(true);
        recv!(s, []);
    }

    #[test]
    fn test_time_wait_close() {
        let mut s = socket_time_wait(false);
        s.close();
        assert_eq!(s.state, State::TimeWait);
    }

    #[test]
    fn test_time_wait_retransmit() {
        let mut s = socket_time_wait(false);
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1 + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 1),
                ..RECV_TEMPL
            }]
        );
        send!(s, time 5_000, TcpRepr {
            control: TcpControl::Fin,
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1 + 1),
            ..SEND_TEMPL
        }, Some(TcpRepr {
            seq_number: LOCAL_SEQ + 1 + 1,
            ack_number: Some(REMOTE_SEQ + 1 + 1),
            ..RECV_TEMPL
        }));
        assert_eq!(
            s.timer,
            Timer::Close {
                expires_at: Some(Instant::from_secs(5) + CLOSE_DELAY)
            }
        );
    }

    #[test]
    fn test_time_wait_timeout() {
        let mut s = socket_time_wait(false);
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1 + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 1),
                ..RECV_TEMPL
            }]
        );
        assert_eq!(s.state, State::TimeWait);
        recv_nothing!(s, time 60_000);
        assert_eq!(s.state, State::Closed);
    }

    // =========================================================================================//
    // Tests for the CLOSE-WAIT state.
    // =========================================================================================//

    #[test]
    fn test_close_wait_ack() {
        let mut s = socket_close_wait();
        s.send_slice(b"abcdef").unwrap();
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 1),
                payload: &b"abcdef"[..],
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1 + 1,
                ack_number: Some(LOCAL_SEQ + 1 + 6),
                ..SEND_TEMPL
            }
        );
    }

    #[test]
    fn test_close_wait_close() {
        let mut s = socket_close_wait();
        s.close();
        assert_eq!(s.state, State::LastAck);
        sanity!(s, socket_last_ack());
    }

    // =========================================================================================//
    // Tests for the LAST-ACK state.
    // =========================================================================================//
    #[test]
    fn test_last_ack_fin_ack() {
        let mut s = socket_last_ack();
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Fin,
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 1),
                ..RECV_TEMPL
            }]
        );
        assert_eq!(s.state, State::LastAck);
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1 + 1,
                ack_number: Some(LOCAL_SEQ + 1 + 1),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::Closed);
    }

    #[test]
    fn test_last_ack_ack_not_of_fin() {
        let mut s = socket_last_ack();
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Fin,
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 1),
                ..RECV_TEMPL
            }]
        );
        assert_eq!(s.state, State::LastAck);

        // A duplicate ACK (ack_number == SND.UNA, not the FIN ACK) must elicit a
        // challenge ACK per RFC 9293 §3.10.7.4 and must keep the state in LAST-ACK.
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1 + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                ..SEND_TEMPL
            },
            Some(TcpRepr {
                seq_number: LOCAL_SEQ + 1 + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 1),
                ..RECV_TEMPL
            })
        );
        assert_eq!(s.state, State::LastAck);

        // ACK received of fin: socket should change to Closed.
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1 + 1,
                ack_number: Some(LOCAL_SEQ + 1 + 1),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::Closed);
    }

    // RFC 9293 §3.10.7.4: duplicate ACK in LAST-ACK must elicit a challenge ACK,
    // not be silently dropped.
    #[test]
    fn test_last_ack_duplicate_ack_challenge_ack() {
        let mut s = socket_last_ack();
        // Trigger dispatch so our FIN is sent and remote_last_seq advances.
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Fin,
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 1),
                ..RECV_TEMPL
            }]
        );
        assert_eq!(s.state, State::LastAck);

        // Remote re-sends an ACK for SND.UNA (not the FIN).  RFC 9293 requires a
        // challenge ACK in response so the remote can learn the current state.
        let challenge = send(
            &mut s,
            Instant::from_millis(0),
            &TcpRepr {
                seq_number: REMOTE_SEQ + 1 + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                ..SEND_TEMPL
            },
        );
        assert_eq!(
            challenge,
            Some(TcpRepr {
                seq_number: LOCAL_SEQ + 1 + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 1),
                ..RECV_TEMPL
            }),
            "expected challenge ACK in response to duplicate ACK in LAST-ACK"
        );
        // State must remain LAST-ACK: we have not received the FIN ACK.
        assert_eq!(s.state, State::LastAck);

        // A second duplicate in the same second is rate-limited; the FIN ACK
        // must still be correctly accepted regardless.
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1 + 1,
                ack_number: Some(LOCAL_SEQ + 1 + 1),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::Closed);
    }

    // A partial ACK in LAST-ACK (ack_len > 0 but not FIN ACK) advances SND.UNA
    // without a challenge ACK; the FIN will be retransmitted by the timer.
    #[test]
    fn test_last_ack_partial_ack_no_challenge_ack() {
        // Build a LAST-ACK socket that has one byte of data still unacknowledged
        // before the FIN.  We manually wire the state so we can send a partial ACK.
        let mut s = socket_last_ack();
        // Push one byte into the tx buffer to simulate data that preceded the FIN.
        let _ = s.tx_buffer.enqueue_slice(b"x");
        // Mark it as already sent (remote_last_seq is past the data byte and the FIN).
        s.remote_last_seq = LOCAL_SEQ + 1 + 1 + 1; // data(1) + FIN(1)

        // Remote ACKs just the data byte, not the FIN (partial ACK).
        // ack_number = local_seq_no + 1  =>  ack_len = 1, ack_of_fin = false.
        // Per RFC 9293, a valid partial ACK should advance SND.UNA normally;
        // no challenge ACK should be emitted.
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1 + 1,
                ack_number: Some(LOCAL_SEQ + 1 + 1), // acks the data byte, not FIN
                ..SEND_TEMPL
            }
        );
        // State remains LAST-ACK; FIN retransmission is handled by the timer.
        assert_eq!(s.state, State::LastAck);
        // SND.UNA has advanced to the partial ACK number.
        assert_eq!(s.local_seq_no, LOCAL_SEQ + 1 + 1);
    }

    #[test]
    fn test_last_ack_close() {
        let mut s = socket_last_ack();
        s.close();
        assert_eq!(s.state, State::LastAck);
    }

    // =========================================================================================//
    // Tests for transitioning through multiple states.
    // =========================================================================================//

    #[test]
    fn test_listen() {
        let mut s = socket();
        s.listen(LISTEN_END).unwrap();
        assert_eq!(s.state, State::Listen);
    }

    #[test]
    fn test_three_way_handshake() {
        let mut s = socket_listen();
        send!(
            s,
            TcpRepr {
                control: TcpControl::Syn,
                seq_number: REMOTE_SEQ,
                ack_number: None,
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state(), State::SynReceived);
        assert_eq!(s.tuple, Some(TUPLE));
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Syn,
                seq_number: LOCAL_SEQ,
                ack_number: Some(REMOTE_SEQ + 1),
                max_seg_size: Some(BASE_MSS),
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state(), State::Established);
        assert_eq!(s.local_seq_no, LOCAL_SEQ + 1);
        assert_eq!(s.remote_seq_no, REMOTE_SEQ + 1);
    }

    #[test]
    fn test_remote_close() {
        let mut s = socket_established();
        send!(
            s,
            TcpRepr {
                control: TcpControl::Fin,
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::CloseWait);
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 1),
                ..RECV_TEMPL
            }]
        );
        s.close();
        assert_eq!(s.state, State::LastAck);
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Fin,
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 1),
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1 + 1,
                ack_number: Some(LOCAL_SEQ + 1 + 1),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::Closed);
    }

    #[test]
    fn test_local_close() {
        let mut s = socket_established();
        s.close();
        assert_eq!(s.state, State::FinWait1);
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Fin,
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1 + 1),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::FinWait2);
        send!(
            s,
            TcpRepr {
                control: TcpControl::Fin,
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1 + 1),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::TimeWait);
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1 + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 1),
                ..RECV_TEMPL
            }]
        );
    }

    #[test]
    fn test_simultaneous_close() {
        let mut s = socket_established();
        s.close();
        assert_eq!(s.state, State::FinWait1);
        recv!(
            s,
            [TcpRepr {
                // due to reordering, this is logically located...
                control: TcpControl::Fin,
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            TcpRepr {
                control: TcpControl::Fin,
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::Closing);
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1 + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 1),
                ..RECV_TEMPL
            }]
        );
        // ... at this point
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1 + 1,
                ack_number: Some(LOCAL_SEQ + 1 + 1),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::TimeWait);
        recv!(s, []);
    }

    #[test]
    fn test_simultaneous_close_combined_fin_ack() {
        let mut s = socket_established();
        s.close();
        assert_eq!(s.state, State::FinWait1);
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Fin,
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            TcpRepr {
                control: TcpControl::Fin,
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1 + 1),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::TimeWait);
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1 + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 1),
                ..RECV_TEMPL
            }]
        );
    }

    #[test]
    fn test_simultaneous_close_raced() {
        let mut s = socket_established();
        s.close();
        assert_eq!(s.state, State::FinWait1);

        // Socket receives FIN before it has a chance to send its own FIN
        send!(
            s,
            TcpRepr {
                control: TcpControl::Fin,
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::Closing);

        // FIN + ack-of-FIN
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Fin,
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 1),
                ..RECV_TEMPL
            }]
        );
        assert_eq!(s.state, State::Closing);

        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1 + 1,
                ack_number: Some(LOCAL_SEQ + 1 + 1),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::TimeWait);
        recv!(s, []);
    }

    #[test]
    fn test_simultaneous_close_raced_with_data() {
        let mut s = socket_established();
        s.send_slice(b"abcdef").unwrap();
        s.close();
        assert_eq!(s.state, State::FinWait1);

        // Socket receives FIN before it has a chance to send its own data+FIN
        send!(
            s,
            TcpRepr {
                control: TcpControl::Fin,
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::Closing);

        // data + FIN + ack-of-FIN
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Fin,
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 1),
                payload: &b"abcdef"[..],
                ..RECV_TEMPL
            }]
        );
        assert_eq!(s.state, State::Closing);

        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1 + 1,
                ack_number: Some(LOCAL_SEQ + 1 + 6 + 1),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::TimeWait);
        recv!(s, []);
    }

    #[test]
    fn test_fin_with_data() {
        let mut s = socket_established();
        s.send_slice(b"abcdef").unwrap();
        s.close();
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Fin,
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: &b"abcdef"[..],
                ..RECV_TEMPL
            }]
        )
    }

    #[test]
    fn test_mutual_close_with_data_1() {
        let mut s = socket_established();
        s.send_slice(b"abcdef").unwrap();
        s.close();
        assert_eq!(s.state, State::FinWait1);
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Fin,
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: &b"abcdef"[..],
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            TcpRepr {
                control: TcpControl::Fin,
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1 + 6 + 1),
                ..SEND_TEMPL
            }
        );
    }

    #[test]
    fn test_mutual_close_with_data_2() {
        let mut s = socket_established();
        s.send_slice(b"abcdef").unwrap();
        s.close();
        assert_eq!(s.state, State::FinWait1);
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Fin,
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: &b"abcdef"[..],
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1 + 6 + 1),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::FinWait2);
        send!(
            s,
            TcpRepr {
                control: TcpControl::Fin,
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1 + 6 + 1),
                ..SEND_TEMPL
            }
        );
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1 + 6 + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 1),
                ..RECV_TEMPL
            }]
        );
        assert_eq!(s.state, State::TimeWait);
    }

    // =========================================================================================//
    // Tests for retransmission on packet loss.
    // =========================================================================================//

    #[test]
    fn test_duplicate_seq_ack() {
        let mut s = socket_recved();
        // remote retransmission
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"abcdef"[..],
                ..SEND_TEMPL
            },
            Some(TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 6),
                window_len: 58,
                ..RECV_TEMPL
            })
        );
    }

    #[test]
    fn test_data_retransmit() {
        let mut s = socket_established();
        s.send_slice(b"abcdef").unwrap();
        recv!(s, time 1000, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"abcdef"[..],
            ..RECV_TEMPL
        }));
        recv_nothing!(s, time 1050);
        recv!(s, time 2000, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"abcdef"[..],
            ..RECV_TEMPL
        }));
    }

    #[test]
    #[cfg(feature = "socket-tcp-reno")]
    fn test_congestion_window_limits_data_in_flight() {
        let mut s = socket_established_with_buffer_sizes(8192, 64);
        s.set_congestion_control(CongestionControl::Reno);
        s.remote_win_len = 65535;
        s.remote_mss = 1024;

        let data = [b'x'; 8192];
        s.send_slice(&data[..]).unwrap();

        // Reno's initial congestion window is 2048 bytes: only two
        // 1024-byte segments may be in flight, the rest must wait for ACKs.
        recv!(s, time 0, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload: &data[..1024],
            ..RECV_TEMPL
        }));
        recv!(s, time 0, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1 + 1024,
            ack_number: Some(REMOTE_SEQ + 1),
            payload: &data[..1024],
            ..RECV_TEMPL
        }));
        recv_nothing!(s, time 0);

        // ACKing one segment frees congestion window space and grows
        // cwnd (slow start), allowing further segments out.
        send!(s, time 10, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1 + 1024),
            window_len: 65535,
            ..SEND_TEMPL
        });
        recv!(s, time 10, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1 + 2048,
            ack_number: Some(REMOTE_SEQ + 1),
            payload: &data[..1024],
            ..RECV_TEMPL
        }));
    }

    #[test]
    #[cfg(feature = "socket-tcp-reno")]
    fn test_congestion_window_doesnt_limit_fast_retransmit() {
        let mut s = socket_established_with_buffer_sizes(8192, 64);
        s.set_congestion_control(CongestionControl::Reno);
        s.remote_win_len = 65535;
        s.remote_mss = 1024;

        // Normal ACK of previously received segment
        send!(s, time 0, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1),
            window_len: 65535,
            ..SEND_TEMPL
        });

        let data = [b'x'; 8192];
        s.send_slice(&data[..]).unwrap();

        // Reno's initial congestion window is 2048 bytes, allowing 2 segments
        recv!(s, time 0, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload: &data[..1024],
            ..RECV_TEMPL
        }));

        recv!(s, time 0, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1 + 1024,
            ack_number: Some(REMOTE_SEQ + 1),
            payload: &data[..1024],
            ..RECV_TEMPL
        }));
        recv_nothing!(s, time 0);

        // Send three duplicate ACKS, treating the first segment as lost
        send!(s, time 10, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1),
            window_len: 65535,
            ..SEND_TEMPL
        });
        send!(s, time 10, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1),
            window_len: 65535,
            ..SEND_TEMPL
        });
        send!(s, time 10, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1),
            window_len: 65535,
            ..SEND_TEMPL
        });

        // A fast retrnasmit should be sent and not be blocked by congestion control
        recv!(s, time 20, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload: &data[..1024],
            ..RECV_TEMPL
        }));
    }

    #[test]
    fn test_data_retransmit_bursts() {
        let mut s = socket_established();
        s.remote_mss = 6;
        s.send_slice(b"abcdef012345").unwrap();

        recv!(s, time 0, Ok(TcpRepr {
            control:    TcpControl::None,
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"abcdef"[..],
            ..RECV_TEMPL
        }), exact);
        recv!(s, time 0, Ok(TcpRepr {
            control:    TcpControl::Psh,
            seq_number: LOCAL_SEQ + 1 + 6,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"012345"[..],
            ..RECV_TEMPL
        }), exact);
        recv_nothing!(s, time 0);

        recv_nothing!(s, time 50);

        recv!(s, time 1000, Ok(TcpRepr {
            control:    TcpControl::None,
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"abcdef"[..],
            ..RECV_TEMPL
        }), exact);
        recv!(s, time 1500, Ok(TcpRepr {
            control:    TcpControl::Psh,
            seq_number: LOCAL_SEQ + 1 + 6,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"012345"[..],
            ..RECV_TEMPL
        }), exact);
        recv_nothing!(s, time 1550);
    }

    #[test]
    fn test_data_retransmit_bursts_half_ack() {
        let mut s = socket_established();
        s.remote_mss = 6;
        s.send_slice(b"abcdef012345").unwrap();

        recv!(s, time 0, Ok(TcpRepr {
            control:    TcpControl::None,
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"abcdef"[..],
            ..RECV_TEMPL
        }), exact);
        recv!(s, time 0, Ok(TcpRepr {
            control:    TcpControl::Psh,
            seq_number: LOCAL_SEQ + 1 + 6,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"012345"[..],
            ..RECV_TEMPL
        }), exact);
        // Acknowledge the first packet
        send!(s, time 5, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1 + 6),
            window_len: 6,
            ..SEND_TEMPL
        });
        // The second packet should be re-sent.
        recv!(s, time 1500, Ok(TcpRepr {
            control:    TcpControl::Psh,
            seq_number: LOCAL_SEQ + 1 + 6,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"012345"[..],
            ..RECV_TEMPL
        }), exact);

        recv_nothing!(s, time 1550);
    }

    #[test]
    fn test_retransmit_timer_restart_on_partial_ack() {
        let mut s = socket_established();
        s.remote_mss = 6;
        s.send_slice(b"abcdef012345").unwrap();

        recv!(s, time 0, Ok(TcpRepr {
            control:    TcpControl::None,
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"abcdef"[..],
            ..RECV_TEMPL
        }), exact);
        recv!(s, time 0, Ok(TcpRepr {
            control:    TcpControl::Psh,
            seq_number: LOCAL_SEQ + 1 + 6,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"012345"[..],
            ..RECV_TEMPL
        }), exact);
        // Acknowledge the first packet
        send!(s, time 600, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1 + 6),
            window_len: 6,
            ..SEND_TEMPL
        });
        // The ACK of the first packet should restart the retransmit timer and delay a retransmission.
        recv_nothing!(s, time 2399);
        // The second packet should be re-sent.
        recv!(s, time 2400, Ok(TcpRepr {
            control:    TcpControl::Psh,
            seq_number: LOCAL_SEQ + 1 + 6,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"012345"[..],
            ..RECV_TEMPL
        }), exact);
    }

    #[test]
    fn test_data_retransmit_bursts_half_ack_close() {
        let mut s = socket_established();
        s.remote_mss = 6;
        s.send_slice(b"abcdef012345").unwrap();
        s.close();

        recv!(s, time 0, Ok(TcpRepr {
            control:    TcpControl::None,
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"abcdef"[..],
            ..RECV_TEMPL
        }), exact);
        recv!(s, time 0, Ok(TcpRepr {
            control:    TcpControl::Fin,
            seq_number: LOCAL_SEQ + 1 + 6,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"012345"[..],
            ..RECV_TEMPL
        }), exact);
        // Acknowledge the first packet
        send!(s, time 5, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1 + 6),
            window_len: 6,
            ..SEND_TEMPL
        });
        // The second packet should be re-sent.
        recv!(s, time 1500, Ok(TcpRepr {
            control:    TcpControl::Fin,
            seq_number: LOCAL_SEQ + 1 + 6,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"012345"[..],
            ..RECV_TEMPL
        }), exact);

        recv_nothing!(s, time 1550);
    }

    #[test]
    fn test_send_data_after_syn_ack_retransmit() {
        let mut s = socket_syn_received();
        recv!(s, time 50, Ok(TcpRepr {
            control:    TcpControl::Syn,
            seq_number: LOCAL_SEQ,
            ack_number: Some(REMOTE_SEQ + 1),
            max_seg_size: Some(BASE_MSS),
            ..RECV_TEMPL
        }));
        recv!(s, time 1050, Ok(TcpRepr { // retransmit
            control:    TcpControl::Syn,
            seq_number: LOCAL_SEQ,
            ack_number: Some(REMOTE_SEQ + 1),
            max_seg_size: Some(BASE_MSS),
            ..RECV_TEMPL
        }));
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state(), State::Established);
        s.send_slice(b"abcdef").unwrap();
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: &b"abcdef"[..],
                ..RECV_TEMPL
            }]
        )
    }

    #[test]
    fn test_established_retransmit_for_dup_ack() {
        let mut s = socket_established();
        // Duplicate ACKs do not replace the retransmission timer
        s.send_slice(b"abc").unwrap();
        recv!(s, time 1000, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"abc"[..],
            ..RECV_TEMPL
        }));
        // Retransmit timer is on because all data was sent
        assert_eq!(s.tx_buffer.len(), 3);
        // ACK nothing new
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                ..SEND_TEMPL
            }
        );
        // Retransmit
        recv!(s, time 4000, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"abc"[..],
            ..RECV_TEMPL
        }));
    }

    #[test]
    fn test_established_retransmit_reset_after_ack() {
        let mut s = socket_established();
        s.remote_win_len = 6;
        s.send_slice(b"abcdef").unwrap();
        s.send_slice(b"123456").unwrap();
        s.send_slice(b"ABCDEF").unwrap();
        recv!(s, time 1000, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"abcdef"[..],
            ..RECV_TEMPL
        }));
        send!(s, time 1005, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1 + 6),
            window_len: 6,
            ..SEND_TEMPL
        });
        recv!(s, time 1010, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1 + 6,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"123456"[..],
            ..RECV_TEMPL
        }));
        send!(s, time 1015, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1 + 6 + 6),
            window_len: 6,
            ..SEND_TEMPL
        });
        recv!(s, time 1020, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1 + 6 + 6,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"ABCDEF"[..],
            ..RECV_TEMPL
        }));
    }

    #[test]
    fn test_established_queue_during_retransmission() {
        let mut s = socket_established();
        s.remote_mss = 6;
        s.send_slice(b"abcdef123456ABCDEF").unwrap();
        recv!(s, time 1000, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"abcdef"[..],
            ..RECV_TEMPL
        })); // this one is dropped
        recv!(s, time 1005, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1 + 6,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"123456"[..],
            ..RECV_TEMPL
        })); // this one is received
        recv!(s, time 1010, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1 + 6 + 6,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"ABCDEF"[..],
            ..RECV_TEMPL
        })); // also dropped
        recv!(s, time 3000, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"abcdef"[..],
            ..RECV_TEMPL
        })); // retransmission
        send!(s, time 3005, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1 + 6 + 6),
            ..SEND_TEMPL
        }); // acknowledgement of both segments
        recv!(s, time 3010, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1 + 6 + 6,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"ABCDEF"[..],
            ..RECV_TEMPL
        })); // retransmission of only unacknowledged data
    }

    #[test]
    fn test_close_wait_retransmit_reset_after_ack() {
        let mut s = socket_close_wait();
        s.remote_win_len = 6;
        s.send_slice(b"abcdef").unwrap();
        s.send_slice(b"123456").unwrap();
        s.send_slice(b"ABCDEF").unwrap();
        recv!(s, time 1000, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1 + 1),
            payload:    &b"abcdef"[..],
            ..RECV_TEMPL
        }));
        send!(s, time 1005, TcpRepr {
            seq_number: REMOTE_SEQ + 1 + 1,
            ack_number: Some(LOCAL_SEQ + 1 + 6),
            window_len: 6,
            ..SEND_TEMPL
        });
        recv!(s, time 1010, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1 + 6,
            ack_number: Some(REMOTE_SEQ + 1 + 1),
            payload:    &b"123456"[..],
            ..RECV_TEMPL
        }));
        send!(s, time 1015, TcpRepr {
            seq_number: REMOTE_SEQ + 1 + 1,
            ack_number: Some(LOCAL_SEQ + 1 + 6 + 6),
            window_len: 6,
            ..SEND_TEMPL
        });
        recv!(s, time 1020, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1 + 6 + 6,
            ack_number: Some(REMOTE_SEQ + 1 + 1),
            payload:    &b"ABCDEF"[..],
            ..RECV_TEMPL
        }));
    }

    #[test]
    fn test_fin_wait_1_retransmit_reset_after_ack() {
        let mut s = socket_established();
        s.remote_win_len = 6;
        s.send_slice(b"abcdef").unwrap();
        s.send_slice(b"123456").unwrap();
        s.send_slice(b"ABCDEF").unwrap();
        s.close();
        recv!(s, time 1000, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"abcdef"[..],
            ..RECV_TEMPL
        }));
        send!(s, time 1005, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1 + 6),
            window_len: 6,
            ..SEND_TEMPL
        });
        recv!(s, time 1010, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1 + 6,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"123456"[..],
            ..RECV_TEMPL
        }));
        send!(s, time 1015, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1 + 6 + 6),
            window_len: 6,
            ..SEND_TEMPL
        });
        recv!(s, time 1020, Ok(TcpRepr {
            control:    TcpControl::Fin,
            seq_number: LOCAL_SEQ + 1 + 6 + 6,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"ABCDEF"[..],
            ..RECV_TEMPL
        }));
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn experimental_traditional_sack_retains_and_replays_reneged_payload() {
        for fixed in [false, true] {
            let mut s = socket_established();
            s.state = State::Closed;
            assert!(if fixed {
                s.set_fixed_brutal(80_000_000, SmartBrutalConfig::default())
            } else {
                s.set_smart_brutal(SmartBrutalConfig::default())
            });
            assert!(s.set_experimental_traditional_sack());
            #[cfg(feature = "std")]
            assert!(s.enable_experimental_repair_reads());
            s.listen(LISTEN_END).unwrap(); // exercises reset
            assert!(s.qtcp_sack_span.is_none());
            assert!(!s.lab_mature.as_ref().unwrap().preserve_on_rto);
            send!(s,TcpRepr {control:TcpControl::Syn,seq_number:REMOTE_SEQ,
                ack_number:None,sack_permitted:true,..SEND_TEMPL});
            recv(&mut s,Instant::ZERO,|r|assert_eq!(r.unwrap().control,TcpControl::Syn));
            send!(s,TcpRepr{seq_number:REMOTE_SEQ+1,ack_number:Some(LOCAL_SEQ+1),..SEND_TEMPL});
            assert_eq!(s.state(),State::Established);
            assert!(!s.set_experimental_traditional_sack());
            assert!(s.remote_has_sack);
            s.remote_mss = 8;
            s.set_lab_tlp(false);
            s.set_lab_pacing(LabPacing::Disabled);
            s.set_nagle_enabled(false);
            s.rtte.sample(300);
            let start = LOCAL_SEQ + 1;
            let peer = REMOTE_SEQ + 1;
            assert_eq!(s.send_slice(b"12345678abcdefgh").unwrap(),16);
            recv!(s,time 1,Ok(TcpRepr{seq_number:start,ack_number:Some(peer),payload:b"12345678",..RECV_TEMPL}));
            recv!(s,time 2,Ok(TcpRepr{seq_number:start+8,ack_number:Some(peer),payload:b"abcdefgh",..RECV_TEMPL}));
            send!(s,time 302,TcpRepr{seq_number:peer,ack_number:Some(start),
                sack_ranges:[Some(((start+8).0 as u32,(start+16).0 as u32)),None,None],..SEND_TEMPL});
            #[cfg(feature = "std")]
            assert_eq!(s.experimental_repair_reads().unwrap()[0], [0;4]);
            assert_eq!(s.send_queue(),16);
            assert_eq!(lab_tx_payload!(s,8,8),b"abcdefgh");
            assert!(s.lab_sparse_summary().is_none());
            // The peer may have discarded its SACKed tail. The ordinary
            // retransmission timer must clear that old receipt evidence.
            let expiry = match s.timer {
                Timer::Retransmit{expires_at:Some(at)} => at,
                _ => panic!("retransmission timer not armed"),
            };
            recv(&mut s, expiry, |packet| {
                let packet = packet.expect("first retransmission");
                assert_eq!(packet.seq_number,start);
                assert_eq!(packet.payload,b"12345678");
            });
            assert_eq!(s.lab_preserved_rtos(),0);
            assert_eq!(s.lab_board.len,0);
            // The head is now cumulatively acknowledged but the tail was
            // lost at the receiver after its advisory SACK.
            let ack_time = expiry + Duration::from_millis(300);
            send!(s,time ack_time.total_millis(),TcpRepr{seq_number:peer,ack_number:Some(start+8),..SEND_TEMPL});
            assert_eq!(s.send_queue(),8);
            recv(&mut s, ack_time + Duration::from_millis(1), |packet| {
                let packet = packet.expect("retransmission of reneged data");
                assert_eq!(packet.seq_number,start+8);
                assert_eq!(packet.payload,b"abcdefgh");
            });
            let final_ack_ms = (ack_time+Duration::from_millis(301)).total_millis();
            send!(s,time final_ack_ms,TcpRepr{seq_number:peer,ack_number:Some(start+16),..SEND_TEMPL});
            assert_eq!(s.state(),State::Established);
            assert_eq!(s.send_queue(),0);
            #[cfg(feature = "std")]
            assert_eq!(s.experimental_repair_reads().unwrap()[0], [16,0,0,0]);
        }
    }

    #[cfg(feature="std")]
    #[test]
    fn experimental_storage_wait_allows_new_payload_in_model_credit() {
        use crate::storage::experimental_payload::{Backend,RamBackend,Store,tx::{Config,TxQueue},worker::{Worker,Pending}};
        use std::sync::{Arc,atomic::{AtomicBool,Ordering}};
        struct GatedRead { ram:RamBackend, open:Arc<AtomicBool> }
        impl Backend for GatedRead {
            fn capacity(&self)->u64{self.ram.capacity()}
            fn write_at(&mut self,o:u64,b:&[u8])->std::io::Result<()>{self.ram.write_at(o,b)}
            fn read_at(&mut self,o:u64,b:&mut[u8])->std::io::Result<()>{
                let until=std::time::Instant::now()+std::time::Duration::from_secs(2);
                while !self.open.load(Ordering::Acquire) {
                    if std::time::Instant::now()>=until{return Err(std::io::ErrorKind::TimedOut.into());}
                    std::thread::yield_now();
                }
                self.ram.read_at(o,b)
            }
        }
        let mut s=socket_established();
        s.state=State::Closed;
        assert!(s.set_fixed_brutal(80_000_000,SmartBrutalConfig::default()));
        assert!(s.set_experimental_traditional_sack());
        #[cfg(feature = "repair-fec-experiment")]
        assert!(s.set_lab_sliding_repair_fec_config(Default::default()));
        s.listen(LISTEN_END).unwrap();
        send!(s,TcpRepr{control:TcpControl::Syn,seq_number:REMOTE_SEQ,ack_number:None,sack_permitted:true,..SEND_TEMPL});
        recv(&mut s,Instant::ZERO,|r|assert_eq!(r.unwrap().control,TcpControl::Syn));
        send!(s,TcpRepr{seq_number:REMOTE_SEQ+1,ack_number:Some(LOCAL_SEQ+1),..SEND_TEMPL});
        s.remote_mss=8;s.set_lab_tlp(false);s.set_lab_pacing(LabPacing::Disabled);s.set_nagle_enabled(false);
        s.rtte.sample(300);
        let open=Arc::new(AtomicBool::new(false));
        let worker=Worker::spawn(Store::new(GatedRead{ram:RamBackend::new(72).unwrap(),open:open.clone()}),Pending{ops:4,bytes:64}).unwrap();
        let q=TxQueue::new(Config{logical_bytes:64,hot_bytes:16,block_bytes:8,delay_threshold_ms:1},worker).unwrap();
        assert!(q.nonblocking_repair());
        assert!(s.enable_experimental_tiered_tx(q));
        let start=LOCAL_SEQ+1;let peer=REMOTE_SEQ+1;
        assert_eq!(s.send_slice(b"12345678abcdefgh").unwrap(),16);
        recv!(s,time 1,Ok(TcpRepr{seq_number:start,ack_number:Some(peer),payload:b"12345678",..RECV_TEMPL}));
        recv!(s,time 2,Ok(TcpRepr{seq_number:start+8,ack_number:Some(peer),payload:b"abcdefgh",..RECV_TEMPL}));
        let deadline=std::time::Instant::now()+std::time::Duration::from_secs(2);
        while s.experimental_tiered_tx_stats().unwrap()[3]<16 {
            recv_nothing(&mut s,Instant::from_millis(3));
            assert!(std::time::Instant::now()<deadline);std::thread::yield_now();
        }
        assert_eq!(s.send_slice(b"IJKLMNOP").unwrap(),8);
        assert!(s.lab_mature.as_mut().unwrap().force_head());
        assert!(s.storage_can_bypass_repair());
        // The oldest repair cannot be read until we release the worker.
        // The new send consumes normal model/window credit, not a fabricated
        // retransmission of the missing payload.
        recv(&mut s,Instant::from_millis(4),|r|{
            let r=r.expect("new data while storage read is blocked");
            assert_eq!(r.seq_number,start+16); assert_eq!(r.payload,b"IJKLMNOP");
        });
        assert!(s.experimental_tiered_tx.as_ref().unwrap().waiting());
        assert_eq!(s.experimental_storage_bypassed_repair(),Some([8,0]));
        assert!(s.lab_mature.as_ref().unwrap().has_loss());
        assert_eq!(s.tx_sent_frontier(),start+24);
        s.cx.set_now(Instant::from_millis(4));
        assert_ne!(s.socket.poll_at(&mut s.cx),PollAt::Now);
        #[cfg(feature = "repair-fec-experiment")]
        assert_eq!(s.fec_send.as_ref().unwrap().batches.pending_sources(), 0);
        open.store(true,Ordering::Release);
        let deadline=std::time::Instant::now()+std::time::Duration::from_secs(2);
        let mut repaired=false;
        while !repaired {
            s.cx.set_now(Instant::from_millis(5));
            let result:Result<(),()>=s.socket.dispatch(&mut s.cx,|_,_,(_,r)|{
                assert_eq!(r.seq_number,start);assert_eq!(r.payload,b"12345678");repaired=true;
                Ok(())
            });
            assert!(result.is_ok());assert!(std::time::Instant::now()<deadline);std::thread::yield_now();
        }
        assert_eq!(s.tx_sent_frontier(),start+24);
        #[cfg(feature = "repair-fec-experiment")]
        assert_eq!(s.fec_send.as_ref().unwrap().batches.pending_sources(), 1);
    }

    #[cfg(all(feature = "std",unix))]
    #[test]
    fn experimental_tiered_socket_reloads_reneged_payload_from_file() {
        use crate::storage::experimental_payload::{FileBackend,Store,tx::{Config,TxQueue},worker::{Worker,Pending}};
        let mut s=socket_established();
        s.state=State::Closed;
        assert!(s.set_fixed_brutal(80_000_000,SmartBrutalConfig::default()));
        assert!(s.set_experimental_traditional_sack());
        s.listen(LISTEN_END).unwrap();
        send!(s,TcpRepr{control:TcpControl::Syn,seq_number:REMOTE_SEQ,ack_number:None,sack_permitted:true,..SEND_TEMPL});
        recv(&mut s,Instant::ZERO,|r|assert_eq!(r.unwrap().control,TcpControl::Syn));
        send!(s,TcpRepr{seq_number:REMOTE_SEQ+1,ack_number:Some(LOCAL_SEQ+1),..SEND_TEMPL});
        s.remote_mss=8;s.set_lab_tlp(false);s.set_lab_pacing(LabPacing::Disabled);s.set_nagle_enabled(false);
        s.rtte.sample(300);
        let p=std::env::temp_dir().join(format!("qtcp-tiered-socket-{}-{}",std::process::id(),std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
        let worker=Worker::spawn(Store::new(FileBackend::create(&p,72).unwrap()),Pending{ops:4,bytes:64}).unwrap();
        assert!(s.enable_experimental_tiered_tx(TxQueue::new(Config{logical_bytes:64,hot_bytes:16,block_bytes:8,delay_threshold_ms:1},worker).unwrap()));
        assert!(!p.exists());
        let start=LOCAL_SEQ+1;let peer=REMOTE_SEQ+1;
        assert_eq!(s.send_slice(b"12345678abcdefghijk").unwrap(),16);
        assert_eq!(s.send_room(),0);
        recv!(s,time 1,Ok(TcpRepr{seq_number:start,ack_number:Some(peer),payload:b"12345678",..RECV_TEMPL}));
        recv!(s,time 2,Ok(TcpRepr{seq_number:start+8,ack_number:Some(peer),payload:b"abcdefgh",..RECV_TEMPL}));
        let deadline=std::time::Instant::now()+std::time::Duration::from_secs(2);
        while s.experimental_tiered_tx_stats().unwrap()[3]<16 {
            recv_nothing(&mut s,Instant::from_millis(3));
            assert!(std::time::Instant::now()<deadline);
            std::thread::yield_now();
        }
        assert_eq!(s.experimental_tiered_tx_stats().unwrap(),[16,0,0,16,0]);
        assert_eq!(s.send_room(),16);
        // SACK of the tail does not retire its stored payload.
        send!(s,time 302,TcpRepr{seq_number:peer,ack_number:Some(start),
            sack_ranges:[Some(((start+8).0 as u32,(start+16).0 as u32)),None,None],..SEND_TEMPL});
        assert_eq!(s.send_queue(),16);
        let expiry=match s.timer{Timer::Retransmit{expires_at:Some(at)}=>at,_=>panic!("timer")};
        // The first dispatch is allowed to schedule I/O, never to emit an
        // empty segment or advance the sequence as though data were sent.
        recv_nothing(&mut s,expiry);
        assert_eq!(s.send_queue(),16);
        let mut got=Vec::new();
        let deadline=std::time::Instant::now()+std::time::Duration::from_secs(2);
        while got.len()<16 {
            s.cx.set_now(expiry+Duration::from_millis(1));
            let result:Result<(),()>=s.socket.dispatch(&mut s.cx,|_,_,(_,r)|{
                assert!(!r.payload.is_empty());assert_eq!(r.seq_number,start+got.len());
                got.extend_from_slice(r.payload);Ok(())
            });
            assert!(result.is_ok());assert!(std::time::Instant::now()<deadline);
            std::thread::yield_now();
        }
        assert_eq!(got,b"12345678abcdefgh");
        assert_eq!(s.experimental_tiered_tx_stats().unwrap()[4],16);
        let ack_time=expiry+Duration::from_millis(300);
        send!(s,time ack_time.total_millis(),TcpRepr{seq_number:peer,ack_number:Some(start+16),..SEND_TEMPL});
        assert_eq!(s.send_queue(),0);
        assert_eq!(s.state(),State::Established);
        assert_eq!(s.experimental_tiered_tx_stats().unwrap()[1],0);
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn ordinary_brutal_syn_retransmit_does_not_poison_payload_journal() {
        let mut s=socket_syn_received();
        s.state=State::Closed;
        assert!(s.set_smart_brutal(SmartBrutalConfig {
            ..SmartBrutalConfig::default()
        }));
        // Exercise the unconfigured internal RACK path; qtcp profiles
        // activate the sparse contract on a real handshake.
        s.qtcp_sack_span=None;
        s.state=State::SynReceived;
        s.remote_has_sack=true;
        s.set_lab_pacing(LabPacing::Disabled);
        for time in [50,1050] {
            recv(&mut s,Instant::from_millis(time),|r| {
                let r=r.unwrap();
                assert_eq!(r.control,TcpControl::Syn);
                assert_eq!(r.seq_number,LOCAL_SEQ);
            });
        }
        send!(s,time 1350,TcpRepr{seq_number:REMOTE_SEQ+1,ack_number:Some(LOCAL_SEQ+1),..SEND_TEMPL});
        assert_eq!(s.state(),State::Established);
        s.send_slice(b"abcdef").unwrap();
        recv!(s,time 1351,Ok(TcpRepr{seq_number:LOCAL_SEQ+1,ack_number:Some(REMOTE_SEQ+1),payload:b"abcdef",..RECV_TEMPL}));
        assert!(s.lab_mature_head(),"SYN timeout must not hide first payload records");
        assert_eq!(s.lab_mature.as_ref().unwrap().pipe(),6);
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn delayed_fast_repair_respects_short_journal_head() {
        let mut s = socket_established();
        s.remote_has_sack = true;
        s.remote_mss = 8;
        s.set_lab_mature(true);
        s.set_nagle_enabled(false);
        let start = s.local_seq_no;
        for (time, bytes) in [(1, &b"abc"[..]), (2, &b"defghijk"[..])] {
            s.send_slice(bytes).unwrap();
            recv(&mut s, Instant::from_millis(time), |r| {
                assert_eq!(r.unwrap().payload, bytes);
            });
        }
        // A fast retransmit can remain pending while storage is blocked.
        s.pending_fast_retransmit = true;
        recv(&mut s, Instant::from_millis(3), |r| {
            let r = r.unwrap();
            assert_eq!(r.seq_number, start);
            assert_eq!(r.payload, b"abc");
        });
        assert_eq!(s.lab_mature_first_fallback(), None);
        assert_eq!(s.remote_last_seq, start + 11);
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn ordinary_brutal_rack_tracks_large_flights_after_socket_reset() {
        let mut s = socket_with_buffer_sizes(64 * 1024 * 1024, 64);
        assert!(s.set_fixed_brutal(2_000_000_000, SmartBrutalConfig {
            ..SmartBrutalConfig::default()
        }));
        s.reset(); // connect/listen executes this same path
        assert!(!s.controlled_peer_sack_active());
        let base=TcpSeqNumber(i32::MAX - 200);
        let engine=s.lab_mature.as_mut().unwrap();
        for i in 0..12_000 {
            let lo=base+i*1400;
            engine.sent(lo,lo+1400,lo,Instant::from_micros(i as i64),base);
        }
        assert_eq!(engine.counts[6],0);
        assert!(engine.has_head(base));
        assert_eq!(engine.pipe(),12_000*1400);
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn ordinary_brutal_sampler_tracks_many_disjoint_receipts_after_socket_reset() {
        let mut s=socket_with_buffer_sizes(64 * 1024 * 1024,64);
        assert!(s.set_smart_brutal(SmartBrutalConfig {
            ..SmartBrutalConfig::default()
        }));
        s.reset();
        assert!(!s.controlled_peer_sack_active());
        let base=TcpSeqNumber(i32::MAX-200);
        let obs=s.lab_delivery.as_mut().unwrap();
        for i in 0..4096 {
            obs.sent(base+i*1400,1400,Instant::from_micros(i as i64));
        }
        for i in 0..2048 {
            let lo=base+(2*i+1)*1400;
            obs.ack(base,[Some((lo.0 as u32,(lo+1400).0 as u32)),None,None],
                Instant::from_micros(300_000+i as i64));
        }
        assert_eq!(obs.guard_snap()[0],0);
        assert_eq!(obs.feedback().0,2048*1400);
        for i in 4096..36_000 {
            obs.sent(base+i*1400,1400,Instant::from_micros(400_000+i as i64));
        }
        assert_eq!(obs.guard_snap()[0],0);
        obs.ack(base+36_000*1400,[None;3],Instant::from_micros(800_000));
        assert_eq!(obs.feedback().0,36_000*1400);
        assert_eq!(obs.feedback().1,0);
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn brutal_defaults_allow_short_reordering_despite_three_later_sacks_and_dupacks() {
        for fixed in [false, true] {
            for reordered in [false, true] {
                let mut s = socket_established();
                s.state = State::Closed;
                assert!(if fixed {
                    s.set_fixed_brutal(40_000_000, SmartBrutalConfig::default())
                } else {
                    s.set_smart_brutal(SmartBrutalConfig::default())
                });
                s.state = State::Established;
                s.remote_has_sack = true;
                s.remote_mss = 8;
                s.set_lab_pacing(LabPacing::Disabled);
                s.set_lab_tlp(false);
                s.set_nagle_enabled(false);
                s.rtte.sample(300);
                let start = LOCAL_SEQ + 1;
                let peer = REMOTE_SEQ + 1;
                let wire = |n:usize| (start+n).0 as u32;
                send!(s,time 0,TcpRepr{seq_number:peer,ack_number:Some(start),..SEND_TEMPL});
                s.send_slice(b"aaaaaaaaBBBBBBBBCCCCCCCCDDDDDDDD").unwrap();
                for (i,payload) in [b"aaaaaaaa",b"BBBBBBBB",b"CCCCCCCC",b"DDDDDDDD"].into_iter().enumerate() {
                    recv!(s,time 100+i as i64,Ok(TcpRepr{seq_number:start+i*8,
                        ack_number:Some(peer),payload,..RECV_TEMPL}));
                }
                for time in 403..406 {
                    send!(s,time time,TcpRepr {seq_number:peer,ack_number:Some(start),
                        sack_ranges:[Some((wire(8),wire(32))),None,None],..SEND_TEMPL});
                }
                recv_nothing!(s,time 406);
                assert!(s.lab_mature_head());
                assert!(!s.lab_mature.as_ref().unwrap().has_loss());
                assert_eq!(s.lab_mature_counts()[1],0);
                assert_eq!(s.lab_sack_start_counts()[0],0);
                if reordered {
                    send!(s,time 410,TcpRepr{seq_number:peer,ack_number:Some(start+32),..SEND_TEMPL});
                    assert_eq!(s.send_queue(),0);
                    assert_eq!(s.lab_mature_counts()[1],0);
                } else {
                    recv_nothing!(s,time 474);
                    recv!(s,time 475,Ok(TcpRepr{seq_number:start,ack_number:Some(peer),
                        payload:b"aaaaaaaa",..RECV_TEMPL}));
                    assert_eq!(s.lab_mature_counts()[1],1);
                }
            }
        }
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn smart_brutal_installs_qtcp_defaults_without_fixture_options() {
        let mut s = Socket::new(SocketBuffer::new(vec![0; 4096]), SocketBuffer::new(vec![0; 4096]));
        assert!(s.lab_brutal.is_none() && s.qtcp_sack_span.is_none());
        assert!(!s.set_smart_brutal(SmartBrutalConfig {
            controlled_send_span: Some(1024), ..SmartBrutalConfig::default()
        }));
        assert!(s.lab_brutal.is_none() && s.qtcp_sack_span.is_none());

        assert!(s.set_smart_brutal(SmartBrutalConfig::default()));
        s.listen(9000).unwrap(); // Policy survives the real socket initialization.
        assert!(s.lab_brutal_ack_fast_path());
        assert_eq!(s.lab_brutal_snap().unwrap()[0], 40_000_000);
        assert_eq!(
            s.lab_brutal.as_ref().unwrap().window(1000, Duration::from_millis(100)),
            1_000_000 // 40 Mbps × 100 ms / 8 × 2
        );
        assert_eq!(s.qtcp_sack_span, Some(6144));
        assert!(s.lab_pacer.phase && s.lab_pacer.elapsed_credit);
        assert_eq!(s.lab_second_copy_probability_inputs(), Some([100_000, 10]));
        let m = s.lab_mature.as_ref().unwrap();
        assert!(m.copy_loss_feedback.is_some());
        assert!(!m.rack_sack_threshold && m.rack_retrans_evidence);
        assert_eq!(m.fast_head, lab_mature::FastHead::Never);
        assert!(m.preserve_on_rto && m.rack_rto_age && !m.rack_rto_zero_reo);
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn brutal_legacy_packet_shortcuts_are_explicit_and_survive_reset() {
        for fixed in [false, true] {
            for enabled in [false, true] {
                let mut s = socket();
                let config = SmartBrutalConfig { rack_packet_shortcuts: enabled,
                    ..SmartBrutalConfig::default() };
                assert!(if fixed { s.set_fixed_brutal(40_000_000, config) }
                    else { s.set_smart_brutal(config) });
                s.reset();
                s.state=State::Established;
                s.remote_has_sack=true;
                s.remote_win_len=64;
                let seq=s.local_seq_no;
                let m=s.lab_mature.as_mut().unwrap();
                assert_eq!(m.rack_sack_threshold,enabled);
                assert!(m.rack_retrans_evidence);
                assert_eq!(m.fast_head.allows(false),enabled);
                m.sent(seq,seq+10,seq,Instant::ZERO,seq);
                assert!(s.lab_model_mature_fast_head());
                assert_eq!(s.lab_mature.as_ref().unwrap().has_loss(),enabled);
            }
        }
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn brutal_window_uses_rack_rtt_when_cumulative_measurement_missing() {
        for fixed in [true,false] {
            let mut s=socket_established_with_buffer_sizes(4096,4096);
            s.state=State::Closed;
            assert!(if fixed {s.set_fixed_brutal(40_000_000,SmartBrutalConfig::default())}
                else{s.set_smart_brutal(SmartBrutalConfig::default())});
            s.state=State::Established;
            s.remote_has_sack=true;
            s.remote_mss=8;
            s.set_lab_pacing(LabPacing::Disabled);
            s.set_lab_tlp(false);
            s.set_nagle_enabled(false);
            s.rtte=RttEstimator::default();
            let base=s.local_seq_no;
            let peer=REMOTE_SEQ+1;
            send!(s,time 0,TcpRepr{seq_number:peer,ack_number:Some(base),..SEND_TEMPL});
            s.send_slice(b"aaaaaaaaBBBBBBBBCCCCCCCC").unwrap();
            for (i,payload) in [b"aaaaaaaa",b"BBBBBBBB",b"CCCCCCCC"].into_iter().enumerate() {
                recv!(s,time 100+i as i64,Ok(TcpRepr {seq_number:base+i*8,ack_number:Some(peer),window_len:4096,payload,..RECV_TEMPL}));
            }
            // Karn cancels the cumulative probe; a later originally emitted
            // packet can still provide valid RACK evidence via its SACK.
            s.rtte.on_retransmit();
            let wire=|n:usize|(base+n).0 as u32;
            send!(s,time 402,TcpRepr{seq_number:peer,ack_number:Some(base),
                sack_ranges:[Some((wire(8),wire(24))),None,None],..SEND_TEMPL});
            assert!(!s.rtte.have_measurement);
            assert_eq!(s.rtte.min_sample_us,None);
            let rack=s.lab_mature.as_ref().unwrap().model_rtt().unwrap();
            assert!(rack>=299_000);
            let expected=s.lab_brutal.as_ref().unwrap().window(8,Duration::from_micros(rack));
            assert!(expected>500_000);
            assert_eq!(s.lab_recovery_window(),Some(expected));
            // Once the transport has its own sample it remains authoritative.
            s.rtte.sample(100);
            let ordinary=s.lab_brutal.as_ref().unwrap().window(8,Duration::from_millis(100));
            assert_eq!(s.lab_recovery_window(),Some(ordinary));
        }
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn fixed_brutal_retains_production_recovery_and_ignores_history() {
        let mut s = socket_with_buffer_sizes(4096, 4096);
        assert!(!s.set_fixed_brutal(0, SmartBrutalConfig::default()));
        assert!(s.set_fixed_brutal(2_000_000_000, SmartBrutalConfig::default()));
        let local: IpAddress = LOCAL_ADDR.into();
        let remote: IpAddress = REMOTE_ADDR.into();
        s.cx.remember_brutal_path_bandwidth(local, remote, 200_000_000);
        s.socket.connect(&mut s.cx, (remote, 9000), (local, 12345)).unwrap();
        assert_eq!(s.lab_brutal_snap().unwrap()[0], 2_000_000_000);
        assert!(s.lab_brutal_auto_stats().is_none());
        assert!(s.lab_brutal_ack_fast_path());
        assert!(s.lab_pacer.phase && s.lab_pacer.elapsed_credit);
        assert_eq!(s.qtcp_sack_span, Some(6144));
        assert_eq!(s.lab_second_copy_probability_inputs(), Some([100_000, 10]));
        let m = s.lab_mature.as_ref().unwrap();
        assert!(m.copy_loss_feedback.is_some());
        assert!(m.preserve_on_rto && m.rack_rto_age);
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn coalesced_receive_only_accepts_safe_in_order_trains() {
        let mut s = socket_established_with_buffer_sizes(4096, 4096);
        let payload = [7; 3000];
        let repr = TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1),
            payload: &payload,
            ..SEND_TEMPL
        };
        assert!(!s.accepts_coalesced_data(&repr)); // ordinary peer
        s.state = State::Closed;
        assert!(s.set_fixed_brutal(2_000_000_000, SmartBrutalConfig::default()));
        s.state = State::Established;
        s.remote_has_sack = true;
        assert!({let budget=s.send_capacity();s.lab_confirm_irrevocable_sack(budget,8192,true)});
        assert!(s.accepts_coalesced_data(&repr));
        assert!(!s.accepts_coalesced_data(&TcpRepr { seq_number: repr.seq_number + 1, ..repr }));
        assert!(!s.accepts_coalesced_data(&TcpRepr { control: TcpControl::Fin, ..repr }));
        assert!(!s.accepts_coalesced_data(&TcpRepr { ack_number: Some(LOCAL_SEQ), ..repr }));
        assert!(!s.accepts_coalesced_data(&TcpRepr { payload: &[0; 4097], ..repr }));
        s.remote_last_seq += 1;
        assert!(s.accepts_coalesced_data(&repr)); // repeated data-bearing ACK, no new evidence
        assert!(s.accepts_coalesced_data(&TcpRepr { ack_number: Some(LOCAL_SEQ + 2), ..repr }));
        assert!(!s.accepts_coalesced_data(&TcpRepr { ack_number: Some(LOCAL_SEQ + 3), ..repr }));
        assert!(!s.accepts_coalesced_data(&TcpRepr { sack_ranges: [Some((2, 3)), None, None], ..repr }));
        s.remote_last_seq = s.remote_last_seq - 1;
        s.set_ack_delay(Some(ACK_DELAY_DEFAULT));
        send(&mut s, Instant::ZERO, &repr);
        assert_eq!(s.recv_queue(), payload.len());
        assert!(s.delayed_ack_expired(Instant::ZERO));
        let mut got = [0; 3000];
        assert_eq!(s.recv_slice(&mut got).unwrap(), got.len());
        assert_eq!(got, payload);
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn coalesced_data_and_repeated_piggyback_ack_match_segmented_delivery() {
        let make = || {
            let mut s = socket_established_with_buffer_sizes(4096, 4096);
            s.state = State::Closed;
            assert!(s.set_fixed_brutal(2_000_000_000, SmartBrutalConfig::default()));
            s.state = State::Established;
            s.remote_has_sack = true;
            s.remote_mss = 1000;
            assert!({let budget=s.send_capacity();s.lab_confirm_irrevocable_sack(budget,8192,true)});
            s.set_ack_delay(Some(ACK_DELAY_DEFAULT));
            assert_eq!(s.send_slice(b"return").unwrap(), 6);
            recv(&mut s, Instant::from_millis(1), |p| assert_eq!(p.unwrap().payload, b"return"));
            s
        };
        let mut aggregate = make();
        let mut split = make();
        let payload = [13u8; 3000];
        let repr = TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 7),
            payload: &payload, ..SEND_TEMPL
        };
        assert!(aggregate.accepts_coalesced_data(&repr));
        send(&mut aggregate, Instant::from_millis(300), &repr);
        for (i, part) in payload.chunks(1000).enumerate() {
            send(&mut split, Instant::from_millis(300), &TcpRepr {
                seq_number: repr.seq_number + i * 1000, payload: part, ..repr
            });
        }
        assert_eq!(aggregate.local_seq_no, split.local_seq_no);
        assert_eq!(aggregate.tx_queued(), 0);
        assert_eq!(aggregate.tx_queued(), split.tx_queued());
        assert_eq!(aggregate.local_rx_dup_acks, split.local_rx_dup_acks);
        assert_eq!(aggregate.lab_brutal_snap(), split.lab_brutal_snap());
        assert_eq!(aggregate.recv_queue(), split.recv_queue());
        assert_eq!(aggregate.delayed_ack_expired(Instant::from_millis(300)), split.delayed_ack_expired(Instant::from_millis(300)));
        let mut a = [0; 3000]; let mut b = [0; 3000];
        assert_eq!(aggregate.recv_slice(&mut a).unwrap(), 3000);
        assert_eq!(split.recv_slice(&mut b).unwrap(), 3000);
        assert_eq!(a, b);
        assert_eq!(a, payload);
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn brutal_ack_batch_never_delays_gap_feedback() {
        for irrevocable in [false, true] {
            let mut s = socket_established_with_buffer_sizes(4096, 4096);
            s.state = State::Closed;
            assert!(s.set_fixed_brutal(500_000_000, SmartBrutalConfig::default()));
            s.state = State::Established;
            s.remote_has_sack = true;
            s.remote_mss = 1000;
            if irrevocable {
                let budget = s.send_capacity();
                assert!(s.lab_confirm_irrevocable_sack(budget,8192,true));
            }
            assert_eq!(s.controlled_peer_sack_active(), irrevocable);
            s.rtte.sample(300);
            s.set_ack_delay(Some(ACK_DELAY_DEFAULT));
            let payload = [7; 1000];
            let repr = TcpRepr {
                seq_number: REMOTE_SEQ + 1, ack_number: Some(LOCAL_SEQ + 1),
                payload: &payload, ..SEND_TEMPL
            };
            assert!(send(&mut s, Instant::from_micros(0), &repr).is_none());
            assert!(send(&mut s, Instant::from_micros(100), &TcpRepr {
                seq_number: repr.seq_number + 1000, ..repr
            }).is_none());
            assert!(!s.delayed_ack_expired(Instant::from_micros(499)));
            assert!(s.delayed_ack_expired(Instant::from_micros(500)));
            let gap = send(&mut s, Instant::from_micros(200), &TcpRepr {
                seq_number: repr.seq_number + 3000, ..repr
            }).unwrap();
            assert_eq!(gap.ack_number, Some(repr.seq_number + 2000));
            assert!(gap.sack_ranges[0].is_some());
            let fill = send(&mut s, Instant::from_micros(250), &TcpRepr {
                seq_number: repr.seq_number + 2000, ..repr
            }).unwrap();
            assert_eq!(fill.ack_number, Some(repr.seq_number + 4000));
            assert!(!s.recovery_work_pending());
            let mut data = [0; 4000];
            assert_eq!(s.recv_slice(&mut data), Ok(4000));
            assert_eq!(data, [7; 4000]);
        }
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn controlled_fin_probe_does_not_wait_for_payload_rto_backoff() {
        let mut s = socket_established_with_buffer_sizes(4096, 4096);
        s.state = State::Closed;
        assert!(s.set_fixed_brutal(500_000_000, SmartBrutalConfig::default()));
        s.state = State::Established;
        s.remote_has_sack = true;
        assert!({let budget=s.send_capacity();s.lab_confirm_irrevocable_sack(budget,8192,true)});
        s.rtte.sample(300);
        s.rtte.rto = 60_000; // prior ambiguous payload recoveries backed off the RTO
        s.close();
        let fin = |packet: Result<TcpRepr<'_>, ()>| {
            let p = packet.unwrap();
            assert_eq!(p.control, TcpControl::Fin);
            assert_eq!(p.seq_number, LOCAL_SEQ + 1);
            assert!(p.payload.is_empty());
        };
        recv(&mut s, Instant::from_millis(1), fin);
        assert_eq!(s.timer.poll_at(), PollAt::Time(Instant::from_millis(60_001)));
        assert_eq!(s.lab_fin_probe_deadline(), Some(Instant::from_millis(601)));
        assert_eq!(s.socket.poll_at(&mut s.cx), PollAt::Time(Instant::from_millis(601)));
        recv_nothing!(s, time 600);
        recv(&mut s, Instant::from_millis(601), fin);
        assert_eq!(s.lab_fin_probe_deadline(), None);
        assert_eq!(s.timer.poll_at(), PollAt::Time(Instant::from_millis(60_001)));
        recv_nothing!(s, time 602);
        // If the additional probe also disappears, the original normal FIN
        // retransmit still fires without any modification to its deadline.
        recv(&mut s, Instant::from_millis(60_001), fin);
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn smart_brutal_manual_path_prime_is_connection_local() {
        let mut s=socket_established();
        s.state=State::Closed;
        assert!(s.set_smart_brutal(SmartBrutalConfig::default()));
        s.state=State::Established;
        assert!(s.prime_brutal_path_history(200_000_000));
        assert_eq!(s.lab_brutal_snap().unwrap()[0],180_000_000);
        assert!(!s.prime_brutal_path_history(200_000_000));
        s.reset();
        assert_eq!(s.lab_brutal_snap().unwrap()[0],40_000_000);
        // A new manually supplied peak must not be compared with that of the old path.
        s.state=State::Established;
        assert!(s.prime_brutal_path_history(60_000_000));
        assert_eq!(s.lab_brutal_snap().unwrap()[0],54_000_000);
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn smart_brutal_manual_prime_does_not_restart_an_idle_used_connection() {
        let mut s=socket_established();
        s.state=State::Closed;
        assert!(s.set_smart_brutal(SmartBrutalConfig::default()));
        s.state=State::Established;
        s.remote_has_sack=true;
        s.remote_mss=8;
        s.send_slice(b"12345678").unwrap();
        let base=LOCAL_SEQ+1;
        let peer=REMOTE_SEQ+1;
        recv!(s,time 1,Ok(TcpRepr{seq_number:base,ack_number:Some(peer),payload:b"12345678",..RECV_TEMPL}));
        send!(s,time 301,TcpRepr{seq_number:peer,ack_number:Some(base+8),..SEND_TEMPL});
        assert_eq!(s.tx_queued(),0);
        assert_eq!(s.flight_size(),0);
        assert!(!s.prime_brutal_path_history(500_000_000));
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn smart_brutal_automatically_seeds_active_and_passive_connections_from_path() {
        let mut s = socket_with_buffer_sizes(4096, 4096);
        assert!(s.set_smart_brutal(SmartBrutalConfig::default()));
        let local: IpAddress = LOCAL_ADDR.into();
        let remote: IpAddress = REMOTE_ADDR.into();
        s.cx.remember_brutal_path_bandwidth(local, remote, 200_000_000);
        s.cx.remember_brutal_path_bandwidth(local, remote, 20_000_000);
        assert_eq!(s.cx.brutal_path_bandwidth(local, remote), Some(200_000_000));
        assert_eq!(s.cx.brutal_path_bandwidth(remote, local), None);

        s.socket.connect(&mut s.cx, (remote, 9000), (local, 12345)).unwrap();
        assert_eq!(s.lab_brutal_snap().unwrap()[0], 180_000_000);
        // Resetting/reusing a socket for an unrelated destination must never
        // carry the previous automatically learned path into its startup.
        s.socket.reset();
        assert_eq!(s.lab_brutal_snap().unwrap()[0], 40_000_000);
        s.listen(LOCAL_PORT).unwrap();
        send(&mut s, Instant::from_millis(1), &TcpRepr {
            control: TcpControl::Syn,
            seq_number: REMOTE_SEQ,
            ack_number: None,
            ..SEND_TEMPL
        });
        assert_eq!(s.state(), State::SynReceived);
        assert_eq!(s.lab_brutal_snap().unwrap()[0], 180_000_000);
        // A separate socket with the same interface context shares the peak.
        let mut other = Socket::new(SocketBuffer::new(vec![0;4096]), SocketBuffer::new(vec![0;4096]));
        assert!(other.set_smart_brutal(SmartBrutalConfig::default()));
        other.connect(&mut s.cx, (remote, 9001), (local, 12346)).unwrap();
        assert_eq!(other.lab_brutal_snap().unwrap()[0], 180_000_000);
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn smart_brutal_explicit_test_overrides_do_not_keep_old_defaults() {
        let mut s = Socket::new(SocketBuffer::new(vec![0; 4096]), SocketBuffer::new(vec![0; 4096]));
        assert!(s.set_smart_brutal(SmartBrutalConfig::default()));
        assert!(s.set_smart_brutal(SmartBrutalConfig {
            phase_pacing: false, repair_copies: false,
            fallback_bps: 35_000_000, ..SmartBrutalConfig::default()
        }));
        assert!(!s.lab_pacer.phase && !s.lab_pacer.elapsed_credit);
        assert_eq!(s.qtcp_sack_span,Some(6144));
        assert!(s.lab_second_copy_probability_inputs().is_none());
        assert!(s.lab_mature.as_ref().unwrap().copy_loss_feedback.is_none());
        assert_eq!(s.lab_brutal_snap().unwrap()[0], 35_000_000);
    }

    #[cfg(feature = "repair-fec-experiment")]
    #[test]
    fn recovered_batch_cannot_advance_unemitted_advertised_window() {
        let mut s = socket_established(); s.state=State::Closed;
        assert!(s.set_smart_brutal(SmartBrutalConfig::default()));
        s.state=State::Established; s.remote_has_sack=true;
        let cap=s.send_capacity(); assert!(s.lab_confirm_irrevocable_sack(cap,cap*2,true));
        let base=REMOTE_SEQ+1; s.remote_seq_no=base; s.remote_last_ack=Some(base); s.remote_last_win=8; s.remote_win_shift=0;
        let control=TcpRepr{seq_number:base+1000,ack_number:None,..SEND_TEMPL};
        let ip=IpReprIpvX(IpvXRepr {src_addr:REMOTE_ADDR,dst_addr:LOCAL_ADDR,next_header:IpProtocol::Tcp,payload_len:control.buffer_len(),hop_limit:64});
        assert_eq!(s.admit_fec_recovered_range(Instant::ZERO,&ip,&control,base,b"abcd"),Some(4));
        assert_eq!(s.remote_last_ack,Some(base)); assert_eq!(s.remote_last_win,8);
        assert_eq!(s.admit_fec_recovered_range(Instant::ZERO,&ip,&control,base+8,b"ijkl"),None);
        assert_eq!(s.ack_reply(&ip,&control).1.ack_number,Some(base+4));
        assert_eq!(s.admit_fec_recovered_range(Instant::ZERO,&ip,&control,base+8,b"ijkl"),Some(4));
    }

    #[cfg(feature = "repair-fec-experiment")]
    #[test]
    fn fec_wire_recovery_enters_only_real_socket_receive_holes() {
        use qtcp_repair_fec_experiment::wire::{Receiver, encode_group};
        for base in [REMOTE_SEQ + 1, TcpSeqNumber(-3), TcpSeqNumber(i32::MAX - 3)] {
            let mut s = socket_established();
            s.state = State::Closed;
            assert!(s.set_smart_brutal(SmartBrutalConfig::default()));
            s.state = State::Established;
            s.remote_has_sack = true;
            let cap = s.send_capacity();
            assert!(s.lab_confirm_irrevocable_sack(cap, cap * 2, true));
            s.remote_seq_no = base;
            s.remote_last_ack = Some(base);
            let ack = s.local_seq_no;
            // Normal repair for source 1 arrives, source 0 is lost again.
            let normal = send(
                &mut s,
                Instant::ZERO,
                &TcpRepr {
                    seq_number: base + 4,
                    ack_number: Some(ack),
                    payload: b"efgh",
                    ..SEND_TEMPL
                },
            )
            .unwrap();
            assert_eq!(normal.ack_number, Some(base));
            let frames = encode_group(1, &[(0, b"abcd"), (4, b"efgh")], 1, 1460).unwrap();
            let mut rx = Receiver::new(2, 10, 1460);
            rx.accept(0, &frames[0], |d| d.offset < 8).unwrap();
            assert_eq!(s.fec_rx_source(base, 8), None); // hole must not read uninitialized storage
            assert_eq!(s.fec_rx_source(base + 4, 4), Some(b"efgh".to_vec()));
            let candidate = rx
                .recover(0, 1, |d| {
                    s.fec_rx_source(base + d.offset as usize, usize::from(d.len))
                })
                .unwrap()
                .unwrap();
            assert_eq!(candidate.len(), 1);
            let control = TcpRepr {
                seq_number: base + 1000,
                ack_number: Some(ack + 1000),
                payload: &frames[0],
                ..SEND_TEMPL
            };
            let ip = IpReprIpvX(IpvXRepr {
                src_addr: REMOTE_ADDR,
                dst_addr: LOCAL_ADDR,
                next_header: IpProtocol::Tcp,
                payload_len: control.buffer_len(),
                hop_limit: 64,
            });
            let tx_before = s.local_seq_no;
            let out = s
                .admit_fec_recovered(
                    Instant::ZERO,
                    &ip,
                    &control,
                    base + candidate[0].offset as usize,
                    &candidate[0].bytes,
                )
                .unwrap()
                .1;
            assert_eq!(out.ack_number, Some(base + 8));
            assert_eq!(s.local_seq_no, tx_before); // never processed the parity's forged ACK
            assert_eq!(s.fec_rx_source(base + 2, 6), Some(b"cdefgh".to_vec()));
            assert!(
                s.admit_fec_recovered(Instant::ZERO, &ip, &control, base, b"WXYZ")
                    .is_none()
            );
            let mut got = [0; 8];
            assert_eq!(s.recv_slice(&mut got), Ok(8));
            assert_eq!(&got, b"abcdefgh");
            assert_eq!(s.fec_rx_source(base, 8), None); // already consumed
            // Partial overlap must not overwrite irrevocably SACKed data.
            send(
                &mut s,
                Instant::from_millis(1),
                &TcpRepr {
                    seq_number: base + 12,
                    ack_number: Some(ack),
                    payload: b"mnop",
                    ..SEND_TEMPL
                },
            );
            let out = s
                .admit_fec_recovered(Instant::ZERO, &ip, &control, base + 8, b"ijklWXYZ")
                .unwrap()
                .1;
            assert_eq!(out.ack_number, Some(base + 16));
            assert_eq!(s.recv_slice(&mut got), Ok(8));
            assert_eq!(&got, b"ijklmnop");
            // Out-of-window and finished streams are ineligible.
            assert!(
                s.admit_fec_recovered(Instant::ZERO, &ip, &control, base + 1000, b"bad")
                    .is_none()
            );
            s.finish_receive();
            assert!(
                s.admit_fec_recovered(Instant::ZERO, &ip, &control, base + 17, b"bad")
                    .is_none()
            );
        }
    }

    #[cfg(feature = "repair-fec-experiment")]
    #[test]
    fn fec_sender_captures_successful_ordinary_repairs_not_new_or_optional_copies() {
        use qtcp_repair_fec_experiment::{Budget, Redundancy, sender::Config};
        let mut s = socket_established();
        let cap = s.send_capacity();
        s.state = State::Closed;
        let config = Config::default();
        assert!(s.set_lab_repair_fec_config(config));
        assert!(s.set_smart_brutal(SmartBrutalConfig::default()));
        s.state = State::Established;
        // TestSocket starts after the handshake; production initializes this
        // at the validated SYN ACK in process().
        s.fec_send.as_mut().unwrap().ack(true, 0);
        s.remote_has_sack = true;
        s.remote_mss = 8;
        s.set_lab_tlp(false);
        s.set_nagle_enabled(false);
        s.rtte.sample(300);
        assert!(s.lab_confirm_irrevocable_sack(cap, cap * 2, true));
        let start = LOCAL_SEQ + 1;
        s.send_slice(b"12345678").unwrap();
        let expect = |s: &mut TestSocket, ms| {
            recv(s, Instant::from_millis(ms), |r| {
                let p = r.unwrap();
                assert_eq!(p.seq_number, start);
                assert_eq!(p.payload, b"12345678");
            })
        };
        expect(&mut s, 1);
        assert_eq!(s.fec_send.as_ref().unwrap().batches.pending_sources(), 0);
        // First failed device dispatch is not a source and does not move the
        // ordinary timer merely to wait for a batch.
        s.cx.set_now(Instant::from_millis(1001));
        assert_eq!(
            s.socket.dispatch(&mut s.cx, |_, _, (_, p)| {
                assert_eq!(p.payload, b"12345678");
                Err(())
            }),
            Err(())
        );
        assert_eq!(s.fec_send.as_ref().unwrap().batches.pending_sources(), 0);
        expect(&mut s, 1001);
        let timer_after = s.timer;
        assert!(
            s.take_lab_repair_fec_batch(Instant::from_millis(1009))
                .is_none()
        );
        let b = s
            .take_lab_repair_fec_batch(Instant::from_millis(1010))
            .unwrap();
        assert_eq!(b.sources[0].offset, 0);
        assert_eq!(b.sources[0].payload, b"12345678");
        let (p, _) = b
            .prepare(
                config,
                0.1,
                1500,
                56,
                Budget {
                    extra_packets: 8,
                    extra_wire_bytes: 8000,
                },
            )
            .unwrap();
        assert!(p.meets_goals);
        assert_eq!(p.redundancy, Redundancy::Copies(vec![3]));
        assert_eq!(s.timer, timer_after);
        expect(&mut s, 3001);
        expect(&mut s, 3009); // legacy optional copy is NOT another source
        assert_eq!(s.fec_send.as_ref().unwrap().batches.pending_sources(), 1);
        let b = s
            .take_lab_repair_fec_batch(Instant::from_millis(3010))
            .unwrap();
        let (p, _) = b
            .prepare(
                config,
                0.1,
                1500,
                56,
                Budget {
                    extra_packets: 8,
                    extra_wire_bytes: 8000,
                },
            )
            .unwrap();
        assert_eq!(p.redundancy, Redundancy::Copies(vec![3])); // same target again
        assert_eq!(s.fec_send.as_ref().unwrap().batches.pending_sources(), 0);
        send!(s,time 3309,TcpRepr{seq_number:REMOTE_SEQ+1,ack_number:Some(start+8),..SEND_TEMPL});
        assert_eq!(s.fec_send.as_ref().unwrap().ack_offset, Some(8));
    }

    #[cfg(feature = "repair-fec-experiment")]
    #[test]
    fn fec_sender_batches_two_actual_rack_repairs_without_waiting() {
        use qtcp_repair_fec_experiment::{
            Budget, Redundancy,
            sender::{Config, Extra},
            wire::Receiver,
        };
        let mut s = socket_established_with_buffer_sizes(8192, 8192);
        let cap = s.send_capacity();
        s.state = State::Closed;
        let config = Config {
            max_sources: 2,
            ..Config::default()
        };
        assert!(s.set_lab_repair_fec_config(config));
        assert!(s.set_fixed_brutal(100_000_000, SmartBrutalConfig::default()));
        s.state = State::Established;
        s.fec_send.as_mut().unwrap().ack(true, 0);
        s.remote_has_sack = true;
        s.remote_mss = 1200;
        s.remote_win_len = 8192;
        s.set_lab_tlp(false);
        s.set_nagle_enabled(false);
        s.set_lab_pacing(LabPacing::Disabled);
        s.rtte.sample(300);
        assert!(s.lab_confirm_irrevocable_sack(cap, cap * 2, true));
        s.lab_sparse_tx.as_mut().unwrap().set_block_size(1200);
        let start = LOCAL_SEQ + 1;
        let peer = REMOTE_SEQ + 1;
        let bytes: alloc::vec::Vec<u8> = (0..3600)
            .map(|i| ((i * 71 + i / 1200 * 13) % 251) as u8)
            .collect();
        s.send_slice(&bytes).unwrap();
        for (i, t) in [1, 2, 100].into_iter().enumerate() {
            recv(&mut s, Instant::from_millis(t), |r| {
                let p = r.unwrap();
                assert_eq!(p.seq_number, start + i * 1200);
                assert_eq!(p.payload, &bytes[i * 1200..(i + 1) * 1200]);
            });
        }
        assert_eq!(s.fec_send.as_ref().unwrap().batches.pending_sources(), 0);
        send!(s,time 400,TcpRepr{seq_number:peer,ack_number:Some(start),window_len:8192,
            sack_ranges:[Some(((start+2400).0 as u32,(start+3600).0 as u32)),None,None],..SEND_TEMPL});
        for i in 0..2 {
            recv(&mut s, Instant::from_millis(400), |r| {
                let p = r.unwrap();
                assert_eq!(p.seq_number, start + i * 1200);
                assert_eq!(p.payload, &bytes[i * 1200..(i + 1) * 1200]);
            });
        }
        let b = s
            .take_lab_repair_fec_batch(Instant::from_millis(400))
            .unwrap();
        assert_eq!(b.sources.len(), 2);
        let id = b.id;
        assert_eq!(b.sources[0].payload, &bytes[..1200]);
        assert_eq!(b.sources[1].payload, &bytes[1200..2400]);
        assert_eq!(b.sources[1].offset, 1200);
        let (plan, extra) = b
            .prepare(
                config,
                0.1,
                1500,
                56,
                Budget {
                    extra_packets: 16,
                    extra_wire_bytes: 24000,
                },
            )
            .unwrap();
        assert!(plan.meets_goals);
        assert!(matches!(plan.redundancy, Redundancy::ClassicGf8 { .. }));
        // Peer receives the earlier SACKed original and the second normal
        // repair; the first repair is lost again. Exercise serialized GF8
        // parity and the real socket RX ring, without a network carrier yet.
        let mut r = socket_established_with_buffer_sizes(8192, 8192);
        r.state = State::Closed;
        assert!(r.set_smart_brutal(SmartBrutalConfig::default()));
        r.state = State::Established;
        r.remote_has_sack = true;
        assert!(r.lab_confirm_irrevocable_sack(8192, 16384, true));
        r.remote_seq_no = start;
        r.remote_last_ack = Some(start);
        r.remote_last_win = 8192;
        let rack = r.local_seq_no;
        send(
            &mut r,
            Instant::from_millis(400),
            &TcpRepr {
                seq_number: start + 2400,
                ack_number: Some(rack),
                payload: &bytes[2400..],
                ..SEND_TEMPL
            },
        );
        send(
            &mut r,
            Instant::from_millis(700),
            &TcpRepr {
                seq_number: start + 1200,
                ack_number: Some(rack),
                payload: &bytes[1200..2400],
                ..SEND_TEMPL
            },
        );
        let mut rx = Receiver::new(2, 100, 1444);
        let mut report = None;
        for item in &extra {
            if let Extra::Parity { frame, .. } = item {
                rx.accept(0, frame, |d| d.offset + u64::from(d.len) <= 3600)
                    .unwrap();
                if let Some(recovered) = rx
                    .recover(1, id, |d| {
                        r.fec_rx_source(start + d.offset as usize, usize::from(d.len))
                    })
                    .unwrap()
                {
                    for got in recovered {
                        let ctrl = TcpRepr {
                            seq_number: start + 1_000_000,
                            ack_number: Some(rack + 1_000_000),
                            payload: frame,
                            ..SEND_TEMPL
                        };
                        let ip = IpReprIpvX(IpvXRepr {
                            src_addr: REMOTE_ADDR,
                            dst_addr: LOCAL_ADDR,
                            next_header: IpProtocol::Tcp,
                            payload_len: ctrl.buffer_len(),
                            hop_limit: 64,
                        });
                        report = r
                            .admit_fec_recovered(
                                Instant::ZERO,
                                &ip,
                                &ctrl,
                                start + got.offset as usize,
                                &got.bytes,
                            )
                            .map(|(_, p, _)| p);
                    }
                    break;
                }
            }
        }
        assert_eq!(report.unwrap().ack_number, Some(start + 3600));
        let mut got = alloc::vec![0;3600];
        assert_eq!(r.recv_slice(&mut got), Ok(3600));
        assert_eq!(got, bytes);
        send!(s,time 701,TcpRepr{seq_number:peer,ack_number:Some(start+3600),window_len:8192,..SEND_TEMPL});
        assert_eq!(s.send_queue(), 0);
    }

    #[cfg(feature = "repair-fec-experiment")]
    #[test]
    fn fec_sliding_socket_stages_actual_rack_and_online_receiver_recovers() {
        use qtcp_repair_fec_experiment::{
            Budget,
            sender::{Config, Extra, sliding::SlidingConfig},
            wire::sliding::{Limits, OnlineReceiver},
        };
        let mut s = socket_established_with_buffer_sizes(8192, 8192);
        let cap = s.send_capacity();
        s.state = State::Closed;
        let config = SlidingConfig {
            batch: Config {
                max_sources: 2,
                ..Config::default()
            },
            window_sources: 4,
            reference_sources: 4,
            independent_batches: false,
        };
        assert!(s.set_lab_sliding_repair_fec_config(config));
        assert!(s.set_fixed_brutal(100_000_000, SmartBrutalConfig::default()));
        s.state = State::Established;
        s.fec_send.as_mut().unwrap().ack(true, 0);
        s.remote_has_sack = true;
        s.remote_mss = 960;
        s.remote_win_len = 8192;
        s.set_lab_tlp(false);
        s.set_nagle_enabled(false);
        s.set_lab_pacing(LabPacing::Disabled);
        s.rtte.sample(300);
        assert!(s.lab_confirm_irrevocable_sack(cap, cap * 2, true));
        s.lab_sparse_tx.as_mut().unwrap().set_block_size(960);
        let start = LOCAL_SEQ + 1;
        let peer = REMOTE_SEQ + 1;
        let data: alloc::vec::Vec<u8> = (0..2880)
            .map(|i| ((i * 71 + i / 960 * 13) % 251) as u8)
            .collect();
        s.send_slice(&data).unwrap();
        for (i, t) in [1, 2, 100].into_iter().enumerate() {
            recv(&mut s, Instant::from_millis(t), |r| {
                assert_eq!(r.unwrap().payload, &data[i * 960..(i + 1) * 960])
            });
        }
        send!(s,time 400,TcpRepr{seq_number:peer,ack_number:Some(start),window_len:8192,sack_ranges:[Some(((start+1920).0 as u32,(start+2880).0 as u32)),None,None],..SEND_TEMPL});
        for i in 0..2 {
            recv(&mut s, Instant::from_millis(400), |r| {
                assert_eq!(r.unwrap().payload, &data[i * 960..(i + 1) * 960])
            });
        }
        let budget = Budget {
            extra_packets: 12,
            extra_wire_bytes: 18000,
        };
        assert!(
            s.take_lab_repair_fec_batch(Instant::from_millis(400))
                .is_none()
        );
        let prepared = s
            .take_lab_sliding_repair_fec_packets(Instant::from_millis(400), 0.1, 1500, 56, budget)
            .unwrap()
            .unwrap();
        assert!(!prepared.packets.is_empty());
        assert_eq!(
            s.fec_send
                .as_ref()
                .unwrap()
                .rolling
                .as_ref()
                .unwrap()
                .confirmed_rows(),
            0
        );
        // Simulate first ordinary repair lost; second and third sources live
        // in real RX ring/assembler. Feed real encoded parity through online
        // decoder and gap-only socket admission, not through TCP ACK parsing.
        let mut r = socket_established_with_buffer_sizes(8192, 8192);
        r.state = State::Closed;
        assert!(r.set_smart_brutal(SmartBrutalConfig::default()));
        r.state = State::Established;
        r.remote_has_sack = true;
        assert!(r.lab_confirm_irrevocable_sack(8192, 16384, true));
        r.remote_seq_no = start;
        r.remote_last_ack = Some(start);
        r.remote_last_win = 8192;
        let rack = r.local_seq_no;
        send(
            &mut r,
            Instant::from_millis(700),
            &TcpRepr {
                seq_number: start + 960,
                ack_number: Some(rack),
                payload: &data[960..],
                ..SEND_TEMPL
            },
        );
        let mut rx = OnlineReceiver::new(Limits {
            max_groups: 8,
            max_sources: 32,
            ttl_ticks: 100,
            max_frame: 1444,
        });
        let mut report = None;
        for (extra, index) in prepared.packets.iter().zip(&prepared.indices) {
            let Extra::Parity { frame, .. } = extra else {
                panic!("expected parity")
            };
            assert!(s.confirm_lab_sliding_repair_fec_parity(prepared.generation, index.unwrap()));
            for got in rx
                .accept(
                    1,
                    frame,
                    |d| d.offset + u64::from(d.len) <= 2880,
                    |d| r.fec_rx_source(start + d.offset as usize, usize::from(d.len)),
                )
                .unwrap()
            {
                let ctrl = TcpRepr {
                    seq_number: start + 1_000_000,
                    ack_number: Some(rack + 1_000_000),
                    payload: frame,
                    ..SEND_TEMPL
                };
                let ip = IpReprIpvX(IpvXRepr {
                    src_addr: REMOTE_ADDR,
                    dst_addr: LOCAL_ADDR,
                    next_header: IpProtocol::Tcp,
                    payload_len: ctrl.buffer_len(),
                    hop_limit: 64,
                });
                report = r
                    .admit_fec_recovered(
                        Instant::ZERO,
                        &ip,
                        &ctrl,
                        start + got.offset as usize,
                        &got.bytes,
                    )
                    .map(|(_, p, _)| p);
            }
        }
        assert_eq!(report.unwrap().ack_number, Some(start + 2880));
        let mut got = alloc::vec![0;2880];
        assert_eq!(r.recv_slice(&mut got), Ok(2880));
        assert_eq!(got, data);
        send!(s,time 701,TcpRepr{seq_number:peer,ack_number:Some(start+2880),window_len:8192,..SEND_TEMPL});
        assert_eq!(s.send_queue(), 0);
        assert_eq!(
            s.fec_send
                .as_ref()
                .unwrap()
                .rolling
                .as_ref()
                .unwrap()
                .window_len(),
            0
        );
    }

    #[cfg(feature = "repair-fec-experiment")]
    #[test]
    fn fec_confirmed_gap_cache_rechecks_real_partial_ordinary_admission() {
        use qtcp_repair_fec_experiment::wire::encode_group;
        let key = [0x41;32];
        let mut r=socket_established_with_buffer_sizes(8192,8192);
        r.state=State::Closed;
        assert!(r.set_lab_fec_carrier(Default::default(),key,0.1));
        assert!(r.set_fixed_brutal(100_000_000,SmartBrutalConfig::default()));
        assert!(r.set_experimental_traditional_sack());
        assert!(r.set_lab_fec_peeling_receiver(true));
        assert!(r.set_lab_fec_confirmed_gap_cache(true));
        r.state=State::Established;
        r.remote_has_sack=true;
        let start=REMOTE_SEQ+1;
        let peer=LOCAL_SEQ+1;
        r.remote_seq_no=start;
        r.remote_last_ack=Some(start);
        r.remote_last_win=8192;
        r.fec_carrier.as_mut().unwrap().start(peer,start);
        let frames=encode_group(1,&[(0,b"abcdefgh"),(8,b"ijklmnop"),(16,b"qrstuvwx")],2,1444).unwrap();
        for (i,frame) in frames.iter().enumerate() {
            let mut authenticated=b"qtcp-fec-lab-v1".to_vec();
            authenticated.extend_from_slice(&start.0.to_be_bytes());
            authenticated.extend_from_slice(&peer.0.to_be_bytes());
            authenticated.extend_from_slice(frame);
            let mac=ring::hmac::sign(&ring::hmac::Key::new(ring::hmac::HMAC_SHA256,&key),&authenticated);
            let mut payload=frame.clone();payload.extend_from_slice(mac.as_ref());
            assert!(send(&mut r,Instant::from_millis(i as i64+1),&TcpRepr{
                control:TcpControl::Fec,seq_number:start,ack_number:None,window_len:0,payload:&payload,..SEND_TEMPL
            }).is_none());
        }
        assert_eq!(r.lab_fec_source_stats().unwrap()[2],3);
        assert_eq!(r.lab_fec_confirmed_gap_stats(),Some((3,3)));
        let _=send(&mut r,Instant::from_millis(3),&TcpRepr{
            seq_number:start,ack_number:Some(peer),payload:b"abcd",..SEND_TEMPL
        });
        assert_eq!(r.lab_fec_source_stats().unwrap()[2],4);
        assert_eq!(r.lab_fec_confirmed_gap_stats(),Some((3,3)));
        let ack=send(&mut r,Instant::from_millis(4),&TcpRepr{
            seq_number:start+4,ack_number:Some(peer),payload:b"efgh",..SEND_TEMPL
        }).unwrap();
        assert_eq!(ack.ack_number,Some(start+24));
        assert_eq!(r.lab_fec_carrier_stats().unwrap()[4],16);
        assert_eq!(r.lab_fec_confirmed_gap_stats(),Some((3,0)));
        let mut out=[0;24];
        assert_eq!(r.recv_slice(&mut out),Ok(24));
        assert_eq!(&out,b"abcdefghijklmnopqrstuvwx");
    }

    #[cfg(feature = "repair-fec-experiment")]
    #[test]
    fn fec_authenticated_carrier_serialized_packets_recover_real_rack_gap() {
        use crate::phy::ChecksumCapabilities;
        use crate::wire::TcpPacket;
        use qtcp_repair_fec_experiment::sender::{Config, sliding::SlidingConfig};
        let key = [0x77; 32];
        let config = SlidingConfig {
            batch: Config {
                max_sources: 2,
                ..Config::default()
            },
            window_sources: 4,
            reference_sources: 4,
            independent_batches: false,
        };
        let start = LOCAL_SEQ + 1;
        let peer = REMOTE_SEQ + 1;
        let make = || {
            let mut s = socket_established_with_buffer_sizes(8192, 8192);
            s.state = State::Closed;
            assert!(s.set_lab_fec_carrier(config, key, 0.1));
            assert!(s.set_fixed_brutal(
                100_000_000,
                SmartBrutalConfig {
                    repair_copies: false,
                    ..SmartBrutalConfig::default()
                }
            ));
            assert!(s.set_experimental_traditional_sack());
            s.state = State::Established;
            s.fec_send.as_mut().unwrap().ack(true, 0);
            s.remote_has_sack = true;
            s.remote_mss = 960;
            s.remote_win_len = 8192;
            s.set_lab_tlp(false);
            s.set_nagle_enabled(false);
            s.set_lab_pacing(LabPacing::Disabled);
            s.rtte.sample(300);
            assert!(!s.controlled_peer_sack_active());
            s
        };
        let mut s = make();
        s.fec_carrier.as_mut().unwrap().start(start, peer);
        let mut r = make();
        r.local_seq_no = peer;
        r.remote_last_seq = peer;
        r.remote_seq_no = start;
        r.remote_last_ack = Some(start);
        r.remote_last_win = 8192;
        r.fec_carrier.as_mut().unwrap().start(peer, start);
        use crate::storage::experimental_payload::{
            RamBackend, Store, rx, tx,
            worker::{Pending, Worker},
        };
        let worker = || {
            Worker::spawn(
                Store::new(RamBackend::new(16384).unwrap()),
                Pending {
                    ops: 4,
                    bytes: 16384,
                },
            )
            .unwrap()
        };
        assert!(
            s.enable_experimental_tiered_tx(
                tx::TxQueue::new(
                    tx::Config {
                        logical_bytes: 8192,
                        hot_bytes: 8192,
                        block_bytes: 4096,
                        delay_threshold_ms: 10
                    },
                    worker()
                )
                .unwrap()
            )
        );
        assert!(
            r.enable_experimental_tiered_rx(
                rx::RxQueue::new(
                    rx::Config {
                        logical_bytes: 8192,
                        block_bytes: 1024,
                        delay_ms: 10
                    },
                    worker()
                )
                .unwrap()
            )
        );
        let data: alloc::vec::Vec<u8> = (0..2880)
            .map(|i| ((i * 71 + i / 960 * 13) % 251) as u8)
            .collect();
        s.send_slice(&data).unwrap();
        for (i, t) in [1, 2, 100].into_iter().enumerate() {
            recv(&mut s, Instant::from_millis(t), |r| {
                assert_eq!(r.unwrap().payload, &data[i * 960..(i + 1) * 960])
            });
        }
        send!(s,time 400,TcpRepr{seq_number:peer,ack_number:Some(start),window_len:8192,sack_ranges:[Some(((start+1920).0 as u32,(start+2880).0 as u32)),None,None],..SEND_TEMPL});
        for i in 0..2 {
            recv(&mut s, Instant::from_millis(400), |r| {
                assert_eq!(r.unwrap().payload, &data[i * 960..(i + 1) * 960])
            });
        }
        send(
            &mut r,
            Instant::from_millis(700),
            &TcpRepr {
                seq_number: start + 960,
                ack_number: Some(peer),
                payload: &data[960..],
                ..SEND_TEMPL
            },
        );
        assert_eq!(r.fec_rx_source(start + 960, 960).unwrap(), data[960..1920]);
        assert!(r.fec_rx_source(start + 959, 961).is_none());
        assert_eq!(s.send_queue(), 2880);
        let timer_before = s.timer;
        let sent_before = s.remote_last_seq;
        let mut payload = alloc::vec![];
        let mut seq = TcpSeqNumber(0);
        recv(&mut s, Instant::from_millis(401), |p| {
            let p = p.unwrap();
            assert_eq!(p.control, TcpControl::Fec);
            assert_eq!(p.ack_number, None);
            assert_eq!(p.segment_len(), 0);
            payload = p.payload.to_vec();
            seq = p.seq_number;
        });
        assert_eq!(s.timer, timer_before);
        assert_eq!(s.remote_last_seq, sent_before);
        assert_eq!(s.lab_fec_carrier_stats().unwrap()[0], 1);
        let ctrl = TcpRepr {
            control: TcpControl::Fec,
            seq_number: seq,
            ack_number: None,
            window_len: 0,
            payload: &payload,
            ..SEND_TEMPL
        };
        let src: IpAddress = REMOTE_ADDR.into();
        let dst: IpAddress = LOCAL_ADDR.into();
        let caps = ChecksumCapabilities::default();
        let mut wire = alloc::vec![0;ctrl.buffer_len()];
        ctrl.emit(&mut TcpPacket::new_unchecked(&mut wire), &src, &dst, &caps);
        // Recompute checksum after corrupting a tag byte: authentication, not
        // the TCP checksum, must still reject it without acknowledging data.
        let mut bad = payload.clone();
        *bad.last_mut().unwrap() ^= 1;
        let invalid = TcpRepr {
            payload: &bad,
            ..ctrl
        };
        assert!(send(&mut r, Instant::from_millis(701), &invalid).is_none());
        assert_eq!(r.recv_queue(), 0);
        // A middlebox stripping the reserved marker still cannot turn an
        // ACK-less control packet into ordinary established stream data.
        let stripped = TcpRepr {
            control: TcpControl::None,
            ..ctrl
        };
        assert!(send(&mut r, Instant::from_millis(701), &stripped).is_none());
        assert_eq!(r.recv_queue(), 0);
        let packet = TcpPacket::new_checked(&wire).unwrap();
        let parsed = TcpRepr::parse(&packet, &src, &dst, &caps).unwrap();
        assert_eq!(parsed.control, TcpControl::Fec);
        assert_eq!(parsed.segment_len(), 0);
        let ack = send(&mut r, Instant::from_millis(702), &parsed).unwrap();
        assert_eq!(ack.ack_number, Some(start + 2880));
        assert_eq!(r.lab_fec_carrier_stats().unwrap()[4], 960);
        let mut got = alloc::vec![0;2880];
        for chunk in got.chunks_mut(1024) {
            assert_eq!(r.recv_slice(chunk), Ok(chunk.len()));
        }
        assert_eq!(got, data);
        send!(s,time 703,TcpRepr{seq_number:peer,ack_number:Some(start+2880),window_len:8192,..SEND_TEMPL});
        assert_eq!(s.send_queue(), 0);
    }

    #[cfg(feature = "repair-fec-experiment")]
    #[test]
    fn fec_interleave_in_traditional_sack_keeps_ordinary_first_and_does_not_wait_for_batch() {
        use qtcp_repair_fec_experiment::sender::{Config,sliding::SlidingConfig};
        for interleave in [false,true] {
            let mut s=socket_established_with_buffer_sizes(8192,8192); s.state=State::Closed;
            let c=SlidingConfig{batch:Config{max_sources:2,..Config::default()},window_sources:4,reference_sources:4,independent_batches:false};
            assert!(s.set_lab_fec_carrier(c,[8;32],0.1)); assert!(s.set_lab_fec_interleave(interleave));
            assert!(s.set_fixed_brutal(100_000_000,SmartBrutalConfig{repair_copies:false,..SmartBrutalConfig::default()}));
            assert!(s.set_experimental_traditional_sack());
            s.state=State::Established; s.fec_send.as_mut().unwrap().ack(true,0); s.remote_has_sack=true; s.remote_mss=960; s.remote_win_len=8192;
            s.set_lab_tlp(false); s.set_nagle_enabled(false); s.set_lab_pacing(LabPacing::Disabled); s.rtte.sample(300);
            let start=LOCAL_SEQ+1; let peer=REMOTE_SEQ+1; s.fec_carrier.as_mut().unwrap().start(start,peer);
            s.send_slice(&[9;3840]).unwrap();
            for (i,t) in [1,2,3,100].into_iter().enumerate(){recv(&mut s,Instant::from_millis(t),|r|assert_eq!(r.unwrap().seq_number,start+i*960));}
            send!(s,time 400,TcpRepr{seq_number:peer,ack_number:Some(start),window_len:8192,sack_ranges:[Some(((start+2880).0 as u32,(start+3840).0 as u32)),None,None],..SEND_TEMPL});
            for i in 0..2{recv(&mut s,Instant::from_millis(400),|r|{let p=r.unwrap();assert_eq!(p.seq_number,start+i*960);assert_ne!(p.control,TcpControl::Fec);});}
            if interleave {recv(&mut s,Instant::from_millis(400),|r|assert_eq!(r.unwrap().control,TcpControl::Fec));}
            // Even if more parity is ready, next normal repair is still dispatched.
            recv(&mut s,Instant::from_millis(400),|r|{let p=r.unwrap();assert_eq!(p.seq_number,start+1920);assert_ne!(p.control,TcpControl::Fec);});
        }
    }

    #[cfg(feature = "repair-fec-experiment")]
    #[test]
    fn fec_sender_origin_initializes_only_after_valid_handshake_and_reuse() {
        use qtcp_repair_fec_experiment::sender::Config;
        let mut s = socket();
        assert!(s.set_smart_brutal(SmartBrutalConfig::default()));
        assert!(s.set_lab_repair_fec_config(Config::default()));
        s.listen(LISTEN_END).unwrap();
        assert!(s.fec_send.as_ref().unwrap().ack_offset.is_none());
        send!(
            s,
            TcpRepr {
                control: TcpControl::Syn,
                seq_number: REMOTE_SEQ,
                ack_number: None,
                ..SEND_TEMPL
            }
        );
        assert!(s.fec_send.as_ref().unwrap().ack_offset.is_none());
        recv(&mut s, Instant::ZERO, |r| {
            assert_eq!(r.unwrap().control, TcpControl::Syn)
        });
        send!(s,time 1,TcpRepr{seq_number:REMOTE_SEQ+1,ack_number:Some(LOCAL_SEQ+1),..SEND_TEMPL});
        assert_eq!(s.state(), State::Established);
        assert_eq!(s.fec_send.as_ref().unwrap().ack_offset, Some(0));
        s.reset();
        assert!(s.fec_send.as_ref().unwrap().ack_offset.is_none());
        assert_eq!(
            s.fec_send
                .as_ref()
                .unwrap()
                .batches
                .config()
                .repair_success_probability,
            0.9999
        );
    }

    #[cfg(feature = "repair-fec-experiment")]
    #[test]
    fn compact_parity_parts_preserve_full_mss_and_only_confirm_complete_row() {
        use qtcp_repair_fec_experiment::sender::{Config,sliding::SlidingConfig};
        let key=[0x78;32];
        let config=SlidingConfig{batch:Config{max_sources:2,..Config::default()},
            window_sources:4,reference_sources:4,independent_batches:false};
        let start=LOCAL_SEQ+1;let peer=REMOTE_SEQ+1;
        let ip_header=if cfg!(feature="proto-ipv4"){20}else{40};
        let make=||{
            let mut s=socket_established_with_buffer_sizes(8192,8192);
            s.state=State::Closed;
            assert!(s.set_lab_fec_carrier(config,key,0.1));
            assert!(s.fec_mss(s.cx.ip_mtu(),ip_header).is_some());
            assert!(s.set_lab_fec_compact_rows());
            assert_eq!(s.fec_mss(s.cx.ip_mtu(),ip_header),None);
            assert!(s.set_fixed_brutal(100_000_000,SmartBrutalConfig{repair_copies:false,..SmartBrutalConfig::default()}));
            assert!(s.set_experimental_traditional_sack());
            s.state=State::Established;
            s.fec_send.as_mut().unwrap().ack(true,0);
            s.remote_has_sack=true;
            s.remote_mss=s.cx.ip_mtu()-ip_header-TCP_HEADER_LEN;
            s.remote_win_len=8192;
            s.set_lab_tlp(false);s.set_nagle_enabled(false);s.set_lab_pacing(LabPacing::Disabled);s.rtte.sample(300);
            s
        };
        let mut s=make();let width=s.remote_mss;
        let mtu=s.cx.ip_mtu();assert!(width>1000);
        s.fec_carrier.as_mut().unwrap().start(start,peer);
        let mut r=make();r.local_seq_no=peer;r.remote_last_seq=peer;r.remote_seq_no=start;
        r.remote_last_ack=Some(start);r.remote_last_win=8192;r.fec_carrier.as_mut().unwrap().start(peer,start);
        let data:alloc::vec::Vec<u8>=(0..3*width).map(|i|((i*71+i/width*13)%251)as u8).collect();
        assert_eq!(s.send_slice(&data).unwrap(),data.len());
        for (i,t) in [1,2,100].into_iter().enumerate(){
            recv(&mut s,Instant::from_millis(t),|p|assert_eq!(p.unwrap().payload,&data[i*width..(i+1)*width]));
        }
        send!(s,time 400,TcpRepr{seq_number:peer,ack_number:Some(start),window_len:8192,sack_ranges:[Some(((start+2*width).0 as u32,(start+3*width).0 as u32)),None,None],..SEND_TEMPL});
        for i in 0..2{
            recv(&mut s,Instant::from_millis(400),|p|assert_eq!(p.unwrap().payload,&data[i*width..(i+1)*width]));
        }
        send(&mut r,Instant::from_millis(700),&TcpRepr{seq_number:start+width,ack_number:Some(peer),payload:&data[width..],..SEND_TEMPL});
        let timer=s.timer;let frontier=s.remote_last_seq;
        let mut parts=alloc::vec![];let mut seq=TcpSeqNumber(0);
        for i in 0..2{
            recv(&mut s,Instant::from_millis(401),|p|{
                let p=p.unwrap();assert_eq!(p.control,TcpControl::Fec);
                assert_eq!(p.ack_number,None);assert_eq!(p.segment_len(),0);
                assert!(p.buffer_len()+ip_header<=mtu);
                seq=p.seq_number;parts.push(p.payload.to_vec());
            });
            assert_eq!(s.fec_send.as_ref().unwrap().rolling.as_ref().unwrap().confirmed_rows(),i);
        }
        assert_eq!(s.timer,timer);assert_eq!(s.remote_last_seq,frontier);
        assert_eq!(s.lab_fec_carrier_stats().unwrap()[0],2);
        let ctrl=TcpRepr{control:TcpControl::Fec,seq_number:seq,ack_number:None,window_len:0,payload:&parts[1],..SEND_TEMPL};
        assert!(send(&mut r,Instant::from_millis(701),&ctrl).is_none());
        assert_eq!(r.recv_queue(),0);
        let mut bad=parts[0].clone();*bad.last_mut().unwrap()^=1;
        assert!(send(&mut r,Instant::from_millis(702),&TcpRepr{payload:&bad,..ctrl}).is_none());
        let ack=send(&mut r,Instant::from_millis(703),&TcpRepr{payload:&parts[0],..ctrl}).unwrap();
        assert_eq!(ack.ack_number,Some(start+3*width));
        let mut got=alloc::vec![0;data.len()];assert_eq!(r.recv_slice(&mut got).unwrap(),data.len());assert_eq!(got,data);
    }

    #[cfg(feature = "repair-fec-experiment")]
    #[test]
    fn fec_sender_train_split_and_absolute_offset_across_wrap() {
        use qtcp_repair_fec_experiment::sender::{Batcher, Config};
        let mut f = FecSendState {
            batches: Batcher::new(Config {
                max_sources: 2,
                ..Config::default()
            })
            .unwrap(),
            rolling: None,
            ack_offset: Some((1u64 << 32) + 8),
        };
        let base = TcpSeqNumber(-2);
        f.capture(
            Instant::ZERO,
            base,
            base + 8,
            base,
            b"abcdefghijkl",
            4,
            40,
            Some(300_000),
        );
        let b = f.batches.take_ready(0).unwrap();
        assert_eq!(b.sources.len(), 2);
        assert_eq!(b.sources[0].offset, (1u64 << 32) + 8);
        assert_eq!(b.sources[1].offset, (1u64 << 32) + 12);
        assert_eq!(b.sources[1].payload, b"efgh");
        assert_eq!(b.sources[0].wire_bytes, 44);
        f.ack(false, 8);
        assert_eq!(f.ack_offset, Some((1u64 << 32) + 16));
        f.reset();
        assert!(f.ack_offset.is_none());
        assert_eq!(f.batches.pending_sources(), 0);
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn smart_brutal_second_timeout_repair_sends_a_copy_without_fresh_feedback() {
        let mut s = socket_established();
        let cap = s.send_capacity();
        s.state = State::Closed;
        assert!(s.set_smart_brutal(SmartBrutalConfig::default()));
        s.state = State::Established;
        s.remote_has_sack = true;
        s.remote_mss = 8;
        s.set_lab_tlp(false); // Isolate the RTO path from a speculative tail probe.
        s.set_nagle_enabled(false);
        s.rtte.sample(300);
        assert!(s.lab_confirm_irrevocable_sack(cap, cap * 2, true));
        let start = LOCAL_SEQ + 1;
        s.send_slice(b"12345678").unwrap();

        let expect_data = |s: &mut TestSocket, ms| {
            recv(s, Instant::from_millis(ms), |result| {
                let packet = result.expect("dispatch");
                assert_eq!(packet.seq_number, start);
                assert_eq!(packet.payload, b"12345678");
            });
        };
        expect_data(&mut s, 1);       // Drop original.
        expect_data(&mut s, 1_001);   // Drop first normal retransmission.
        assert_eq!(s.lab_recovery_counts()[1], 1);
        assert_eq!(s.lab_every_repair_copy_stats().unwrap()[0], 0);

        expect_data(&mut s, 3_001);   // Drop second normal retransmission.
        assert_eq!(s.lab_recovery_counts()[1], 2);
        assert_eq!(s.lab_copy_loss_feedback(Instant::from_millis(3_001)).unwrap().0, None);
        assert_eq!(s.lab_every_repair_copy_stats().unwrap()[0], 1);
        assert_eq!(s.rtte.retransmission_timeout(), Duration::from_millis(4_000));
        let before_copy = s.lab_pacing_counts();
        let before_stats=s.lab_every_repair_copy_stats();
        let before_timer=s.timer;
        s.cx.set_now(Instant::from_millis(3_009));
        assert_eq!(s.socket.dispatch(&mut s.cx,|_,_,(_,repr)|{
            assert_eq!(repr.seq_number,start);
            assert_eq!(repr.payload,b"12345678");
            Err(())
        }),Err(()));
        // A failed device emission is not a copy, a new ordinary retry, or
        // a reason to move the original retransmit timer.
        assert_eq!(s.lab_every_repair_copy_stats(),before_stats);
        assert_eq!(s.lab_pacing_counts(),before_copy);
        assert_eq!(s.timer,before_timer);
        assert_eq!(s.lab_recovery_counts()[1],2);
        expect_data(&mut s, 3_009);   // Deliver the copy without a third timeout.
        let after_copy = s.lab_pacing_counts();
        assert_eq!(before_copy, [3, 3 * 48]);
        assert_eq!(after_copy, [4, 4 * 48]);
        assert_eq!(s.lab_brutal_head_copies()[0], 1);
        assert_eq!(s.lab_recovery_counts()[1], 2);

        send!(s, time 3_309, TcpRepr {
            seq_number: REMOTE_SEQ + 1, ack_number: Some(start + 8), ..SEND_TEMPL
        });
        assert_eq!(s.send_queue(), 0);
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn smart_brutal_normal_timeout_wins_over_due_redundant_copy() {
        let mut s=socket_established();
        let cap=s.send_capacity();
        s.state=State::Closed;
        assert!(s.set_smart_brutal(SmartBrutalConfig::default()));
        s.state=State::Established;
        s.remote_has_sack=true;
        s.remote_mss=8;
        s.set_lab_tlp(false);
        s.set_nagle_enabled(false);
        s.rtte.sample(300);
        assert!(s.lab_confirm_irrevocable_sack(cap,cap*2,true));
        let start=LOCAL_SEQ+1;
        s.send_slice(b"12345678").unwrap();
        let expect_data=|s:&mut TestSocket,ms| {
            recv(s,Instant::from_millis(ms),|result|{
                let p=result.expect("dispatch");
                assert_eq!(p.seq_number,start);
                assert_eq!(p.payload,b"12345678");
            });
        };
        expect_data(&mut s,1);
        expect_data(&mut s,1001);
        expect_data(&mut s,3001);
        assert!(s.lab_pending_repair_copy(Instant::from_millis(3009),8).is_some());
        // Deliberately arrange the normal timer and the optional copy at the
        // same tick. The normal retry must be emitted and counted first.
        s.timer.set_for_retransmit(Instant::from_millis(3008),Duration::from_millis(1));
        expect_data(&mut s,3009);
        assert_eq!(s.lab_recovery_counts()[1],3);
        assert_eq!(s.lab_brutal_head_copies()[0],0);
        assert_eq!(s.lab_mature.as_ref().unwrap().next_exact_retransmit_number(start,8),Some(4));
        assert!(s.timer.is_retransmit());
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn smart_brutal_keeps_recovery_through_application_fin() {
        for peer_already_closed in [false, true] {
            let mut s = socket_established();
            let cap = s.send_capacity();
            s.state = State::Closed;
            assert!(s.set_smart_brutal(SmartBrutalConfig::default()));
            s.state = State::Established;
            s.remote_has_sack = true;
            s.remote_mss = 8;
            s.set_lab_tlp(false);
            s.set_nagle_enabled(false);
            s.rtte.sample(300);
            assert!(s.lab_confirm_irrevocable_sack(cap, cap * 2, true));
            let start = LOCAL_SEQ + 1;
            let peer = REMOTE_SEQ + 1;
            s.send_slice(b"12345678abcdefgh").unwrap();
            // The writer can close before either segment has left the stack.
            if peer_already_closed {
                s.state = State::CloseWait;
            }
            s.close();
            assert_eq!(s.state, if peer_already_closed { State::LastAck } else { State::FinWait1 });
            recv!(s,time 100,Ok(TcpRepr{seq_number:start,ack_number:Some(peer),payload:b"12345678",..RECV_TEMPL}));
            recv!(s,time 101,Ok(TcpRepr{control:TcpControl::Fin,seq_number:start+8,ack_number:Some(peer),payload:b"abcdefgh",..RECV_TEMPL}));
            assert!(s.lab_mature_head());
            assert_eq!(s.lab_delivery.as_ref().unwrap().feedback().1, 16);

            // Tail data was selective-ACKed while the first segment was lost.
            send!(s,time 401,TcpRepr{seq_number:peer,ack_number:Some(start),
                sack_ranges:[Some(((start+8).0 as u32,(start+16).0 as u32)),None,None],..SEND_TEMPL});
            assert_eq!(s.lab_delivery.as_ref().unwrap().feedback().0, 8);
            assert!(s.lab_mature.as_mut().unwrap().force_head() || s.lab_mature.as_ref().unwrap().has_loss());
            recv!(s,time 402,Ok(TcpRepr{seq_number:start,ack_number:Some(peer),payload:b"12345678",..RECV_TEMPL}));
            send!(s,time 702,TcpRepr{seq_number:peer,ack_number:Some(start+17),..SEND_TEMPL});
            assert_eq!(s.lab_delivery.as_ref().unwrap().feedback().0, 16);
            assert_eq!(s.lab_delivery.as_ref().unwrap().feedback().1, 0);
            assert_eq!(s.lab_mature.as_ref().unwrap().pipe(), 0);
            assert_eq!(s.send_queue(),0);
            assert_eq!(s.state, if peer_already_closed { State::Closed } else { State::FinWait2 });
        }
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn smart_brutal_fin_timeout_keeps_irrevocable_sack_journal() {
        let mut s = socket_established();
        let cap = s.send_capacity();
        s.state = State::Closed;
        assert!(s.set_smart_brutal(SmartBrutalConfig::default()));
        s.state = State::Established;
        s.remote_has_sack = true;
        s.remote_mss = 8;
        s.set_lab_tlp(false);
        s.set_nagle_enabled(false);
        s.rtte.sample(300);
        assert!(s.lab_confirm_irrevocable_sack(cap, cap * 2, true));
        s.lab_sparse_tx.as_mut().unwrap().set_block_size(8);
        let start = LOCAL_SEQ + 1;
        let peer = REMOTE_SEQ + 1;
        s.send_slice(b"12345678abcdefgh").unwrap();
        s.close();
        recv!(s,time 1,Ok(TcpRepr{seq_number:start,ack_number:Some(peer),payload:b"12345678",..RECV_TEMPL}));
        recv!(s,time 2,Ok(TcpRepr{control:TcpControl::Fin,seq_number:start+8,ack_number:Some(peer),payload:b"abcdefgh",..RECV_TEMPL}));
        // The receiver retains the SACKed tail but not the lost head.
        send!(s,time 302,TcpRepr{seq_number:peer,ack_number:Some(start),
            sack_ranges:[Some(((start+8).0 as u32,(start+16).0 as u32)),None,None],..SEND_TEMPL});
        assert!(s.lab_sparse_tx.as_ref().unwrap().has_freed_holes());
        recv!(s,time 1_002,Ok(TcpRepr{seq_number:start,ack_number:Some(peer),payload:b"12345678",..RECV_TEMPL}));
        assert_eq!(s.state(), State::FinWait1);
        assert!(s.lab_preserved_rtos() > 0);
        assert!(s.lab_mature_head());
        send!(s,time 1_302,TcpRepr{seq_number:peer,ack_number:Some(start+16),..SEND_TEMPL});
        assert_eq!(s.send_queue(), 0);
        assert_eq!(s.lab_delivery.as_ref().unwrap().feedback().0, 16);
        assert_eq!(s.lab_mature.as_ref().unwrap().pipe(), 0);
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn brutal_silent_recovery_tail_probes_missing_head_before_rto() {
        let mut s = socket_established();
        s.state = State::Closed;
        assert!(s.set_smart_brutal(SmartBrutalConfig::default()));
        s.state = State::Established;
        s.remote_mss = 3;
        s.remote_has_sack = true;
        s.rtte.sample(300);
        let start = LOCAL_SEQ + 1;
        let peer = REMOTE_SEQ + 1;
        s.send_slice(b"fooBAR").unwrap();
        recv!(s,time 100,Ok(TcpRepr{seq_number:start,ack_number:Some(peer),payload:b"foo",..RECV_TEMPL}));
        recv!(s,time 101,Ok(TcpRepr{seq_number:start+3,ack_number:Some(peer),payload:b"BAR",..RECV_TEMPL}));
        send!(s,time 401,TcpRepr{seq_number:peer,ack_number:Some(start),
            sack_ranges:[Some(((start+3).0 as u32,(start+6).0 as u32)),None,None],..SEND_TEMPL});
        // Force the first ordinary recovery, then lose that repair too.
        assert!(s.lab_mature.as_mut().unwrap().force_head() || s.lab_mature.as_ref().unwrap().has_loss());
        recv!(s,time 402,Ok(TcpRepr{seq_number:start,ack_number:Some(peer),payload:b"foo",..RECV_TEMPL}));
        let rto = s.timer;
        // A previous TLP may have consumed the most recent valid RTT sample;
        // a distinct recovery head must still be eligible.
        s.lab_tlp.last_sample = s.rtte.sample_count;
        let at = s.lab_recovery_tail_probe().unwrap().2;
        assert!(at < match rto { Timer::Retransmit{expires_at:Some(at)} => at, _ => panic!("RTO not armed") });
        recv(&mut s, at, |result| {
            let packet = result.expect("recovery-tail probe");
            assert_eq!(packet.seq_number,start);
            assert_eq!(packet.payload,b"foo");
        });
        assert_eq!(s.lab_tlp_counts()[1], 1);
        assert_eq!(s.lab_recovery_counts()[1], 0);
        assert_eq!(s.timer, rto);
        assert_eq!(s.lab_every_repair_copy_stats().unwrap()[0], 1);
        assert_eq!(s.lab_recovery_tail_probe(), None);
    }
    #[cfg(feature = "alloc")]
    #[test]
    fn brutal_recovery_probe_uses_rack_sample_after_transport_rto_invalidation() {
        let mut s = socket_established();
        s.state = State::Closed;
        assert!(s.set_smart_brutal(SmartBrutalConfig::default()));
        s.state = State::Established;
        s.remote_mss = 3;
        s.remote_has_sack = true;
        s.rtte.sample(300);
        let start = LOCAL_SEQ + 1;
        let peer = REMOTE_SEQ + 1;
        s.send_slice(b"fooBAR").unwrap();
        recv!(s,time 100,Ok(TcpRepr{seq_number:start,ack_number:Some(peer),payload:b"foo",..RECV_TEMPL}));
        recv!(s,time 101,Ok(TcpRepr{seq_number:start+3,ack_number:Some(peer),payload:b"BAR",..RECV_TEMPL}));
        send!(s,time 401,TcpRepr{seq_number:peer,ack_number:Some(start),
            sack_ranges:[Some(((start+3).0 as u32,(start+6).0 as u32)),None,None],..SEND_TEMPL});
        // Force the first ordinary recovery, then lose that repair too.
        assert!(s.lab_mature.as_mut().unwrap().force_head() || s.lab_mature.as_ref().unwrap().has_loss());
        recv!(s,time 402,Ok(TcpRepr{seq_number:start,ack_number:Some(peer),payload:b"foo",..RECV_TEMPL}));
        // Invalidate cumulative SRTT as the real RTO estimator does.
        // The independent journal already measured the unretransmitted BAR.
        assert!(s.lab_mature.as_ref().unwrap().model_min_rtt().is_some());
        for _ in 0..3 { s.rtte.on_rto(); }
        assert!(!s.rtte.have_measurement);
        // Test the deadline in the actual backed-off timer regime.
        s.timer=Timer::Retransmit{expires_at:Some(Instant::from_millis(8_402))};
        let rto = s.timer;
        // A previous TLP may have consumed the most recent valid RTT sample;
        // a distinct recovery head must still be eligible.
        s.lab_tlp.last_sample = s.rtte.sample_count;
        let at = s.lab_recovery_tail_probe().unwrap().2;
        assert!(at < match rto { Timer::Retransmit{expires_at:Some(at)} => at, _ => panic!("RTO not armed") });
        recv(&mut s, at, |result| {
            let packet = result.expect("recovery-tail probe");
            assert_eq!(packet.seq_number,start);
            assert_eq!(packet.payload,b"foo");
        });
        assert_eq!(s.lab_tlp_counts()[1], 1);
        assert_eq!(s.lab_recovery_counts()[1], 0);
        assert_eq!(s.timer, rto);
        assert_eq!(s.lab_every_repair_copy_stats().unwrap()[0], 1);
        assert_eq!(s.lab_recovery_tail_probe(), None);
    }

    #[test]
    fn lab_tlp_uses_one_rtt_gated_tail_probe_and_preserves_rto_fallback() {
        for enabled in [false, true] {
            let mut s = socket_established();
            s.set_lab_tlp(enabled);
            s.remote_has_sack = true;
            s.remote_mss = 3;
            s.rtte.sample(300);
            let start = LOCAL_SEQ + 1;
            let peer = REMOTE_SEQ + 1;
            s.send_slice(b"aaaBBB").unwrap();
            recv!(s, time 100, Ok(TcpRepr { seq_number:start, ack_number:Some(peer), payload:b"aaa", ..RECV_TEMPL }));
            recv!(s, time 101, Ok(TcpRepr { seq_number:start+3, ack_number:Some(peer), payload:b"BBB", ..RECV_TEMPL }));
            send!(s, time 400, TcpRepr { seq_number:peer, ack_number:Some(start+3), ..SEND_TEMPL });
            let timeout = if enabled { 2040 } else { 1400 };
            if enabled {
                assert_eq!(s.lab_tlp_deadline(), Some(Instant::from_millis(1040)));
                assert_eq!(
                    s.socket.poll_at(&mut s.cx),
                    PollAt::Time(Instant::from_millis(1040))
                );
                recv_nothing!(s, time 1039);
                recv!(s, time 1040, Ok(TcpRepr { seq_number:start+3, ack_number:Some(peer), payload:b"BBB", ..RECV_TEMPL }));
                assert_eq!(s.lab_tlp_counts(), [0, 1, 0]);
                assert_eq!(s.lab_recovery_counts()[1], 0);
                recv_nothing!(s, time 1640);
            } else {
                recv_nothing!(s, time 1040);
            }
            assert_eq!(s.lab_tlp_deadline(), None);
            recv_nothing!(s, time timeout-1);
            recv!(s, time timeout, Ok(TcpRepr { seq_number:start+3, ack_number:Some(peer), payload:b"BBB", ..RECV_TEMPL }));
            assert_eq!(s.lab_recovery_counts()[1], 1);
            assert_eq!(s.lab_tlp_counts()[1], u64::from(enabled));
        }
    }

    #[cfg(feature = "segmentation-offload")]
    #[test]
    fn tlp_probes_one_wire_segment_from_a_gso_tail() {
        let (iface, _, _) = crate::tests::segmentation_offload::setup_segmenting(crate::phy::Medium::Ip);
        let mut s = socket_established();
        s.cx = iface.inner;
        s.set_lab_tlp(true);
        s.remote_has_sack = true;
        s.remote_mss = 8;
        s.rtte.sample(300);
        let start = LOCAL_SEQ + 1;
        let peer = REMOTE_SEQ + 1;
        s.send_slice(b"abcdefghABCDEFGH").unwrap();
        s.cx.set_now(Instant::from_millis(100));
        s.socket.dispatch(&mut s.cx, |_, meta, (_, pkt)| {
            assert_eq!(pkt.seq_number, start);
            assert_eq!(pkt.payload, b"abcdefghABCDEFGH");
            assert_eq!(meta.segmentation_offload_size.unwrap().get(), 8);
            Ok::<_, ()>(())
        }).unwrap();

        // Neither wire segment is ACKed; probe should send the single tail
        // and leave the first segment to the normal recovery machinery.
        recv!(s, time 700, Ok(TcpRepr {
            seq_number: start + 8, ack_number: Some(peer), payload: b"ABCDEFGH", ..RECV_TEMPL
        }));
        assert_eq!(s.lab_tlp_counts(), [0, 1, 0]);
        assert_eq!(s.lab_recovery_counts()[1], 0);
    }

    #[test]
    fn lab_tlp_timely_ack_disarms_and_sack_hole_defers_to_recovery() {
        let start = LOCAL_SEQ + 1;
        let peer = REMOTE_SEQ + 1;
        let mut s = socket_established();
        s.set_lab_tlp(true);
        s.remote_has_sack = true;
        s.remote_mss = 3;
        s.rtte.sample(300);

        // Timely cumulative ACK of a single segment, with no false probe.
        s.send_slice(b"foo").unwrap();
        recv!(s, time 100, Ok(TcpRepr { seq_number:start, ack_number:Some(peer), payload:b"foo", ..RECV_TEMPL }));
        assert_eq!(s.lab_tlp_deadline(), Some(Instant::from_millis(740)));
        send!(s, time 450, TcpRepr { seq_number:peer, ack_number:Some(start+3), ..SEND_TEMPL });
        recv_nothing!(s, time 740);
        assert_eq!(s.lab_tlp_counts(), [0, 0, 0]);

        // Report of a higher segment means this is not silent tail loss.
        s.send_slice(b"barBAZ").unwrap();
        recv!(s, time 900, Ok(TcpRepr { seq_number:start+3, ack_number:Some(peer), payload:b"bar", ..RECV_TEMPL }));
        recv!(s, time 901, Ok(TcpRepr { seq_number:start+6, ack_number:Some(peer), payload:b"BAZ", ..RECV_TEMPL }));
        send!(s, time 1200, TcpRepr {
            seq_number:peer, ack_number:Some(start+3),
            sack_ranges:[Some(((start+6).0 as u32,(start+9).0 as u32)),None,None],
            ..SEND_TEMPL
        });
        assert_eq!(s.lab_tlp_deadline(), None);
        recv_nothing!(s, time 1580);
        assert_eq!(s.lab_tlp_counts(), [0, 0, 0]);
    }

    #[test]
    fn lab_tlp_prefers_one_new_segment_if_the_receive_window_allows_it() {
        let mut s = socket_established();
        s.set_lab_tlp(true);
        s.remote_has_sack = true;
        s.remote_mss = 3;
        s.rtte.sample(300);
        let start = LOCAL_SEQ + 1;
        let peer = REMOTE_SEQ + 1;
        s.send_slice(b"foo").unwrap();
        recv!(s, time 100, Ok(TcpRepr { seq_number:start, ack_number:Some(peer), payload:b"foo", ..RECV_TEMPL }));
        s.send_slice(b"bar").unwrap();
        recv!(s, time 740, Ok(TcpRepr { seq_number:start+3, ack_number:Some(peer), payload:b"bar", ..RECV_TEMPL }));
        assert_eq!(s.lab_tlp_counts(), [1, 0, 0]);
        assert_eq!(s.remote_last_seq, start + 6);
        assert_eq!(s.lab_tlp_deadline(), None);
        send!(s, time 1040, TcpRepr { seq_number:peer, ack_number:Some(start+6), ..SEND_TEMPL });
        assert!(s.lab_tlp.probe.is_none());
    }

    #[test]
    fn lab_tlp_does_not_delay_the_existing_rto_when_pto_is_no_earlier() {
        for srtt in [None, Some(500), Some(700)] {
            let mut s = socket_established();
            s.set_lab_tlp(true);
            s.remote_has_sack = true;
            s.remote_mss = 3;
            if let Some(srtt) = srtt {
                s.rtte.sample(srtt);
            }
            let start = LOCAL_SEQ + 1;
            let peer = REMOTE_SEQ + 1;
            s.send_slice(b"foo").unwrap();
            recv!(s, time 100, Ok(TcpRepr { seq_number:start, ack_number:Some(peer), payload:b"foo", ..RECV_TEMPL }));
            // Give this already-running timer priority over TLP.
            s.timer = Timer::Retransmit {
                expires_at: Some(Instant::from_millis(1100)),
            };
            assert_eq!(s.lab_tlp_deadline(), None);
            recv_nothing!(s, time 1099);
            recv!(s, time 1100, Ok(TcpRepr { seq_number:start, ack_number:Some(peer), payload:b"foo", ..RECV_TEMPL }));
            assert_eq!(s.lab_tlp_counts(), [0, 0, 0]);
            assert_eq!(s.lab_recovery_counts()[1], 1);
        }
    }

    #[test]
    fn lab_tlp_dsack_cancels_tentative_loss_signal() {
        let start = LOCAL_SEQ + 1;
        let peer = REMOTE_SEQ + 1;
        for dsack in [false, true] {
            let mut s = socket_established();
            s.set_lab_tlp(true);
            s.remote_has_sack = true;
            s.remote_mss = 3;
            s.rtte.sample(300);
            s.send_slice(b"foo").unwrap();
            recv!(s, time 100, Ok(TcpRepr { seq_number:start, ack_number:Some(peer), payload:b"foo", ..RECV_TEMPL }));
            recv!(s, time 740, Ok(TcpRepr { seq_number:start, ack_number:Some(peer), payload:b"foo", ..RECV_TEMPL }));
            let duplicate_report = dsack.then_some((start.0 as u32, (start + 3).0 as u32));
            send!(s, time 1040, TcpRepr { seq_number:peer, ack_number:Some(start+3),
                sack_ranges:[duplicate_report,None,None], ..SEND_TEMPL });
            s.send_slice(b"bar").unwrap();
            recv!(s, time 1100, Ok(TcpRepr { seq_number:start+3, ack_number:Some(peer), payload:b"bar", ..RECV_TEMPL }));
            send!(s, time 1400, TcpRepr { seq_number:peer, ack_number:Some(start+6), ..SEND_TEMPL });
            assert_eq!(s.lab_tlp_counts(), [0, 1, u64::from(!dsack)]);
        }
    }

    #[test]
    fn lab_pacing_defers_a_due_tlp_without_spinning_or_sending_twice() {
        let mut s = socket_established();
        s.remote_has_sack = true;
        s.remote_mss = 3;
        s.rtte.sample(300);
        s.set_lab_tlp(true);
        s.set_lab_pacing(LabPacing::Fixed(500));
        let start = LOCAL_SEQ + 1;
        let peer = REMOTE_SEQ + 1;
        s.send_slice(b"fooBAR").unwrap();
        recv!(s,time 100,Ok(TcpRepr{seq_number:start,ack_number:Some(peer),payload:b"foo",..RECV_TEMPL}));
        let at = Instant::from_millis(788);
        assert_eq!(s.lab_pacer.next, Some(at));
        s.cx.set_now(Instant::from_millis(740));
        assert_eq!(s.socket.poll_at(&mut s.cx), PollAt::Time(at));
        recv_nothing!(s,time 740);
        recv!(s,time 788,Ok(TcpRepr{seq_number:start+3,ack_number:Some(peer),payload:b"BAR",..RECV_TEMPL}));
        assert_eq!(s.lab_tlp_counts(), [1, 0, 0]);
        assert_eq!(s.lab_pacing_counts(), [2, 86]);
        recv_nothing!(s,time 789);
    }

    #[cfg(all(feature = "segmentation-offload", feature = "proto-ipv4"))]
    #[test]
    fn timed_native_gso_caps_dispatch_but_preserves_wire_charge() {
        for rate in [100_000_000, 10_000_000] {
            let (iface, _, _) =
                crate::tests::segmentation_offload::setup_timed_segmenting(crate::phy::Medium::Ip);
            let mut s = socket_established_with_buffer_sizes(32_000, 64);
            s.cx = iface.inner;
            s.remote_mss = 500;
            s.remote_win_len = 65535;
            s.lab_pacer.kernel_timing = true;
            s.lab_pacer.elapsed_credit = true;
            s.lab_pacer.mode = LabPacing::Fixed(rate);
            s.lab_pacer.next = Some(Instant::from_millis(99));
            s.lab_pacer.credit_idle = false;
            s.rtte.srtt = 200;
            s.send_slice(&[0; 20_000]).unwrap();
            s.cx.set_now(Instant::from_millis(100));
            let mut expected_charge = [0; 2];
            s.socket
                .dispatch(&mut s.cx, |_, meta, (_, packet)| {
                    assert_eq!(meta.tx_pacing.map(|(_, rate)| rate), Some(rate));
                    let mss = usize::from(meta.segmentation_offload_size.unwrap().get());
                    assert_eq!(mss, 500);
                    if rate == 100_000_000 {
                        assert_eq!(packet.payload.len(), 2500);
                    } else {
                        assert!(
                            packet.payload.len() > 2500,
                            "low-rate software batch was needlessly limited"
                        );
                    }
                    let segments = packet.payload.len().div_ceil(mss);
                    expected_charge = [
                        segments as u64,
                        (packet.payload.len() + 40 * segments) as u64,
                    ];
                    Ok::<_, ()>(())
                })
                .unwrap();
            assert_eq!(s.lab_pacing_counts(), expected_charge);
        }
    }

    #[cfg(feature = "segmentation-offload")]
    #[test]
    fn kernel_pacing_lookahead_fits_one_train_inside_rtt_budget() {
        let mut s = socket_established();
        s.lab_pacer.kernel_timing = true;
        s.lab_pacer.mode = LabPacing::Fixed(220_000_000);
        s.rtte.srtt = 1;
        assert_eq!(s.kernel_pacing_lookahead(), Duration::ZERO);
        s.rtte.srtt = 200;
        assert_eq!(s.kernel_pacing_lookahead(), Duration::from_micros(408));
        s.lab_pacer.next = Some(Instant::from_micros(1000));
        s.send_slice(b"abcdefgh").unwrap();
        assert_eq!(s.lab_pace_data_deadline(), Some(Instant::from_micros(592)));
        s.lab_pacer.kernel_timing = false;
        assert_eq!(s.lab_pace_data_deadline(), Some(Instant::from_micros(1000)));
    }

    #[test]
    fn elapsed_pacing_keeps_late_credit_drains_it_and_resets_only_on_idle() {
        let mut p = LabPacer {
            elapsed_credit: true,
            trace: true,
            mode: LabPacing::Fixed(80_000_000),
            ..LabPacer::default()
        };
        let us = Instant::from_micros;
        p.sent(us(0), 1000, 0, 0, false);
        // OS woke 5 ms late; subsequent sends consume old wire slots.
        for i in 1..=50 {
            assert_eq!(p.next, Some(us(i * 100)));
            p.sent(us(5000), 1000, 0, 0, false);
        }
        assert_eq!(p.deadline(false), Some(us(5100)));
        assert_eq!(p.lab_clock_ledger[1], 0);
        p.idle_reason = 2;
        p.idle_rto_head = true;
        p.mark_credit_idle();
        p.sent(us(100_000), 1000, 0, 0, false);
        assert_eq!(p.next, Some(us(100_100)));
        assert_eq!(p.idle_discard_us, [0, 0, 94_900, 0, 0, 0]);
        assert_eq!(p.idle_rto_head_us, 94_900);
        assert_eq!(p.lab_clock_ledger[1], p.idle_discard_us.iter().sum());
    }

    #[cfg(feature = "repair-fec-experiment")]
    #[test]
    fn pacing_other_idle_trace_partitions_discarded_credit() {
        let mut p = LabPacer { mode: LabPacing::Fixed(80_000_000), elapsed_credit: true,
            trace: true, ..LabPacer::default() };
        p.sent(Instant::from_micros(0), 1000, 0, 0, false);
        p.idle_reason = 5;
        p.idle_other_reason = 2;
        p.idle_other_enter = Some(Instant::from_micros(4900));
        p.mark_credit_idle();
        p.sent(Instant::from_micros(5000), 1000, 0, 0, false);
        assert_eq!(p.idle_other_discard_us, [0, 0, 4900, 0, 0, 0]);
        assert_eq!(p.idle_other_elapsed_us, [0, 0, 100, 0, 0, 0]);
        assert_eq!(p.idle_discard_us[5], p.idle_other_discard_us.iter().sum());
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn smart_brutal_empty_send_queue_does_not_bank_pacing_credit() {
        let mut s = socket_established();
        s.state = State::Closed;
        assert!(s.set_smart_brutal(SmartBrutalConfig::default()));
        s.state = State::Established;
        s.remote_has_sack = true;
        s.remote_mss = 8;
        s.set_nagle_enabled(false);
        s.set_lab_tlp(false);
        let start = s.local_seq_no;
        s.send_slice(b"01234567").unwrap();
        recv!(s, time 0, Ok(TcpRepr {
            seq_number: start, ack_number: Some(REMOTE_SEQ + 1),
            payload: b"01234567", ..RECV_TEMPL
        }));
        assert!(s.lab_pacer.credit_idle);
        send!(s, time 1, TcpRepr {
            seq_number: REMOTE_SEQ + 1, ack_number: Some(start + 8),
            window_len: 64, ..SEND_TEMPL
        });
        s.send_slice(b"abcdefghABCDEFGH").unwrap();
        recv!(s, time 100, Ok(TcpRepr {
            seq_number: start + 8, ack_number: Some(REMOTE_SEQ + 1),
            payload: b"abcdefgh", ..RECV_TEMPL
        }));
        assert!(s.lab_pacer.next.unwrap() > Instant::from_millis(100));
        recv_nothing!(s, time 100);
    }

    #[cfg(feature = "segmentation-offload")]
    #[test]
    fn elapsed_pacing_batches_only_earned_slots_across_late_wakes() {
        let mut p = LabPacer {
            elapsed_credit: true,
            quantum_us: 1600,
            mode: LabPacing::Fixed(80_000_000),
            ..LabPacer::default()
        };
        let us = Instant::from_micros;
        p.sent(us(0), 1000, 0, 0, false);
        assert_eq!(p.segment_credit(us(4000), 1000, false), 40);
        p.sent(us(4000), 40_000, 0, 0, false);
        assert_eq!(p.next, Some(us(4100)));
        p.mark_credit_idle();
        assert_eq!(p.segment_credit(us(100_000), 1000, false), 1);
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn pacer_retime_regression_full_domain_future_debt() {
        let mut p=LabPacer {elapsed_credit:true,mode:LabPacing::Fixed(u64::MAX),
            next:Some(Instant::from_micros(i64::MAX)),..LabPacer::default()};
        p.update_wire_rate(Instant::from_micros(i64::MIN),u64::MAX-1);
        assert_eq!(p.next,Some(Instant::from_micros(i64::MAX)));
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn pacer_retime_regression_full_domain_earned_credit() {
        let mut p=LabPacer {elapsed_credit:true,mode:LabPacing::Fixed(u64::MAX),
            next:Some(Instant::from_micros(i64::MIN)),..LabPacer::default()};
        p.update_wire_rate(Instant::from_micros(i64::MAX),u64::MAX-1);
        assert_eq!(p.next,Some(Instant::from_micros(i64::MIN)));
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn pacer_retime_regression_ack_rescue_full_domain() {
        let mut p=LabPacer {mode:LabPacing::Fixed(10),
            next:Some(Instant::from_micros(i64::MAX)),ack_retime_basis:Some((1,0)),..LabPacer::default()};
        p.accelerate_on_ack(Instant::from_micros(i64::MIN),20,1);
        assert_eq!(p.next,Some(Instant::ZERO));
        assert_eq!(p.ack_retimes,[1,i64::MAX as u64]);
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn pacer_retime_regression_bbr_wire_rate_does_not_saturate_before_division() {
        let payload=u64::MAX/2;
        assert_eq!(LabPacer::bbr_wire_rate(payload,1400,40),
            ((payload as u128*1440).div_ceil(1400)) as u64);
    }

    #[cfg(all(feature = "segmentation-offload",target_pointer_width = "64"))]
    #[test]
    fn pacer_retime_regression_segment_credit_full_domain() {
        let p=LabPacer {elapsed_credit:true,mode:LabPacing::Fixed(1),
            next:Some(Instant::from_micros(i64::MIN)),..LabPacer::default()};
        assert_eq!(p.segment_credit(Instant::from_micros(i64::MAX),1_000_000_000_000,false),3);
    }

    #[cfg(target_pointer_width = "64")]
    #[test]
    fn pacer_retime_regression_fixed_delay_saturates_only_after_division() {
        let bytes=(u64::MAX/8_000_000+100) as usize;
        let mut p=LabPacer {mode:LabPacing::Fixed(8_000_000),..LabPacer::default()};
        p.sent(Instant::ZERO,bytes,0,0,false);
        assert_eq!(p.next,Some(Instant::from_micros(bytes as i64)));
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn elapsed_pacing_rate_change_preserves_earned_bytes() {
        let mut p = LabPacer {
            elapsed_credit: true,
            mode: LabPacing::Fixed(80_000_000),
            next: Some(Instant::from_micros(100)),
            ..LabPacer::default()
        };
        let us = Instant::from_micros;
        p.update_wire_rate(us(1100), 160_000_000);
        assert_eq!(p.next, Some(us(600)));
        p.update_wire_rate(us(1100), 80_000_000);
        assert_eq!(p.next, Some(us(100)));
        p.next = Some(us(2100));
        p.update_wire_rate(us(1100), 160_000_000);
        assert_eq!(p.next, Some(us(1600)));
    }

    #[test]
    fn lab_pacing_slot_phase_compensates_short_late_wakes_but_not_idle() {
        let mut p = LabPacer {
            phase: true,
            trace: true,
            mode: LabPacing::Fixed(80_000_000),
            ..LabPacer::default()
        };
        // 1000 payload-bearing IP bytes take 100 us.
        p.sent(Instant::from_micros(0), 1000, 0, 0, false);
        assert_eq!(p.next, Some(Instant::from_micros(100)));
        p.sent(Instant::from_micros(145), 1000, 0, 0, false);
        assert_eq!(p.next, Some(Instant::from_micros(200)));
        p.sent(Instant::from_micros(345), 1000, 0, 0, false);
        assert_eq!(p.next, Some(Instant::from_micros(345)));
        p.sent(Instant::from_micros(345), 1000, 0, 0, false);
        assert_eq!(p.next, Some(Instant::from_micros(445)));
        p.sent(Instant::from_micros(2000), 1000, 0, 0, false);
        assert_eq!(p.next, Some(Instant::from_micros(2100)));
        assert_eq!(p.late_us, [1, 0, 0, 1, 0, 0, 1, 0, 1]);
    }

    #[test]
    fn lab_pacing_quantum_groups_due_bytes_without_spending_future_credit() {
        let mut p = LabPacer {
            phase: true,
            phase_after_startup: true,
            quantum_us: 200,
            mode: LabPacing::Fixed(800_000_000),
            ..LabPacer::default()
        };
        let us = Instant::from_micros;
        // At this rate each 1000-byte IP packet costs 10 us.
        p.sent(us(0), 1000, 0, 0, false);
        assert_eq!(p.deadline(false), Some(us(200)));
        assert_eq!(p.deadline(true), Some(us(10)));
        for _ in 0..20 {
            assert_eq!(p.deadline(false), Some(us(200)));
            p.sent(us(260), 1000, 0, 0, false);
        }
        assert_eq!(p.deadline(false), Some(us(400)));
        p.sent(us(2000), 1000, 0, 0, false);
        assert_eq!(p.next, Some(us(2010)));
        assert_eq!(p.deadline(false), Some(us(2200)));
    }

    #[test]
    fn lab_pacing_retains_bounded_credit_after_late_wake() {
        let mut p = LabPacer {
            quantum_us: 200,
            lab_debt_cap_us: 400,
            trace: true,
            mode: LabPacing::Fixed(80_000_000),
            ..LabPacer::default()
        };
        let us = Instant::from_micros;
        p.sent(us(0), 1000, 0, 0, false);
        assert_eq!(p.deadline(false), Some(us(200)));
        for next in [1700, 1800, 1900, 2000, 2100] {
            assert!(p.deadline(false).unwrap() <= us(2000));
            p.sent(us(2000), 1000, 0, 0, false);
            assert_eq!(p.next, Some(us(next)));
        }
        assert_eq!(p.deadline(false), Some(us(2200)));
        assert_eq!(p.lab_clock_ledger, [600, 1500, 1]);
        p.sent(us(6000), 1000, 0, 0, true);
        assert_eq!(p.next, Some(us(6100)));
    }

    #[test]
    fn lab_pacing_can_leave_bbr_startup_on_actual_transmit_time() {
        let mut p = LabPacer {
            phase: true,
            phase_after_startup: true,
            mode: LabPacing::Fixed(80_000_000),
            ..LabPacer::default()
        };
        p.sent(Instant::from_micros(0), 1000, 0, 0, true);
        p.sent(Instant::from_micros(145), 1000, 0, 0, true);
        assert_eq!(p.next, Some(Instant::from_micros(245)));
        p.sent(Instant::from_micros(292), 1000, 0, 0, false);
        assert_eq!(p.next, Some(Instant::from_micros(345)));
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn brutal_fixed_target_charges_headers_without_gross_up() {
        let mut s = socket_established();
        s.state = State::Closed;
        // 43 IPv4/TCP bytes take 10 ms at the configured wire rate.
        s.set_lab_brutal(34_400, 20);
        s.state = State::Established;
        s.remote_mss = 3;
        s.lab_brutal.as_mut().unwrap().observe(Instant::ZERO, 1000, 1000, 3);
        assert_eq!(s.lab_brutal_snap().unwrap()[2], 50);
        s.lab_brutal.as_mut().unwrap().observe(Instant::ZERO,0,500,3);
        s.lab_brutal.as_mut().unwrap().observe(Instant::ZERO,0,1000,3);
        assert_eq!(s.lab_brutal_snap().unwrap(),[34_400,34_400,50,1000]);
        s.send_slice(b"aaaBBB").unwrap();
        let start = LOCAL_SEQ + 1;
        let peer = REMOTE_SEQ + 1;
        recv!(s, time 100, Ok(TcpRepr { seq_number:start, ack_number:Some(peer), payload:b"aaa", ..RECV_TEMPL }));
        assert_eq!(s.lab_pacer.mode, LabPacing::Fixed(34_400));
        assert_eq!(s.lab_pacer.next, Some(Instant::from_millis(110)));
        recv_nothing!(s, time 109);
        recv!(s, time 110, Ok(TcpRepr { seq_number:start+3, ack_number:Some(peer), payload:b"BBB", ..RECV_TEMPL }));
        assert_eq!(s.lab_pacing_counts(), [2, 86]);
        assert_eq!(s.lab_pacer.next, Some(Instant::from_millis(120)));
    }

    #[test]
    fn lab_pacing_respects_eligibility_and_leaves_ack_immediate() {
        let mut s = socket_established();
        s.set_lab_pacing(LabPacing::Fixed(34400)); // 43 IPv4 bytes take 10 ms.
        s.remote_mss = 3;
        let start = LOCAL_SEQ + 1;
        let peer = REMOTE_SEQ + 1;
        send!(s, time 0, TcpRepr { seq_number: peer, ack_number: Some(start), ..SEND_TEMPL });
        s.send_slice(b"aaaBBB").unwrap();
        recv!(s, time 100, Ok(TcpRepr { seq_number:start, ack_number:Some(peer), payload:b"aaa", ..RECV_TEMPL }));
        assert_eq!(s.lab_pacer.next, Some(Instant::from_millis(110)));
        s.cx.set_now(Instant::from_millis(101));
        assert_eq!(
            s.socket.poll_at(&mut s.cx),
            PollAt::Time(Instant::from_millis(110))
        );
        recv_nothing!(s, time 101);

        let rwnd = s.remote_win_len;
        s.remote_win_len = 3;
        // The pacing deadline alone must not wake a flow-window blocked socket.
        assert_eq!(s.socket.poll_at(&mut s.cx), s.timer.poll_at());
        s.remote_win_len = rwnd;

        s.remote_last_ack = Some(peer - 1);
        s.ack_delay_timer = AckDelayTimer::Immediate;
        assert_eq!(s.socket.poll_at(&mut s.cx), PollAt::Now);
        recv!(s, time 102, Ok(TcpRepr { seq_number:start+3, ack_number:Some(peer), ..RECV_TEMPL }));
        assert_eq!(s.lab_pacing_counts(), [1, 43]);

        // Loss remains pending, but can't cause a poll spin or escape the send rate.
        s.timer.set_for_fast_retransmit();
        assert_eq!(
            s.socket.poll_at(&mut s.cx),
            PollAt::Time(Instant::from_millis(110))
        );
        recv_nothing!(s, time 109);
        recv!(s, time 110, Ok(TcpRepr { seq_number:start, ack_number:Some(peer), payload:b"aaa", ..RECV_TEMPL }));
        assert_eq!(s.lab_pacing_counts(), [2, 86]);
        recv_nothing!(s, time 119);
        recv!(s, time 120, Ok(TcpRepr { seq_number:start+3, ack_number:Some(peer), payload:b"BBB", ..RECV_TEMPL }));
    }

    #[test]
    fn lab_pacing_uses_model_rtt_and_does_not_bank_idle_credit() {
        let mut p = LabPacer {
            mode: LabPacing::Model,
            ..LabPacer::default()
        };
        p.sent(Instant::from_millis(100), 1000, 5000, 0, false);
        assert_eq!(
            p.next,
            Some(Instant::from_millis(100) + Duration::from_micros(1600))
        );
        p.sent(Instant::from_millis(500), 1000, 5000, 50, false);
        assert_eq!(p.next, Some(Instant::from_millis(508)));
        assert_eq!(p.packets, 2);
        assert_eq!(p.wire_bytes, 2000);
    }

    #[test]
    fn lab_rack_uses_a_single_sack_and_allows_short_reordering() {
        for (enabled, reordered) in [(false, false), (true, false), (true, true)] {
            let mut s = socket_established();
            s.set_lab_board(true);
            s.set_lab_sack_start(true);
            s.set_lab_sack_followup(true);
            s.set_lab_rack(enabled);
            s.remote_has_sack = true;
            s.remote_mss = 3;
            let start = LOCAL_SEQ + 1;
            let peer = REMOTE_SEQ + 1;
            let u = |n: usize| (start + n).0 as u32;
            send!(s, time 0, TcpRepr { seq_number: peer, ack_number: Some(start), ..SEND_TEMPL });
            s.send_slice(b"aaaBBB").unwrap();
            recv!(s, time 100, Ok(TcpRepr { seq_number:start, ack_number:Some(peer), payload:b"aaa", ..RECV_TEMPL }));
            recv!(s, time 101, Ok(TcpRepr { seq_number:start+3, ack_number:Some(peer), payload:b"BBB", ..RECV_TEMPL }));
            send!(s, time 401, TcpRepr {
                seq_number:peer, ack_number:Some(start),
                sack_ranges:[Some((u(3),u(6))),None,None], ..SEND_TEMPL
            });
            if enabled {
                assert_eq!(s.lab_rack_deadline(), Some((Instant::from_millis(475), 3)));
                assert_eq!(
                    s.socket.poll_at(&mut s.cx),
                    PollAt::Time(Instant::from_millis(475))
                );
            } else {
                assert_eq!(s.lab_rack_deadline(), None);
            }
            if reordered {
                send!(s, time 431, TcpRepr { seq_number:peer, ack_number:Some(start+6), ..SEND_TEMPL });
                assert_eq!(s.lab_rack_deadline(), None);
                assert_eq!(s.lab_rack_counts(), [0, 0]);
                assert!(s.tx_buffer.is_empty());
            } else if enabled {
                recv_nothing!(s, time 474);
                let timer = s.timer;
                recv!(s, time 475, Ok(TcpRepr { seq_number:start, ack_number:Some(peer), payload:b"aaa", ..RECV_TEMPL }));
                assert_eq!(s.lab_rack_counts(), [1, 0]);
                assert_eq!(s.lab_rack_deadline(), None);
                assert_eq!(s.timer, timer);
            } else {
                recv_nothing!(s, time 475);
                assert_eq!(s.lab_rack_counts(), [0, 0]);
            }
        }
    }

    #[test]
    fn lab_scoreboard_recovers_from_rotating_sack_blocks_and_clears_at_rto() {
        for enabled in [false, true] {
            let mut s = socket_established();
            s.set_lab_sack_start(true);
            s.set_lab_board(enabled);
            s.remote_has_sack = true;
            s.remote_mss = 3;
            let start = LOCAL_SEQ + 1;
            let peer = REMOTE_SEQ + 1;
            send!(s, time 0, TcpRepr { seq_number: peer, ack_number: Some(start), ..SEND_TEMPL });
            s.send_slice(b"aaaBBBcccDDDeeefffGGG").unwrap();
            for (i, payload) in b"aaaBBBcccDDDeeefffGGG".chunks(3).enumerate() {
                recv!(s, time 10 + i as i64, Ok(TcpRepr {
                    seq_number: start + (i * 3), ack_number: Some(peer), payload, ..RECV_TEMPL
                }));
            }
            let u = |n: usize| (start + n).0 as u32;
            for (i, n) in [3usize, 9, 15].into_iter().enumerate() {
                send!(s, time 30+i as i64, TcpRepr {
                    seq_number: peer, ack_number: Some(start),
                    window_len: 100+i as u16,
                    sack_ranges: [Some((u(n),u(n+3))),None,None],
                    ..SEND_TEMPL
                });
                assert_eq!(s.tx_buffer.len(), 21);
            }
            if enabled {
                recv!(s, time 33, Ok(TcpRepr {
                    seq_number: start, ack_number: Some(peer), payload: b"aaa", ..RECV_TEMPL
                }));
                assert_eq!(s.lab_board_extra(), [1, 0]);
                assert_eq!(s.lab_board.len, 3);
                s.timer
                    .set_for_retransmit(Instant::from_millis(34), Duration::from_millis(10));
                recv!(s, time 45, Ok(TcpRepr {
                    seq_number: start, ack_number: Some(peer), payload: b"aaa", ..RECV_TEMPL
                }));
                assert_eq!(s.lab_board.len, 0);
                assert_eq!(s.tx_buffer.len(), 21);
            } else {
                assert!(!s.timer.should_retransmit(Instant::from_millis(33)));
                assert_eq!(s.lab_sack_start_counts(), [0, 0]);
            }
        }
    }

    #[test]
    fn lab_sack_starts_when_a_window_update_hides_the_duplicate_ack() {
        for enabled in [false, true] {
            let mut s = socket_established();
            s.set_lab_sack_start(enabled);
            s.remote_has_sack = true;
            s.remote_mss = 3;
            let start = LOCAL_SEQ + 1;
            let peer = REMOTE_SEQ + 1;
            send!(s, time 0, TcpRepr { seq_number: peer, ack_number: Some(start), ..SEND_TEMPL });
            s.send_slice(b"aaaBBBcccDDD").unwrap();
            for (i, payload) in b"aaaBBBcccDDD".chunks(3).enumerate() {
                recv!(s, time 10 + i as i64, Ok(TcpRepr {
                    seq_number: start + (i * 3), ack_number: Some(peer), payload, ..RECV_TEMPL
                }));
            }
            let to_u32 = |seq: TcpSeqNumber| seq.0 as u32;
            send!(s, time 20, TcpRepr {
                seq_number: peer, ack_number: Some(start), window_len: 100,
                sack_ranges: [Some((to_u32(start + 3), to_u32(start + 12))), None, None],
                ..SEND_TEMPL
            });
            if enabled {
                recv!(s, time 21, Ok(TcpRepr {
                    seq_number: start, ack_number: Some(peer), payload: b"aaa", ..RECV_TEMPL
                }));
                assert_eq!(s.lab_recovery_counts(), [1, 0, 0]);
                assert_eq!(s.lab_sack_start_counts(), [1, 1]);
            } else {
                assert!(!s.timer.should_retransmit(Instant::from_millis(21)));
                assert_eq!(s.lab_recovery_counts(), [0, 0, 0]);
                assert_eq!(s.lab_sack_start_counts(), [0, 1]);
            }
        }
    }

    #[test]
    fn lab_partial_ack_repairs_only_the_next_hole() {
        for enabled in [false, true] {
            let mut s = socket_established();
            s.set_lab_sack_followup(enabled);
            s.remote_has_sack = true;
            s.remote_mss = 3;
            let start = LOCAL_SEQ + 1;
            let peer = REMOTE_SEQ + 1;
            send!(s, time 0, TcpRepr { seq_number: peer, ack_number: Some(start), ..SEND_TEMPL });
            s.send_slice(b"aaaBBBcccDDDeeeFFF").unwrap();
            for (i, payload) in b"aaaBBBcccDDDeeeFFF".chunks(3).enumerate() {
                recv!(s, time 10 + i as i64, Ok(TcpRepr {
                    seq_number: start + (i * 3), ack_number: Some(peer), payload, ..RECV_TEMPL
                }));
            }
            for i in 0..3 {
                send!(s, time 20 + i, TcpRepr { seq_number: peer, ack_number: Some(start), ..SEND_TEMPL });
            }
            recv!(s, time 25, Ok(TcpRepr {
                seq_number: start, ack_number: Some(peer), payload: b"aaa", ..RECV_TEMPL
            }));
            let to_u32 = |seq: TcpSeqNumber| seq.0 as u32;
            send!(s, time 50, TcpRepr {
                seq_number: peer,
                ack_number: Some(start + 6),
                sack_ranges: [Some((to_u32(start + 9), to_u32(start + 18))), None, None],
                ..SEND_TEMPL
            });
            if enabled {
                recv!(s, time 51, Ok(TcpRepr {
                    seq_number: start + 6, ack_number: Some(peer), payload: b"ccc", ..RECV_TEMPL
                }));
                assert_eq!(s.lab_recovery_counts(), [1, 0, 1]);
                assert_eq!(s.remote_last_seq, start + 18);
                assert_eq!(s.tx_buffer.len(), 12);
                send!(s, time 80, TcpRepr { seq_number: peer, ack_number: Some(start + 18), ..SEND_TEMPL });
                assert!(s.lab_recovery_end.is_none());
                assert!(s.tx_buffer.is_empty());
            } else {
                assert_eq!(s.lab_recovery_counts(), [1, 0, 0]);
                assert_eq!(s.lab_pending_repair, 0);
            }
        }
    }

    #[test]
    fn test_fast_retransmit_after_triple_duplicate_ack() {
        let mut s = socket_established();
        s.remote_mss = 3;

        // Normal ACK of previously received segment
        send!(s, time 0, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1),
            ..SEND_TEMPL
        });

        // Send a long string of text divided into several packets
        // because of previously received "window_len"
        s.send_slice(b"aaaBBBcccDDDeeeFFF").unwrap();

        // This packet is lost
        recv!(s, time 1000, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"aaa"[..],
            ..RECV_TEMPL
        }));

        // These packets arrive
        recv!(s, time 1005, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1 + 3,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"BBB"[..],
            ..RECV_TEMPL
        }));
        recv!(s, time 1010, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1 + (3 * 2),
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"ccc"[..],
            ..RECV_TEMPL
        }));
        recv!(s, time 1015, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1 + (3 * 3),
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"DDD"[..],
            ..RECV_TEMPL
        }));

        // Duplicate ACKs trigger fast rentramsit after 3rd successive one
        send!(s, time 1050, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1),
            ..SEND_TEMPL
        });
        send!(s, time 1055, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1),
            ..SEND_TEMPL
        });
        send!(s, time 1060, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1),
            ..SEND_TEMPL
        });

        // Fast retransmit should have triggered
        recv!(s, time 1100, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"aaa"[..],
            ..RECV_TEMPL
        }));

        // Transmission should continue as normal after re-transitting the first segment
        recv!(s, time 1105, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1 + (3 * 4),
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"eee"[..],
            ..RECV_TEMPL
        }));
        recv!(s, time 1110, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1 + (3 * 5),
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"FFF"[..],
            ..RECV_TEMPL
        }));

        // ACK all received segments
        send!(s, time 1120, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1 + (3 * 5)),
            ..SEND_TEMPL
        });
    }

    #[test]
    fn test_fast_retransmit_duplicate_detection_with_data() {
        let mut s = socket_established();

        s.send_slice(b"abc").unwrap(); // This is lost
        recv!(s, time 1000, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"abc"[..],
            ..RECV_TEMPL
        }));

        // Normal ACK of previously received segment
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                ..SEND_TEMPL
            }
        );
        // First duplicate
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                ..SEND_TEMPL
            }
        );
        // Second duplicate
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                ..SEND_TEMPL
            }
        );

        assert_eq!(s.local_rx_dup_acks, 2, "duplicate ACK counter is not set");

        // This packet has content, hence should not be detected
        // as a duplicate ACK and should reset the duplicate ACK count
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"xxxxxx"[..],
                ..SEND_TEMPL
            }
        );

        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1 + 3,
                ack_number: Some(REMOTE_SEQ + 1 + 6),
                window_len: 58,
                ..RECV_TEMPL
            }]
        );

        assert_eq!(
            s.local_rx_dup_acks, 0,
            "duplicate ACK counter is not reset when receiving data"
        );
    }

    #[test]
    fn test_fast_retransmit_duplicate_detection_with_window_update() {
        let mut s = socket_established();

        s.send_slice(b"abc").unwrap(); // This is lost
        recv!(s, time 1000, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"abc"[..],
            ..RECV_TEMPL
        }));

        // Normal ACK of previously received segment
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                ..SEND_TEMPL
            }
        );
        // First duplicate
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                ..SEND_TEMPL
            }
        );
        // Second duplicate
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                ..SEND_TEMPL
            }
        );

        assert_eq!(s.local_rx_dup_acks, 2, "duplicate ACK counter is not set");

        // This packet has a window update, hence should not be detected
        // as a duplicate ACK and should reset the duplicate ACK count
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                window_len: 400,
                ..SEND_TEMPL
            }
        );

        assert_eq!(
            s.local_rx_dup_acks, 0,
            "duplicate ACK counter is not reset when receiving a window update"
        );
    }

    #[test]
    fn test_fast_retransmit_duplicate_detection() {
        let mut s = socket_established();
        s.remote_mss = 6;

        // Normal ACK of previously received segment
        send!(s, time 0, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1),
            ..SEND_TEMPL
        });

        // First duplicate, should not be counted as there is nothing to resend
        send!(s, time 0, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1),
            ..SEND_TEMPL
        });

        assert_eq!(
            s.local_rx_dup_acks, 0,
            "duplicate ACK counter is set but wound not transmit data"
        );

        // Send a long string of text divided into several packets
        // because of small remote_mss
        s.send_slice(b"xxxxxxyyyyyywwwwwwzzzzzz").unwrap();

        // This packet is reordered in network
        recv!(s, time 1000, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"xxxxxx"[..],
            ..RECV_TEMPL
        }));
        recv!(s, time 1005, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1 + 6,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"yyyyyy"[..],
            ..RECV_TEMPL
        }));
        recv!(s, time 1010, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1 + (6 * 2),
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"wwwwww"[..],
            ..RECV_TEMPL
        }));
        recv!(s, time 1015, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1 + (6 * 3),
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"zzzzzz"[..],
            ..RECV_TEMPL
        }));

        // First duplicate ACK
        send!(s, time 1050, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1),
            ..SEND_TEMPL
        });
        // Second duplicate ACK
        send!(s, time 1055, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1),
            ..SEND_TEMPL
        });
        // Reordered packet arrives which should reset duplicate ACK count
        send!(s, time 1060, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1 + (6 * 3)),
            ..SEND_TEMPL
        });

        assert_eq!(
            s.local_rx_dup_acks, 0,
            "duplicate ACK counter is not reset when receiving ACK which updates send window"
        );

        // ACK all received segments
        send!(s, time 1120, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1 + (6 * 4)),
            ..SEND_TEMPL
        });
    }

    #[test]
    fn test_fast_retransmit_dup_acks_counter() {
        let mut s = socket_established();

        s.send_slice(b"abc").unwrap(); // This is lost
        recv!(s, time 0, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"abc"[..],
            ..RECV_TEMPL
        }));

        send!(s, time 0, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1),
            ..SEND_TEMPL
        });

        // A lot of retransmits happen here
        s.local_rx_dup_acks = u8::MAX - 1;

        // Send 3 more ACKs, which could overflow local_rx_dup_acks,
        // but intended behaviour is that we saturate the bounds
        // of local_rx_dup_acks
        send!(s, time 0, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1),
            ..SEND_TEMPL
        });
        send!(s, time 0, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1),
            ..SEND_TEMPL
        });
        send!(s, time 0, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1),
            ..SEND_TEMPL
        });
        assert_eq!(
            s.local_rx_dup_acks,
            u8::MAX,
            "duplicate ACK count should not overflow but saturate"
        );
    }

    #[test]
    fn test_fast_retransmit_zero_window_does_not_loop() {
        let mut s = socket_established();

        send!(s, time 1000, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1),
            ..SEND_TEMPL
        });

        s.send_slice(b"abc").unwrap();

        recv!(s, time 1000, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"abc"[..],
            ..RECV_TEMPL
        }));

        // 3 dup acks
        send!(s, time 1050, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1),
            ..SEND_TEMPL
        });
        send!(s, time 1050, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1),
            ..SEND_TEMPL
        });
        send!(s, time 1050, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1),
            ..SEND_TEMPL
        });
        // The ack with zero-window does not count as a duplicated ack
        // and will not trigger fast retransmit by itself.
        send!(s, time 1050, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1),
            window_len: 0, // boom
            ..SEND_TEMPL
        });

        // Per RFC 1122 §4.2.2.16 fast retransmit is okay (a MAY) despite the zero-window condition.
        recv!(s, time 1050, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"abc"[..],
            ..RECV_TEMPL
        }));

        // Ensure an RTO timer is set in the future (not immediately to avoid a busy loop).
        recv_nothing!(s, time 1051);
        assert_eq!(
            s.socket.poll_at(&mut s.cx),
            PollAt::Time(Instant::from_millis(2050))
        );
    }

    #[test]
    fn test_fast_retransmit_retries_after_failed_emit() {
        let mut s = socket_established();
        s.remote_mss = 1;

        // Baseline ack
        send!(s, time 1000, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1),
            ..SEND_TEMPL
        });

        // We will not get acks for this data
        let data_to_send = b"abc";
        assert_eq!(s.send_slice(data_to_send), Ok(3));
        for (i, chunk) in data_to_send.chunks(s.remote_mss).enumerate() {
            recv!(s, time 1000 + i as i64, Ok(TcpRepr {
                seq_number: LOCAL_SEQ + 1 + i,
                ack_number: Some(REMOTE_SEQ + 1),
                payload:    chunk,
                ..RECV_TEMPL
            }));
        }

        // Send 3 duplicate ACKs pointing to the "a" segment to trigger fast retransmit
        for _ in 0..3 {
            send!(s, time 1100, TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                ..SEND_TEMPL
            });
        }

        // Fail to fast-retransmit
        assert_eq!(
            s.socket.dispatch(&mut s.cx, |_, _, (_, repr)| {
                assert_eq!(repr.payload, &b"a"[..]);
                assert_eq!(repr.seq_number, LOCAL_SEQ + 1);
                Err::<_, ()>(())
            }),
            Err(())
        );
        assert_eq!(s.socket.poll_at(&mut s.cx), PollAt::Now);

        // The fast-retransmit should be retried
        recv!(s, time 1200, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"a"[..],
            ..RECV_TEMPL
        }));
        recv_nothing!(s);
        assert_ne!(s.socket.poll_at(&mut s.cx), PollAt::Now);
    }

    #[test]
    fn test_retransmit_exponential_backoff() {
        let mut s = socket_established();
        s.send_slice(b"abcdef").unwrap();
        recv!(s, time 0, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"abcdef"[..],
            ..RECV_TEMPL
        }));

        let expected_retransmission_instant = s.rtte.retransmission_timeout().total_millis() as i64;
        recv_nothing!(s, time expected_retransmission_instant - 1);
        recv!(s, time expected_retransmission_instant, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"abcdef"[..],
            ..RECV_TEMPL
        }));

        // "current time" is expected_retransmission_instant, and we want to wait 2 * retransmission timeout
        let expected_retransmission_instant = 3 * expected_retransmission_instant;

        recv_nothing!(s, time expected_retransmission_instant - 1);
        recv!(s, time expected_retransmission_instant, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"abcdef"[..],
            ..RECV_TEMPL
        }));
    }

    #[test]
    fn test_data_retransmit_ack_more_than_expected() {
        let mut s = socket_established();
        s.remote_mss = 6;
        s.send_slice(b"aaaaaabbbbbbcccccc").unwrap();

        recv!(s, time 0, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"aaaaaa"[..],
            ..RECV_TEMPL
        }));
        recv!(s, time 0, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1 + 6,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"bbbbbb"[..],
            ..RECV_TEMPL
        }));
        recv!(s, time 0, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1 + 12,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"cccccc"[..],
            ..RECV_TEMPL
        }));
        recv_nothing!(s, time 0);

        recv_nothing!(s, time 50);

        // retransmit timer expires, we want to retransmit all 3 packets
        // but we only manage to retransmit 2 (due to e.g. lack of device buffer space)
        assert!(s.timer.is_retransmit());
        recv!(s, time 1000, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"aaaaaa"[..],
            ..RECV_TEMPL
        }));
        recv!(s, time 1000, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1 + 6,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"bbbbbb"[..],
            ..RECV_TEMPL
        }));

        // ack first packet.
        send!(
            s,
            time 3000,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1 + 6),
                ..SEND_TEMPL
            }
        );

        // this should keep retransmit timer on, because there's
        // still unacked data.
        assert!(s.timer.is_retransmit());

        // ack all three packets.
        // This might confuse the TCP stack because after the retransmit
        // it "thinks" the 3rd packet hasn't been transmitted yet, but it is getting acked.
        send!(
            s,
            time 3000,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1 + 18),
                ..SEND_TEMPL
            }
        );

        // this should exit retransmit mode.
        assert!(!s.timer.is_retransmit());
        // and consider all data ACKed.
        assert!(s.tx_buffer.is_empty());
        recv_nothing!(s, time 5000);
    }

    #[test]
    fn test_retransmit_fin() {
        let mut s = socket_established();
        s.close();
        recv!(s, time 0, Ok(TcpRepr {
            control: TcpControl::Fin,
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            ..RECV_TEMPL
        }));

        recv_nothing!(s, time 999);
        recv!(s, time 1000, Ok(TcpRepr {
            control: TcpControl::Fin,
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            ..RECV_TEMPL
        }));
    }

    #[test]
    fn test_retransmit_fin_wait() {
        let mut s = socket_fin_wait_1();
        // we send FIN
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Fin,
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                ..RECV_TEMPL
            }]
        );
        // remote also sends FIN, does NOT ack ours.
        send!(
            s,
            TcpRepr {
                control: TcpControl::Fin,
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                ..SEND_TEMPL
            }
        );
        // we ack it
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::None,
                seq_number: LOCAL_SEQ + 2,
                ack_number: Some(REMOTE_SEQ + 2),
                ..RECV_TEMPL
            }]
        );

        // we haven't got an ACK for our FIN, we should retransmit.
        recv_nothing!(s, time 999);
        recv!(
            s,
            time 1000,
            [TcpRepr {
                control: TcpControl::Fin,
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 2),
                ..RECV_TEMPL
            }]
        );
        recv_nothing!(s, time 2999);
        recv!(
            s,
            time 3000,
            [TcpRepr {
                control: TcpControl::Fin,
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 2),
                ..RECV_TEMPL
            }]
        );
    }

    // =========================================================================================//
    // Tests for window management.
    // =========================================================================================//

    #[test]
    fn test_maximum_segment_size() {
        let mut s = socket_listen();
        s.tx_buffer = SocketBuffer::new(vec![0; 32767]);
        send!(
            s,
            TcpRepr {
                control: TcpControl::Syn,
                seq_number: REMOTE_SEQ,
                ack_number: None,
                max_seg_size: Some(1000),
                ..SEND_TEMPL
            }
        );
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Syn,
                seq_number: LOCAL_SEQ,
                ack_number: Some(REMOTE_SEQ + 1),
                max_seg_size: Some(BASE_MSS),
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                window_len: 32767,
                ..SEND_TEMPL
            }
        );
        s.send_slice(&[0; 1200][..]).unwrap();
        recv!(
            s,
            Ok(TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: &[0; 1000][..],
                ..RECV_TEMPL
            })
        );
    }

    #[cfg(feature = "segmentation-offload")]
    #[test]
    fn test_segmentation_offload() {
        use crate::tests::segmentation_offload::MAX_SEGMENTABLE_SIZE;
        use crate::wire;

        let (interface, _, _) =
            crate::tests::segmentation_offload::setup_segmenting(crate::phy::Medium::Ip);
        let mut s = TestSocket {
            cx: interface.inner,
            ..socket_listen()
        };
        s.tx_buffer = SocketBuffer::new(vec![0; 2 * MAX_SEGMENTABLE_SIZE]);
        // This tests oversized GSO geometry, not a congestion window.
        // The default controller can be Reno/Cubic in feature builds.
        s.set_congestion_control(CongestionControl::None);
        s.set_nagle_enabled(true);

        send!(
            s,
            TcpRepr {
                control: TcpControl::Syn,
                seq_number: REMOTE_SEQ,
                ack_number: None,
                window_scale: Some(2),
                ..SEND_TEMPL
            }
        );
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Syn,
                seq_number: LOCAL_SEQ,
                ack_number: Some(REMOTE_SEQ + 1),
                max_seg_size: Some(BASE_MSS),
                window_scale: Some(0),
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                window_len: u16::MAX,
                ..SEND_TEMPL
            }
        );

        s.send_slice(&[0; 2 * MAX_SEGMENTABLE_SIZE][..]).unwrap();

        // We want to ensure that the size of the unsegmented packets exceed the
        // maximum allowed by the length field in the IP headers to check if the
        // relevant code incorrectly assumes that the length fits into the
        // field.
        let ip_header_len = match s.local_endpoint().unwrap().addr {
            #[cfg(feature = "proto-ipv4")]
            IpAddress::Ipv4(_) => {
                assert!(MAX_SEGMENTABLE_SIZE > usize::from(u16::MAX));
                wire::IPV4_HEADER_LEN
            }
            #[cfg(feature = "proto-ipv6")]
            IpAddress::Ipv6(_) => {
                assert!(MAX_SEGMENTABLE_SIZE - wire::IPV6_HEADER_LEN > usize::from(u16::MAX));
                wire::IPV6_HEADER_LEN
            }
        };
        let payload = vec![0; MAX_SEGMENTABLE_SIZE - ip_header_len - TCP_HEADER_LEN];
        assert!(
            payload.len() > usize::from(BASE_MSS),
            "the payload is not large enough to require segmentation!"
        );

        recv!(
            s,
            [
                TcpRepr {
                    seq_number: LOCAL_SEQ + 1,
                    ack_number: Some(REMOTE_SEQ + 1),
                    payload: payload.as_slice(),
                    ..RECV_TEMPL
                },
                TcpRepr {
                    seq_number: LOCAL_SEQ + payload.len() + 1,
                    ack_number: Some(REMOTE_SEQ + 1),
                    payload: payload.as_slice(),
                    ..RECV_TEMPL
                }
            ]
        );
    }

    #[test]
    fn test_recv_out_of_recv_win() {
        let mut s = socket_established();
        s.set_ack_delay(Some(ACK_DELAY_DEFAULT));
        s.remote_mss = 32;

        // No ACKs are sent due to the ACK delay.
        send!(
            s,
            TcpRepr {
                control: TcpControl::Psh,
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &[0; 32],
                ..SEND_TEMPL
            }
        );
        recv_nothing!(s);

        // RMSS+1 bytes of data has been received, so ACK is sent without delay.
        send!(
            s,
            TcpRepr {
                control: TcpControl::Psh,
                seq_number: REMOTE_SEQ + 33,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &[0; 1],
                ..SEND_TEMPL
            }
        );
        recv!(
            s,
            Ok(TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 34),
                window_len: 31,
                ..RECV_TEMPL
            })
        );

        // This frees up a byte in the receive buffer. However, the remote shouldn't be aware of
        // this since no ACKs are sent.
        s.recv_slice(&mut [0; 1]).unwrap();
        recv_nothing!(s);

        // Now, if the remote wants to send one byte outside of the receive window that we
        // previously advertised, it should not succeed.
        send!(
            s,
            TcpRepr {
                control: TcpControl::Psh,
                seq_number: REMOTE_SEQ + 34,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &[0; 32],
                ..SEND_TEMPL
            }
        );
        recv!(
            s,
            Ok(TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 65),
                window_len: 1, // The last byte isn't accepted.
                ..RECV_TEMPL
            })
        );
    }

    #[test]
    fn test_close_wait_no_window_update() {
        let mut s = socket_established();
        send!(
            s,
            TcpRepr {
                control: TcpControl::Fin,
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &[1, 2, 3, 4],
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::CloseWait);

        // we ack the FIN, with the reduced window size.
        recv!(
            s,
            Ok(TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 6),
                window_len: 60,
                ..RECV_TEMPL
            })
        );

        let rx_buf = &mut [0; 32];
        assert_eq!(s.recv_slice(rx_buf), Ok(4));

        // check that we do NOT send a window update even if it has changed.
        recv_nothing!(s);
    }

    #[test]
    fn test_time_wait_no_window_update() {
        let mut s = socket_fin_wait_2();
        send!(
            s,
            TcpRepr {
                control: TcpControl::Fin,
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 2),
                payload: &[1, 2, 3, 4],
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::TimeWait);

        // we ack the FIN, with the reduced window size.
        recv!(
            s,
            Ok(TcpRepr {
                seq_number: LOCAL_SEQ + 2,
                ack_number: Some(REMOTE_SEQ + 6),
                window_len: 60,
                ..RECV_TEMPL
            })
        );

        let rx_buf = &mut [0; 32];
        assert_eq!(s.recv_slice(rx_buf), Ok(4));

        // check that we do NOT send a window update even if it has changed.
        recv_nothing!(s);
    }

    // =========================================================================================//
    // Tests for flow control.
    // =========================================================================================//

    #[test]
    fn test_psh_transmit() {
        let mut s = socket_established();
        s.remote_mss = 6;
        s.send_slice(b"abcdef").unwrap();
        s.send_slice(b"123456").unwrap();
        recv!(s, time 0, Ok(TcpRepr {
            control:    TcpControl::None,
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"abcdef"[..],
            ..RECV_TEMPL
        }), exact);
        recv!(s, time 0, Ok(TcpRepr {
            control:    TcpControl::Psh,
            seq_number: LOCAL_SEQ + 1 + 6,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"123456"[..],
            ..RECV_TEMPL
        }), exact);
    }

    #[test]
    fn test_psh_receive() {
        let mut s = socket_established();
        send!(
            s,
            TcpRepr {
                control: TcpControl::Psh,
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"abcdef"[..],
                ..SEND_TEMPL
            }
        );
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 6),
                window_len: 58,
                ..RECV_TEMPL
            }]
        );
    }

    #[test]
    fn test_zero_window_ack() {
        let mut s = socket_established();
        s.rx_buffer = SocketBuffer::new(vec![0; 6]);
        s.assembler = Assembler::new();
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"abcdef"[..],
                ..SEND_TEMPL
            }
        );
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 6),
                window_len: 0,
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1 + 6,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"123456"[..],
                ..SEND_TEMPL
            },
            Some(TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 6),
                window_len: 0,
                ..RECV_TEMPL
            })
        );
    }

    #[test]
    fn test_zero_window_ack_not_rate_limited() {
        let mut s = socket_established();
        s.rx_buffer = SocketBuffer::new(vec![0; 6]);
        s.assembler = Assembler::new();
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"abcdef"[..],
                ..SEND_TEMPL
            }
        );
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 6),
                window_len: 0,
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1 + 6,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"123456"[..],
                ..SEND_TEMPL
            },
            Some(TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 6),
                window_len: 0,
                ..RECV_TEMPL
            })
        );
        // The remote retransmits into the zero window again within a second,
        // e.g. because the ACK above was lost. The ACK must not be withheld by
        // challenge ACK rate limiting: it is the remote's only way to learn
        // the window state, and a data segment cannot cause an ACK loop.
        send!(
            s,
            time 100,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1 + 6,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"123456"[..],
                ..SEND_TEMPL
            },
            Some(TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 6),
                window_len: 0,
                ..RECV_TEMPL
            })
        );
    }

    #[test]
    fn test_zero_window_fin() {
        let mut s = socket_established();
        s.rx_buffer = SocketBuffer::new(vec![0; 6]);
        s.assembler = Assembler::new();
        s.ack_delay = None;

        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"abcdef"[..],
                ..SEND_TEMPL
            }
        );
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 6),
                window_len: 0,
                ..RECV_TEMPL
            }]
        );

        // Even though the sequence space for the FIN itself is outside the window,
        // it is not data, so FIN must be accepted when window full.
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1 + 6,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &[],
                control: TcpControl::Fin,
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::CloseWait);
        assert_eq!(s.last_scaled_window(), Some(0));

        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 7),
                window_len: 0,
                ..RECV_TEMPL
            }]
        );
    }

    #[test]
    fn test_zero_window_ack_on_window_growth() {
        let mut s = socket_established();
        s.rx_buffer = SocketBuffer::new(vec![0; 6]);
        s.assembler = Assembler::new();
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"abcdef"[..],
                ..SEND_TEMPL
            }
        );
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 6),
                window_len: 0,
                ..RECV_TEMPL
            }]
        );
        recv_nothing!(s, time 0);
        s.recv(|buffer| {
            assert_eq!(&buffer[..3], b"abc");
            (3, ())
        })
        .unwrap();
        recv!(s, time 0, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1 + 6),
            window_len: 3,
            ..RECV_TEMPL
        }));
        recv_nothing!(s, time 0);
        s.recv(|buffer| {
            assert_eq!(buffer, b"def");
            (buffer.len(), ())
        })
        .unwrap();
        recv!(s, time 0, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1 + 6),
            window_len: 6,
            ..RECV_TEMPL
        }));
    }

    #[test]
    fn test_window_update_with_delay_ack() {
        let mut s = socket_established_with_buffer_sizes(6, 6);
        s.ack_delay = Some(Duration::from_millis(10));

        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"abcdef"[..],
                ..SEND_TEMPL
            }
        );

        recv_nothing!(s, time 5);

        s.recv(|buffer| {
            assert_eq!(&buffer[..2], b"ab");
            (2, ())
        })
        .unwrap();
        recv!(
            s,
            time 5,
            Ok(TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 6),
                window_len: 2,
                ..RECV_TEMPL
            })
        );

        s.recv(|buffer| {
            assert_eq!(&buffer[..1], b"c");
            (1, ())
        })
        .unwrap();
        recv_nothing!(s, time 5);

        s.recv(|buffer| {
            assert_eq!(&buffer[..1], b"d");
            (1, ())
        })
        .unwrap();
        recv!(
            s,
            time 5,
            Ok(TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 6),
                window_len: 4,
                ..RECV_TEMPL
            })
        );
    }

    #[test]
    fn test_fill_peer_window() {
        let mut s = socket_established();
        s.remote_mss = 6;
        s.send_slice(b"abcdef123456!@#$%^").unwrap();
        recv!(
            s,
            [
                TcpRepr {
                    seq_number: LOCAL_SEQ + 1,
                    ack_number: Some(REMOTE_SEQ + 1),
                    payload: &b"abcdef"[..],
                    ..RECV_TEMPL
                },
                TcpRepr {
                    seq_number: LOCAL_SEQ + 1 + 6,
                    ack_number: Some(REMOTE_SEQ + 1),
                    payload: &b"123456"[..],
                    ..RECV_TEMPL
                },
                TcpRepr {
                    seq_number: LOCAL_SEQ + 1 + 6 + 6,
                    ack_number: Some(REMOTE_SEQ + 1),
                    payload: &b"!@#$%^"[..],
                    ..RECV_TEMPL
                }
            ]
        );
    }

    #[test]
    fn test_announce_window_after_read() {
        let mut s = socket_established();
        s.rx_buffer = SocketBuffer::new(vec![0; 6]);
        s.assembler = Assembler::new();
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"abc"[..],
                ..SEND_TEMPL
            }
        );
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 3),
                window_len: 3,
                ..RECV_TEMPL
            }]
        );
        // Test that `dispatch` updates `remote_last_win`
        assert_eq!(s.remote_last_win, s.rx_buffer.window() as u16);
        s.recv(|buffer| (buffer.len(), ())).unwrap();
        assert!(s.window_to_update());
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 3),
                window_len: 6,
                ..RECV_TEMPL
            }]
        );
        assert_eq!(s.remote_last_win, s.rx_buffer.window() as u16);
        // Provoke immediate ACK to test that `process` updates `remote_last_win`
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1 + 6,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"def"[..],
                ..SEND_TEMPL
            },
            Some(TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 3),
                window_len: 6,
                ..RECV_TEMPL
            })
        );
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1 + 3,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"abc"[..],
                ..SEND_TEMPL
            },
            Some(TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 9),
                window_len: 0,
                ..RECV_TEMPL
            })
        );
        assert_eq!(s.remote_last_win, s.rx_buffer.window() as u16);
        s.recv(|buffer| (buffer.len(), ())).unwrap();
        assert!(s.window_to_update());
    }

    // =========================================================================================//
    // Tests for zero-window probes.
    // =========================================================================================//

    #[test]
    fn test_zero_window_probe_enter_on_win_update() {
        let mut s = socket_established();

        assert!(!s.timer.is_zero_window_probe());

        s.send_slice(b"abcdef123456!@#$%^").unwrap();

        assert!(!s.timer.is_zero_window_probe());

        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                window_len: 0,
                ..SEND_TEMPL
            }
        );

        assert!(s.timer.is_zero_window_probe());
    }

    #[test]
    fn test_zero_window_probe_enter_on_send() {
        let mut s = socket_established();

        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                window_len: 0,
                ..SEND_TEMPL
            }
        );

        assert!(!s.timer.is_zero_window_probe());

        s.send_slice(b"abcdef123456!@#$%^").unwrap();

        assert!(s.timer.is_zero_window_probe());
    }

    #[test]
    fn test_zero_window_probe_exit() {
        let mut s = socket_established();

        s.send_slice(b"abcdef123456!@#$%^").unwrap();

        assert!(!s.timer.is_zero_window_probe());

        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                window_len: 0,
                ..SEND_TEMPL
            }
        );

        assert!(s.timer.is_zero_window_probe());

        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                window_len: 6,
                ..SEND_TEMPL
            }
        );

        assert!(!s.timer.is_zero_window_probe());
    }

    #[test]
    fn test_zero_window_probe_exit_ack() {
        let mut s = socket_established();

        s.send_slice(b"abcdef123456!@#$%^").unwrap();
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                window_len: 0,
                ..SEND_TEMPL
            }
        );

        recv!(
            s,
            time 1000,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: &b"a"[..],
                ..RECV_TEMPL
            }]
        );

        send!(
            s,
            time 1010,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 2),
                window_len: 6,
                ..SEND_TEMPL
            }
        );

        recv!(
            s,
            time 1010,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 2,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: &b"bcdef1"[..],
                ..RECV_TEMPL
            }]
        );
    }

    #[test]
    #[cfg(feature = "socket-tcp-reno")]
    fn test_zero_window_probe_not_capped_by_cwnd() {
        let mut s = socket_established_with_buffer_sizes(8192, 64);
        s.set_congestion_control(CongestionControl::Reno);
        s.remote_win_len = 65535;
        s.remote_mss = 1024;

        let data = [b'x'; 4096];
        s.send_slice(&data[..]).unwrap();

        // Reno's initial cwnd is 2048: two segments fill the congestion window
        // exactly, leaving cwnd_remaining() == 0.
        recv!(s, time 0, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload: &data[..1024],
            ..RECV_TEMPL
        }));
        recv!(s, time 0, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1 + 1024,
            ack_number: Some(REMOTE_SEQ + 1),
            payload: &data[..1024],
            ..RECV_TEMPL
        }));
        recv_nothing!(s, time 0);

        // The remote closes its window without acknowledging anything new, so
        // no congestion window space is freed either.
        send!(s, time 10, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1),
            window_len: 0,
            ..SEND_TEMPL
        });

        // Arm the probe timer. (Set directly because the ACK above carries no
        // new data; in real traffic this state is reached e.g. when the
        // controller shrinks cwnd below the flight size while probing.)
        s.timer
            .set_for_zero_window_probe(Instant::from_millis(10), Duration::from_millis(100));

        // The probe must carry 1 byte of data past the window edge even though
        // the congestion window is exhausted: an empty probe occupies no
        // sequence space and elicits no reply, so the connection would stall
        // if the remote's window update got lost.
        recv!(s, time 110, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1 + 2048,
            ack_number: Some(REMOTE_SEQ + 1),
            payload: &data[..1],
            ..RECV_TEMPL
        }));
    }

    #[test]
    fn test_zero_window_probe_backoff_nack_reply() {
        let mut s = socket_established();
        s.send_slice(b"abcdef123456!@#$%^").unwrap();
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                window_len: 0,
                ..SEND_TEMPL
            }
        );

        recv_nothing!(s, time 999);
        recv!(
            s,
            time 1000,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: &b"a"[..],
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            time 1100,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                window_len: 0,
                ..SEND_TEMPL
            }
        );

        recv_nothing!(s, time 2999);
        recv!(
            s,
            time 3000,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: &b"a"[..],
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            time 3100,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                window_len: 0,
                ..SEND_TEMPL
            }
        );

        recv_nothing!(s, time 6999);
        recv!(
            s,
            time 7000,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: &b"a"[..],
                ..RECV_TEMPL
            }]
        );
    }

    #[test]
    fn test_zero_window_probe_backoff_no_reply() {
        let mut s = socket_established();
        s.send_slice(b"abcdef123456!@#$%^").unwrap();
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                window_len: 0,
                ..SEND_TEMPL
            }
        );

        recv_nothing!(s, time 999);
        recv!(
            s,
            time 1000,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: &b"a"[..],
                ..RECV_TEMPL
            }]
        );

        recv_nothing!(s, time 2999);
        recv!(
            s,
            time 3000,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: &b"a"[..],
                ..RECV_TEMPL
            }]
        );
    }

    #[test]
    fn test_zero_window_probe_shift() {
        let mut s = socket_established();

        s.send_slice(b"abcdef123456!@#$%^").unwrap();
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                window_len: 0,
                ..SEND_TEMPL
            }
        );

        recv_nothing!(s, time 999);
        recv!(
            s,
            time 1000,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: &b"a"[..],
                ..RECV_TEMPL
            }]
        );

        recv_nothing!(s, time 2999);
        recv!(
            s,
            time 3000,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: &b"a"[..],
                ..RECV_TEMPL
            }]
        );

        // ack the ZWP byte, but still advertise zero window.
        // this should restart the ZWP timer.
        send!(
            s,
            time 3100,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 2),
                window_len: 0,
                ..SEND_TEMPL
            }
        );

        // ZWP should be sent at 3100+1000 = 4100
        recv_nothing!(s, time 4099);
        recv!(
            s,
            time 4100,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 2,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: &b"b"[..],
                ..RECV_TEMPL
            }]
        );
    }

    #[test]
    fn test_zero_window_reopens_inflight_data() {
        let mut s = socket_established();
        s.remote_mss = 6;

        s.send_slice(b"abcdef012345").unwrap();
        recv!(s, time 0, Ok(TcpRepr {
            control:    TcpControl::None,
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"abcdef"[..],
            ..RECV_TEMPL
        }), exact);
        recv!(s, time 0, Ok(TcpRepr {
            control:    TcpControl::Psh,
            seq_number: LOCAL_SEQ + 1 + 6,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"012345"[..],
            ..RECV_TEMPL
        }), exact);

        // Acknowledge the first packet but set the window to zero.
        send!(s, time 100, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1 + 6),
            window_len: 0,
            ..SEND_TEMPL
        });
        // Retransmit timer is armed (RFC 6298 (5.3)).
        assert_eq!(
            s.socket.poll_at(&mut s.cx),
            PollAt::Time(Instant::from_millis(1100))
        );

        recv_nothing!(s, time 1099);
        // Retransmit timer fires but the window is closed so nothing is received.
        recv_nothing!(s, time 1100);
        // Zero-window probe timer is armed (RFC 9293 §3.8.6.1)
        assert_eq!(
            s.socket.poll_at(&mut s.cx),
            PollAt::Time(Instant::from_millis(3100))
        );

        // Reopen the window.
        send!(s, time 2000, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1 + 6),
            window_len: 64,
            ..SEND_TEMPL
        });

        // The window is reopened, so the in-flight data is resent immediately.
        assert_eq!(s.socket.poll_at(&mut s.cx), PollAt::Now);
        recv!(s, time 2000, Ok(TcpRepr {
            control:    TcpControl::Psh,
            seq_number: LOCAL_SEQ + 1 + 6,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"012345"[..],
            ..RECV_TEMPL
        }), exact);
        // Retransmit timer is armed.
        assert_eq!(
            s.socket.poll_at(&mut s.cx),
            PollAt::Time(Instant::from_millis(4000))
        );
    }

    #[test]
    fn test_zero_window_probe_after_rto() {
        let mut s = socket_established();

        s.send_slice(b"abcdef").unwrap();
        recv!(s, time 0, Ok(TcpRepr {
            control:    TcpControl::Psh,
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"abcdef"[..],
            ..RECV_TEMPL
        }), exact);

        // Retransmit timer is armed.
        assert_eq!(
            s.socket.poll_at(&mut s.cx),
            PollAt::Time(Instant::from_millis(1000))
        );

        // Close the window, no ack.
        send!(s, time 600, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1),
            window_len: 0,
            ..SEND_TEMPL
        });
        // Retransmit timer is untouched as nothing was Ack'ed.
        assert_eq!(
            s.socket.poll_at(&mut s.cx),
            PollAt::Time(Instant::from_millis(1000))
        );

        recv_nothing!(s, time 999);
        // Timer expires, but window is closed.
        recv_nothing!(s, time 1000);

        // Expect a zero-window probe to be scheduled.
        assert_eq!(
            s.socket.poll_at(&mut s.cx),
            PollAt::Time(Instant::from_millis(3000))
        );

        // Per RFC 9293 §3.8.6.1 we expect a 1 byte probe to be sent.
        recv!(s, time 3000, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"a"[..],
            ..RECV_TEMPL
        }), exact);
        // Exponential backoff of the zero-window probe timer.
        assert_eq!(
            s.socket.poll_at(&mut s.cx),
            PollAt::Time(Instant::from_millis(7000))
        );
        recv!(s, time 7000, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"a"[..],
            ..RECV_TEMPL
        }), exact);

        // Open the window.
        send!(s, time 8000, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1),
            window_len: 64,
            ..SEND_TEMPL
        });

        // Data is resent as the window is now open.
        recv!(s, time 8000, Ok(TcpRepr {
            control:    TcpControl::Psh,
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"abcdef"[..],
            ..RECV_TEMPL
        }), exact);
        // The retransmit timer is armed again.
        assert_eq!(
            s.socket.poll_at(&mut s.cx),
            PollAt::Time(Instant::from_millis(10000))
        );
    }

    // =========================================================================================//
    // Tests for timeouts.
    // =========================================================================================//

    #[test]
    fn test_listen_timeout() {
        let mut s = socket_listen();
        s.set_timeout(Some(Duration::from_millis(100)));
        assert_eq!(s.socket.poll_at(&mut s.cx), PollAt::Ingress);
    }

    #[test]
    fn test_connect_timeout() {
        let mut s = socket();
        s.local_seq_no = LOCAL_SEQ;
        s.socket
            .connect(&mut s.cx, REMOTE_END, LOCAL_END.port)
            .unwrap();
        s.set_timeout(Some(Duration::from_millis(100)));
        recv!(s, time 150, Ok(TcpRepr {
            control:    TcpControl::Syn,
            seq_number: LOCAL_SEQ,
            ack_number: None,
            max_seg_size: Some(BASE_MSS),
            window_scale: Some(0),
            sack_permitted: true,
            ..RECV_TEMPL
        }));
        assert_eq!(s.state, State::SynSent);
        assert_eq!(
            s.socket.poll_at(&mut s.cx),
            PollAt::Time(Instant::from_millis(250))
        );
        recv!(s, time 250, Ok(TcpRepr {
            control:    TcpControl::Rst,
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(TcpSeqNumber(0)),
            window_scale: None,
            ..RECV_TEMPL
        }));
        assert_eq!(s.state, State::Closed);
    }

    #[test]
    fn test_established_timeout() {
        let mut s = socket_established();
        s.set_timeout(Some(Duration::from_millis(2000)));
        recv_nothing!(s, time 250);
        assert_eq!(
            s.socket.poll_at(&mut s.cx),
            PollAt::Time(Instant::from_millis(2250))
        );
        s.send_slice(b"abcdef").unwrap();
        assert_eq!(s.socket.poll_at(&mut s.cx), PollAt::Now);
        recv!(s, time 255, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"abcdef"[..],
            ..RECV_TEMPL
        }));
        assert_eq!(
            s.socket.poll_at(&mut s.cx),
            PollAt::Time(Instant::from_millis(1255))
        );
        recv!(s, time 1255, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"abcdef"[..],
            ..RECV_TEMPL
        }));
        assert_eq!(
            s.socket.poll_at(&mut s.cx),
            PollAt::Time(Instant::from_millis(2255))
        );
        recv!(s, time 2255, Ok(TcpRepr {
            control:    TcpControl::Rst,
            seq_number: LOCAL_SEQ + 1 + 6,
            ack_number: Some(REMOTE_SEQ + 1),
            ..RECV_TEMPL
        }));
        assert_eq!(s.state, State::Closed);
    }

    #[test]
    fn test_established_keep_alive_timeout() {
        let mut s = socket_established();
        s.set_keep_alive(Some(Duration::from_millis(50)));
        s.set_timeout(Some(Duration::from_millis(100)));
        recv!(s, time 100, Ok(TcpRepr {
            seq_number: LOCAL_SEQ,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &[0],
            ..RECV_TEMPL
        }));
        recv_nothing!(s, time 100);
        assert_eq!(
            s.socket.poll_at(&mut s.cx),
            PollAt::Time(Instant::from_millis(150))
        );
        send!(s, time 105, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1),
            ..SEND_TEMPL
        });
        assert_eq!(
            s.socket.poll_at(&mut s.cx),
            PollAt::Time(Instant::from_millis(155))
        );
        recv!(s, time 155, Ok(TcpRepr {
            seq_number: LOCAL_SEQ,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &[0],
            ..RECV_TEMPL
        }));
        recv_nothing!(s, time 155);
        assert_eq!(
            s.socket.poll_at(&mut s.cx),
            PollAt::Time(Instant::from_millis(205))
        );
        recv_nothing!(s, time 200);
        recv!(s, time 205, Ok(TcpRepr {
            control:    TcpControl::Rst,
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            ..RECV_TEMPL
        }));
        recv_nothing!(s, time 205);
        assert_eq!(s.state, State::Closed);
    }

    #[test]
    fn test_fin_wait_1_timeout() {
        let mut s = socket_fin_wait_1();
        s.set_timeout(Some(Duration::from_millis(1000)));
        recv!(s, time 100, Ok(TcpRepr {
            control:    TcpControl::Fin,
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            ..RECV_TEMPL
        }));
        recv!(s, time 1100, Ok(TcpRepr {
            control:    TcpControl::Rst,
            seq_number: LOCAL_SEQ + 1 + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            ..RECV_TEMPL
        }));
        assert_eq!(s.state, State::Closed);
    }

    #[test]
    fn test_last_ack_timeout() {
        let mut s = socket_last_ack();
        s.set_timeout(Some(Duration::from_millis(1000)));
        recv!(s, time 100, Ok(TcpRepr {
            control:    TcpControl::Fin,
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1 + 1),
            ..RECV_TEMPL
        }));
        recv!(s, time 1100, Ok(TcpRepr {
            control:    TcpControl::Rst,
            seq_number: LOCAL_SEQ + 1 + 1,
            ack_number: Some(REMOTE_SEQ + 1 + 1),
            ..RECV_TEMPL
        }));
        assert_eq!(s.state, State::Closed);
    }

    #[test]
    fn test_closed_timeout() {
        let mut s = socket_established();
        s.set_timeout(Some(Duration::from_millis(200)));
        s.remote_last_ts = Some(Instant::from_millis(100));
        s.abort();
        assert_eq!(s.socket.poll_at(&mut s.cx), PollAt::Now);
        recv!(s, time 100, Ok(TcpRepr {
            control:    TcpControl::Rst,
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            ..RECV_TEMPL
        }));
        assert_eq!(s.socket.poll_at(&mut s.cx), PollAt::Ingress);
    }

    // =========================================================================================//
    // Tests for keep-alive.
    // =========================================================================================//

    #[test]
    fn test_responds_to_keep_alive() {
        let mut s = socket_established();
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ,
                ack_number: Some(LOCAL_SEQ + 1),
                ..SEND_TEMPL
            },
            Some(TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                ..RECV_TEMPL
            })
        );
    }

    #[test]
    fn test_sends_keep_alive() {
        let mut s = socket_established();
        s.set_keep_alive(Some(Duration::from_millis(100)));

        // drain the forced keep-alive packet
        assert_eq!(s.socket.poll_at(&mut s.cx), PollAt::Now);
        recv!(s, time 0, Ok(TcpRepr {
            seq_number: LOCAL_SEQ,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &[0],
            ..RECV_TEMPL
        }));

        assert_eq!(
            s.socket.poll_at(&mut s.cx),
            PollAt::Time(Instant::from_millis(100))
        );
        recv_nothing!(s, time 95);
        recv!(s, time 100, Ok(TcpRepr {
            seq_number: LOCAL_SEQ,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &[0],
            ..RECV_TEMPL
        }));

        assert_eq!(
            s.socket.poll_at(&mut s.cx),
            PollAt::Time(Instant::from_millis(200))
        );
        recv_nothing!(s, time 195);
        recv!(s, time 200, Ok(TcpRepr {
            seq_number: LOCAL_SEQ,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &[0],
            ..RECV_TEMPL
        }));

        send!(s, time 250, TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1),
            ..SEND_TEMPL
        });
        assert_eq!(
            s.socket.poll_at(&mut s.cx),
            PollAt::Time(Instant::from_millis(350))
        );
        recv_nothing!(s, time 345);
        recv!(s, time 350, Ok(TcpRepr {
            seq_number: LOCAL_SEQ,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"\x00"[..],
            ..RECV_TEMPL
        }));
    }

    #[test]
    fn test_disable_keep_alive() {
        let mut s = socket_established();

        s.set_keep_alive(Some(Duration::from_millis(100)));

        recv!(s, time 0, Ok(TcpRepr {
            seq_number: LOCAL_SEQ,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &[0],
            ..RECV_TEMPL
        }));

        s.set_keep_alive(None);

        recv_nothing!(s, time 100);
        assert_eq!(s.socket.poll_at(&mut s.cx), PollAt::Ingress);
    }

    // =========================================================================================//
    // Tests for time-to-live configuration.
    // =========================================================================================//

    #[test]
    fn test_set_hop_limit() {
        let mut s = socket_syn_received();

        s.set_hop_limit(Some(0x2a));
        assert_eq!(
            s.socket.dispatch(&mut s.cx, |_, _, (ip_repr, _)| {
                assert_eq!(ip_repr.hop_limit(), 0x2a);
                Ok::<_, ()>(())
            }),
            Ok(())
        );

        // assert that user-configurable settings are kept,
        // see https://github.com/smoltcp-rs/smoltcp/issues/601.
        s.reset();
        assert_eq!(s.hop_limit(), Some(0x2a));
    }

    #[test]
    #[should_panic(expected = "the time-to-live value of a packet must not be zero")]
    fn test_set_hop_limit_zero() {
        let mut s = socket_syn_received();
        s.set_hop_limit(Some(0));
    }

    // =========================================================================================//
    // Tests for reassembly.
    // =========================================================================================//

    #[test]
    fn test_out_of_order() {
        let mut s = socket_established();
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1 + 3,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"def"[..],
                ..SEND_TEMPL
            },
            Some(TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                ..RECV_TEMPL
            })
        );
        s.recv(|buffer| {
            assert_eq!(buffer, b"");
            (buffer.len(), ())
        })
        .unwrap();
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"abcdef"[..],
                ..SEND_TEMPL
            },
            Some(TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 6),
                window_len: 58,
                ..RECV_TEMPL
            })
        );
        s.recv(|buffer| {
            assert_eq!(buffer, b"abcdef");
            (buffer.len(), ())
        })
        .unwrap();
    }

    #[test]
    fn test_buffer_wraparound_rx() {
        let mut s = socket_established();
        s.rx_buffer = SocketBuffer::new(vec![0; 6]);
        s.assembler = Assembler::new();
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"abc"[..],
                ..SEND_TEMPL
            }
        );
        s.recv(|buffer| {
            assert_eq!(buffer, b"abc");
            (buffer.len(), ())
        })
        .unwrap();
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1 + 3,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"defghi"[..],
                ..SEND_TEMPL
            }
        );
        let mut data = [0; 6];
        assert_eq!(s.recv_slice(&mut data[..]), Ok(6));
        assert_eq!(data, &b"defghi"[..]);
    }

    #[test]
    fn test_buffer_wraparound_tx() {
        let mut s = socket_established();
        s.set_nagle_enabled(false);

        s.tx_buffer = SocketBuffer::new(vec![b'.'; 9]);
        assert_eq!(s.send_slice(b"xxxyyy"), Ok(6));
        assert_eq!(s.tx_buffer.dequeue_many(3), &b"xxx"[..]);
        assert_eq!(s.tx_buffer.len(), 3);

        // "abcdef" not contiguous in tx buffer
        assert_eq!(s.send_slice(b"abcdef"), Ok(6));
        recv!(
            s,
            Ok(TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: &b"yyyabc"[..],
                ..RECV_TEMPL
            })
        );
        recv!(
            s,
            Ok(TcpRepr {
                seq_number: LOCAL_SEQ + 1 + 6,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: &b"def"[..],
                ..RECV_TEMPL
            })
        );
    }

    // =========================================================================================//
    // Tests for graceful vs ungraceful rx close
    // =========================================================================================//

    #[test]
    fn rx_lifecycle_no_bytes_after_fin_and_reverse_ack_still_works() {
        for base in [TcpSeqNumber(-2), TcpSeqNumber(i32::MAX - 1)] {
            let mut s = socket_established();
            s.remote_seq_no = base;
            s.remote_last_ack = Some(base);
            s.remote_has_sack = true;
            send!(s, TcpRepr {
                seq_number: base, ack_number: Some(LOCAL_SEQ + 1),
                control: TcpControl::Fin, payload: b"abc", ..SEND_TEMPL
            });
            assert_eq!(s.state(), State::CloseWait);
            s.send_slice(b"reply").unwrap();
            recv!(s, [TcpRepr {
                seq_number: LOCAL_SEQ + 1, ack_number: Some(base + 4),
                payload: b"reply", window_len: 61, ..RECV_TEMPL
            }]);
            let response = send(&mut s, Instant::from_millis(1), &TcpRepr {
                seq_number: base + 4, ack_number: Some(LOCAL_SEQ + 6),
                payload: b"bad", ..SEND_TEMPL
            });
            // ACK of reverse-direction data remains meaningful. The new
            // payload, however, cannot extend a finished receive stream.
            assert_eq!(s.send_queue(), 0);
            assert_eq!(s.recv_queue(), 3);
            assert_eq!(s.remote_seq_no + s.rx_buffer.len(), base + 4);
            assert_eq!(response.unwrap().ack_number, Some(base + 4));
            let mut got = [0; 8];
            assert_eq!(s.recv_slice(&mut got).unwrap(), 3);
            assert_eq!(&got[..3], b"abc");
            assert_eq!(s.recv_slice(&mut got), Err(RecvError::Finished));
            // EOF remains stable even if another segment arrives at ACK.
            send(&mut s, Instant::from_millis(2), &TcpRepr {
                seq_number: base + 4, ack_number: Some(LOCAL_SEQ + 6),
                control: TcpControl::Fin, payload: b"x", ..SEND_TEMPL
            });
            assert_eq!(s.recv_slice(&mut got), Err(RecvError::Finished));
            assert_eq!(s.peek_slice(&mut got), Err(RecvError::Finished));
            assert_eq!(s.remote_seq_no + s.rx_buffer.len(), base + 4);
            assert!(s.assembler.is_empty());
        }
    }

    #[test]
    fn rx_lifecycle_time_wait_expiration_keeps_unread_data_and_eof() {
        let mut s = socket_fin_wait_2();
        let base = REMOTE_SEQ + 1;
        send!(s, TcpRepr {
            seq_number: base, ack_number: Some(LOCAL_SEQ + 2),
            control: TcpControl::Fin, payload: b"last", ..SEND_TEMPL
        });
        assert_eq!(s.state(), State::TimeWait);
        recv!(s, [TcpRepr {
            seq_number: LOCAL_SEQ + 2, ack_number: Some(base + 5),
            window_len: 60, ..RECV_TEMPL
        }]);
        recv_nothing!(s, time 60_000);
        assert_eq!(s.state(), State::Closed);
        assert_eq!(s.tuple, None);
        let mut got = [0; 8];
        assert_eq!(s.peek_slice(&mut got).unwrap(), 4);
        assert_eq!(&got[..4], b"last");
        assert_eq!(s.recv_slice(&mut got).unwrap(), 4);
        assert_eq!(&got[..4], b"last");
        assert_eq!(s.recv_slice(&mut got), Err(RecvError::Finished));
        assert_eq!(s.peek_slice(&mut got), Err(RecvError::Finished));
        // Explicit socket reuse, unlike transport retirement, creates
        // a different stream and clears the old EOF.
        s.listen(LISTEN_END).unwrap();
        assert_eq!(s.recv_queue(), 0);
        assert_eq!(s.recv_slice(&mut got), Err(RecvError::InvalidState));
        assert_eq!(s.peek_slice(&mut got), Err(RecvError::InvalidState));
    }

    #[test]
    fn rx_lifecycle_last_ack_can_retire_without_appending_text() {
        let mut s = socket_established();
        let base = REMOTE_SEQ + 1;
        send!(s, TcpRepr {
            seq_number: base, ack_number: Some(LOCAL_SEQ + 1),
            control: TcpControl::Fin, payload: b"end", ..SEND_TEMPL
        });
        s.close();
        assert_eq!(s.state(), State::LastAck);
        recv!(s, [TcpRepr {
            seq_number: LOCAL_SEQ + 1, ack_number: Some(base + 4),
            control: TcpControl::Fin, window_len: 61, ..RECV_TEMPL
        }]);
        // A valid ACK of our FIN is processed even when the sender
        // improperly attaches new text after its own FIN.
        send!(s, time 1, TcpRepr {
            seq_number: base + 4, ack_number: Some(LOCAL_SEQ + 2),
            payload: b"extra", ..SEND_TEMPL
        });
        assert_eq!(s.state(), State::Closed);
        assert_eq!(s.tuple, None);
        let mut got = [0; 8];
        assert_eq!(s.recv_slice(&mut got).unwrap(), 3);
        assert_eq!(&got[..3], b"end");
        assert_eq!(s.recv_slice(&mut got), Err(RecvError::Finished));
    }

    #[test]
    fn rx_lifecycle_simultaneous_close_rejects_text_in_closing_and_time_wait() {
        let mut s = socket_fin_wait_1();
        let base = REMOTE_SEQ + 1;
        recv!(s, [TcpRepr {
            seq_number: LOCAL_SEQ + 1, ack_number: Some(base),
            control: TcpControl::Fin, ..RECV_TEMPL
        }]);
        send!(s, time 1, TcpRepr {
            seq_number: base, ack_number: Some(LOCAL_SEQ + 1),
            control: TcpControl::Fin, payload: b"end", ..SEND_TEMPL
        });
        assert_eq!(s.state(), State::Closing);
        let ack = send(&mut s, Instant::from_millis(2), &TcpRepr {
            seq_number: base + 4, ack_number: Some(LOCAL_SEQ + 2),
            payload: b"bad", ..SEND_TEMPL
        }).unwrap();
        assert_eq!(s.state(), State::TimeWait);
        assert_eq!(ack.ack_number, Some(base + 4));
        assert_eq!(s.recv_queue(), 3);
        let ack = send(&mut s, Instant::from_millis(3), &TcpRepr {
            seq_number: base + 4, ack_number: Some(LOCAL_SEQ + 2),
            payload: b"bad", ..SEND_TEMPL
        }).unwrap();
        assert_eq!(ack.ack_number, Some(base + 4));
        let mut got = [0; 8];
        assert_eq!(s.recv_slice(&mut got).unwrap(), 3);
        assert_eq!(&got[..3], b"end");
        assert_eq!(s.recv_slice(&mut got), Err(RecvError::Finished));
    }

    #[test]
    fn rx_lifecycle_address_loss_keeps_readable_prefix() {
        let mut s = socket_established();
        let base = REMOTE_SEQ + 1;
        send!(s, TcpRepr {
            seq_number: base, ack_number: Some(LOCAL_SEQ + 1),
            payload: b"prefix", ..SEND_TEMPL
        });
        let mut new_addrs = heapless::Vec::<IpCidr, IFACE_MAX_ADDR_COUNT>::new();
        new_addrs.push(IpCidr::new(OTHER_ADDR.into(), 24)).unwrap();
        s.cx.set_ip_addrs(new_addrs);
        recv_nothing!(s);
        assert_eq!(s.state(), State::Closed);
        assert_eq!(s.tuple, None);
        let mut got = [0; 8];
        assert_eq!(s.recv_slice(&mut got).unwrap(), 6);
        assert_eq!(&got[..6], b"prefix");
        assert_eq!(s.recv_slice(&mut got), Err(RecvError::InvalidState));
    }

    #[test]
    fn recovery_work_hint_tracks_receive_gap_until_filled() {
        let mut s = socket_established();
        let base = REMOTE_SEQ + 1;
        s.remote_has_sack = true;
        assert!(!s.recovery_work_pending());
        send!(s, TcpRepr {
            seq_number: base + 3, ack_number: Some(LOCAL_SEQ + 1),
            payload: b"def", ..SEND_TEMPL
        }, Some(TcpRepr {
            seq_number: LOCAL_SEQ + 1, ack_number: Some(base),
            sack_ranges: [Some(((base + 3).0 as u32, (base + 6).0 as u32)), None, None],
            ..RECV_TEMPL
        }));
        assert!(s.recovery_work_pending());
        send!(s, time 1, TcpRepr {
            seq_number: base, ack_number: Some(LOCAL_SEQ + 1),
            payload: b"abc", ..SEND_TEMPL
        }, Some(TcpRepr {
            seq_number: LOCAL_SEQ + 1, ack_number: Some(base + 6),
            window_len: 58, ..RECV_TEMPL
        }));
        assert!(!s.recovery_work_pending());
        let mut received = [0; 6];
        assert_eq!(s.recv_slice(&mut received), Ok(6));
        assert_eq!(&received, b"abcdef");
    }

    #[test]
    fn rx_lifecycle_reuse_clears_old_receipts_and_negotiation() {
        let mut s = socket_established();
        let base = REMOTE_SEQ + 1;
        s.remote_has_sack = true;
        send!(s, TcpRepr {
            seq_number: base, ack_number: Some(LOCAL_SEQ + 1),
            payload: b"abc", ..SEND_TEMPL
        });
        let reply = send(&mut s, Instant::from_millis(1), &TcpRepr {
            seq_number: base + 6, ack_number: Some(LOCAL_SEQ + 1),
            payload: b"ghi", ..SEND_TEMPL
        }).unwrap();
        assert!(reply.sack_ranges[0].is_some());
        assert!(!s.assembler.is_empty());
        send!(s, time 2, TcpRepr {
            seq_number: base + 3, ack_number: None,
            control: TcpControl::Rst, ..SEND_TEMPL
        });
        let mut got = [0; 8];
        assert_eq!(s.recv_slice(&mut got).unwrap(), 3);
        assert_eq!(&got[..3], b"abc");
        assert_eq!(s.recv_slice(&mut got), Err(RecvError::InvalidState));
        s.listen(LISTEN_END).unwrap();
        assert_eq!(s.recv_queue(), 0);
        assert!(s.assembler.is_empty());
        assert_eq!(s.local_rx_last_seq, None);
        assert_eq!(s.remote_last_ack, None);
        assert!(!s.remote_has_sack);
        assert!(!s.rx_lifetime.finished);
        assert_eq!(s.peek_slice(&mut got), Err(RecvError::InvalidState));
        // A different SYN consumes a new sequence number and must not
        // recover or report any of the previous stream's stored ranges.
        let new_base = base + 200;
        send!(s, time 3, TcpRepr {
            seq_number: new_base, ack_number: None, control: TcpControl::Syn,
            sack_permitted: true, ..SEND_TEMPL
        });
        assert_eq!(s.state(), State::SynReceived);
        let local = s.local_seq_no;
        recv!(s, time 3, [TcpRepr {
            seq_number: local, ack_number: Some(new_base + 1),
            control: TcpControl::Syn, max_seg_size: Some(BASE_MSS),
            sack_permitted: true, ..RECV_TEMPL
        }]);
        send!(s, time 4, TcpRepr {
            seq_number: new_base + 1, ack_number: Some(local + 1),
            payload: b"new", ..SEND_TEMPL
        });
        assert_eq!(s.state(), State::Established);
        assert_eq!(s.recv_slice(&mut got).unwrap(), 3);
        assert_eq!(&got[..3], b"new");
        assert!(s.assembler.is_empty());
        assert_eq!(s.remote_seq_no + s.rx_buffer.len(), new_base + 4);
    }

    #[test]
    fn rx_lifecycle_peek_reports_abort_instead_of_empty_success() {
        let mut s = socket_established();
        s.abort();
        let mut got = [0; 1];
        assert_eq!(s.peek_slice(&mut got), Err(RecvError::InvalidState));
        assert_eq!(s.recv_slice(&mut got), Err(RecvError::InvalidState));
    }

    #[test]
    fn test_rx_close_fin() {
        let mut s = socket_established();
        send!(
            s,
            TcpRepr {
                control: TcpControl::Fin,
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"abc"[..],
                ..SEND_TEMPL
            }
        );
        s.recv(|data| {
            assert_eq!(data, b"abc");
            (3, ())
        })
        .unwrap();
        assert_eq!(s.recv(|_| (0, ())), Err(RecvError::Finished));
    }

    #[test]
    fn test_rx_close_fin_in_fin_wait_1() {
        let mut s = socket_fin_wait_1();
        send!(
            s,
            TcpRepr {
                control: TcpControl::Fin,
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"abc"[..],
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::Closing);
        s.recv(|data| {
            assert_eq!(data, b"abc");
            (3, ())
        })
        .unwrap();
        assert_eq!(s.recv(|_| (0, ())), Err(RecvError::Finished));
    }

    #[test]
    fn test_rx_close_fin_in_fin_wait_2() {
        let mut s = socket_fin_wait_2();
        send!(
            s,
            TcpRepr {
                control: TcpControl::Fin,
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1 + 1),
                payload: &b"abc"[..],
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state, State::TimeWait);
        s.recv(|data| {
            assert_eq!(data, b"abc");
            (3, ())
        })
        .unwrap();
        assert_eq!(s.recv(|_| (0, ())), Err(RecvError::Finished));
    }

    #[test]
    fn test_rx_close_fin_with_hole() {
        let mut s = socket_established();
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"abc"[..],
                ..SEND_TEMPL
            }
        );
        send!(
            s,
            TcpRepr {
                control: TcpControl::Fin,
                seq_number: REMOTE_SEQ + 1 + 6,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"ghi"[..],
                ..SEND_TEMPL
            },
            Some(TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 3),
                window_len: 61,
                ..RECV_TEMPL
            })
        );
        s.recv(|data| {
            assert_eq!(data, b"abc");
            (3, ())
        })
        .unwrap();
        s.recv(|data| {
            assert_eq!(data, b"");
            (0, ())
        })
        .unwrap();
        send!(
            s,
            TcpRepr {
                control: TcpControl::Rst,
                seq_number: REMOTE_SEQ + 1 + 9,
                ack_number: Some(LOCAL_SEQ + 1),
                ..SEND_TEMPL
            },
            Some(TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 3),
                window_len: 64,
                ..RECV_TEMPL
            })
        );
        assert_eq!(s.state,State::Established);
        // A legitimate peer answers the challenge with the cumulative edge.
        send!(s, TcpRepr {
            control: TcpControl::Rst,
            seq_number: REMOTE_SEQ + 1 + 3,
            ack_number: Some(LOCAL_SEQ + 1),
            ..SEND_TEMPL
        });
        // Error must be `Illegal` even if we've received a FIN,
        // because we are missing data.
        assert_eq!(s.recv(|_| (0, ())), Err(RecvError::InvalidState));
    }

    #[test]
    fn test_rx_close_rst() {
        let mut s = socket_established();
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"abc"[..],
                ..SEND_TEMPL
            }
        );
        send!(
            s,
            TcpRepr {
                control: TcpControl::Rst,
                seq_number: REMOTE_SEQ + 1 + 3,
                ack_number: Some(LOCAL_SEQ + 1),
                ..SEND_TEMPL
            }
        );
        s.recv(|data| {
            assert_eq!(data, b"abc");
            (3, ())
        })
        .unwrap();
        assert_eq!(s.recv(|_| (0, ())), Err(RecvError::InvalidState));
    }

    #[test]
    fn test_rx_close_rst_with_hole() {
        let mut s = socket_established();
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"abc"[..],
                ..SEND_TEMPL
            }
        );
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1 + 6,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"ghi"[..],
                ..SEND_TEMPL
            },
            Some(TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 3),
                window_len: 61,
                ..RECV_TEMPL
            })
        );
        send!(
            s,
            TcpRepr {
                control: TcpControl::Rst,
                seq_number: REMOTE_SEQ + 1 + 9,
                ack_number: Some(LOCAL_SEQ + 1),
                ..SEND_TEMPL
            },
            Some(TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 3),
                window_len: 61,
                ..RECV_TEMPL
            })
        );
        assert_eq!(s.state,State::Established);
        // A legitimate peer answers the challenge with the cumulative edge.
        send!(s, TcpRepr {
            control: TcpControl::Rst,
            seq_number: REMOTE_SEQ + 1 + 3,
            ack_number: Some(LOCAL_SEQ + 1),
            ..SEND_TEMPL
        });
        s.recv(|data| {
            assert_eq!(data, b"abc");
            (3, ())
        })
        .unwrap();
        assert_eq!(s.recv(|_| (0, ())), Err(RecvError::InvalidState));
    }

    // =========================================================================================//
    // Tests for delayed ACK
    // =========================================================================================//

    #[test]
    fn ack_clock_regression_huge_delay_is_not_due() {
        let mut s = socket_established();
        s.set_ack_delay(Some(Duration::MAX));
        assert!(send(&mut s, Instant::ZERO, &TcpRepr {
            seq_number: REMOTE_SEQ+1, ack_number: Some(LOCAL_SEQ+1),
            payload: b"a", ..SEND_TEMPL
        }).is_none());
        assert!(!s.delayed_ack_expired(Instant::ZERO));
        assert_eq!(s.socket.poll_at(&mut s.cx), PollAt::Ingress);
        assert!(!s.delayed_ack_expired(Instant::from_micros(i64::MAX)));
    }

    #[test]
    fn ack_clock_regression_timeout_huge_delay_is_not_due() {
        let mut s = socket_established();
        s.remote_last_ts = Some(Instant::ZERO);
        s.set_timeout(Some(Duration::MAX));
        assert!(!s.timed_out(Instant::ZERO));
        assert_eq!(s.socket.poll_at(&mut s.cx), PollAt::Ingress);
        assert!(!s.timed_out(Instant::from_micros(i64::MAX)));
        s.remote_last_ts = Some(Instant::from_micros(i64::MAX-10));
        s.set_timeout(Some(Duration::from_micros(10)));
        assert!(!s.timed_out(Instant::from_micros(i64::MAX-1)));
        assert!(s.timed_out(Instant::from_micros(i64::MAX)));
        assert_eq!(s.socket.poll_at(&mut s.cx), PollAt::Time(Instant::from_micros(i64::MAX)));
    }

    #[test]
    fn ack_clock_regression_challenge_does_not_wrap() {
        let mut s = socket_established();
        let repr = TcpRepr {seq_number: REMOTE_SEQ, ack_number: Some(LOCAL_SEQ+1), ..SEND_TEMPL};
        let now = Instant::from_micros(i64::MAX-500_000);
        assert!(send(&mut s, now, &repr).is_some());
        assert!(send(&mut s, Instant::from_micros(i64::MAX), &repr).is_none());
    }

    #[test]
    fn ack_clock_regression_disabling_delay_releases_pending_ack() {
        for disabled in [None, Some(Duration::ZERO)] {
            let mut s = socket_established();
            s.set_ack_delay(Some(ACK_DELAY_DEFAULT));
            assert!(send(&mut s, Instant::ZERO, &TcpRepr {
                seq_number: REMOTE_SEQ+1, ack_number: Some(LOCAL_SEQ+1),
                payload: b"a", ..SEND_TEMPL
            }).is_none());
            assert!(!s.delayed_ack_expired(Instant::ZERO));
            s.set_ack_delay(disabled);
            assert!(s.delayed_ack_expired(Instant::ZERO));
            assert_eq!(s.socket.poll_at(&mut s.cx), PollAt::Now);
            recv!(s, Ok(TcpRepr {seq_number:LOCAL_SEQ+1, ack_number:Some(REMOTE_SEQ+2), window_len:63, ..RECV_TEMPL}));
        }
    }

    #[test]
    fn ack_clock_regression_gap_ack_retires_previous_delay() {
        let mut s = socket_established();
        s.set_ack_delay(Some(ACK_DELAY_DEFAULT));
        let repr = TcpRepr {seq_number: REMOTE_SEQ+1, ack_number:Some(LOCAL_SEQ+1), payload:b"a", ..SEND_TEMPL};
        assert!(send(&mut s, Instant::ZERO, &repr).is_none());
        assert!(send(&mut s, Instant::from_millis(5), &TcpRepr {seq_number:REMOTE_SEQ+3,..repr}).is_some());
        assert!(send(&mut s, Instant::from_millis(6), &TcpRepr {seq_number:REMOTE_SEQ+2,..repr}).is_some());
        assert!(send(&mut s, Instant::from_millis(8), &TcpRepr {seq_number:REMOTE_SEQ+4,..repr}).is_none());
        assert_eq!(s.socket.poll_at(&mut s.cx), PollAt::Time(Instant::from_millis(8)+ACK_DELAY_DEFAULT));
    }

    #[test]
    fn ack_clock_regression_legacy_rack_rejects_backwards_sample() {
        let mut rack=LabRack::default();
        let base=TcpSeqNumber(10);
        rack.sample(Instant::from_millis(10),base+4,Instant::from_millis(9));
        assert!(rack.min_rtt.is_none());
        assert!(rack.delivered.is_none());
    }

    #[test]
    fn ack_clock_regression_legacy_rack_deadline_does_not_wrap() {
        let mut rack=LabRack::default();
        let base=TcpSeqNumber(10);
        let sent=Instant::from_micros(i64::MAX-500);
        rack.sent(base,base+4,sent,base);
        rack.sample(sent,base+8,Instant::from_micros(i64::MAX));
        assert!(rack.deadline(base).is_none());
    }

    #[test]
    fn test_delayed_ack() {
        let mut s = socket_established();
        s.set_ack_delay(Some(ACK_DELAY_DEFAULT));
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"abc"[..],
                ..SEND_TEMPL
            }
        );

        // No ACK is immediately sent.
        recv_nothing!(s);

        // After 10ms, it is sent.
        recv!(s, time 11, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1 + 3),
            window_len: 61,
            ..RECV_TEMPL
        }));
    }

    #[test]
    fn test_delayed_ack_win() {
        let mut s = socket_established();
        s.set_ack_delay(Some(ACK_DELAY_DEFAULT));
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"abc"[..],
                ..SEND_TEMPL
            }
        );

        // Reading the data off the buffer should cause a window update.
        s.recv(|data| {
            assert_eq!(data, b"abc");
            (3, ())
        })
        .unwrap();

        // However, no ACK or window update is immediately sent.
        recv_nothing!(s);

        // After 10ms, it is sent.
        recv!(s, time 11, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1 + 3),
            ..RECV_TEMPL
        }));
    }

    #[test]
    fn test_delayed_ack_reply() {
        let mut s = socket_established();
        s.set_ack_delay(Some(ACK_DELAY_DEFAULT));
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"abc"[..],
                ..SEND_TEMPL
            }
        );

        s.recv(|data| {
            assert_eq!(data, b"abc");
            (3, ())
        })
        .unwrap();

        s.send_slice(&b"xyz"[..]).unwrap();

        // Writing data to the socket causes ACK to not be delayed,
        // because it is immediately sent with the data.
        recv!(
            s,
            Ok(TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + 3),
                payload: &b"xyz"[..],
                ..RECV_TEMPL
            })
        );
    }

    #[test]
    fn test_delayed_ack_every_rmss() {
        let mut s = socket_established_with_buffer_sizes(DEFAULT_MSS * 2, DEFAULT_MSS * 2);
        s.set_ack_delay(Some(ACK_DELAY_DEFAULT));
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &[0; DEFAULT_MSS - 1],
                ..SEND_TEMPL
            }
        );

        // No ACK is immediately sent.
        recv_nothing!(s);

        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1 + (DEFAULT_MSS - 1),
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"a"[..],
                ..SEND_TEMPL
            }
        );

        // No ACK is immediately sent.
        recv_nothing!(s);

        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1 + DEFAULT_MSS,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"a"[..],
                ..SEND_TEMPL
            }
        );

        // RMSS+1 bytes of data has been received, so ACK is sent without delay.
        recv!(
            s,
            Ok(TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + (DEFAULT_MSS + 1)),
                window_len: (DEFAULT_MSS - 1) as u16,
                ..RECV_TEMPL
            })
        );
    }

    #[test]
    fn test_delayed_ack_every_rmss_or_more() {
        let mut s = socket_established_with_buffer_sizes(DEFAULT_MSS * 2, DEFAULT_MSS * 2);
        s.set_ack_delay(Some(ACK_DELAY_DEFAULT));
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &[0; DEFAULT_MSS],
                ..SEND_TEMPL
            }
        );

        // No ACK is immediately sent.
        recv_nothing!(s);

        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1 + DEFAULT_MSS,
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"a"[..],
                ..SEND_TEMPL
            }
        );

        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1 + (DEFAULT_MSS + 1),
                ack_number: Some(LOCAL_SEQ + 1),
                payload: &b"b"[..],
                ..SEND_TEMPL
            }
        );

        // RMSS+2 bytes of data has been received, so ACK is sent without delay.
        recv!(
            s,
            Ok(TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1 + (DEFAULT_MSS + 2)),
                window_len: (DEFAULT_MSS - 2) as u16,
                ..RECV_TEMPL
            })
        );
    }

    // =========================================================================================//
    // Tests for Nagle's Algorithm
    // =========================================================================================//

    #[cfg(feature = "alloc")]
    #[test]
    fn short_bbr_pacing_credit_is_bounded_by_rtt_and_wire_bytes() {
        let mut p = LabPacer {
            mode: LabPacing::Fixed(80_000),
            short_spacing_us: 16_000,
            ..LabPacer::default()
        };
        for i in 0..8 {
            let now = Instant::from_millis(i * 16);
            p.allow_short_packet(now, 280, 1400, 1400);
            p.sent(now, 1400, 10 * 1360, 280, false);
            assert_eq!(p.next, Some(now + Duration::from_millis(16)));
        }
        let now = Instant::from_millis(128);
        p.allow_short_packet(now, 280, 1400, 1400);
        p.sent(now, 1400, 10 * 1360, 280, false);
        assert_eq!(p.next, Some(now + Duration::from_millis(140)));
        p.allow_short_packet(Instant::from_millis(280), 280, 1400, 1400);
        assert_eq!(p.short_gap_cap_us, Some(16_000));
        p.allow_short_packet(Instant::from_millis(400), 50, 1400, 1400);
        assert_eq!(p.short_gap_cap_us, None);
    }

    #[test]
    fn test_nagle_disabled_by_default_flushes_short_tail_without_ack() {
        let mut s = socket_established();
        assert!(!s.nagle_enabled());
        s.remote_mss = 6;
        s.send_slice(b"abcdef0").unwrap();

        recv!(s, time 0, Ok(TcpRepr {
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload: &b"abcdef"[..],
            ..RECV_TEMPL
        }), exact);
        recv!(s, time 0, Ok(TcpRepr {
            control: TcpControl::Psh,
            seq_number: LOCAL_SEQ + 1 + 6,
            ack_number: Some(REMOTE_SEQ + 1),
            payload: &b"0"[..],
            ..RECV_TEMPL
        }), exact);
    }

    #[test]
    fn test_nagle() {
        let mut s = socket_established();
        s.set_nagle_enabled(true);
        s.remote_mss = 6;

        s.send_slice(b"abcdef").unwrap();
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: &b"abcdef"[..],
                ..RECV_TEMPL
            }]
        );

        // If there's data in flight, full segments get sent.
        s.send_slice(b"foobar").unwrap();
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1 + 6,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: &b"foobar"[..],
                ..RECV_TEMPL
            }]
        );

        s.send_slice(b"aaabbbccc").unwrap();
        // If there's data in flight, not-full segments don't get sent.
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1 + 6 + 6,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: &b"aaabbb"[..],
                ..RECV_TEMPL
            }]
        );

        // Data gets ACKd, so there's no longer data in flight
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1 + 6 + 6 + 6),
                ..SEND_TEMPL
            }
        );

        // Now non-full segment gets sent.
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1 + 6 + 6 + 6,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: &b"ccc"[..],
                ..RECV_TEMPL
            }]
        );
    }

    #[test]
    fn test_nagle_works_with_reduced_payload_from_options() {
        const EFFECTIVE_MSS: usize = 64;

        let mut s = socket_established_with_buffer_sizes(256, 64);
        s.set_nagle_enabled(true);
        s.set_tsval_generator(Some(|| 1));
        s.remote_mss = EFFECTIVE_MSS;

        // Send small segment to "arm" Nagle's
        s.send_slice(b"abcdef").unwrap();
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: &b"abcdef"[..],
                timestamp: Some(TcpTimestampRepr::new(1, 0)),
                ..RECV_TEMPL
            }]
        );

        // A full segment (once options are accounted for) should not be delayed and contain 12 bytes less due to timestamp
        s.send_slice(&[0; EFFECTIVE_MSS - 12]).unwrap();
        recv!(
            s,
            time 0,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1 + 6,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: &[0; EFFECTIVE_MSS - 12],
                timestamp: Some(TcpTimestampRepr::new(1, 0)),
                ..RECV_TEMPL
            }]
        );
    }

    #[test]
    fn test_final_packet_in_stream_doesnt_wait_for_nagle() {
        let mut s = socket_established();
        s.set_nagle_enabled(true);
        s.remote_mss = 6;
        s.send_slice(b"abcdef0").unwrap();
        s.socket.close();

        recv!(s, time 0, Ok(TcpRepr {
            control:    TcpControl::None,
            seq_number: LOCAL_SEQ + 1,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"abcdef"[..],
            ..RECV_TEMPL
        }), exact);
        recv!(s, time 0, Ok(TcpRepr {
            control:    TcpControl::Fin,
            seq_number: LOCAL_SEQ + 1 + 6,
            ack_number: Some(REMOTE_SEQ + 1),
            payload:    &b"0"[..],
            ..RECV_TEMPL
        }), exact);
    }

    // =========================================================================================//
    // Tests for packet filtering.
    // =========================================================================================//

    #[test]
    fn test_doesnt_accept_wrong_port() {
        let mut s = socket_established();
        s.rx_buffer = SocketBuffer::new(vec![0; 6]);
        s.assembler = Assembler::new();

        let tcp_repr = TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1),
            dst_port: LOCAL_PORT + 1,
            ..SEND_TEMPL
        };
        assert!(!s.socket.accepts(&mut s.cx, &SEND_IP_TEMPL, &tcp_repr));

        let tcp_repr = TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1),
            src_port: REMOTE_PORT + 1,
            ..SEND_TEMPL
        };
        assert!(!s.socket.accepts(&mut s.cx, &SEND_IP_TEMPL, &tcp_repr));
    }

    #[test]
    fn test_doesnt_accept_wrong_ip() {
        let mut s = socket_established();

        let tcp_repr = TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1),
            payload: &b"abcdef"[..],
            ..SEND_TEMPL
        };

        let ip_repr = IpReprIpvX(IpvXRepr {
            src_addr: REMOTE_ADDR,
            dst_addr: LOCAL_ADDR,
            next_header: IpProtocol::Tcp,
            payload_len: tcp_repr.buffer_len(),
            hop_limit: 64,
        });
        assert!(s.socket.accepts(&mut s.cx, &ip_repr, &tcp_repr));

        let ip_repr_wrong_src = IpReprIpvX(IpvXRepr {
            src_addr: OTHER_ADDR,
            dst_addr: LOCAL_ADDR,
            next_header: IpProtocol::Tcp,
            payload_len: tcp_repr.buffer_len(),
            hop_limit: 64,
        });
        assert!(!s.socket.accepts(&mut s.cx, &ip_repr_wrong_src, &tcp_repr));

        let ip_repr_wrong_dst = IpReprIpvX(IpvXRepr {
            src_addr: REMOTE_ADDR,
            dst_addr: OTHER_ADDR,
            next_header: IpProtocol::Tcp,
            payload_len: tcp_repr.buffer_len(),
            hop_limit: 64,
        });
        assert!(!s.socket.accepts(&mut s.cx, &ip_repr_wrong_dst, &tcp_repr));
    }

    // =========================================================================================//
    // Timer tests
    // =========================================================================================//

    #[test]
    fn test_timer_retransmit() {
        const RTO: Duration = Duration::from_millis(100);
        let mut r = Timer::new();
        assert!(!r.should_retransmit(Instant::from_secs(1)));
        r.set_for_retransmit(Instant::from_millis(1000), RTO);
        assert!(!r.should_retransmit(Instant::from_millis(1000)));
        assert!(!r.should_retransmit(Instant::from_millis(1050)));
        assert!(r.should_retransmit(Instant::from_millis(1101)));
        r.set_for_retransmit(Instant::from_millis(1101), RTO);
        assert!(!r.should_retransmit(Instant::from_millis(1101)));
        assert!(!r.should_retransmit(Instant::from_millis(1150)));
        assert!(!r.should_retransmit(Instant::from_millis(1200)));
        assert!(r.should_retransmit(Instant::from_millis(1301)));
        r.set_for_idle(Instant::from_millis(1301), None);
        assert!(!r.should_retransmit(Instant::from_millis(1350)));
    }

    #[test]
    fn rtte_samples_once_across_wrap_and_never_samples_a_canceled_retry() {
        let mut r=RttEstimator::default();
        let base=TcpSeqNumber(i32::MAX-50);
        r.on_send(Instant::from_millis(100),base);
        r.on_send(Instant::from_millis(101),base+100);
        r.on_ack(Instant::from_millis(199),base-1);
        assert_eq!(r.sample_count,0);
        r.on_ack(Instant::from_millis(200),base);
        r.on_ack(Instant::from_millis(201),base);
        assert_eq!(r.sample_count,1);
        assert_eq!(r.min_sample_us,Some(100_000));
        r.on_send(Instant::from_millis(210),base+100);
        assert!(r.timestamp.is_none()); // Old sequence frontier.
        r.on_send(Instant::from_millis(220),base+200);
        r.on_retransmit();
        r.on_ack(Instant::from_millis(300),base+200);
        assert_eq!(r.sample_count,1);
        r.on_send(Instant::from_millis(310),base+300);
        r.on_ack(Instant::from_millis(300),base+300); // Clock rollback.
        assert_eq!(r.sample_count,1);
        assert_eq!(r.min_sample_us,Some(100_000));
        assert!(r.timestamp.is_none());
    }

    #[test]
    fn rtte_extreme_samples_keep_rto_and_smoothed_values_bounded() {
        let mut r=RttEstimator::default();
        r.sample(u32::MAX);
        assert_eq!(r.srtt,u32::MAX);
        assert_eq!(r.rttvar,u32::MAX/2);
        assert_eq!(r.retransmission_timeout(),Duration::from_millis(60_000));
        let old_var=r.rttvar as u64;
        r.sample(1);
        assert_eq!(r.srtt,(7*u64::from(u32::MAX)+1).div_ceil(8) as u32);
        assert_eq!(r.rttvar,(3*old_var+u64::from(u32::MAX-1)).div_ceil(4) as u32);
        assert_eq!(r.retransmission_timeout(),Duration::from_millis(60_000));
    }

    #[test]
    fn rtte_elapsed_full_clock_domain_never_panics_or_wraps_to_short_rtt() {
        let mut r=RttEstimator::default();
        let seq=TcpSeqNumber(5);
        r.on_send(Instant::from_micros(i64::MIN),seq);
        r.on_ack(Instant::from_micros(i64::MAX),seq);
        assert_eq!(r.min_sample_us,Some(u64::MAX));
        assert_eq!(r.srtt,u32::MAX);
        assert_eq!(r.retransmission_timeout(),Duration::from_millis(60_000));
    }

    #[test]
    fn rtte_elapsed_millisecond_conversion_cannot_wrap_to_zero() {
        let mut r=RttEstimator::default();
        let seq=TcpSeqNumber(5);
        r.on_send(Instant::ZERO,seq);
        r.on_ack(Instant::from_micros((i64::from(u32::MAX)+1)*1000),seq);
        assert_eq!(r.srtt,u32::MAX);
        assert_eq!(r.retransmission_timeout(),Duration::from_millis(60_000));
    }

    #[test]
    fn rtte_capped_backoff_is_not_undone_by_reconfiguring_initial_rto() {
        let mut s=socket_established();
        s.set_initial_rto(Duration::from_millis(60_000));
        for _ in 0..3 {s.rtte.on_rto();}
        assert_eq!(s.rtte.rto_count,0);
        s.set_initial_rto(Duration::from_millis(50));
        assert_eq!(s.rtte.retransmission_timeout(),Duration::from_millis(60_000));
        s.reset();
        assert_eq!(s.rtte.retransmission_timeout(),Duration::from_millis(50));
    }

    #[test]
    fn tcp_timer_unreachable_deadlines_never_fire_early() {
        let near=Instant::from_micros(i64::MAX-10);
        let last=Instant::from_micros(i64::MAX);
        let delay=Duration::from_micros(11);
        let mut timer=Timer::new();
        timer.set_for_retransmit(near,delay);
        assert!(timer.is_retransmit());
        assert!(!timer.should_retransmit(last));
        assert_eq!(timer.poll_at(),PollAt::Ingress);
        timer.set_for_close(near);
        assert!(!timer.should_close(last));
        assert_eq!(timer.poll_at(),PollAt::Ingress);
        timer.set_for_idle(near,Some(delay));
        assert!(!timer.should_keep_alive(last));
        assert_eq!(timer.poll_at(),PollAt::Ingress);
        timer.set_for_zero_window_probe(near,delay);
        assert!(timer.is_zero_window_probe());
        assert!(!timer.should_zero_window_probe(last));
        assert_eq!(timer.poll_at(),PollAt::Ingress);
    }

    #[test]
    fn tcp_timer_exact_final_clock_tick_is_still_reachable() {
        let mut timer=Timer::new();
        let start=Instant::from_micros(i64::MIN);
        let end=Instant::from_micros(i64::MAX);
        timer.set_for_retransmit(start,Duration::MAX);
        assert_eq!(timer.poll_at(),PollAt::Time(end));
        assert!(!timer.should_retransmit(Instant::from_micros(i64::MAX-1)));
        assert!(timer.should_retransmit(end));
        timer.set_for_close(Instant::from_micros(i64::MAX-1));
        let close=timer;
        timer.set_for_retransmit(start,Duration::ZERO);
        assert_eq!(timer,close); // A close timer cannot become a retransmit timer.
        assert!(!timer.should_close(end));
    }

    #[test]
    fn tcp_timer_zero_window_backoff_cannot_overflow_before_capping() {
        let mut timer=Timer::new();
        timer.set_for_zero_window_probe(Instant::ZERO,Duration::MAX);
        assert!(!timer.should_zero_window_probe(Instant::ZERO));
        timer.rewind_zero_window_probe(Instant::ZERO);
        assert_eq!(timer.poll_at(),PollAt::Time(Instant::from_millis(60_000)));
    }

    #[test]
    fn test_rtt_estimator() {
        let mut r = RttEstimator::default();

        let rtos = &[
            6000, 5000, 4252, 3692, 3272, 2956, 2720, 2540, 2408, 2308, 2232, 2176, 2132, 2100,
            2076, 2060, 2048, 2036, 2028, 2024, 2020, 2016, 2012, 2012,
        ];

        for &rto in rtos {
            r.sample(2000);
            assert_eq!(r.retransmission_timeout(), Duration::from_millis(rto));
        }
    }

    #[test]
    fn test_rtt_estimator_min_rto() {
        let mut r = RttEstimator {
            min_rto: 10,
            initial_rto: 10,
            ..Default::default()
        };

        // Imitate a sub-millisecond link which samples as 0ms.
        r.sample(0);
        assert_eq!(r.retransmission_timeout(), Duration::from_millis(10));

        // With the RFC floor the same link gets a 1s RTO instead. Terrible.
        r.min_rto = 1000;
        r.sample(0);
        assert_eq!(r.retransmission_timeout(), Duration::from_millis(1000));
    }

    #[test]
    fn test_set_get_rto() {
        let mut s = socket_established();

        assert_eq!(s.min_rto(), Duration::from_millis(1000));
        assert_eq!(s.initial_rto(), Duration::from_millis(1000));

        s.set_min_rto(Duration::from_millis(20));
        s.set_initial_rto(Duration::from_millis(50));
        assert_eq!(s.min_rto(), Duration::from_millis(20));
        assert_eq!(s.initial_rto(), Duration::from_millis(50));

        // It gets the clamps (otherwise u16 is bad idea.)
        s.set_min_rto(Duration::from_millis(0));
        assert_eq!(s.min_rto(), Duration::from_millis(1));
        s.set_min_rto(Duration::from_secs(120));
        assert_eq!(s.min_rto(), Duration::from_millis(60_000));
    }

    #[test]
    fn test_set_min_rto_raises_current_rto() {
        let mut s = socket_established();
        s.set_min_rto(Duration::from_millis(20));

        s.rtte.sample(1);
        assert_eq!(s.rtte.retransmission_timeout(), Duration::from_millis(20));

        // Raising the floor applies to the connection in progress.
        s.set_min_rto(Duration::from_millis(500));
        assert_eq!(s.rtte.retransmission_timeout(), Duration::from_millis(500));
    }

    #[test]
    fn test_set_initial_rto_does_not_undo_backoff() {
        let mut s = socket_established();
        s.set_initial_rto(Duration::from_millis(50));
        assert_eq!(s.rtte.retransmission_timeout(), Duration::from_millis(50));

        // Three consecutive timeouts wrap rto_count back to zero, so the guard
        // cannot rely on it alone.
        for _ in 0..3 {
            s.rtte.on_rto();
        }
        assert_eq!(s.rtte.rto_count, 0);
        assert_eq!(s.rtte.retransmission_timeout(), Duration::from_millis(400));

        // The backed-off RTO must survive; RFC 6298 (5.5) makes the backoff a MUST.
        s.set_initial_rto(Duration::from_millis(50));
        assert_eq!(s.rtte.retransmission_timeout(), Duration::from_millis(400));
        assert_eq!(s.initial_rto(), Duration::from_millis(50));
    }

    #[test]
    fn test_rto_config_survives_reset() {
        let mut s = socket_established();
        s.set_min_rto(Duration::from_millis(20));
        s.set_initial_rto(Duration::from_millis(50));
        s.rtte.sample(400);

        // listen() and connect() both go through reset().
        s.reset();

        assert_eq!(s.min_rto(), Duration::from_millis(20));
        assert_eq!(s.initial_rto(), Duration::from_millis(50));
        assert!(!s.rtte.have_measurement);
        assert_eq!(s.rtte.retransmission_timeout(), Duration::from_millis(50));
    }

    #[test]
    fn test_set_get_congestion_control() {
        let mut s = socket_established();

        #[cfg(feature = "socket-tcp-reno")]
        {
            s.set_congestion_control(CongestionControl::Reno);
            assert_eq!(s.congestion_control(), CongestionControl::Reno);
        }

        #[cfg(feature = "socket-tcp-cubic")]
        {
            s.set_congestion_control(CongestionControl::Cubic);
            assert_eq!(s.congestion_control(), CongestionControl::Cubic);
        }

        s.set_congestion_control(CongestionControl::None);
        assert_eq!(s.congestion_control(), CongestionControl::None);
    }

    // =========================================================================================//
    // Timestamp tests
    // =========================================================================================//

    #[test]
    fn test_tsval_established_connection() {
        let mut s = socket_established();
        s.set_tsval_generator(Some(|| 1));

        assert!(s.timestamp_enabled());

        // First roundtrip after establishing.
        s.send_slice(b"abcdef").unwrap();
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: &b"abcdef"[..],
                timestamp: Some(TcpTimestampRepr::new(1, 0)),
                ..RECV_TEMPL
            }]
        );
        assert_eq!(s.tx_buffer.len(), 6);
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1 + 6),
                timestamp: Some(TcpTimestampRepr::new(500, 1)),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.tx_buffer.len(), 0);
        // Second roundtrip.
        s.send_slice(b"foobar").unwrap();
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1 + 6,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: &b"foobar"[..],
                timestamp: Some(TcpTimestampRepr::new(1, 500)),
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1 + 6 + 6),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.tx_buffer.len(), 0);
    }

    #[test]
    fn test_tsval_disabled_in_remote_client() {
        let mut s = socket_listen();
        s.set_tsval_generator(Some(|| 1));
        assert!(s.timestamp_enabled());
        send!(
            s,
            TcpRepr {
                control: TcpControl::Syn,
                seq_number: REMOTE_SEQ,
                ack_number: None,
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state(), State::SynReceived);
        assert_eq!(s.tuple, Some(TUPLE));
        assert!(!s.timestamp_enabled());
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Syn,
                seq_number: LOCAL_SEQ,
                ack_number: Some(REMOTE_SEQ + 1),
                max_seg_size: Some(BASE_MSS),
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state(), State::Established);
        assert_eq!(s.local_seq_no, LOCAL_SEQ + 1);
        assert_eq!(s.remote_seq_no, REMOTE_SEQ + 1);
    }

    #[test]
    fn test_tsval_disabled_in_local_server() {
        let mut s = socket_listen();
        // s.set_timestamp(false); // commented to alert if the default state changes
        assert!(!s.timestamp_enabled());
        send!(
            s,
            TcpRepr {
                control: TcpControl::Syn,
                seq_number: REMOTE_SEQ,
                ack_number: None,
                timestamp: Some(TcpTimestampRepr::new(500, 0)),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state(), State::SynReceived);
        assert_eq!(s.tuple, Some(TUPLE));
        assert!(!s.timestamp_enabled());
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Syn,
                seq_number: LOCAL_SEQ,
                ack_number: Some(REMOTE_SEQ + 1),
                max_seg_size: Some(BASE_MSS),
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            TcpRepr {
                seq_number: REMOTE_SEQ + 1,
                ack_number: Some(LOCAL_SEQ + 1),
                ..SEND_TEMPL
            }
        );
        assert_eq!(s.state(), State::Established);
        assert_eq!(s.local_seq_no, LOCAL_SEQ + 1);
        assert_eq!(s.remote_seq_no, REMOTE_SEQ + 1);
    }

    #[test]
    fn test_tsval_disabled_in_remote_server() {
        let mut s = socket();
        s.set_tsval_generator(Some(|| 1));
        assert!(s.timestamp_enabled());
        s.local_seq_no = LOCAL_SEQ;
        s.socket
            .connect(&mut s.cx, REMOTE_END, LOCAL_END.port)
            .unwrap();
        assert_eq!(s.tuple, Some(TUPLE));
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Syn,
                seq_number: LOCAL_SEQ,
                ack_number: None,
                max_seg_size: Some(BASE_MSS),
                window_scale: Some(0),
                sack_permitted: true,
                timestamp: Some(TcpTimestampRepr::new(1, 0)),
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            TcpRepr {
                control: TcpControl::Syn,
                seq_number: REMOTE_SEQ,
                ack_number: Some(LOCAL_SEQ + 1),
                max_seg_size: Some(BASE_MSS - 80),
                window_scale: Some(0),
                timestamp: None,
                ..SEND_TEMPL
            }
        );
        assert!(!s.timestamp_enabled());
        s.send_slice(b"abcdef").unwrap();
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: &b"abcdef"[..],
                timestamp: None,
                ..RECV_TEMPL
            }]
        );
    }

    #[test]
    fn test_tsval_disabled_in_local_client() {
        let mut s = socket();
        // s.set_timestamp(false); // commented to alert if the default state changes
        assert!(!s.timestamp_enabled());
        s.local_seq_no = LOCAL_SEQ;
        s.socket
            .connect(&mut s.cx, REMOTE_END, LOCAL_END.port)
            .unwrap();
        assert_eq!(s.tuple, Some(TUPLE));
        recv!(
            s,
            [TcpRepr {
                control: TcpControl::Syn,
                seq_number: LOCAL_SEQ,
                ack_number: None,
                max_seg_size: Some(BASE_MSS),
                window_scale: Some(0),
                sack_permitted: true,
                ..RECV_TEMPL
            }]
        );
        send!(
            s,
            TcpRepr {
                control: TcpControl::Syn,
                seq_number: REMOTE_SEQ,
                ack_number: Some(LOCAL_SEQ + 1),
                max_seg_size: Some(BASE_MSS - 80),
                window_scale: Some(0),
                timestamp: Some(TcpTimestampRepr::new(500, 0)),
                ..SEND_TEMPL
            }
        );
        assert!(!s.timestamp_enabled());
        s.send_slice(b"abcdef").unwrap();
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: &b"abcdef"[..],
                timestamp: None,
                ..RECV_TEMPL
            }]
        );
    }

    // =========================================================================================//
    // Tests for source IP address change.
    // =========================================================================================//

    #[test]
    fn test_established_close_on_src_ip_change() {
        let mut s = socket_established();

        // Verify socket is working normally
        s.send_slice(b"abc").unwrap();
        recv!(
            s,
            [TcpRepr {
                seq_number: LOCAL_SEQ + 1,
                ack_number: Some(REMOTE_SEQ + 1),
                payload: &b"abc"[..],
                ..RECV_TEMPL
            }]
        );

        // Simulate interface IP change - remove the socket's source IP
        // and add a different one.
        let mut new_addrs = heapless::Vec::<IpCidr, IFACE_MAX_ADDR_COUNT>::new();
        new_addrs.push(IpCidr::new(OTHER_ADDR.into(), 24)).unwrap();
        s.cx.set_ip_addrs(new_addrs);

        // The socket's source IP is no longer on the interface.
        // When dispatch() runs, it should detect this and reset the socket
        // silently (no RST sent, since that would use the invalid source IP).
        s.send_slice(b"def").unwrap();
        recv_nothing!(s);
        assert_eq!(s.state, State::Closed);
    }
}
