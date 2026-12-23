//! Receive-stream lifetime primitives used by the socket itself. A FIN is
//! a permanent end of this receive stream, not the end of its readable queue.
#[cfg(qtcp_verus)]
use vstd::prelude::*;

/// The state of a TCP socket, according to [RFC 793].
///
/// [RFC 793]: https://tools.ietf.org/html/rfc793
#[cfg_attr(qtcp_verus, verus_verify)]
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum State {
    Closed,
    Listen,
    SynSent,
    SynReceived,
    Established,
    FinWait1,
    FinWait2,
    CloseWait,
    Closing,
    LastAck,
    TimeWait,
}


#[cfg_attr(qtcp_verus, verus_verify)]
#[derive(Debug)]
pub struct Lifecycle {
    pub finished: bool,
}

#[cfg_attr(qtcp_verus, verus_verify)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadStatus {
    Ready,
    Finished,
    InvalidState,
}

/// Only a new stream (initialization or explicit socket reuse) clears EOF.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures !result.finished,
))]
pub const fn new() -> Lifecycle {
    Lifecycle { finished: false }
}

/// Capture the admission decision before processing control flags. The
/// payload accompanying the first valid FIN may still be delivered, but
/// no payload (nor another FIN) can extend a previously finished stream.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures
        result.0 == !lifetime.finished,
        result.1 == (!lifetime.finished && requested_fin && eligible_fin),
        result.1 ==> result.0,
))]
pub fn plan(lifetime: &Lifecycle, requested_fin: bool, eligible_fin: bool) -> (bool, bool) {
    (!lifetime.finished, !lifetime.finished && requested_fin && eligible_fin)
}

/// Advance the wire sequence base exactly once for FIN. Repeated invocation
/// is idempotent, including around either representation of sequence wrap.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures
        final(lifetime).finished,
        if old(lifetime).finished {result == base} else {
            (result as int-base as int)%4294967296==1
        },
))]
pub fn finish(lifetime: &mut Lifecycle, base: i32) -> i32 {
    if lifetime.finished {
        base
    } else {
        lifetime.finished = true;
        base.wrapping_add(1)
    }
}

/// The actual TCP receive-side FIN state transition. An unrelated state
/// cannot be changed by this table. The socket invokes it only after
/// accepting a valid FIN in one of the four receive-open states.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures match state {
        State::SynReceived | State::Established => result is CloseWait,
        State::FinWait1 => if ack_of_fin {result is TimeWait} else {result is Closing},
        State::FinWait2 => result is TimeWait,
        _ => result == state,
    },
))]
pub fn fin_transition(state: State, ack_of_fin: bool) -> State {
    match state {
        State::SynReceived | State::Established => State::CloseWait,
        State::FinWait1 if !ack_of_fin => State::Closing,
        State::FinWait1 | State::FinWait2 => State::TimeWait,
        _ => state,
    }
}

#[cfg(qtcp_verus)]
verus! {
    pub open spec fn handshake(state:State)->bool {
        state is Listen || state is SynSent || state is SynReceived
    }
    pub open spec fn receive_open(state:State)->bool {
        state is Established || state is FinWait1 || state is FinWait2
    }
}

/// Read, peek, and readiness all use the same decision. Transport closure
/// does not hide already delivered bytes; EOF is reported only after they
/// are consumed. A closed stream without FIN reports an error, not EOF.
/// No data can be exposed while a new handshake is still unsynchronized.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures
        (result is Ready) == (!handshake(state) && (buffered || (!lifetime.finished && receive_open(state)))),
        (result is Finished) == (!handshake(state) && !buffered && lifetime.finished),
        (result is InvalidState) == (handshake(state) || (!buffered && !lifetime.finished && !receive_open(state))),
))]
pub fn read_status(lifetime: &Lifecycle, state: State, buffered: bool) -> ReadStatus {
    match state {
        State::Listen | State::SynSent | State::SynReceived => ReadStatus::InvalidState,
        _ if buffered => ReadStatus::Ready,
        _ if lifetime.finished => ReadStatus::Finished,
        State::Established | State::FinWait1 | State::FinWait2 => ReadStatus::Ready,
        _ => ReadStatus::InvalidState,
    }
}

/// Read-side result for nonblocking stream adapters. Data takes precedence
/// over EOF or reset after an established stream has accepted a prefix.
#[cfg_attr(qtcp_verus, verus_verify)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamReadAction {
    Data,
    Wait,
    Eof,
    Reset,
}

#[cfg_attr(qtcp_verus, verus_verify)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamWriteAction {
    Ready,
    Wait,
    Reset,
}

#[cfg_attr(qtcp_verus, verus_verify)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamShutdownAction {
    Close,
    Wait,
    Done,
    Reset,
}

#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures result <==> state is Established || state is CloseWait,
))]
pub fn may_send(state:State)->bool {
    matches!(state,State::Established|State::CloseWait)
}

#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures result <==> state is SynSent || state is SynReceived,
))]
pub fn connecting(state:State)->bool {
    matches!(state,State::SynSent|State::SynReceived)
}

/// Actual local close transition; idempotent once the transmit half closes.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures match state {
        State::Listen|State::SynSent=>result is Closed,
        State::SynReceived|State::Established=>result is FinWait1,
        State::CloseWait=>result is LastAck,
        _=>result==state,
    },
    !(result is Established || result is CloseWait || result is SynSent || result is SynReceived || result is Listen),
))]
pub fn close_transition(state:State)->State {
    match state {
        State::Listen|State::SynSent=>State::Closed,
        State::SynReceived|State::Established=>State::FinWait1,
        State::CloseWait=>State::LastAck,
        _=>state,
    }
}

/// Share the actual socket's FIN receipt state with application readiness;
/// the adapter need not observe an intermediate TCP state to learn EOF.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures
        (result is Data) <==> !handshake(state) && buffered,
        (result is Eof) <==> !handshake(state) && !buffered && lifetime.finished,
        (result is Wait) <==> (state is SynSent || state is SynReceived)
            || (!buffered && !lifetime.finished && receive_open(state)),
        (result is Reset) <==> !(state is SynSent || state is SynReceived)
            && (handshake(state) || (!buffered && !lifetime.finished && !receive_open(state))),
))]
pub fn stream_read_action(lifetime:&Lifecycle,state:State,buffered:bool)->StreamReadAction {
    if connecting(state) {return StreamReadAction::Wait}
    match read_status(lifetime,state,buffered) {
        ReadStatus::Ready if buffered=>StreamReadAction::Data,
        ReadStatus::Ready=>StreamReadAction::Wait,
        ReadStatus::Finished=>StreamReadAction::Eof,
        ReadStatus::InvalidState=>StreamReadAction::Reset,
    }
}

#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures
        (result is Ready) <==> (state is Established || state is CloseWait) && room,
        (result is Wait) <==> (state is SynSent || state is SynReceived)
            || ((state is Established || state is CloseWait) && !room),
        (result is Reset) <==> !(state is SynSent || state is SynReceived || state is Established || state is CloseWait),
))]
pub fn stream_write_action(state:State,room:bool)->StreamWriteAction {
    if may_send(state) {
        if room {StreamWriteAction::Ready} else {StreamWriteAction::Wait}
    } else if connecting(state) {
        StreamWriteAction::Wait
    } else {
        StreamWriteAction::Reset
    }
}

/// A write-half shutdown is independent of payload buffer availability;
/// a reset/listen state cannot acknowledge a fresh shutdown as successful.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures
        (result is Close) <==> state is Established || state is CloseWait,
        (result is Wait) <==> state is SynSent || state is SynReceived,
        (result is Reset) <==> state is Closed || state is Listen,
        (result is Done) <==> state is FinWait1 || state is FinWait2 || state is Closing || state is LastAck || state is TimeWait,
))]
pub fn stream_shutdown_action(state:State)->StreamShutdownAction {
    if may_send(state) {StreamShutdownAction::Close}
    else if connecting(state) {StreamShutdownAction::Wait}
    else if matches!(state,State::Closed|State::Listen) {StreamShutdownAction::Reset}
    else {StreamShutdownAction::Done}
}

/// A connection attempt belongs to the waiting dialer until the transport
/// is established; a canceled reply must never publish a live stream.
#[cfg_attr(qtcp_verus, verus_verify)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DialAction {
    Wait,
    Connected,
    Failed,
    Cancel,
}

#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures
        (result is Cancel) <==> canceled,
        (result is Connected) <==> !canceled && (state is Established || state is CloseWait),
        (result is Wait) <==> !canceled && (state is SynSent || state is SynReceived),
        (result is Failed) <==> !canceled && !(state is Established || state is CloseWait || state is SynSent || state is SynReceived),
))]
pub fn dial_action(state:State,canceled:bool)->DialAction {
    if canceled {DialAction::Cancel}
    else if may_send(state) {DialAction::Connected}
    else if connecting(state) {DialAction::Wait}
    else {DialAction::Failed}
}

/// CLOSED still has a pending wire reset when a tuple remains. Removing
/// such a socket before a successful dispatch loses that reset and releases
/// its source port prematurely.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures result <==> state is Closed && !has_tuple,
))]
pub fn transport_reclaimable(state:State,has_tuple:bool)->bool {
    matches!(state,State::Closed) && !has_tuple
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decisions_cover_every_flag_combination() {
        for finished in [false, true] {
            let lifetime = Lifecycle { finished };
            for requested in [false, true] {
                for eligible in [false, true] {
                    let (data, fin) = plan(&lifetime, requested, eligible);
                    assert_eq!(data, !finished);
                    assert_eq!(fin, !finished && requested && eligible);
                }
            }
            for state in [State::Closed, State::Listen, State::SynSent, State::SynReceived,
                State::Established, State::FinWait1, State::FinWait2, State::CloseWait,
                State::Closing, State::LastAck, State::TimeWait] {
                for buffered in [false, true] {
                    let handshake = matches!(state, State::Listen | State::SynSent | State::SynReceived);
                    let open = matches!(state, State::Established | State::FinWait1 | State::FinWait2);
                    let status = read_status(&lifetime, state, buffered);
                    assert_eq!(status == ReadStatus::Ready, !handshake && (buffered || (!finished && open)));
                    assert_eq!(status == ReadStatus::Finished, !handshake && !buffered && finished);
                }
            }
        }
    }

    #[test]
    fn dial_and_reclamation_decisions_cover_every_state() {
        for state in [State::Closed,State::Listen,State::SynSent,State::SynReceived,State::Established,
            State::FinWait1,State::FinWait2,State::CloseWait,State::Closing,State::LastAck,State::TimeWait] {
            assert_eq!(dial_action(state,true),DialAction::Cancel);
            assert_eq!(dial_action(state,false),match state {
                State::Established|State::CloseWait=>DialAction::Connected,
                State::SynSent|State::SynReceived=>DialAction::Wait,
                _=>DialAction::Failed,
            });
            assert!(!transport_reclaimable(state,true));
            assert_eq!(transport_reclaimable(state,false),state==State::Closed);
        }
    }

    #[test]
    fn stream_read_write_shutdown_actions_cover_all_states() {
        for state in [State::Closed,State::Listen,State::SynSent,State::SynReceived,State::Established,
            State::FinWait1,State::FinWait2,State::CloseWait,State::Closing,State::LastAck,State::TimeWait] {
            let connected=matches!(state,State::Established|State::CloseWait);
            let handshake=matches!(state,State::SynSent|State::SynReceived);
            for finished in [false,true] {
                for buffered in [false,true] {
                    let action=stream_read_action(&Lifecycle{finished},state,buffered);
                    let expected=if handshake {StreamReadAction::Wait}
                        else if state==State::Listen {StreamReadAction::Reset}
                        else if buffered {StreamReadAction::Data}
                        else if finished {StreamReadAction::Eof}
                        else if matches!(state,State::Established|State::FinWait1|State::FinWait2) {StreamReadAction::Wait}
                        else {StreamReadAction::Reset};
                    assert_eq!(action,expected);
                }
            }
            for room in [false,true] {
                let expected=if connected && room {StreamWriteAction::Ready}
                    else if connected || handshake {StreamWriteAction::Wait}
                    else {StreamWriteAction::Reset};
                assert_eq!(stream_write_action(state,room),expected);
            }
            let shutdown=stream_shutdown_action(state);
            assert_eq!(shutdown,if connected {StreamShutdownAction::Close}
                else if handshake {StreamShutdownAction::Wait}
                else if matches!(state,State::Closed|State::Listen) {StreamShutdownAction::Reset}
                else {StreamShutdownAction::Done});
            let closed=close_transition(state);
            assert_eq!(close_transition(closed),closed);
            assert!(!may_send(closed));
        }
    }

    #[test]
    fn finish_once_and_reuse_at_wrap() {
        for base in [i32::MIN, i32::MAX, -1, 0] {
            let mut lifetime = new();
            assert!(plan(&lifetime, true, true).1);
            let end = finish(&mut lifetime, base);
            assert_eq!(end, base.wrapping_add(1));
            for _ in 0..8 {
                assert_eq!(finish(&mut lifetime, end), end);
                assert_eq!(plan(&lifetime, true, true), (false, false));
                assert_eq!(read_status(&lifetime, State::Closed, false), ReadStatus::Finished);
            }
            lifetime = new();
            assert_eq!(read_status(&lifetime, State::Listen, false), ReadStatus::InvalidState);
            assert!(plan(&lifetime, true, true).1);
        }
    }
}
