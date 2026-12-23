//! Connection-count bounds used directly by the example tunnel reactor.
#[cfg(qtcp_verus)]
use vstd::prelude::*;

/// Preserve both original limits: live connections (including waiting
/// handshakes) and four times that total allowance including retired ones.
/// Wide arithmetic ensures an arbitrary valid configured count cannot wrap.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures result <==> live as int+(awaiting as int)<limit
        && active as int+(awaiting as int)<4*limit as int,
))]
pub fn has_room(active:usize,live:usize,awaiting:usize,limit:usize)->bool {
    (live as u128+awaiting as u128)<limit as u128
        && (active as u128+awaiting as u128)<4*limit as u128
}

/// Advance the existing cyclic source-port cursor exactly one position.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    requires first<=current<=last,
    ensures first<=result<=last,
        result as int==if current==last {first as int} else {current as int+1},
))]
pub fn next_port(first:u16,last:u16,current:u16)->u16 {
    if current==last {first} else {current+1}
}

/// A transport is not yet a usable tunnel until required setup has
/// succeeded. Pending/rejected setup must not use graceful FIN retirement.
#[cfg_attr(qtcp_verus, verus_verify)]
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub struct PeerAdmission {
    pub required:bool,
    pub authorized:bool,
}

#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures result.required==required, !result.authorized,
))]
pub fn peer_admission(required:bool)->PeerAdmission {
    PeerAdmission {required,authorized:false}
}

#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures result.required==old.required,
        result.authorized==(old.authorized||verified),
))]
pub fn finish_peer_admission(old:PeerAdmission,verified:bool)->PeerAdmission {
    PeerAdmission {required:old.required,authorized:old.authorized||verified}
}

#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures result==(gate.required&&!gate.authorized),
))]
pub fn abort_unadmitted(gate:PeerAdmission)->bool {
    gate.required&&!gate.authorized
}

/// Publication is not application ownership. Drop before a successful
/// claim or required peer approval must abort instead of waiting for FIN.
#[inline]
#[cfg_attr(qtcp_verus,verus_spec(result =>
    ensures result==(!claimed||(gate.required&&!gate.authorized)),
))]
pub fn publication_drop_aborts(claimed:bool,gate:PeerAdmission)->bool {
    !claimed||abort_unadmitted(gate)
}

/// A numeric socket slot is not an owner identity. Only the current
/// record's live owner can read, write, close, or cancel it.
#[inline]
#[cfg_attr(qtcp_verus,verus_spec(result =>
    ensures result==(same_owner&&!dropped),
))]
pub fn stream_owner_allows(same_owner:bool,dropped:bool)->bool {
    same_owner&&!dropped
}

/// The dial request channel owns a client reactor; the accept receiver
/// owns a listener. Closure of an unused channel must not stop either.
#[inline]
#[cfg_attr(qtcp_verus,verus_spec(result =>
    ensures result==(if dial {!requests_closed} else {!accept_closed}),
))]
pub fn reactor_owner_open(dial:bool,requests_closed:bool,accept_closed:bool)->bool {
    if dial {!requests_closed} else {!accept_closed}
}

/// Keep servicing all already owned transports, pending reset retirement
/// and outstanding device bytes after the input side closes.
#[inline]
#[cfg_attr(qtcp_verus,verus_spec(result =>
    ensures result==(!owner_open&&active==0&&awaiting==0&&!tx_pending),
))]
pub fn reactor_can_exit(owner_open:bool,active:usize,awaiting:usize,tx_pending:bool)->bool {
    !owner_open&&active==0&&awaiting==0&&!tx_pending
}

/// The Tokio permit limit is a representability bound, not a policy cap.
#[inline]
#[cfg_attr(qtcp_verus,verus_spec(result =>
    ensures result==(limit>0&&(!dial||limit<=max_permits)),
))]
pub fn valid_connection_limit(dial:bool,limit:usize,max_permits:usize)->bool {
    limit>0&&(!dial||limit<=max_permits)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn logical_connection_limits_do_not_overflow() {
        let values=[0,1,3,4,5,1000,usize::MAX/4,usize::MAX/4+1,usize::MAX];
        for (first,last) in [(0,0),(24000,24999),(65534,u16::MAX)] {
            let mut visited=first;
            for expected in first..=last {
                assert_eq!(visited,expected);
                visited=next_port(first,last,visited);
            }
            assert_eq!(visited,first);
        }
        for active in values {
            for live in values {
                for awaiting in values {
                    for limit in values {
                        assert_eq!(has_room(active,live,awaiting,limit),
                            (live as u128+awaiting as u128)<limit as u128
                            && (active as u128+awaiting as u128)<limit as u128*4);
                    }
                }
            }
        }
    }
}
