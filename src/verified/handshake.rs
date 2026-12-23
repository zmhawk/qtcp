//! Actual TCP SYN option selection. No peer's options become configuration.
#![cfg_attr(qtcp_verus, feature(proc_macro_hygiene))]
#[cfg(qtcp_verus)]
use vstd::prelude::*;

/// IPv4 default MSS when the peer supplies no usable MSS option.
#[cfg_attr(qtcp_verus, verus_verify)]
pub const DEFAULT_MSS:usize=536;
/// Linux-style minimum, large enough to leave payload after TCP options.
#[cfg_attr(qtcp_verus, verus_verify)]
pub const MIN_REMOTE_MSS:usize=48;

/// The existing receive-buffer bit-length mapping, bounded by TCP's
/// maximum wire window-scale option (including the exact 1 GiB edge).
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures result<=14,
        result as int==if bits<=16 {0int} else if bits>=30 {14int} else {bits as int-16},
))]
pub fn receive_shift(bits:usize)->u8 {
    bits.saturating_sub(16).min(14) as u8
}

#[cfg_attr(qtcp_verus, verus_verify)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Options {
    pub mss:usize,
    pub peer_scale:Option<u8>,
    pub local_scale:u8,
    pub timestamps:bool,
    pub sack:bool,
    pub irrevocable_offer:bool,
}

/// Derive the new connection's option state only from the local offer and
/// the current SYN. MSS zero is equivalent to no option. The optional
/// private receipt offer cannot be admitted without ordinary SACK.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures
        result.mss as int==match mss {
            Some(v) if v!=0 => if (v as int)<MIN_REMOTE_MSS {MIN_REMOTE_MSS as int} else {v as int},
            _=>DEFAULT_MSS as int,
        },
        result.mss>=MIN_REMOTE_MSS,
        result.peer_scale==match peer_scale {Some(v)=>Some(if v>14 {14u8}else{v}),None=>None},
        result.local_scale==if peer_scale is Some {if configured_scale>14 {14u8}else{configured_scale}}else{0u8},
        result.timestamps==(local_timestamp && peer_timestamp),
        result.sack==sack,
        result.irrevocable_offer==(sack && private_offer),
))]
pub fn negotiate(mss:Option<u16>,peer_scale:Option<u8>,configured_scale:u8,
    local_timestamp:bool,peer_timestamp:bool,sack:bool,private_offer:bool)->Options {
    Options {
        mss:match mss {Some(v) if v!=0=>(v as usize).max(MIN_REMOTE_MSS),_=>DEFAULT_MSS},
        peer_scale:match peer_scale {Some(v)=>Some(v.min(14)),None=>None},
        local_scale:if peer_scale.is_some() {configured_scale.min(14)}else{0},
        timestamps:local_timestamp&&peer_timestamp,
        sack,
        irrevocable_offer:sack&&private_offer,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn syn_option_selection_and_receive_shift_cover_all_edges() {
        for bits in 0..=128 {
            assert_eq!(receive_shift(bits),bits.saturating_sub(16).min(14) as u8);
        }
        assert_eq!(receive_shift(31),14);
        assert_eq!(receive_shift(usize::MAX),14);
        for mss in [None,Some(0),Some(1),Some(47),Some(48),Some(536),Some(1460),Some(u16::MAX)] {
            for peer_scale in [None,Some(0),Some(1),Some(14),Some(15),Some(u8::MAX)] {
                for configured in [0,1,14,15,u8::MAX] {
                    for local in [false,true] {
                        for peer in [false,true] {
                            for sack in [false,true] {
                                for private in [false,true] {
                                    let opts=negotiate(mss,peer_scale,configured,local,peer,sack,private);
                                    assert_eq!(opts.mss,mss.filter(|n|*n!=0).map_or(536,|n|(n as usize).max(48)));
                                    assert_eq!(opts.peer_scale,peer_scale.map(|n|n.min(14)));
                                    assert_eq!(opts.local_scale,if peer_scale.is_some(){configured.min(14)}else{0});
                                    assert_eq!(opts.timestamps,local&&peer);
                                    assert_eq!(opts.sack,sack);
                                    assert_eq!(opts.irrevocable_offer,sack&&private);
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
