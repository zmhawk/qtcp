//! Actual TX coordinate admission and owned-buffer byte selection.
#![cfg_attr(qtcp_verus, feature(proc_macro_hygiene))]
#[cfg(qtcp_verus)]
use vstd::prelude::*;

/// Limit an enqueue to the representable logical coordinate space before
/// allocating or charging any bytes. The normal window/budget still applies.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures result<=room,end as int+result as int<=u64::MAX,
        result as int==if room as int<=u64::MAX as int-end as int {room as int} else {u64::MAX as int-end as int},
))]
pub fn available(end:u64,room:usize)->usize {
    (room as u64).min(u64::MAX-end) as usize
}

/// Coordinate exhaustion is not connection EOF: once the old flight drains,
/// the sparse cache can safely start another local coordinate epoch.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures result <==> base==end && end==u64::MAX,
))]
pub fn exhausted_drained(base:u64,end:u64)->bool {
    base==end && end==u64::MAX
}

/// The sparse cache's remaining admission budget decreases only by the
/// actual bytes committed to a block, independently of input slice splits.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    requires committed<=remaining,
    ensures result as int+committed as int==remaining as int,
        committed>0 ==> result<remaining,
))]
pub fn commit_prefix(remaining:usize,committed:usize)->usize {
    remaining-committed
}

/// Clip relative SACK offsets before converting them to absolute offsets.
/// Neither a stale start nor an overlong end can overflow or invent bytes.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    requires base<=end,
    ensures match result {
        Some((a,b))=>base<=a<b<=end && a as int==base as int+lo as int
            && b as int==if base as int+(hi as int)<end {base as int+hi as int} else {end as int},
        None=>lo>=hi || lo as int>=end as int-base as int,
    },
))]
pub fn receipt_interval(base:u64,end:u64,lo:u32,hi:u32)->Option<(u64,u64)> {
    let span=end-base;
    let lo=u64::from(lo);
    let hi=u64::from(hi).min(span);
    if lo>=hi {None} else {Some((base+lo,base+hi))}
}

/// A selective-release board must use the same cumulative wire origin as
/// the independently advanced send cache. A complete range must lie inside
/// both the remaining logical queue and the actual emitted frontier.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures result <==> 0 < lo < hi && hi as int <= queued
        && hi as int <= (high as int-ack as int)%4294967296
        && (high as int-ack as int)%4294967296 < 2147483648,
))]
pub fn receipt_within_emitted(ack:i32,high:i32,queued:usize,lo:u32,hi:u32)->bool {
    let flight=high.wrapping_sub(ack);
    lo>0 && lo<hi && hi as usize<=queued && flight>=0 && hi<=flight as u32
}

#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures result == (cache_ack==Some(ack) && board_ack==Some(ack)),
))]
pub fn same_receipt_origin(cache_ack:Option<i32>,board_ack:Option<i32>,ack:i32)->bool {
    cache_ack==Some(ack) && board_ack==Some(ack)
}

/// Validate the external Arc's source range before any TX ledger changes.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures match result {
        Some(at)=>at as int==start as int+count as int && at<=len,
        None=>start as int+count as int>len,
    },
))]
pub fn source_end(len:usize,start:usize,count:usize)->Option<usize> {
    if start>len || count>len-start {None} else {Some(start+count)}
}

/// Given a source interval associated with an absolute stream coordinate,
/// return precisely its requested remaining bytes. A bad range or position
/// is empty, not an index into earlier or unrelated application memory.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures result@==if start>end || end>data@.len() || pos<seq || pos as int-seq as int>=end as int-start as int {
        Seq::<u8>::empty()
    } else {
        let from=start as int+pos as int-seq as int;
        data@.subrange(from,if from+(limit as int)<end {from+limit as int}else{end as int})
    },
))]
pub fn owned_slice(data:&[u8],start:usize,end:usize,seq:u64,pos:u64,limit:usize)->&[u8] {
    if start>end || end>data.len() || pos<seq {return &[]}
    let offset=pos-seq;
    if offset>=(end-start) as u64 {return &[]}
    let from=start+offset as usize;
    let to=from+limit.min(end-from);
    &data[from..to]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn receipt_origin_and_emitted_bounds_match_unsigned_oracle() {
        for ack in [i32::MIN,-2,-1,0,1,i32::MAX-2,i32::MAX] {
            for flight in [0,1,7,64,0x7fffffff,0x80000000,0xffffffffu32] {
                let high=(ack as u32).wrapping_add(flight) as i32;
                for queued in [0,1,7,64,usize::MAX] {
                    for lo in [0,1,3,63,64,u32::MAX] {
                        for hi in [0,1,4,63,64,65,u32::MAX] {
                            let expected=lo>0&&lo<hi&&hi as usize<=queued&&hi<=flight&&flight<0x80000000;
                            assert_eq!(receipt_within_emitted(ack,high,queued,lo,hi),expected);
                        }
                    }
                }
            }
            assert!(same_receipt_origin(Some(ack),Some(ack),ack));
            assert!(!same_receipt_origin(Some(ack.wrapping_add(1)),Some(ack),ack));
            assert!(!same_receipt_origin(Some(ack),None,ack));
        }
    }

    #[test]
    fn tx_admission_clips_to_exact_coordinate_room() {
        for end in [0,1,u64::MAX/2,u64::MAX-10,u64::MAX] {
            for room in [0,1,9,10,11,usize::MAX] {
                assert_eq!(available(end,room),(room as u128).min(u64::MAX as u128-end as u128) as usize);
                for committed in [0,room/2,room] {
                    assert_eq!(commit_prefix(room,committed),room-committed);
                }
            }
            assert_eq!(exhausted_drained(end,end),end==u64::MAX);
        }
        assert!(!exhausted_drained(u64::MAX-1,u64::MAX));
    }

    #[test]
    fn tx_admission_receipt_intervals_against_wide_reference() {
        for base in [0,1,u64::MAX-100,u64::MAX] {
            for span in [0,1,10,100,u32::MAX as u64] {
                let end=base.saturating_add(span);
                for lo in [0,1,5,100,u32::MAX] {
                    for hi in [0,1,5,100,u32::MAX] {
                        let a=base as u128+lo as u128;
                        let b=(base as u128+hi as u128).min(end as u128);
                        assert_eq!(receipt_interval(base,end,lo,hi),if a<b {Some((a as u64,b as u64))} else {None});
                    }
                }
            }
        }
    }

    #[test]
    fn tx_admission_source_and_owned_slice_match_exact_coordinates() {
        let data=b"0123456789";
        for a in [0,1,4,9,10,11,usize::MAX] {
            for b in [0,1,4,9,10,11,usize::MAX] {
                assert_eq!(source_end(data.len(),a,b),(a as u128+b as u128<=data.len() as u128).then(||a+b));
                for seq in [0,5,u64::MAX-10,u64::MAX] {
                    for pos in [0,3,5,9,u64::MAX-10,u64::MAX-1,u64::MAX] {
                        for limit in [0,1,5,usize::MAX] {
                            let expected=if a<=b && b<=data.len() && pos>=seq &&
                                ((pos-seq) as u128)<(b-a) as u128 {
                                let from=a+(pos-seq) as usize;
                                &data[from..(from+limit.min(b-from))]
                            } else {&[]};
                            assert_eq!(owned_slice(data,a,b,seq,pos,limit),expected);
                        }
                    }
                }
            }
        }
    }
}
