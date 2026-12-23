//! Executable arithmetic used by TcpSeqNumber's normal operators. The
//! signed representation does not change the wire's modulo-2^32 space.
#[cfg(qtcp_verus)]
use vstd::prelude::*;

/// Advance within the unambiguous half of the TCP sequence space.
/// The operator checks the same precondition before calling this function.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    requires delta <= i32::MAX as usize,
    ensures (result as int - seq as int) % 4294967296 == delta as int,
))]
pub fn seq_add(seq: i32, delta: usize) -> i32 {
    seq.wrapping_add(delta as i32)
}

/// Move backwards by a legitimate sequence-space distance.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    requires delta <= i32::MAX as usize,
    ensures (seq as int - result as int) % 4294967296 == delta as int,
))]
pub fn seq_sub(seq: i32, delta: usize) -> i32 {
    seq.wrapping_sub(delta as i32)
}

/// Signed distance used for ordering and subtraction. Distances in the
/// forward half of sequence space are nonnegative; those in the other
/// half are negative. Exactly 2^31 is ambiguous in TCP serial arithmetic,
/// not a valid window ordering. Preserve the existing operator behavior.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures
        -2147483648 <= result as int <= 2147483647,
        (result as int) % 4294967296 == (a as int - b as int) % 4294967296,
        ((a as int - b as int) % 4294967296 < 2147483648
            ==> result as int == (a as int - b as int) % 4294967296),
        ((a as int - b as int) % 4294967296 >= 2147483648
            ==> result as int == (a as int - b as int) % 4294967296 - 4294967296),
))]
pub fn seq_distance(a: i32, b: i32) -> i32 {
    a.wrapping_sub(b)
}

/// Admission of a reset in a synchronized connection (RFC 5961 §3.2).
/// A reset is a control decision on SEG.SEQ, never on clipped payload.
#[cfg(any(feature = "socket-tcp", qtcp_verus, test))]
#[cfg_attr(qtcp_verus, verus_verify)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResetAdmission { Drop, Challenge, Accept }

#[cfg(any(feature = "socket-tcp", qtcp_verus, test))]
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures
        (result is Accept) == (segment == base),
        (result is Challenge) == (
            0 < (segment as int - base as int) % 4294967296
            && (segment as int - base as int) % 4294967296 <
                (right as int - base as int) % 4294967296
            && (right as int - base as int) % 4294967296 < 2147483648
        ),
        (result is Drop) == (!(result is Accept) && !(result is Challenge)),
))]
pub fn reset_admission(base:i32,right:i32,segment:i32)->ResetAdmission {
    if segment == base { return ResetAdmission::Accept; }
    let offset=seq_distance(segment,base);
    let window=seq_distance(right,base);
    if offset>0 && offset<window {
        ResetAdmission::Challenge
    } else {
        ResetAdmission::Drop
    }
}

/// Convert a SACK report to offsets in a single bounded, already-sent
/// flight. A malformed, reversed, duplicate-ACK or future report must not
/// create a releasable range. The wire numbers have the same i32 bit pattern
/// as the unsigned fields in the TCP header.
#[cfg(any(feature = "socket-tcp", qtcp_verus, test))]
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures match result {
        Some((lo, hi)) =>
            0 < lo < hi < 2147483648
            && lo as int == (a as int - ack as int) % 4294967296
            && hi as int == (b as int - ack as int) % 4294967296
            && hi as int <= (high as int - ack as int) % 4294967296
            && (high as int - ack as int) % 4294967296 < 2147483648,
        None =>
            !(
                0 < (a as int - ack as int) % 4294967296
                && (a as int - ack as int) % 4294967296 < (b as int - ack as int) % 4294967296
                && (b as int - ack as int) % 4294967296 <= (high as int - ack as int) % 4294967296
                && (high as int - ack as int) % 4294967296 < 2147483648
            ),
    },
))]
pub fn sack_offsets(ack: i32, high: i32, a: i32, b: i32) -> Option<(u32,u32)> {
    let max = seq_distance(high, ack);
    let lo = seq_distance(a, ack);
    let hi = seq_distance(b, ack);
    if lo > 0 && hi > lo && hi <= max {
        Some((lo as u32, hi as u32))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn sack_report_validation_across_wraparound_rejects_outside_flight() {
        for ack in [i32::MIN + 1, i32::MAX - 3, -3, 0] {
            let high = seq_add(ack, 16);
            let lo = seq_add(ack, 3);
            let hi = seq_add(ack, 16);
            assert_eq!(sack_offsets(ack, high, lo, hi), Some((3, 16)));
            assert_eq!(sack_offsets(ack, high, ack, hi), None);
            assert_eq!(sack_offsets(ack, high, hi, lo), None);
            assert_eq!(sack_offsets(ack, high, lo, seq_add(ack, 17)), None);
            assert_eq!(sack_offsets(ack, ack.wrapping_add(i32::MIN), lo, hi), None);
        }
    }

    #[test]
    fn sequence_distance_roundtrip_on_signed_and_wire_wraps() {
        for base in [i32::MIN, i32::MIN + 1, -2, -1, 0, 1, i32::MAX - 1, i32::MAX] {
            for distance in [0, 1, 2, 65535, i32::MAX as usize] {
                let advanced = seq_add(base, distance);
                assert_eq!(seq_distance(advanced, base), distance as i32);
                assert_eq!(seq_sub(advanced, distance), base);
                assert_eq!(seq_distance(base, advanced), -(distance as i32));
            }
        }
        // A difference of precisely half the serial space is ambiguous.
        assert_eq!(seq_distance(i32::MIN, 0), i32::MIN);
        assert_eq!(seq_distance(0, i32::MIN), i32::MIN);
    }
}

#[cfg(qtcp_verus)]
verus! {
    /// A valid cumulative ACK inside a record removes exactly the prefix,
    /// including across either the signed or wire sequence wrap. This is
    /// the length relation used by the cached pipe retirement contract.
    pub proof fn cumulative_prefix_splits_distance(lo:i32,hi:i32,ack:i32)
        requires 0 <= ack.wrapping_sub(lo) <= hi.wrapping_sub(lo),
        ensures
            0 <= hi.wrapping_sub(ack),
            hi.wrapping_sub(lo) as int == ack.wrapping_sub(lo) as int + hi.wrapping_sub(ack) as int,
    {
        let whole=hi.wrapping_sub(lo);
        let prefix=ack.wrapping_sub(lo);
        let suffix=hi.wrapping_sub(ack);
        assert(suffix == whole.wrapping_sub(prefix)) by(bit_vector)
            requires suffix==hi.wrapping_sub(ack),whole==hi.wrapping_sub(lo),prefix==ack.wrapping_sub(lo);
        assert(0 <= suffix == whole-prefix);
    }
}

#[cfg(qtcp_verus)]
verus! {
    pub open spec fn serial_offset(a:int,b:int)->int {
        let d=(a-b)%4294967296;
        if d<2147483648 {d} else {d-4294967296}
    }
    pub open spec fn receive_window(base:int,right:int)->int {
        let d=serial_offset(right,base);
        if d>0 {d} else {0}
    }
    pub open spec fn receive_acceptable(start:int,len:int,win:int)->bool {
        len<=2147483647 && start != -2147483648 &&
        if len==0 {
            if win==0 {start==0} else {0<=start<win}
        } else {
            win>0 && ((0<=start<win) || (0<start+len<=win))
        }
    }
}

/// RFC endpoint acceptability and exact payload overlap in ACK-relative
/// coordinates. A stale right edge behind the cumulative ACK means no
/// advertised data space remains. FIN is deliberately permitted at the
/// right edge (including a zero-window FIN-only segment), as in the
/// existing socket; it must follow all payload, never a clipped suffix.
#[cfg(any(feature = "socket-tcp", qtcp_verus, test))]
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures {
        let start=serial_offset(segment as int,base as int);
        let win=receive_window(base as int,right as int);
        let end=start+len as int;
        match result {
            None => !receive_acceptable(start,len as int,win),
            Some((lo,hi,offset,fin)) =>
                receive_acceptable(start,len as int,win)
                && lo<=hi<=len && offset as int<=win
                && offset as int+hi as int-lo as int<=win
                && offset as int==start+lo as int
                && offset as int==if start<0 {0} else {start}
                && start+hi as int==if end>win {win} else {end}
                && fin==(start<=0 && end<=win)
                && (fin ==> offset==0 && hi==len),
        }
    },
))]
pub fn clip_receive(base:i32,right:i32,segment:i32,len:usize)->Option<(usize,usize,usize,bool)> {
    if len>i32::MAX as usize {return None;}
    let start=seq_distance(segment,base);
    if start==i32::MIN {return None;}
    let win=seq_distance(right,base);
    let win=if win>0 {win as i64} else {0};
    let start=start as i64;
    let end=start+len as i64;
    if len==0 {
        if !(if win==0 {start==0} else {0<=start && start<win}) {return None;}
    } else if !(win>0 && ((0<=start && start<win) || (0<end && end<=win))) {
        return None;
    }
    let left=if start<0 {0} else {start};
    let end_clip=if end>win {win} else {end};
    Some(((left-start) as usize,(end_clip-start) as usize,left as usize,start<=0 && end<=win))
}

/// Check underlying storage capacity independently of the advertised edge.
/// Subtraction-first prevents invalid offset+length from wrapping.
#[cfg(any(feature = "socket-tcp", qtcp_verus, test))]
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures result==(offset as int+len as int<=window as int),
))]
pub fn receive_fits(window:usize,offset:usize,len:usize)->bool {
    offset<=window && len<=window-offset
}

/// Application reads move the buffer's sequence base, not the wire ACK.
/// The ring dequeue subtracts exactly consumed from its previous length.
#[cfg(any(feature = "socket-tcp", qtcp_verus, test))]
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    requires consumed<=old_len<=i32::MAX as usize,
    ensures
        (result as int-base as int)%4294967296==consumed as int,
        (result as int+old_len as int-consumed as int)%4294967296
            ==(base as int+old_len as int)%4294967296,
))]
pub fn receive_after_read(base:i32,old_len:usize,consumed:usize)->i32 {
    debug_assert!(consumed<=old_len);
    seq_add(base,consumed)
}

#[cfg(qtcp_verus)]
verus! {
    /// The actual ACK is seq_add(base, ring_length). Enqueueing the
    /// assembler's contiguous prefix advances it by precisely that prefix;
    /// accepting an unambiguous FIN advances the base by one additional byte.
    pub proof fn receive_ack_transition(base:i32,old_len:usize,contig:usize,fin:bool)
        requires old_len as int+contig as int<=2147483647,
        ensures
            (base.wrapping_add(fin as i32).wrapping_add((old_len+contig) as i32) as int
             -base.wrapping_add(old_len as i32) as int)%4294967296
                ==contig as int+ if fin {1int} else {0int},
    {
        let f=if fin {1i32} else {0i32};
        let x=base.wrapping_add(f).wrapping_add((old_len+contig) as i32);
        let y=base.wrapping_add(old_len as i32);
        let z=x.wrapping_sub(y);
        assert(z == (contig as i32).wrapping_add(f)) by(bit_vector)
            requires x==base.wrapping_add(f).wrapping_add((old_len+contig) as i32),
                y==base.wrapping_add(old_len as i32),z==x.wrapping_sub(y),
                old_len as int+contig as int<=2147483647;
        if fin && contig==2147483647 {assert(z==i32::MIN);} else {assert(z as int==contig as int+f as int);}
    }
}

#[cfg(test)]
mod receive_tests {
    use super::*;

    #[test]
    fn receive_clipping_matches_byte_oracle_at_both_sequence_wraps() {
        for base in [i32::MIN + 2, i32::MAX - 2, -3, 0] {
            for right in -2i32..=32 {
                let win = right.max(0) as usize;
                for start in -40i32..=40 {
                    for len in 0usize..=40 {
                        let got = clip_receive(base, base.wrapping_add(right),
                            base.wrapping_add(start), len);
                        let end = start + len as i32;
                        let inside = |x:i32| 0 <= x && x < win as i32;
                        let accept = if len==0 {
                            if win==0 {start==0} else {inside(start)}
                        } else {
                            inside(start) || inside(end-1)
                        };
                        assert_eq!(got.is_some(), accept, "{base} {right} {start} {len}");
                        if let Some((lo,hi,offset,fin)) = got {
                            assert!(lo<=hi && hi<=len);
                            assert!((0..len).filter(|i| inside(start+*i as i32)).eq(lo..hi));
                            assert_eq!(offset as i32, start+lo as i32);
                            assert!(receive_fits(win,offset,hi-lo));
                            assert_eq!(fin,start<=0 && end<=win as i32);
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn receive_clip_rejects_ambiguous_or_unrepresentable_inputs() {
        for base in [i32::MIN, -3, 0, i32::MAX] {
            let right=seq_add(base,64);
            assert_eq!(clip_receive(base,right,base.wrapping_add(i32::MIN),1),None);
            assert_eq!(clip_receive(base,right,base,usize::MAX),None);
            assert_eq!(clip_receive(base,right,seq_add(base, i32::MAX as usize),2),None);
            assert_eq!(clip_receive(base,right,base,64),Some((0,64,0,true)));
            assert_eq!(clip_receive(base,right,base,65),Some((0,64,0,false)));
            assert_eq!(clip_receive(base,base,base,0),Some((0,0,0,true)));
            assert!(!receive_fits(64,usize::MAX,1));
        }
    }

    #[test]
    fn reads_leave_cumulative_ack_unchanged() {
        for base in [i32::MIN, i32::MAX-1, -2, 0] {
            for queued in [0,1,32,65535,i32::MAX as usize] {
                for read in [0,queued/2,queued] {
                    assert_eq!(seq_add(receive_after_read(base,queued,read),queued-read),
                        seq_add(base,queued));
                }
            }
        }
    }
}

#[cfg_attr(qtcp_verus, verus_verify)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CumulativeAck {
    Old,
    Invalid,
    Valid { bytes: usize, fin: bool, all: bool },
}

#[cfg(qtcp_verus)]
verus! {
    pub open spec fn furthest(base:i32,cursor:i32,saved:Option<i32>)->int {
        let c=serial_offset(cursor as int,base as int);
        match saved {
            None => c,
            Some(s) => {
                let h=serial_offset(s as int,base as int);
                if h>c {h} else {c}
            },
        }
    }
}

/// RTO rewinds the retransmission cursor, and a persist probe may send
/// a byte without advancing it. Preserve the actual sent sequence frontier.
#[cfg(any(feature = "socket-tcp", qtcp_verus, test))]
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures
        serial_offset(result as int,base as int)==furthest(base,cursor,saved),
        result==cursor || saved==Some(result),
))]
pub fn sent_frontier(base:i32,cursor:i32,saved:Option<i32>)->i32 {
    if let Some(high)=saved {
        if seq_distance(high,base)>seq_distance(cursor,base) { return high; }
    }
    cursor
}

/// Validate a synchronized connection's ACK against *emitted* sequence
/// space, not all buffered data. SYN acknowledgment retains the separate
/// handshake rule. A FIN occupies one coordinate, never a payload byte.
#[cfg(any(feature = "socket-tcp", qtcp_verus, test))]
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures {
        let advance=serial_offset(ack as int,base as int);
        let flight=serial_offset(high as int,base as int);
        match result {
            CumulativeAck::Old => advance<0,
            CumulativeAck::Invalid => advance>=0 && (advance>flight ||
                advance>queued as int+if pending_fin {1int} else {0int}),
            CumulativeAck::Valid{bytes,fin,all} => 0<=advance<=flight
                && advance<=queued as int+if pending_fin {1int} else {0int}
                && bytes<=queued && bytes as int+if fin {1int} else {0int}==advance
                && fin==(pending_fin && advance==queued as int+1)
                && all==(advance==flight),
        }
    },
))]
pub fn cumulative_ack(base:i32,high:i32,ack:i32,queued:usize,pending_fin:bool)->CumulativeAck {
    let advance=seq_distance(ack,base);
    if advance<0 {return CumulativeAck::Old;}
    let flight=seq_distance(high,base);
    if advance>flight {return CumulativeAck::Invalid;}
    let advance=advance as usize;
    let all=advance==flight as usize;
    if advance<=queued {
        CumulativeAck::Valid {bytes:advance,fin:false,all}
    } else if pending_fin && advance-queued==1 {
        CumulativeAck::Valid {bytes:queued,fin:true,all}
    } else {
        CumulativeAck::Invalid
    }
}

/// An ACK may be ahead of the rewound cursor but never ahead of the
/// previously emitted frontier. Move the cursor over retired bytes and
/// forget a saved frontier only when the cursor has caught up with it.
#[cfg(any(feature = "socket-tcp", qtcp_verus, test))]
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    requires 0<=serial_offset(cursor as int,base as int),
        0<=serial_offset(ack as int,base as int)<=furthest(base,cursor,saved),
    ensures
        serial_offset(result.0 as int,base as int)==
            if serial_offset(cursor as int,base as int)<serial_offset(ack as int,base as int) {
                serial_offset(ack as int,base as int)
            } else {serial_offset(cursor as int,base as int)},
        furthest(base,result.0,result.1)==furthest(base,cursor,saved),
        furthest(ack,result.0,result.1)==furthest(base,cursor,saved)-serial_offset(ack as int,base as int),
        match result.1 {
            None => true,
            Some(s) => saved==Some(s) &&
                serial_offset(s as int,base as int)>serial_offset(result.0 as int,base as int),
        },
))]
#[cfg_attr(qtcp_verus, verifier::rlimit(20))]
pub fn advance_tx_cursor(base:i32,cursor:i32,saved:Option<i32>,ack:i32)->(i32,Option<i32>) {
    // On the normal path, validation has already established that the
    // ACK cannot be beyond the cursor: there is no rewind/probe frontier.
    if saved.is_none() { return (cursor,None); }
    let c=seq_distance(cursor,base);
    let a=seq_distance(ack,base);
    let (next,d)=if a>c {(ack,a)} else {(cursor,c)};
    let retained=match saved {
        Some(high) if seq_distance(high,base)>d => Some(high),
        _=>None,
    };
    (next,retained)
}

#[cfg(test)]
mod tx_ack_tests {
    use super::*;

    #[test]
    fn cumulative_ack_matches_independent_offset_oracle() {
        for base in [i32::MIN+2,i32::MAX-2,-3,0] {
            for flight in 0i32..=32 {
                let high=base.wrapping_add(flight);
                for offset in -8i32..=40 {
                    let ack=base.wrapping_add(offset);
                    for queued in 0usize..=40 {
                        for pending_fin in [false,true] {
                            let expected=if offset<0 {CumulativeAck::Old}
                            else if offset>flight || offset as usize>queued+usize::from(pending_fin) {CumulativeAck::Invalid}
                            else {
                                let bytes=queued.min(offset as usize);
                                CumulativeAck::Valid {bytes,fin:offset as usize>queued,all:offset==flight}
                            };
                            assert_eq!(cumulative_ack(base,high,ack,queued,pending_fin),expected);
                        }
                    }
                }
            }
            assert_eq!(cumulative_ack(base,base,base.wrapping_add(i32::MIN),usize::MAX,true),CumulativeAck::Old);
            assert_eq!(cumulative_ack(base,base,base.wrapping_add(1),usize::MAX,true),CumulativeAck::Invalid);
        }
    }

    #[test]
    fn saved_frontier_and_ack_rebase_preserve_emitted_high() {
        for base in [i32::MIN+2,i32::MAX-2,-3,0] {
            for cursor in 0usize..=32 {
                for saved in 0usize..=32 {
                    let c=seq_add(base,cursor);
                    for saved in [None,Some(seq_add(base,saved))] {
                        let high=sent_frontier(base,c,saved);
                        let distance=seq_distance(high,base) as usize;
                        for count in 0..=distance {
                            let ack=seq_add(base,count);
                            let (next,retained)=advance_tx_cursor(base,c,saved,ack);
                            assert_eq!(next,seq_add(base,cursor.max(count)));
                            assert_eq!(sent_frontier(ack,next,retained),high);
                            if let Some(retained)=retained {
                                assert!(seq_distance(retained,next)>0);
                            }
                        }
                    }
                }
            }
        }
    }
}

#[cfg(qtcp_verus)]
verus! {
    pub open spec fn validated_receipt(ack:i32,high:i32,report:Option<(u32,u32)>)->Option<(u32,u32)> {
        match report {
            None => None,
            Some((a,b)) => {
                let lo=serial_offset(a as i32 as int,ack as int);
                let hi=serial_offset(b as i32 as int,ack as int);
                let limit=serial_offset(high as int,ack as int);
                if 0<lo<hi<=limit {Some((lo as u32,hi as u32))} else {None}
            },
        }
    }
}

/// Keep a wire receipt and its ACK-relative interval together. Every
/// sender subsystem sees the same accepted reports; invalid or reordered
/// endpoints, the cumulative ACK itself, and unsent suffixes contribute
/// no selective receipt. A D-SACK is processed separately as evidence of
/// duplicate delivery, never as fresh coverage.
#[cfg(any(feature = "socket-tcp", qtcp_verus, test))]
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures result.1==validated_receipt(ack,high,report),
        result.0==if result.1.is_some() {report} else {None},
))]
fn receipt_pair(ack:i32,high:i32,report:Option<(u32,u32)>)->(Option<(u32,u32)>,Option<(u32,u32)>) {
    if let Some((a,b))=report {
        if let Some(offsets)=sack_offsets(ack,high,a as i32,b as i32) {
            return (report,Some(offsets));
        }
    }
    (None,None)
}

#[cfg(any(feature = "socket-tcp", qtcp_verus, test))]
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures forall |i:int| 0<=i<3 ==>
        #[trigger] result.1@[i]==validated_receipt(ack,high,reports@[i])
        && result.0@[i]==if result.1@[i].is_some() {reports@[i]} else {None},
))]
pub fn filter_receipts(ack:i32,high:i32,reports:[Option<(u32,u32)>;3])
    ->([Option<(u32,u32)>;3],[Option<(u32,u32)>;3])
{
    let (a,x)=receipt_pair(ack,high,reports[0]);
    let (b,y)=receipt_pair(ack,high,reports[1]);
    let (c,z)=receipt_pair(ack,high,reports[2]);
    ([a,b,c],[x,y,z])
}

/// Valid D-SACK below (or ending at) the cumulative ACK. Both endpoints
/// must lie in one unambiguous serial half-space. This is reordering/loss
/// evidence, not selective payload credit.
#[cfg(any(feature = "socket-tcp", qtcp_verus, test))]
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures match result {
        Some((lo,hi)) => lo as int==serial_offset(a as int,ack as int)
            && hi as int==serial_offset(b as int,ack as int)
            && -2147483648<lo<hi<=0,
        None => !(-2147483648<serial_offset(a as int,ack as int)
            <serial_offset(b as int,ack as int)<=0),
    },
))]
pub fn duplicate_offsets(ack:i32,a:i32,b:i32)->Option<(i32,i32)> {
    let lo=seq_distance(a,ack);
    let hi=seq_distance(b,ack);
    if lo!=i32::MIN && lo<hi && hi<=0 {Some((lo,hi))} else {None}
}

#[cfg(test)]
#[test]
fn shared_receipt_filter_preserves_only_valid_payload_and_separates_dsack() {
    for base in [i32::MIN+2,i32::MAX-2,-3,0] {
        for left in -32i32..=40 {
            for right in -32i32..=40 {
                let wire=(base.wrapping_add(left) as u32,base.wrapping_add(right) as u32);
                let high=base.wrapping_add(24);
                let valid=0<left && left<right && right<=24;
                let (reports,offsets)=filter_receipts(base,high,[Some(wire),None,Some(wire)]);
                let accepted=valid.then_some(wire);
                let interval=valid.then_some((left as u32,right as u32));
                assert_eq!(reports,[accepted,None,accepted]);
                assert_eq!(offsets,[interval,None,interval]);
                assert_eq!(duplicate_offsets(base,wire.0 as i32,wire.1 as i32),
                    (left<right && right<=0).then_some((left,right)));
            }
        }
        let ambiguous=base.wrapping_add(i32::MIN);
        assert_eq!(duplicate_offsets(base,ambiguous,base),None);
        assert_eq!(filter_receipts(base,base.wrapping_add(24),
            [Some((base as u32,base.wrapping_add(1) as u32)),None,None]),([None;3],[None;3]));
    }
}

/// Fallback remembers only the farthest *valid* emitted frontier relative
/// to the cumulative ACK. Comparing arbitrary endpoints to one another
/// before checking their offsets can discard a known valid flight.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures match result {
        Some(end) => 0<(end as int-ack as int)%4294967296<2147483648
            && (end==high || old==Some(end))
            && (0<(high as int-ack as int)%4294967296<2147483648 ==>
                (end as int-ack as int)%4294967296 >= (high as int-ack as int)%4294967296)
            && match old {
                Some(o) => 0<(o as int-ack as int)%4294967296<2147483648 ==>
                    (end as int-ack as int)%4294967296 >= (o as int-ack as int)%4294967296,
                None => true,
            },
        None => ! (0<(high as int-ack as int)%4294967296<2147483648)
            && match old {Some(o)=>!(0<(o as int-ack as int)%4294967296<2147483648),None=>true},
    },
))]
pub fn rack_fallback_frontier(ack:i32,old:Option<i32>,high:i32)->Option<i32> {
    let offset=seq_distance(high,ack);
    if let Some(o)=old {
        let prior=seq_distance(o,ack);
        if prior>0 && prior>=offset { return Some(o); }
    }
    if offset>0 {Some(high)} else {None}
}

/// An unambiguous cumulative ACK at or beyond a tracked endpoint retires
/// the head wait / recovery marker. Exactly half a sequence space is not
/// forward progress.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures result <==> (ack as int-end as int)%4294967296<2147483648,
))]
pub fn rack_endpoint_reached(ack:i32,end:i32)->bool {
    seq_distance(ack,end)>=0
}

#[cfg(qtcp_verus)]
verus! {
    /// If the RTO sweep ended at a bounded sent frontier, an admitted
    /// cumulative ACK reaching that frontier removes every complete record
    /// in the exceptional prefix, even when the wire sequence wraps.
    /// The caller supplies the common unambiguous flight coordinates.
    pub proof fn rto_sweep_prefix_retired(base:i32,lo:i32,hi:i32,end:i32,ack:i32)
        requires
            0<=lo.wrapping_sub(base),
            lo.wrapping_sub(base)<hi.wrapping_sub(base),
            hi.wrapping_sub(base)<=end.wrapping_sub(base),
            0<=ack.wrapping_sub(base),
            ack.wrapping_sub(end)>=0,
        ensures
            hi.wrapping_sub(lo)>0,
            ack.wrapping_sub(lo)>=hi.wrapping_sub(lo),
    {
        assert(hi.wrapping_sub(lo)>0 && ack.wrapping_sub(lo)>=hi.wrapping_sub(lo))
            by(bit_vector) requires
                0<=lo.wrapping_sub(base),
                lo.wrapping_sub(base)<hi.wrapping_sub(base),
                hi.wrapping_sub(base)<=end.wrapping_sub(base),
                0<=ack.wrapping_sub(base),
                ack.wrapping_sub(end)>=0;
    }
}

/// A recovery range is wholly inside the current unambiguous send window.
/// Test the distance before adding the length: stale probe coordinates must
/// never construct an ambiguous half-space endpoint or panic on subtraction.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures result <==> (
        (lo as int-ack as int)%4294967296 < 2147483648
        && 0<len
        && (lo as int-ack as int)%4294967296+len < 2147483648
        && (lo as int-ack as int)%4294967296+len <= win),
))]
pub fn rack_window(ack:i32,lo:i32,len:usize,win:usize)->bool {
    let offset=seq_distance(lo,ack);
    if offset<0 || len==0 { return false; }
    let offset=offset as usize;
    len<=i32::MAX as usize-offset && offset<=win && len<=win-offset
}

/// Only a positive, contiguous emitted range may enter the RACK journal.
/// The optional preceding endpoint prevents inventing a record across a gap.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures result <==> (
        0<(hi as int-lo as int)%4294967296<2147483648
        && (lo as int-ack as int)%4294967296
            +(hi as int-lo as int)%4294967296 < 2147483648
        && match prior {Some(end)=>end==lo,None=>true}),
        result ==> (hi as int-ack as int)%4294967296
            ==(lo as int-ack as int)%4294967296+(hi as int-lo as int)%4294967296,
))]
pub fn rack_append(ack:i32,lo:i32,hi:i32,prior:Option<i32>)->bool {
    let len=seq_distance(hi,lo);
    let valid=len>0 && rack_window(ack,lo,len as usize,i32::MAX as usize)
        && match prior {Some(end)=>end==lo,None=>true};
    #[cfg(qtcp_verus)]
    if valid {
        let offset=seq_distance(lo,ack);
        let end=seq_distance(hi,ack);
        proof! {
            assert(end==offset.wrapping_add(len)) by(bit_vector)
                requires end==hi.wrapping_sub(ack),offset==lo.wrapping_sub(ack),len==hi.wrapping_sub(lo);
            assert(0<=offset && offset as int+len<=i32::MAX);
            assert(end as int==offset as int+len);
        }
    }
    valid
}

/// A complete record can retire only after the cumulative ACK reaches its
/// positive endpoint in the same serial half-space.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures result <==> (
        0<(hi as int-lo as int)%4294967296
        <=(ack as int-lo as int)%4294967296
        <2147483648),
))]
pub fn rack_whole_ack(lo:i32,hi:i32,ack:i32)->bool {
    let len=seq_distance(hi,lo);
    len>0 && seq_distance(ack,lo)>=len
}

/// A partial cumulative ACK removes exactly the confirmed prefix, leaving
/// the same record's positive suffix. Full, stale and ambiguous cuts do not
/// manufacture an amount or an endpoint.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures result.is_some() <==> (
        0<(ack as int-lo as int)%4294967296
        <(hi as int-lo as int)%4294967296
        <2147483648),
        match result {
            Some(n) => 0<n && n as int==(ack as int-lo as int)%4294967296
                && (hi as int-lo as int)%4294967296 ==
                    n as int+(hi as int-ack as int)%4294967296
                && 0<(hi as int-ack as int)%4294967296<2147483648,
            None=>true,
        },
))]
pub fn rack_partial_ack(lo:i32,hi:i32,ack:i32)->Option<usize> {
    let len=seq_distance(hi,lo);
    let n=seq_distance(ack,lo);
    if n>0 && n<len {
        #[cfg(qtcp_verus)]
        let suffix=seq_distance(hi,ack);
        #[cfg(qtcp_verus)]
        proof! {
            assert(hi.wrapping_sub(ack)==len.wrapping_sub(n)) by(bit_vector)
                requires len==hi.wrapping_sub(lo),n==ack.wrapping_sub(lo);
            assert(suffix==len-n);
            assert(0<suffix<2147483648);
        }
        Some(n as usize)
    } else {None}
}

#[cfg(test)]
#[test]
fn rack_geometry_matches_small_linear_window_across_wrap() {
    for base in [0i32,i32::MAX-7,-7,i32::MIN+7] {
        for start in 0..=16usize {
            let lo=seq_add(base,start);
            for len in 0..=16usize {
                let hi=seq_add(lo,len);
                for win in 0..=32usize {
                    assert_eq!(rack_window(base,lo,len,win),len>0 && start+len<=win);
                }
                assert_eq!(rack_append(base,lo,hi,None),len>0);
                assert_eq!(rack_append(base,lo,hi,Some(lo)),len>0);
                assert!(!rack_append(base,lo,hi,Some(lo.wrapping_add(1))));
                for advance in 0..=33usize {
                    let ack=seq_add(base,advance);
                    assert_eq!(rack_whole_ack(lo,hi,ack),len>0 && advance>=start+len);
                    assert_eq!(rack_partial_ack(lo,hi,ack),
                        (start<advance && advance<start+len).then(||advance-start));
                }
            }
        }
        assert!(!rack_window(base,seq_add(base,i32::MAX as usize),1,usize::MAX));
        assert!(!rack_window(base,base,usize::MAX,usize::MAX));
        assert!(!rack_window(base,seq_sub(base,1),1,usize::MAX));
        assert!(!rack_whole_ack(base,base.wrapping_add(i32::MIN),base));
        assert_eq!(rack_partial_ack(base,base.wrapping_add(i32::MIN),seq_add(base,1)),None);
    }
}

#[cfg(test)]
#[test]
fn rack_fallback_is_maximum_of_positive_offsets_across_wrap() {
    let offsets=[i32::MIN,i32::MIN+1,-100,-1,0,1,100,i32::MAX];
    for ack in [0i32,i32::MAX-9,-3,i32::MIN+9] {
        for old in offsets {
            for high in offsets {
                let a=ack.wrapping_add(old);
                let b=ack.wrapping_add(high);
                let max=old.max(high);
                assert_eq!(rack_fallback_frontier(ack,Some(a),b),(max>0).then(||ack.wrapping_add(max)));
                assert_eq!(rack_fallback_frontier(ack,None,b),(high>0).then_some(b));
                assert_eq!(rack_endpoint_reached(a,ack),old>=0);
            }
        }
    }
}
