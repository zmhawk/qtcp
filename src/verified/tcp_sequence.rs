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
