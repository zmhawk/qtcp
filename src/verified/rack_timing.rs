//! RACK time evidence and safe sequence-ordered scan frontier.
//! Units are the actual signed microseconds of Instant and unsigned
//! microseconds of Duration. Proofs do not introduce runtime clocks.
#![cfg_attr(qtcp_verus, feature(proc_macro_hygiene))]
#[cfg(qtcp_verus)]
use vstd::prelude::*;

// The pruning optimization requires both ordered first-send timestamps
// and every current send timestamp to be at least its own first-send time.
// A backwards clock on either append OR retransmit invalidates that premise.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures result <==> invalid || match lower {Some(t) => now < t,None => false},
))]
pub fn invalidated(invalid:bool,lower:Option<i64>,now:i64)->bool {
    invalid || match lower { Some(t) => now < t, None => false }
}

#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures result <==> latest > sent || (latest == sent && later_sequence),
))]
pub fn newer(latest:i64,sent:i64,later_sequence:bool)->bool {
    latest > sent || (latest == sent && later_sequence)
}

// A backward clock is not a positive RTT sample. The full signed time
// domain has a difference representable in an unsigned duration.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures match result {
        Some(rtt) => now >= sent && rtt as int == now as int - sent as int,
        None => now < sent,
    },
))]
pub fn elapsed(now:i64,sent:i64)->Option<u64> {
    if now < sent { None } else { Some((now as i128-sent as i128) as u64) }
}

// RACK's actual time deadline: an unrepresentably distant event is not
// already due. In the normal domain this is exactly sent + RTT + REO.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures match result {
        Some(at) => at as int == sent as int+rtt as int+reo as int,
        None => sent as int+rtt as int+reo as int > i64::MAX,
    },
))]
pub fn deadline(sent:i64,rtt:u64,reo:u64)->Option<i64> {
    let at=sent as i128+rtt as i128+reo as i128;
    if at > i64::MAX as i128 { None } else { Some(at as i64) }
}

#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures result as int == (old_rtt as int*7+rtt as int)/8,
))]
pub fn smooth_rtt(old_rtt:u64,rtt:u64)->u64 {
    ((old_rtt as u128*7+rtt as u128)/8) as u64
}

#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures result as int ==
        if (min_rtt as int/4)*(if gain==0 {1int} else {gain as int}) < srtt {
            if (min_rtt as int/4)*(if gain==0 {1int} else {gain as int}) < 1000 {
                1000int
            } else { (min_rtt as int/4)*(if gain==0 {1int} else {gain as int}) }
        } else { if srtt < 1000 {1000int} else {srtt as int} },
))]
pub fn reorder_window(min_rtt:u64,srtt:u64,gain:u32)->u64 {
    let base=(min_rtt/4) as u128;
    let multiplier=gain.max(1) as u128;
    #[cfg(qtcp_verus)]
    proof! {
        assert(base as int*multiplier as int <= u128::MAX) by(nonlinear_arith)
            requires base <= u64::MAX,multiplier <= u32::MAX;
    }
    let scaled=base*multiplier;
    (scaled.min(srtt as u128) as u64).max(1000)
}

/// Apply the existing three-later-SACK fast-loss threshold only in its
/// existing enabled, no-recent-reordering mode.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures result == if enabled && gain <= 1 && later_sacked >= 3 {0} else {reo},
))]
pub fn effective_reo(enabled:bool,gain:u32,later_sacked:usize,reo:u64)->u64 {
    if enabled && gain<=1 && later_sacked>=3 {0} else {reo}
}

/// The actual RACK timing decision used by the marking pass. Some means
/// there is strictly newer transmission evidence and a reachable deadline.
/// The second component is true exactly when the timer has matured.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures match result {
        Some((at,due)) => !already_lost && (latest>sent || (latest==sent && later_sequence))
            && at as int == sent as int+rtt as int+reo as int
            && (due <==> now as int >= sent as int+rtt as int+reo as int),
        None => already_lost || !(latest>sent || (latest==sent && later_sequence))
            || sent as int+rtt as int+reo as int>i64::MAX,
    },
))]
pub fn loss_timing(already_lost:bool, latest:i64,sent:i64,later_sequence:bool,
    rtt:u64,reo:u64,now:i64)->Option<(i64,bool)> {
    if already_lost || !newer(latest,sent,later_sequence) {return None;}
    match deadline(sent,rtt,reo) {
        Some(at)=>Some((at,now>=at)),
        None=>None,
    }
}

/// Exact binary search of a monotonically true-then-false prefix in a
/// contiguous journal slice. The wrapper below retains the head.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    requires
        forall |i:usize| i<len ==> before.requires((i,)),
        forall |i:usize| i<len ==> !(before.ensures((i,),true) && before.ensures((i,),false)),
        forall |i:usize,j:usize| i<j<len && before.ensures((j,),true) ==> before.ensures((i,),true),
        forall |i:usize,j:usize| i<j<len && before.ensures((i,),false) ==> before.ensures((j,),false),
    ensures result <= len,
        forall |i:usize| result <= i < len ==> before.ensures((i,),false),
        forall |i:usize| i < result ==> before.ensures((i,),true),
))]
fn partition_prefix<F:Fn(usize)->bool>(len:usize,before:F)->usize {
    if len == 0 { return 0; }
    // Keep the same fixed-iteration search geometry as the standard library
    // binary search, so the hot conditional can compile to a select.
    let mut base=0;
    let mut size=len;
    #[cfg_attr(qtcp_verus, verus_spec(
        invariant
            1<=size<=len, base+size<=len,
            forall |i:usize| i<len ==> before.requires((i,)),
            forall |i:usize| i<len ==> !(before.ensures((i,),true) && before.ensures((i,),false)),
            forall |i:usize,j:usize| i<j<len && before.ensures((j,),true) ==> before.ensures((i,),true),
            forall |i:usize,j:usize| i<j<len && before.ensures((i,),false) ==> before.ensures((j,),false),
            forall |i:usize| i<base ==> before.ensures((i,),true),
            forall |i:usize| base+size<=i<len ==> before.ensures((i,),false),
        decreases size,
    ))]
    while size>1 {
        let half=size/2;
        let mid=base+half;
        let step=if before(mid) {half} else {0};
        base+=step;
        size-=half;
    }
    let end=base+if before(base) {1} else {0};
    end
}

/// Search the two contiguous slices of the journal separately, choosing the
/// right slice from the boundary predicate as VecDeque's partition_point
/// does. This retains a contiguous memory hot path instead of wrapping every
/// binary-search index through the deque.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    requires a_len+b_len<=usize::MAX,
        forall |i:usize| i<a_len ==> a.requires((i,)),
        forall |i:usize| i<b_len ==> b.requires((i,)),
        forall |i:usize| i<a_len ==> !(a.ensures((i,),true) && a.ensures((i,),false)),
        forall |i:usize| i<b_len ==> !(b.ensures((i,),true) && b.ensures((i,),false)),
        forall |i:usize,j:usize| i<j<a_len && a.ensures((j,),true) ==> a.ensures((i,),true),
        forall |i:usize,j:usize| i<j<b_len && b.ensures((j,),true) ==> b.ensures((i,),true),
        forall |i:usize,j:usize| i<j<a_len && a.ensures((i,),false) ==> a.ensures((j,),false),
        forall |i:usize,j:usize| i<j<b_len && b.ensures((i,),false) ==> b.ensures((j,),false),
        forall |i:usize,j:usize| i<a_len && j<b_len && a.ensures((i,),false) ==> b.ensures((j,),false),
    ensures result<=a_len+b_len, a_len+b_len>0 ==> result>=1,
        forall |i:usize| result<=i<a_len ==> a.ensures((i,),false),
        forall |j:usize| j<b_len && a_len+j>=result ==> b.ensures((j,),false),
        forall |i:usize| 0<i<result && i<a_len ==> a.ensures((i,),true),
        forall |j:usize| j<b_len && 0<a_len+j<result ==> b.ensures((j,),true),
))]
pub fn frontier_split<F:Fn(usize)->bool+Copy,G:Fn(usize)->bool+Copy>(
    a_len:usize,b_len:usize,a:F,b:G)->usize {
    let end=if a_len==0 || a(a_len-1) {
        a_len+partition_prefix(b_len,b)
    } else {
        partition_prefix(a_len,a)
    };
    end.max(1).min(a_len+b_len)
}

#[cfg(qtcp_verus)]
verus! {
    // A first-send front beyond the most recent delivery evidence can only
    // be omitted if the current send time hasn't moved backwards. This is
    // independent of sequence tie-breaking, RTT, loss thresholds and age.
    pub proof fn excluded_cannot_be_new_rack_loss(first:i64,current:i64,latest:i64,later_sequence:bool)
        requires first > latest,current >= first
        ensures !(latest > current || (latest == current && later_sequence))
    {}

    // Appending and retransmitting preserve the assumptions of the binary
    // search whenever the sticky invalidation guard has not fired.
    pub proof fn ordered_append_preserves_lower_bound(firsts:Seq<i64>,now:i64)
        requires
            forall |i:int,j:int| 0<=i<j<firsts.len() ==> #[trigger] firsts[i]<=#[trigger] firsts[j],
            firsts.len()>0 ==> firsts.last() <= now,
        ensures
            forall |i:int,j:int| 0<=i<j<firsts.push(now).len() ==>
                #[trigger] firsts.push(now)[i]<=#[trigger] firsts.push(now)[j],
    {
        let after=firsts.push(now);
        assert forall |i:int,j:int| 0<=i<j<after.len() implies #[trigger] after[i]<=#[trigger] after[j] by {
            assert(after[i]==firsts[i]);
            if j<firsts.len() {
                assert(after[j]==firsts[j]);
            } else {
                assert(after[j]==now);
                if i<firsts.len()-1 {assert(firsts[i]<=firsts[firsts.len()-1]);}
                assert(firsts[firsts.len()-1]==firsts.last());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signed_time_boundaries_and_unrepresentable_deadline() {
        for now in [i64::MIN,-100,0,100,i64::MAX] {
            for sent in [i64::MIN,-100,0,100,i64::MAX] {
                assert_eq!(elapsed(now,sent),(now>=sent).then(|| (i128::from(now)-i128::from(sent)) as u64));
                for rtt in [0,1,300_000,u64::MAX] {
                    for reo in [0,1,75_000,u64::MAX] {
                        let expected=i128::from(sent)+i128::from(rtt)+i128::from(reo);
                        assert_eq!(deadline(sent,rtt,reo),i64::try_from(expected).ok());
                    }
                }
            }
        }
        assert_eq!(deadline(i64::MIN,u64::MAX,0),Some(i64::MAX));
        assert_eq!(smooth_rtt(u64::MAX,u64::MAX),u64::MAX);
        assert_eq!(smooth_rtt(u64::MAX,0),((u64::MAX as u128*7)/8) as u64);
        assert_eq!(reorder_window(u64::MAX,u64::MAX,u32::MAX),u64::MAX);
        assert_eq!(reorder_window(300_000,310_000,1),75_000);
        assert_eq!(reorder_window(300_000,310_000,8),310_000);
        assert_eq!(reorder_window(1,1,1),1000);
    }

    #[test]
    fn loss_requires_strictly_newer_evidence_and_exact_deadline() {
        for lost in [false,true] {
            for later_seq in [false,true] {
                for latest in [99,100,101] {
                    for now in [149,150,151] {
                        let expected=if lost || !(latest>100 || (latest==100 && later_seq)) {
                            None
                        } else {Some((150,now>=150))};
                        assert_eq!(loss_timing(lost,latest,100,later_seq,40,10,now),expected);
                    }
                }
            }
        }
        assert_eq!(loss_timing(false,i64::MAX,i64::MAX-1,false,3,0,i64::MAX),None);
        assert_eq!(effective_reo(true,1,2,75000),75000);
        assert_eq!(effective_reo(true,1,3,75000),0);
        assert_eq!(effective_reo(true,2,3,75000),75000);
        assert_eq!(effective_reo(false,1,3,75000),75000);
    }

    #[test]
    fn frontier_matches_sorted_scalar_reference_with_ties() {
        let mut state=20261222u64;
        for len in 0..=256usize {
            let mut times:Vec<_>=(0..len).map(|_| {
                state=state.wrapping_mul(6364136223846793005).wrapping_add(1);
                ((state>>32)%64) as i64-32
            }).collect();
            times.sort_unstable();
            for cutoff in -35..=35 {
                let expected=times.partition_point(|&t|t<=cutoff).max(1).min(len);
                for split in [0,len/2,len] {
                    let(a,b)=times.split_at(split);
                    assert_eq!(frontier_split(a.len(),b.len(),|i|a[i]<=cutoff,|i|b[i]<=cutoff),expected);
                }
            }
        }
    }
}
