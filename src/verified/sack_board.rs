//! Production SACK scoreboard interval transitions.
#![cfg_attr(qtcp_verus, feature(proc_macro_hygiene))]
#[cfg(qtcp_verus)]
use vstd::prelude::*;

#[cfg(qtcp_verus)]
verus! {
    pub open spec fn ordered(s: Seq<(u32,u32)>) -> bool {
        (forall |i:int| 0 <= i < s.len() ==> 0 < #[trigger] s[i].0 < s[i].1)
        && (forall |i:int,j:int| 0 <= i < j < s.len() ==> #[trigger] s[i].1 < #[trigger] s[j].0)
    }
    pub open spec fn inside(r:(u32,u32), x:int) -> bool {
        r.0 <= x < r.1
    }
    pub open spec fn covered(s:Seq<(u32,u32)>, x:int) -> bool {
        exists |i:int| 0 <= i < s.len() && #[trigger] inside(s[i],x)
    }
}

#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    requires len <= old(spans).len(), ordered(old(spans)@.take(len as int)),
    ensures
        result <= len,
        final(spans).len() == old(spans).len(),
        ordered(final(spans)@.take(result as int)),
        forall |k:int| 0 <= k < len-result ==> #[trigger] old(spans)@[k].0 <= shift,
        forall |k:int| 0 <= k < result ==> old(spans)@[k+len-result].0 > shift
            && #[trigger] final(spans)@[k].0 as int == old(spans)@[k+len-result].0-shift
            && final(spans)@[k].1 as int == old(spans)@[k+len-result].1-shift,
))]
pub fn rebase(spans: &mut [(u32,u32)], len:usize, shift:u32) -> usize {
    #[cfg(qtcp_verus)]
    proof_decl! { let ghost before = spans@; }
    let mut first = 0;
    #[cfg_attr(qtcp_verus, verus_spec(
        invariant
            len <= spans.len(), first <= len,
            spans@ == before, ordered(before.take(len as int)),
            forall |k:int| 0 <= k < first ==> #[trigger] before[k].0 <= shift,
        decreases len-first,
    ))]
    while first < len && spans[first].0 <= shift {
        first += 1;
    }
    #[cfg(qtcp_verus)]
    proof! {
        assert forall |k:int| first <= k < len implies #[trigger] before[k].0 > shift by {
            assert(before[first as int].0 > shift);
            assert(before.take(len as int)[first as int] == before[first as int]);
            assert(before.take(len as int)[k] == before[k]);
            if k > first {
                assert(before.take(len as int)[first as int].1 < before.take(len as int)[k].0);
                assert(before.take(len as int)[first as int].0 < before.take(len as int)[first as int].1);
            }
        }
    }
    let mut j = 0;
    let count = len-first;
    #[cfg_attr(qtcp_verus, verus_spec(
        invariant
            len <= spans.len(), spans.len() == before.len(),
            first <= len, count == len-first, j <= count,
            ordered(before.take(len as int)),
            forall |k:int| first <= k < len ==> #[trigger] before[k].0 > shift,
            forall |k:int| 0 <= k < first ==> #[trigger] before[k].0 <= shift,
            forall |k:int| j+first <= k < len ==> #[trigger] spans@[k] == before[k],
            forall |k:int| 0 <= k < j ==> #[trigger] spans@[k].0 as int == before[k+first].0-shift
                && spans@[k].1 as int == before[k+first].1-shift,
        decreases count-j,
    ))]
    while j < count {
        #[cfg(qtcp_verus)]
        proof_decl! { let ghost prior = spans@; }
        let (a,b) = spans[first+j];
        #[cfg(qtcp_verus)]
        proof! {
            assert(before.take(len as int)[(first+j) as int] == before[(first+j) as int]);
            assert(a < b);
        }
        spans[j] = (a-shift,b-shift);
        #[cfg(qtcp_verus)]
        proof! {
            assert forall |k:int| 0 <= k <= j implies #[trigger] spans@[k].0 as int == before[k+first].0-shift
                && spans@[k].1 as int == before[k+first].1-shift by {
                if k < j {
                    assert(spans@[k] == prior[k]);
                    assert(prior[k].0 as int == before[k+first].0-shift);
                    assert(prior[k].1 as int == before[k+first].1-shift);
                } else {
                    assert(k == j);
                    assert(prior[(first+j) as int] == before[(first+j) as int]);
                    assert(spans@[k].0 == a-shift && spans@[k].1 == b-shift);
                }
            }
        }
        j += 1;
    }
    #[cfg(qtcp_verus)]
    proof! {
        let after = spans@.take(count as int);
        assert forall |k:int| 0 <= k < after.len() implies 0 < #[trigger] after[k].0 < after[k].1 by {
            assert(after[k] == spans@[k]);
            assert(before.take(len as int)[k+first] == before[k+first]);
        }
        assert forall |k:int,h:int| 0 <= k < h < after.len() implies #[trigger] after[k].1 < #[trigger] after[h].0 by {
            assert(after[k] == spans@[k]);
            assert(after[h] == spans@[h]);
            assert(spans@[k].0 as int == before[k+first].0-shift);
            assert(spans@[k].1 as int == before[k+first].1-shift);
            assert(spans@[h].0 as int == before[h+first].0-shift);
            assert(before.take(len as int)[k+first] == before[k+first]);
            assert(before.take(len as int)[h+first] == before[h+first]);
        }
        assert(ordered(after));
    }
    count
}

/// Find all overlapping or adjacent ranges using the original binary-search
/// plus forward-merge structure. The result is the replaced half-open index
/// interval and the exact union of those ranges and the incoming report.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    requires ordered(spans@), 0 < left < right,
    ensures
        result.0 <= result.1 <= spans.len(),
        0 < result.2 <= left < right <= result.3,
        forall |k:int| 0 <= k < result.0 ==> #[trigger] spans@[k].1 < result.2,
        forall |k:int| result.1 <= k < spans.len() ==> #[trigger] spans@[k].0 > result.3,
        forall |x:int| #[trigger] inside((result.2,result.3),x) <==>
            (inside((left,right),x) ||
            (exists |k:int| result.0 <= k < result.1 && #[trigger] inside(spans@[k],x))),
))]
pub fn merge_plan(spans: &[(u32,u32)], mut left:u32, mut right:u32) -> (usize,usize,u32,u32) {
    let mut lo = 0;
    let mut hi = spans.len();
    #[cfg(qtcp_verus)]
    proof_decl! { let ghost report = (left,right); }
    #[cfg_attr(qtcp_verus, verus_spec(
        invariant
            lo <= hi <= spans.len(), ordered(spans@), (left,right) == report,
            forall |k:int| 0 <= k < lo ==> #[trigger] spans@[k].1 < left,
            forall |k:int| hi <= k < spans.len() ==> #[trigger] spans@[k].1 >= left,
        decreases hi-lo,
    ))]
    while lo < hi {
        let mid = lo + (hi-lo)/2;
        if spans[mid].1 < left {
            #[cfg(qtcp_verus)]
            proof! {
                assert forall |k:int| 0 <= k <= mid implies #[trigger] spans@[k].1 < left by {
                    if k < mid {
                        assert(spans@[k].1 < spans@[mid as int].0);
                        assert(spans@[mid as int].0 < spans@[mid as int].1);
                    }
                }
            }
            lo = mid+1;
        } else {
            #[cfg(qtcp_verus)]
            proof! {
                assert forall |k:int| mid <= k < spans.len() implies #[trigger] spans@[k].1 >= left by {
                    if k > mid {
                        assert(spans@[mid as int].1 < spans@[k].0);
                        assert(spans@[k].0 < spans@[k].1);
                    }
                }
            }
            hi = mid;
        }
    }
    let i = lo;
    let mut j = i;
    #[cfg_attr(qtcp_verus, verus_spec(
        invariant
            ordered(spans@), i <= j <= spans.len(),
            0 < left <= report.0 < report.1 <= right,
            forall |k:int| 0 <= k < i ==> #[trigger] spans@[k].1 < left,
            forall |k:int| j <= k < spans.len() ==> #[trigger] spans@[k].1 >= left,
            forall |x:int| #[trigger] inside((left,right),x) <==>
                (inside(report,x) || (exists |k:int| i <= k < j && #[trigger] inside(spans@[k],x))),
        decreases spans.len()-j,
    ))]
    while j < spans.len() && spans[j].0 <= right {
        let (a,b) = spans[j];
        #[cfg(qtcp_verus)]
        proof_decl! { let ghost prev = (left,right); }
        left = left.min(a);
        right = right.max(b);
        #[cfg(qtcp_verus)]
        proof! {
            assert(b >= prev.0);
            assert(a <= prev.1);
            assert(a < b);
            assert forall |x:int| #[trigger] inside((left,right),x) <==>
                (inside(prev,x) || inside((a,b),x)) by {}
            assert forall |k:int| 0 <= k < i implies #[trigger] spans@[k].1 < left by {
                assert(spans@[k].1 < prev.0);
                assert(spans@[k].1 < spans@[j as int].0);
            }
            assert forall |x:int| #[trigger] inside((left,right),x) <==>
                (inside(report,x) || (exists |k:int| i <= k < j+1 && #[trigger] inside(spans@[k],x))) by {
                if inside((left,right),x) {
                    if inside((a,b),x) {
                        assert(inside(spans@[j as int],x));
                    } else {
                        assert(inside(prev,x));
                    }
                } else if exists |k:int| i <= k < j+1 && #[trigger] inside(spans@[k],x) {
                    let k = choose |k:int| i <= k < j+1 && #[trigger] inside(spans@[k],x);
                    if k < j { assert(inside(prev,x)); }
                    else { assert(inside((a,b),x)); }
                    assert(false);
                }
            }
        }
        j += 1;
    }
    #[cfg(qtcp_verus)]
    proof! {
        assert forall |k:int| j <= k < spans.len() implies #[trigger] spans@[k].0 > right by {
            assert(spans@[j as int].0 > right);
            if k > j {
                assert(spans@[j as int].1 < spans@[k].0);
                assert(spans@[j as int].0 < spans@[j as int].1);
            }
        }
    }
    (i,j,left,right)
}

#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    requires old(spans).len() > 0, len <= old(spans).len(), ordered(old(spans)@.take(len as int)), 0 < left < right,
    ensures result <= final(spans).len(),
        final(spans).len() == old(spans).len(),
        ordered(final(spans)@.take(result as int)),
        forall |x:int| #[trigger] covered(final(spans)@.take(result as int),x)
            ==> covered(old(spans)@.take(len as int),x) || inside((left,right),x),
        forall |x:int| len > 0 && #[trigger] covered(old(spans)@.take((len-1) as int),x)
            ==> covered(final(spans)@.take(result as int),x),
        (len < old(spans).len() || (exists |k:int| 0 <= k < len
            && #[trigger] old(spans)@[k].0 <= right && old(spans)@[k].1 >= left))
            ==> (forall |x:int| #[trigger] covered(final(spans)@.take(result as int),x)
            <==> covered(old(spans)@.take(len as int),x) || inside((left,right),x)),
))]
#[cfg_attr(qtcp_verus, verifier::rlimit(100))]
pub fn insert(spans: &mut [(u32,u32)], mut len:usize,left:u32,right:u32) -> usize {
    #[cfg(qtcp_verus)]
    proof_decl! { let ghost before = spans@; let ghost original_len = len; }
    let (i,j,a,b) = merge_plan(&spans[..len],left,right);
    #[cfg(qtcp_verus)]
    proof! {
        assert forall |k:int| 0 <= k < i implies #[trigger] before[k].1 < a by {
            assert(before.take(len as int)[k] == before[k]);
        }
        assert forall |k:int| j <= k < len implies #[trigger] before[k].0 > b by {
            assert(before.take(len as int)[k] == before[k]);
        }
        assert forall |x:int| #[trigger] inside((a,b),x) <==>
            (inside((left,right),x) || (exists |k:int| i <= k < j && #[trigger] inside(before[k],x))) by {
            if inside((a,b),x) && !inside((left,right),x) {
                let k = choose |k:int| i <= k < j && #[trigger] inside(before.take(len as int)[k],x);
                assert(before.take(len as int)[k] == before[k]);
            } else if exists |k:int| i <= k < j && #[trigger] inside(before[k],x) {
                let k = choose |k:int| i <= k < j && #[trigger] inside(before[k],x);
                assert(before.take(len as int)[k] == before[k]);
            }
        }
    }
    if j == i && len == spans.len() {
        if i == len {
            #[cfg(qtcp_verus)]
            proof! {
                assert forall |k:int| 0 <= k < len implies #[trigger] before[k].1 < left by {
                    assert(before[k].1 < a);
                    assert(a <= left);
                }
                assert forall |x:int| len > 0 && #[trigger] covered(before.take((len-1) as int),x)
                    implies covered(before.take(len as int),x) by {
                    let k = choose |k:int| 0 <= k < len-1 && #[trigger] inside(before.take((len-1) as int)[k],x);
                    assert(before.take((len-1) as int)[k] == before[k]);
                    assert(inside(before.take(len as int)[k],x));
                }
            }
            return len;
        }
        len -= 1;
    }
    spans.copy_within(j..len,i+1);
    spans[i] = (a,b);
    let result = len-j+i+1;
    #[cfg(qtcp_verus)]
    proof! {
        assert(result <= spans.len());
        let out = spans@.take(result as int);
        assert forall |k:int| 0 <= k < result implies #[trigger] out[k] ==
            (if k < i { before[k] } else if k == i { (a,b) } else { before[k-i-1+j] }) by {
            assert(out[k] == spans@[k]);
        }
        assert forall |k:int| 0 <= k < out.len() implies 0 < #[trigger] out[k].0 < out[k].1 by {
            if k < i {
                assert(before.take(original_len as int)[k] == before[k]);
            } else if k > i {
                assert(before.take(original_len as int)[k-i-1+j] == before[k-i-1+j]);
            }
        }
        assert forall |k:int,h:int| 0 <= k < h < out.len() implies #[trigger] out[k].1 < #[trigger] out[h].0 by {
            if h < i {
                assert(before.take(original_len as int)[k] == before[k]);
                assert(before.take(original_len as int)[h] == before[h]);
            } else if k > i {
                assert(before.take(original_len as int)[k-i-1+j] == before[k-i-1+j]);
                assert(before.take(original_len as int)[h-i-1+j] == before[h-i-1+j]);
            } else if k < i {
                assert(before[k].1 < a);
                if h > i { assert(before[h-i-1+j].0 > b); }
            } else {
                assert(before[h-i-1+j].0 > b);
            }
        }
        assert(ordered(out));
        assert forall |x:int| #[trigger] covered(out,x) implies
            covered(before.take(original_len as int),x) || inside((left,right),x) by {
            let k = choose |k:int| 0 <= k < out.len() && #[trigger] inside(out[k],x);
            if k == i {
                if !inside((left,right),x) {
                    let h = choose |h:int| i <= h < j && #[trigger] inside(before[h],x);
                    assert(inside(before.take(original_len as int)[h],x));
                }
            } else {
                let h = if k < i { k } else { k-i-1+j };
                assert(inside(before.take(original_len as int)[h],x));
            }
        }
        if len != original_len {
            assert(i == j);
            assert forall |k:int| 0 <= k < original_len implies
                !(#[trigger] before[k].0 <= right && before[k].1 >= left) by {
                if k < i { assert(before[k].1 < a); }
                else { assert(before[k].0 > b); }
            }
        }
        assert forall |x:int| original_len > 0 && #[trigger] covered(before.take((original_len-1) as int),x)
            implies covered(out,x) by {
            let h = choose |h:int| 0 <= h < original_len-1 && #[trigger] inside(before.take((original_len-1) as int)[h],x);
            assert(before.take((original_len-1) as int)[h] == before[h]);
            if h < i { assert(inside(out[h],x)); }
            else if h < j {
                assert(inside((a,b),x));
                assert(inside(out[i as int],x));
            } else { assert(inside(out[h-j+i+1],x)); }
        }
        assert forall |x:int| (original_len < before.len() || (exists |k:int| 0 <= k < original_len
            && #[trigger] before[k].0 <= right && before[k].1 >= left)) &&
            (covered(before.take(original_len as int),x) || inside((left,right),x))
            implies #[trigger] covered(out,x) by {
            assert(len == original_len);
            if inside((left,right),x) {
                assert(inside(out[i as int],x));
            } else {
                let h = choose |h:int| 0 <= h < original_len && #[trigger] inside(before.take(original_len as int)[h],x);
                assert(before.take(original_len as int)[h] == before[h]);
                if h < i {
                    assert(inside(out[h],x));
                } else if h < j {
                    assert(inside((a,b),x));
                    assert(inside(out[i as int],x));
                } else {
                    assert(inside(out[h-j+i+1],x));
                }
            }
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    // Independent byte-set oracle: reconstruct canonical runs, retain the
    // closest ranges, and rebase only complete runs strictly after the ACK.
    #[test]
    fn scoreboard_matches_byte_oracle_across_long_histories() {
        for capacity in [1, 2, 4, 32] {
            for seed in 1..=32u64 {
                let mut state = seed;
                let mut spans = [(0, 0); 32];
                let mut len = 0;
                let mut received = [false; 512];
                for step in 0..2000 {
                    state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
                    let a = 1 + (state >> 32) as usize % 490;
                    let b = a + 1 + ((state >> 16) as usize % 20);
                    if step % 13 == 0 {
                        let shift = 1 + (state >> 32) as usize % 31;
                        // Discard any block touching or preceding the new ACK.
                        if received[shift] {
                            let mut end = shift;
                            while end < received.len() && received[end] { end += 1; }
                            received[..end].fill(false);
                        }
                        received.copy_within(shift.., 0);
                        received[512-shift..].fill(false);
                        len = rebase(&mut spans[..capacity], len, shift as u32);
                    } else {
                        received[a..b].fill(true);
                        len = insert(&mut spans[..capacity], len, a as u32, b as u32);
                    }
                    let mut expected = Vec::new();
                    let mut i = 0;
                    while i < received.len() {
                        if !received[i] { i += 1; continue; }
                        let lo = i;
                        while i < received.len() && received[i] { i += 1; }
                        if expected.len() < capacity {
                            expected.push((lo as u32,i as u32));
                        } else {
                            received[lo..i].fill(false);
                        }
                    }
                    assert_eq!(&spans[..len], expected.as_slice(), "capacity={capacity} seed={seed} step={step}");
                }
            }
        }
    }

    #[test]
    fn scoreboard_near_integer_boundary_preserves_exact_intervals() {
        let mut spans = [(0, 0); 2];
        let len = insert(&mut spans, 0, u32::MAX-4, u32::MAX);
        let len = insert(&mut spans, len, u32::MAX-5, u32::MAX-4);
        assert_eq!(&spans[..len], &[(u32::MAX-5,u32::MAX)]);
        let len = rebase(&mut spans, len, u32::MAX-6);
        assert_eq!(&spans[..len], &[(1,6)]);
        assert_eq!(rebase(&mut spans, len, 1), 0);
    }
}
