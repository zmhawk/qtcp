//! Incremental receipt difference used by the production RACK journal.
#![cfg_attr(qtcp_verus, feature(proc_macro_hygiene))]
#[cfg(qtcp_verus)]
use vstd::prelude::*;

#[cfg(qtcp_verus)]
verus! {
    pub open spec fn ordered(s:Seq<(u32,u32)>) -> bool {
        (forall |i:int| 0 <= i < s.len() ==> 0 < #[trigger] s[i].0 < s[i].1)
        && (forall |i:int,j:int| 0 <= i < j < s.len() ==> #[trigger] s[i].1 < #[trigger] s[j].0)
    }
    pub open spec fn direct_prefix(extra:Seq<Option<(u32,u32)>>,i:nat) -> Seq<(u32,u32)>
        decreases i
    {
        if i == 0 { Seq::empty() }
        else {
            let pre = direct_prefix(extra,(i-1) as nat);
            match extra[i-1] { Some(span) => pre.push(span), None => pre }
        }
    }
    pub open spec fn inside(r:(u32,u32),x:int) -> bool { r.0 <= x < r.1 }
    pub open spec fn covered(s:Seq<(u32,u32)>,x:int) -> bool {
        exists |k:int| 0 <= k < s.len() && #[trigger] inside(s[k],x)
    }
    pub open spec fn prior(old:Seq<(u32,u32)>,shift:u32,x:int) -> bool {
        covered(old,x+shift)
    }
    pub open spec fn progress(new:Seq<(u32,u32)>,k:int,at:u32) -> bool {
        0 <= k <= new.len()
        && (k < new.len() ==> new[k].0 <= at < new[k].1)
        && (k == new.len() ==> at == u32::MAX)
    }

    // Why the journal must visit overlapping records, rather than requiring
    // that a delta contain the whole record. Any newly completed record has
    // at least one newly received byte; its containing delta intersects it.
    pub proof fn newly_completed_record_is_candidate(
        new:Seq<(u32,u32)>, prev:Seq<(u32,u32)>, shift:u32,
        delta:Seq<(u32,u32)>, lo:u32, hi:u32,
    )
        requires lo < hi,
            forall |x:int| lo <= x < hi ==> #[trigger] covered(new,x),
            exists |x:int| lo <= x < hi && !#[trigger] prior(prev,shift,x),
            forall |x:int| #[trigger] covered(delta,x) <==> covered(new,x) && !prior(prev,shift,x),
        ensures exists |i:int| 0 <= i < delta.len()
            && #[trigger] delta[i].0 < hi && lo < delta[i].1
    {
        let x = choose |x:int| lo <= x < hi && !#[trigger] prior(prev,shift,x);
        assert(covered(new,x));
        assert(covered(delta,x));
        let i = choose |i:int| 0 <= i < delta.len() && #[trigger] inside(delta[i],x);
        assert(delta[i].0 < hi && lo < delta[i].1);
    }

    proof fn bounds_in_current(new:Seq<(u32,u32)>,k:int,at:u32,x:int)
        requires ordered(new),progress(new,k,at), k < new.len(), at <= x < new[k].1
        ensures covered(new,x)
    {
        assert(inside(new[k],x));
    }
    proof fn skip_gap(new:Seq<(u32,u32)>,k:int,next:u32,x:int)
        requires ordered(new),0 <= k < new.len(),new[k].1 <= x < next,
            next == if k+1 < new.len() {new[k+1].0} else {u32::MAX}
        ensures !covered(new,x)
    {
        if covered(new,x) {
            let h = choose |h:int| 0 <= h < new.len() && #[trigger] inside(new[h],x);
            if h < k { assert(new[h].1 < new[k].0); }
            else if h > k {
                assert(k+1 < new.len());
                if h > k+1 { assert(new[k+1].1 < new[h].0); }
            }
            assert(false);
        }
    }
    proof fn no_prior(old:Seq<(u32,u32)>,shift:u32,i:int,at:u32,end:u32,x:int)
        requires ordered(old),0 <= i <= old.len(),at <= x < end,
            forall |h:int| 0 <= h < i ==> #[trigger] old[h].1 as int <= at as int+shift,
            i < old.len() ==> old[i].0 as int >= end as int+shift
        ensures !prior(old,shift,x)
    {
        if prior(old,shift,x) {
            let h = choose |h:int| 0 <= h < old.len() && #[trigger] inside(old[h],x+shift);
            if h < i { assert(old[h].1 <= at as int+shift); }
            else if h > i { assert(old[i].1 < old[h].0); }
            assert(false);
        }
    }

    proof fn append_coverage(s:Seq<(u32,u32)>,r:(u32,u32),x:int)
        ensures covered(s.push(r),x) <==> covered(s,x) || inside(r,x)
    {
        let after = s.push(r);
        if covered(after,x) {
            let h = choose |h:int| 0 <= h < after.len() && #[trigger] inside(after[h],x);
            if h < s.len() { assert(after[h] == s[h]); }
            else { assert(after[h] == r); }
        }
        if covered(s,x) {
            let h = choose |h:int| 0 <= h < s.len() && #[trigger] inside(s[h],x);
            assert(after[h] == s[h]);
        }
        if inside(r,x) { assert(after[s.len() as int] == r); }
    }

    proof fn append_ordered(s:Seq<(u32,u32)>,r:(u32,u32))
        requires ordered(s),0 < r.0 < r.1,
            forall |h:int| 0 <= h < s.len() ==> #[trigger] s[h].1 < r.0
        ensures ordered(s.push(r))
    {
        let out = s.push(r);
        assert forall |h:int| 0 <= h < out.len() implies 0 < #[trigger] out[h].0 < out[h].1 by {
            if h < s.len() { assert(out[h] == s[h]); } else { assert(out[h] == r); }
        }
        assert forall |h:int,j:int| 0 <= h < j < out.len() implies #[trigger] out[h].1 < #[trigger] out[j].0 by {
            assert(out[h] == s[h]);
            if j < s.len() { assert(out[j] == s[j]); } else { assert(out[j] == r); }
        }
    }
}

/// Every normal delta is emitted once, in sequence order. Each iteration
/// consumes an old interval or finishes a new interval (or both), hence at
/// most prev.len() + new.len() work slots are needed. Raw direct SACK reports
/// are appended separately by the enclosing journal.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    requires ordered(new@), ordered(prev@), new.len() + prev.len() <= old(work).len(),
    ensures
        result <= new.len()+prev.len(),
        final(work).len() == old(work).len(),
        ordered(final(work)@.take(result as int)),
        forall |x:int| #[trigger] covered(final(work)@.take(result as int),x)
            <==> covered(new@,x) && !prior(prev@,shift,x),
))]
#[cfg_attr(qtcp_verus, verifier::rlimit(80))]
pub fn difference(new:&[(u32,u32)], prev:&[(u32,u32)], shift:u32, work:&mut [(u32,u32)]) -> usize {
    #[cfg(qtcp_verus)]
    proof_decl! { let ghost work_len = work.len(); }
    let mut k = 0;
    let mut i = 0;
    let mut n = 0;
    let mut at = if new.is_empty() {u32::MAX} else {new[0].0};
    #[cfg(qtcp_verus)]
    proof! {
        assert forall |x:int| x < at implies !#[trigger] covered(new@,x) by {
            if covered(new@,x) {
                let h = choose |h:int| 0 <= h < new.len() && #[trigger] inside(new@[h],x);
                if h > 0 { assert(new@[0].1 < new@[h].0); }
                assert(false);
            }
        }
    }
    #[cfg_attr(qtcp_verus, verus_spec(
        invariant
            ordered(new@), ordered(prev@), new.len()+prev.len() <= work.len(), work.len() == work_len,
            i <= prev.len(), n <= i+k, progress(new@,k as int,at),
            ordered(work@.take(n as int)),
            forall |h:int| 0 <= h < i ==> #[trigger] prev@[h].1 as int <= at as int+shift,
            forall |h:int| 0 <= h < n ==> #[trigger] work@[h].1 <= at && (k < new.len() ==> work@[h].1 < at),
            forall |x:int| #[trigger] covered(work@.take(n as int),x)
                <==> covered(new@,x) && x < at && !prior(prev@,shift,x),
        decreases new.len()-k+prev.len()-i,
    ))]
    while k < new.len() {
        let hi = new[k].1;
        #[cfg(qtcp_verus)]
        proof_decl! {
            let ghost before = work@.take(n as int);
            let ghost old_at = at;
            let ghost old_i = i;
            let ghost old_k = k;
        }
        let (a,b) = if i < prev.len() {
            let (a,b) = prev[i];
            (a.saturating_sub(shift), b.saturating_sub(shift))
        } else { (u32::MAX,u32::MAX) };
        if i < prev.len() && b <= at {
            #[cfg(qtcp_verus)]
            proof! { assert(prev@[i as int].1 as int <= at as int+shift); }
            i += 1;
            continue;
        }
        // Gap ends at the next old receipt (or at the current interval end).
        let gap_end = a.min(hi).max(at);
        // After that gap, skip the already-covered portion of this interval.
        let done = if a >= hi { hi } else { b.min(hi) };
        #[cfg(qtcp_verus)]
        proof! {
            assert(at < hi);
            assert(a <= b);
            assert(at < done <= hi);
            assert(at <= gap_end <= done);
            assert forall |x:int| at <= x < done implies
                (x < gap_end <==> !#[trigger] prior(prev@,shift,x)) by {
                if x < gap_end {
                    if i < prev.len() { assert(prev@[i as int].0 as int >= gap_end as int+shift); }
                    no_prior(prev@,shift,i as int,at,gap_end,x);
                } else {
                    assert(i < prev.len());
                    assert(a < hi);
                    assert(inside(prev@[i as int],x+shift));
                }
            }
        }
        if at < gap_end {
            work[n] = (at,gap_end);
            #[cfg(qtcp_verus)]
            proof! {
                let after = work@.take((n+1) as int);
                assert(after =~= before.push((at,gap_end)));
                assert forall |h:int| 0 <= h < before.len() implies #[trigger] before[h].1 < at by {
                    assert(before[h] == work@[h]);
                }
                append_ordered(before,(at,gap_end));
                assert(ordered(after));
                assert forall |x:int| #[trigger] covered(after,x) <==> covered(before,x) || (at <= x < gap_end) by {
                    append_coverage(before,(at,gap_end),x);
                }
            }
            n += 1;
        }
        if i < prev.len() && b <= hi { i += 1; }
        if done == hi {
            k += 1;
            at = if k < new.len() {new[k].0} else {u32::MAX};
        } else {
            at = done;
        }
        #[cfg(qtcp_verus)]
        proof! {
            assert(at >= done);
            assert(n <= i+k);
            assert(progress(new@,k as int,at));
            assert forall |h:int| 0 <= h < i implies #[trigger] prev@[h].1 as int <= at as int+shift by {
                if h >= old_i {
                    assert(h == old_i);
                    assert(b <= hi);
                    assert(prev@[h].1 as int <= b as int+shift);
                    assert(b <= done);
                }
            }
            assert forall |h:int| 0 <= h < n implies #[trigger] work@[h].1 <= at && (k < new.len() ==> work@[h].1 < at) by {
                if h < before.len() { assert(work@[h] == before[h]); assert(before[h].1 < old_at); }
                else {
                    assert(work@[h] == (old_at,gap_end));
                    if done == hi {
                        if k < new.len() { assert(new@[old_k as int].1 < new@[k as int].0); }
                        else {
                            // at=MAX and hi can equal MAX, but there is no
                            // subsequent output to order against.
                        }
                    } else {
                        assert(gap_end < done);
                    }
                }
            }
            assert forall |x:int| #[trigger] covered(work@.take(n as int),x)
                <==> covered(new@,x) && x < at && !prior(prev@,shift,x) by {
                if old_at <= x < done {
                    bounds_in_current(new@,old_k as int,old_at,x);
                } else if done <= x < at {
                    assert(done == hi);
                    skip_gap(new@,old_k as int,at,x);
                }
            }
        }
    }
    n
}

/// Append every direct report, including those displaced from the bounded
/// scoreboard. Overlaps with normal deltas are intentional; journal
/// visitation and the per-record SACK flag deduplicate accounting.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    requires n <= old(work).len(), extra.len() <= old(work).len()-n,
    ensures
        n <= result <= n+extra.len(),
        final(work).len() == old(work).len(),
        forall |h:int| 0 <= h < n ==> #[trigger] final(work)@[h] == old(work)@[h],
        final(work)@.subrange(n as int,result as int) == direct_prefix(extra@,extra.len() as nat),
))]
pub fn append_direct(work:&mut [(u32,u32)], n:usize, extra:&[Option<(u32,u32)>]) -> usize {
    #[cfg(qtcp_verus)]
    proof_decl! { let ghost before = work@; }
    let mut i = 0;
    let mut at = n;
    #[cfg_attr(qtcp_verus, verus_spec(
        invariant
            n <= at <= n+i, i <= extra.len(), work.len() == before.len(),
            n+extra.len() <= work.len(),
            forall |h:int| 0 <= h < n ==> #[trigger] work@[h] == before[h],
            work@.subrange(n as int,at as int) == direct_prefix(extra@,i as nat),
        decreases extra.len()-i,
    ))]
    while i < extra.len() {
        #[cfg(qtcp_verus)]
        proof_decl! { let ghost tmp = work@.subrange(n as int,at as int); }
        if let Some(span) = extra[i] {
            work[at] = span;
            #[cfg(qtcp_verus)]
            proof! {
                assert(work@.subrange(n as int,(at+1) as int) =~= tmp.push(span));
                reveal_with_fuel(direct_prefix,2);
            }
            at += 1;
        }
        #[cfg(qtcp_verus)]
        proof! { reveal_with_fuel(direct_prefix,2); }
        i += 1;
    }
    at
}

#[cfg(test)]
mod tests {
    use super::*;

    fn runs(bits: &[bool]) -> Vec<(u32,u32)> {
        let mut result = Vec::new();
        let mut i = 1;
        while i < bits.len() {
            if !bits[i] { i += 1; continue; }
            let lo = i;
            while i < bits.len() && bits[i] { i += 1; }
            result.push((lo as u32,i as u32));
        }
        result
    }

    #[test]
    fn delta_matches_byte_oracle_for_full_scoreboard_and_shift() {
        let mut rng = 123456789u64;
        let mut draw = || {
            rng = rng.wrapping_mul(6364136223846793005).wrapping_add(1);
            (rng >> 32) as usize
        };
        for _ in 0..20_000 {
            let mut old = [false; 512];
            let mut new = [false; 512];
            for bits in [&mut old,&mut new] {
                for _ in 0..32 {
                    let a = 1+draw()%490;
                    let b = a+1+draw()%20;
                    bits[a..b].fill(true);
                }
            }
            let prev = runs(&old);
            let now = runs(&new);
            let shift = draw()%64;
            for (i,bit) in new.iter_mut().enumerate() {
                *bit = *bit && !old.get(i+shift).copied().unwrap_or(false);
            }
            let oracle = runs(&new);
            let mut work = [(0,0);67];
            let n = difference(&now, &prev, shift as u32, &mut work);
            assert_eq!(&work[..n],oracle.as_slice());
            assert!(n <= now.len()+prev.len());
            let prefix = work;
            let extra = [Some((7,9)),None,Some((8,10))];
            let end = append_direct(&mut work,n,&extra);
            assert_eq!(&work[..n],&prefix[..n]);
            assert_eq!(&work[n..end],&[(7,9),(8,10)]);
        }
    }

    #[test]
    fn delta_handles_empty_and_maximum_endpoints() {
        let mut work = [(0,0);4];
        let top = u32::MAX;
        assert_eq!(difference(&[], &[(1,top)],0,&mut work),0);
        let n = difference(&[(top-9,top)], &[(top-5,top-1)],0,&mut work);
        assert_eq!(&work[..n],&[(top-9,top-5),(top-1,top)]);
        let n = difference(&[(1,8),(10,20)], &[(1,top)],top-5,&mut work);
        assert_eq!(&work[..n],&[(5,8),(10,20)]);
        let n = difference(&[(1,10)], &[(1,top)],top,&mut work);
        assert_eq!(&work[..n],&[(1,10)]);
        let n = difference(&[(1,top)], &[],0,&mut work);
        assert_eq!(&work[..n],&[(1,top)]);
    }
}
