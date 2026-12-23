//! Whole-block selection for the production sparse TCP transmit queue.
//! Offsets are relative to the beginning of one allocation run.
#![cfg_attr(qtcp_verus, feature(proc_macro_hygiene))]
#[cfg(qtcp_verus)]
use vstd::prelude::*;
/// Select only allocations entirely covered by the receipt interval; a short
/// final block ends at run_len. first_live excludes previously reclaimed
/// slots. The queue still checks each slot's occupancy before reclaiming it.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    requires size > 0,
    ensures
        result.0 >= first_live,
        result.0 as int*size as int>=lo,
        result.1 <= slots,
        (first_live<=slots && lo as int<=slots as int*size as int) ==> result.0<=slots,
        forall |i:int| result.0 <= i < result.1 ==>
            #[trigger] (i * size as int) >= lo as int
            && (hi >= run_len || (i + 1) * (size as int) <= hi as int),
        forall |i:int| first_live <= i < slots
            && #[trigger] (i * size as int) >= lo as int
            && (hi >= run_len || (i + 1) * (size as int) <= hi as int)
            ==> result.0 <= i < result.1,
))]
pub fn whole_blocks(run_len: usize, slots: usize, size: usize, lo: usize, hi: usize, first_live: usize) -> (usize, usize) {
    let q = lo / size;
    let rem = lo % size;
    #[cfg(qtcp_verus)]
    proof! {
        vstd::arithmetic::div_mod::lemma_fundamental_div_mod(lo as int, size as int);
        assert(q as int == lo as int / size as int);
        assert(rem as int == lo as int % size as int);
        assert(q as int * size as int + rem as int == lo as int) by(nonlinear_arith)
            requires q as int == lo as int / size as int, rem as int == lo as int % size as int,
                (lo as int / size as int)*size as int + lo as int % size as int == lo as int;
        assert(q as int * size as int >= q as int) by(nonlinear_arith) requires q >= 0, size > 0;
        if rem != 0 {
            assert(q < lo);
        }
    }
    let ceil = if rem == 0 { q } else { q+1 };
    let first = ceil.max(first_live);
    let count = if hi >= run_len { slots } else { (hi / size).min(slots) };
    #[cfg(qtcp_verus)]
    proof! {
        if first_live<=slots && lo as int<=slots as int*size as int {
            if ceil>slots {
                assert(lo as int>slots as int*size as int) by(nonlinear_arith)
                    requires ceil>slots,
                        ceil as int==if rem==0 {q as int}else{q+1},
                        lo as int==q as int*size as int+rem as int,
                        0<=rem<size,size>0;
                assert(false);
            }
        }
        assert(ceil as int * size as int >= lo as int) by(nonlinear_arith)
            requires ceil as int == if rem == 0 { q as int } else { q+1 },
                size > 0, rem < size,
                lo as int == q as int * size as int + rem as int;
        assert(first as int*size as int>=lo) by(nonlinear_arith)
            requires first>=ceil,size>0,ceil as int*size as int>=lo;
        assert forall |i:int| first <= i < count implies
            #[trigger] (i * size as int) >= lo as int
            && (hi >= run_len || (i + 1) * (size as int) <= hi as int)
        by {
            assert(i * size as int >= ceil as int * size as int) by(nonlinear_arith) requires i >= ceil, size > 0;
            if hi < run_len {
                vstd::arithmetic::div_mod::lemma_fundamental_div_mod(hi as int, size as int);
                assert((hi as int / size as int) * size as int <= hi as int);
                assert((i+1) * size as int <= (hi as int / size as int) * size as int) by(nonlinear_arith)
                    requires i+1 <= hi as int / size as int, size > 0;
            }
        }
        assert forall |i:int| first_live <= i < slots
            && #[trigger] (i * size as int) >= lo as int
            && (hi >= run_len || (i + 1) * (size as int) <= hi as int)
            implies first <= i < count by {
            if i < ceil {
                assert(i * (size as int) < lo as int) by(nonlinear_arith)
                    requires i < ceil,
                        ceil as int == if rem == 0 { q as int } else { q+1 },
                        lo as int == q as int * size as int + rem as int,
                        size > 0, rem < size;
                assert(false);
            }
            if hi < run_len {
                vstd::arithmetic::div_mod::lemma_fundamental_div_mod(hi as int, size as int);
                if i >= hi as int / size as int {
                    assert((i+1)*size as int > hi as int) by(nonlinear_arith)
                        requires i >= hi as int / size as int, size > 0,
                            hi as int == (hi as int / size as int)*size as int + hi as int % size as int,
                            0 <= (hi as int) % (size as int) < size;
                    assert(false);
                }
            }
        }
    }
    (first, count)
}


/// A slot can transfer its owned payload at most once. The occupancy
/// counter changes exactly when there is an actual owned allocation.
/// The enclosing run maintains live > 0 for every occupied slot.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    requires old(slot).is_some() ==> *old(live) > 0,
    ensures
        final(slot).is_none(),
        result == *old(slot),
        *final(live) == if old(slot).is_some() { *old(live) as int - 1 } else { *old(live) as int },
))]
pub fn take_slot<T>(slot: &mut Option<T>, live: &mut usize) -> Option<T> {
    let result = slot.take();
    if result.is_some() { *live -= 1; }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repeated_release_cannot_take_or_decrement_twice() {
        let mut slot = Some(7u32);
        let mut live = 1;
        assert_eq!(take_slot(&mut slot, &mut live), Some(7));
        assert_eq!(take_slot(&mut slot, &mut live), None);
        assert_eq!(live, 0);
    }

    #[test]
    fn whole_block_selection_matches_exhaustive_interval_reference() {
        for size in 1..=8usize {
            for run_len in 1..=24usize {
                let slots = run_len.div_ceil(size);
                for lo in 0..=run_len + 1 {
                    for hi in 0..=run_len + 1 {
                        for first_live in 0..=slots {
                            let (first, count) = whole_blocks(run_len, slots, size, lo, hi, first_live);
                            let expected: Vec<_> = (first_live..slots)
                                .filter(|&i| i * size >= lo && ((i + 1) * size).min(run_len) <= hi)
                                .collect();
                            assert_eq!((first..count).collect::<Vec<_>>(), expected);
                        }
                    }
                }
            }
        }
    }
}

#[cfg(qtcp_verus)]
verus! {
    /// Mathematical live occupancy; the production Run stores just one
    /// cached integer and owned optional blocks, not a second data structure.
    pub open spec fn count_live<T>(slots:Seq<Option<T>>)->int
        decreases slots.len()
    {
        if slots.len()==0 {0} else {
            count_live(slots.drop_last())+if slots.last().is_some(){1int}else{0int}
        }
    }

    proof fn occupancy_bound<T>(slots:Seq<Option<T>>)
        ensures 0<=count_live(slots)<=slots.len()
        decreases slots.len()
    {
        if slots.len()>0 {occupancy_bound(slots.drop_last());}
        reveal_with_fuel(count_live,2);
    }

    proof fn live_removed<T>(slots:Seq<Option<T>>,i:int)
        requires 0<=i<slots.len()
        ensures
            count_live(slots.update(i,None)) == count_live(slots)-if slots[i].is_some(){1int}else{0int},
            slots[i].is_some() ==> count_live(slots)>0,
        decreases slots.len()
    {
        let rest=slots.drop_last();
        let after=slots.update(i,None);
        if i==slots.len()-1 {
            assert(after.drop_last() =~= rest);
            assert(after.last().is_none());
            assert(slots.last()==slots[i]);
            occupancy_bound(rest);
        } else {
            assert(after.drop_last() =~= rest.update(i,None));
            assert(after.last()==slots.last());
            assert(rest[i]==slots[i]);
            live_removed(rest,i);
        }
        reveal_with_fuel(count_live,2);
    }

    pub proof fn empty_live_iff_empty_slots<T>(slots:Seq<Option<T>>)
        ensures count_live(slots)==0 <==>
            (forall |i:int| 0<=i<slots.len() ==> #[trigger] slots[i].is_none())
    {
        if count_live(slots)==0 {
            assert forall |i:int| 0<=i<slots.len() implies #[trigger] slots[i].is_none() by {
                live_removed(slots,i);
            }
        } else if forall |i:int| 0<=i<slots.len() ==> #[trigger] slots[i].is_none() {
            all_none_implies_zero(slots);
        }
    }
    proof fn all_none_implies_zero<T>(slots:Seq<Option<T>>)
        requires forall |i:int| 0<=i<slots.len() ==> #[trigger] slots[i].is_none()
        ensures count_live(slots)==0
        decreases slots.len()
    {
        if slots.len()>0 {
            let rest=slots.drop_last();
            assert(rest.len()==slots.len()-1);
            assert forall |i:int| 0<=i<rest.len() implies #[trigger] rest[i].is_none() by {
                assert(rest[i]==slots[i]);
            }
            all_none_implies_zero(rest);
            assert(slots.last()==slots[slots.len()-1]);
            assert(slots.last().is_none());
            assert(count_live(rest)==0);
        }
        reveal_with_fuel(count_live,2);
        assert(count_live(slots)==0);
    }
}

/// The actual allocation-run release loop. Only selected, occupied slots
/// transfer their owned payload to the callback. Occupancy and prefix state
/// are preserved for repeated/overlapping releases without scanning other runs.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(
    requires first<=old(slots).len(),count<=old(slots).len(),
        *old(live) as int==count_live(old(slots)@),
        forall |i:usize,v:T| cb.requires((i,v)),
    ensures
        final(slots).len()==old(slots).len(),
        *final(live) as int==count_live(final(slots)@),
        forall |i:int| 0<=i<final(slots).len() ==> #[trigger] final(slots)@[i]
            == if first<=i<count {None} else {old(slots)@[i]},
))]
#[cfg_attr(qtcp_verus, verifier::rlimit(50))]
pub fn release_slots<T,F:FnMut(usize,T)>(slots:&mut [Option<T>],live:&mut usize,first:usize,count:usize,mut cb:F) {
    #[cfg(qtcp_verus)]
    proof_decl! { let ghost before=slots@; let ghost mut transferred:Set<int>=Set::empty(); }
    let mut i=first;
    #[cfg_attr(qtcp_verus, verus_spec(
        invariant
            slots.len()==before.len(),first<=i<=slots.len(),count<=slots.len(),
            first<=count ==> i<=count,
            first>count ==> i==first,
            *live as int==count_live(slots@),
            forall |j:usize,v:T| cb.requires((j,v)),
            forall |j:int| 0<=j<slots.len() ==> #[trigger] slots@[j]
                == if first<=j<i {None} else {before[j]},
            forall |j:int| #[trigger] transferred.contains(j) <==>
                first<=j<i && before[j].is_some(),
        decreases count-i,
    ))]
    while i<count {
        #[cfg(qtcp_verus)]
        proof_decl! { let ghost previous=slots@; }
        #[cfg(qtcp_verus)]
        proof! { live_removed(previous,i as int); }
        if let Some(block)=take_slot(&mut slots[i],live) {
            #[cfg(qtcp_verus)]
            proof! {
                assert(before[i as int]==Some(block));
                assert(!transferred.contains(i as int));
                transferred=transferred.insert(i as int);
            }
            cb(i,block);
        }
        #[cfg(qtcp_verus)]
        proof! {
            assert(slots@ =~= previous.update(i as int,None));
            assert forall |j:int| 0<=j<slots.len() implies #[trigger] slots@[j]
                == if first<=j<i+1 {None} else {before[j]} by {
                if j!=i {assert(slots@[j]==previous[j]);}
            }
            assert forall |j:int| #[trigger] transferred.contains(j) <==>
                first<=j<i+1 && before[j].is_some() by {}
        }
        i+=1;
    }
    #[cfg(qtcp_verus)]
    proof! {
        assert(i==if first>count {first} else {count});
        assert forall |j:int| #[trigger] transferred.contains(j) <==>
            first<=j<count && before[j].is_some() by {}
        assert forall |j:int| 0<=j<slots.len() implies #[trigger] slots@[j]
            == if first<=j<count {None} else {before[j]} by {}
    }
}

/// Advance to the exact first occupied slot, skipping only slots that were
/// already released. This is called on the actual Run after either ACK path.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    requires start<=slots.len(),
        forall |i:int| 0<=i<start ==> #[trigger] slots@[i].is_none(),
    ensures start<=result<=slots.len(),
        forall |i:int| 0<=i<result ==> #[trigger] slots@[i].is_none(),
        result<slots.len() ==> slots@[result as int].is_some(),
))]
pub fn advance_first_live<T>(slots:&[Option<T>],start:usize)->usize {
    let mut i=start;
    #[cfg_attr(qtcp_verus, verus_spec(
        invariant start<=i<=slots.len(),
            forall |j:int| 0<=j<i ==> #[trigger] slots@[j].is_none(),
        decreases slots.len()-i,
    ))]
    while i<slots.len() && slots[i].is_none() { i+=1; }
    i
}

/// The cumulative ACK path already released all slots before count, so may
/// begin the next live search there without walking those empty slots again.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    requires first<=slots.len(),count<=slots.len(),
        forall |i:int| 0<=i<first || 0<=i<count ==> #[trigger] slots@[i].is_none(),
    ensures first<=result<=slots.len(),count<=result,
        forall |i:int| 0<=i<result ==> #[trigger] slots@[i].is_none(),
        result<slots.len() ==> slots@[result as int].is_some(),
))]
pub fn advance_cumulative<T>(slots:&[Option<T>],first:usize,count:usize)->usize {
    advance_first_live(slots,first.max(count))
}

/// The resume cursor is an absolute offset, never a relative TCP sequence
/// index. Changing the left edge starts a new scan; an unchanged left edge
/// may reuse the old progress only when the right edge actually grows.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    requires lo<hi,old_lo<=old_resume<=old_hi,
    ensures match result {
        Some(next) => lo<=next<hi && (
            old_lo==lo && old_hi<hi && next == if old_resume>lo {old_resume}else{lo}
            || old_lo!=lo && next==lo),
        None => old_lo==lo && hi<=old_hi,
    },
))]
pub fn resume_after(old_lo:u64,old_hi:u64,old_resume:u64,lo:u64,hi:u64)->Option<u64> {
    if old_lo==lo {
        if hi<=old_hi {return None;}
        Some(old_resume.max(lo))
    } else {Some(lo)}
}

/// Preserve a partial right-edge allocation for a future extension. With
/// valid run geometry, a candidate cannot lie outside the receipt start.
/// No runtime rescan or extra state is introduced.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    requires lo<hi, lo<=previous<=hi, size>0,
        run_start as int+run_len <= u64::MAX,
        count<slots ==> count as int*(size as int) < run_len,
        count>=first && count<slots ==> run_start as int + first as int*size as int >= lo,
    ensures lo<=result<=hi,
        result as int == if count>=first && count<slots && live
            && run_start as int+count as int*(size as int) < hi {
            run_start as int+count as int*size as int
        } else {previous as int},
))]
pub fn update_resume(lo:u64,hi:u64,run_start:u64,run_len:usize,size:usize,
    slots:usize,first:usize,count:usize,live:bool,previous:u64)->u64 {
    if count>=first && count<slots && live {
        #[cfg(qtcp_verus)]
        proof! {
            assert(count as int*(size as int) < run_len);
            assert(count as int*size as int>=first as int*size as int) by(nonlinear_arith)
                requires count>=first,size>0;
        }
        let candidate=run_start+(count*size) as u64;
        if candidate<hi {return candidate;}
    }
    let _ = (lo,run_len);
    previous
}

#[cfg(qtcp_verus)]
verus! {
    proof fn all_some_implies_full<T>(slots:Seq<Option<T>>)
        requires forall |i:int| 0<=i<slots.len() ==> #[trigger] slots[i].is_some()
        ensures count_live(slots)==slots.len()
        decreases slots.len()
    {
        if slots.len()>0 {
            let prefix=slots.drop_last();
            assert(prefix.len()==slots.len()-1);
            assert forall |i:int| 0<=i<prefix.len() implies #[trigger] prefix[i].is_some() by {
                assert(prefix[i]==slots[i]);
            }
            all_some_implies_full(prefix);
            assert(slots.last()==slots[slots.len()-1]);
            assert(slots.last().is_some());
        }
        reveal_with_fuel(count_live,2);
    }
}

/// All slots in a newly allocated run are occupied. Establish the cached
/// occupancy and the initial search frontier without an extra runtime scan.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    requires forall |i:int| 0<=i<slots.len() ==> #[trigger] slots@[i].is_some(),
    ensures result==slots.len(),result as int==count_live(slots@),
))]
pub fn initial_live<T>(slots:&[Option<T>])->usize {
    #[cfg(qtcp_verus)]
    proof! { all_some_implies_full(slots@); }
    slots.len()
}

#[cfg(test)]
mod release_tests {
    use super::*;

    #[test]
    fn cumulative_release_keeps_partial_tail_at_all_boundaries() {
        for size in 1..=16 {
            for len in 1..=128usize {
                let slots=len.div_ceil(size);
                for acked in 0..=len+2 {
                    let expected=(0..slots).filter(|i|((i+1)*size).min(len)<=acked).count();
                    assert_eq!(cumulative_count(len,slots,size,acked as u64),expected);
                }
            }
        }
        let start=u64::MAX-100;
        assert_eq!(clipped_offsets(start,u64::MAX,start-3,start+19),(100,0,19));
        assert_eq!(clipped_offsets(start,u64::MAX,start+99,u64::MAX),(100,99,100));
    }

    #[test]
    fn releasing_ranges_transfers_only_original_live_slots() {
        let mut state=7122026u64;
        for n in 0..=80 {
            for _ in 0..256 {
                let orig:Vec<_>=(0..n).map(|i|{
                    state=state.wrapping_mul(6364136223846793005).wrapping_add(1);
                    if (state>>32)%3==0 {None}else{Some(i)}
                }).collect();
                let mut slots=orig.clone();
                let mut live=orig.iter().filter(|s|s.is_some()).count();
                let first=state as usize%(n+1);
                let count=(state>>32) as usize%(n+1);
                let mut transferred=Vec::new();
                release_slots(&mut slots,&mut live,first,count,|i,v| transferred.push((i,v)));
                let expected:Vec<_>=(first..count).filter_map(|i|orig[i].map(|v|(i,v))).collect();
                assert_eq!(transferred,expected);
                assert_eq!(live,slots.iter().filter(|x|x.is_some()).count());
                for (i,slot) in slots.iter().enumerate() {
                    assert_eq!(*slot,if first<=i&&i<count{None}else{orig[i]});
                }
                release_slots(&mut slots,&mut live,first,count,|_,_| panic!("duplicate transfer"));
                assert_eq!(live,slots.iter().filter(|x|x.is_some()).count());
                let first_live=advance_first_live(&slots,0);
                assert_eq!(first_live,slots.iter().position(Option::is_some).unwrap_or(n));
            }
        }
    }
}

/// Translate absolute monotone queue coordinates into one run, clamping
/// both ends to its allocated length. The caller has selected an intersecting
/// run and its logical length fits usize.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    requires start<end,start<right,left<right,end as int-start<=usize::MAX,
    ensures
        result.0 as int==end as int-start,
        result.1 as int==if left<=start {0int} else if left>=end {end as int-start} else {left as int-start},
        result.2 as int==if right>=end {end as int-start} else {right as int-start},
        result.1<=result.2<=result.0,
))]
pub fn clipped_offsets(start:u64,end:u64,left:u64,right:u64)->(usize,usize,usize) {
    let len=(end-start) as usize;
    let lo=left.saturating_sub(start).min(len as u64) as usize;
    let hi=(right-start).min(len as u64) as usize;
    (len,lo,hi)
}

#[cfg(qtcp_verus)]
verus! {
    pub open spec fn end_of_block(i:int,size:usize,run_len:usize)->int {
        if (i+1)*size as int>=run_len {run_len as int}else{(i+1)*size as int}
    }
}
/// Cumulative ACK releases complete allocations strictly from the beginning
/// of a run. A partial ACK of the final allocation leaves it resident.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    requires size>0, 0<run_len,0<slots,run_len as int<=slots as int*size as int,
        (slots as int-1)*(size as int)<run_len,
    ensures result<=slots,
        forall |i:int| 0<=i<slots ==> (i<result <==>
            #[trigger] end_of_block(i,size,run_len)<=acked),
))]
pub fn cumulative_count(run_len:usize,slots:usize,size:usize,acked:u64)->usize {
    let count=if acked>=run_len as u64 {slots} else {((acked as usize)/size).min(slots)};
    #[cfg(qtcp_verus)]
    proof! {
        if acked<run_len {
            let q=acked as int/size as int;
            vstd::arithmetic::div_mod::lemma_fundamental_div_mod(acked as int,size as int);
            assert(q*size as int<=acked);
            assert(acked as int==q*size as int+acked as int%size as int);
            assert(acked<(q+1)*size as int) by(nonlinear_arith)
                requires acked as int==q*size as int+acked as int%size as int,
                    0<=acked as int%(size as int)<size,size>0;
            assert forall |i:int| 0<=i<slots implies (i<count <==>
                #[trigger] end_of_block(i,size,run_len)<=acked) by {
                if i<count {
                    assert((i+1)*size as int<=q*size as int) by(nonlinear_arith) requires i+1<=q,size>0;
                } else {
                    assert(i>=q);
                    assert((i+1)*size as int>acked) by(nonlinear_arith)
                        requires i>=q,size>0,acked<(q+1)*size as int;
                }
            }
        }
    }
    count
}

/// Move the logical base of a retained transmit queue only over an
/// acknowledged prefix. Check before addition, including u64 rollover.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures match result {
        Some(next) => base<=next<=end && next as int==base as int+count as int
            && end as int-next as int==end as int-base as int-count as int,
        None => base>end || base as int+count as int>end as int,
    },
))]
pub fn retirement_base(base:u64,end:u64,count:usize)->Option<u64> {
    if base>end || count as u64>end-base {return None;}
    Some(base+count as u64)
}

#[cfg(test)]
#[test]
fn cumulative_retirement_checks_absolute_end_before_addition() {
    assert_eq!(retirement_base(u64::MAX-3,u64::MAX,3),Some(u64::MAX));
    assert_eq!(retirement_base(u64::MAX-3,u64::MAX,4),None);
    assert_eq!(retirement_base(u64::MAX,u64::MAX,1),None);
    assert_eq!(retirement_base(10,9,0),None);
    assert_eq!(retirement_base(10,15,5),Some(15));
}
