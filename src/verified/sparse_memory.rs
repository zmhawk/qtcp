//! Payload-allocation budget for the sparse transmit queue. The accounting
//! unit is the owned payload block length (not allocator headers, Vec
//! metadata, or instantaneous allocator RSS during a realloc).
extern crate alloc;
use alloc::{boxed::Box,vec::Vec};
#[cfg(qtcp_verus)]
use vstd::prelude::*;

#[cfg(qtcp_verus)]
verus! {
    pub open spec fn full_blocks(pool:Seq<Box<[u8]>>,size:usize)->bool {
        forall |i:int| 0<=i<pool.len() ==> #[trigger] pool[i]@.len()==size
    }
    pub open spec fn physical(pool:Seq<Box<[u8]>>,resident:usize,size:usize,budget:usize)->bool {
        size>0 && resident as int+pool.len()*size as int<=budget && full_blocks(pool,size)
    }
    pub open spec fn valid_pool(pool:Seq<Box<[u8]>>,resident:usize,size:usize,budget:usize,recycle_budget:usize)->bool {
        physical(pool,resident,size,budget) && pool.len()*size as int<=recycle_budget
            && recycle_budget<=budget
    }

    // The run release contracts transfer a specific original Option<Box>.
    // These additive lemmas connect the length of that allocation to the
    // global resident-byte sum, independently of BTreeMap iteration order.
    pub open spec fn slot_bytes(slot:Option<Box<[u8]>>)->int {
        match slot {Some(b)=>b@.len() as int,None=>0int}
    }
    pub open spec fn live_bytes(slots:Seq<Option<Box<[u8]>>>)->int
        decreases slots.len()
    {
        if slots.len()==0 {0}else{live_bytes(slots.drop_last())+slot_bytes(slots.last())}
    }
    pub proof fn live_nonnegative(slots:Seq<Option<Box<[u8]>>>)
        ensures live_bytes(slots)>=0
        decreases slots.len()
    {
        if slots.len()>0 {live_nonnegative(slots.drop_last());}
        reveal_with_fuel(live_bytes,2);
    }
    pub proof fn replace_live_bytes(slots:Seq<Option<Box<[u8]>>>,i:int,next:Option<Box<[u8]>>)
        requires 0<=i<slots.len(),
        ensures live_bytes(slots.update(i,next))==live_bytes(slots)-slot_bytes(slots[i])+slot_bytes(next),
            live_bytes(slots)>=slot_bytes(slots[i])
        decreases slots.len()
    {
        let rest=slots.drop_last();
        let after=slots.update(i,next);
        if i==slots.len()-1 {
            assert(after.drop_last() =~= rest);
            assert(after.last()==next);
            assert(slots.last()==slots[i]);
            live_nonnegative(rest);
        } else {
            assert(after.drop_last() =~= rest.update(i,next));
            assert(after.last()==slots.last());
            assert(rest[i]==slots[i]);
            replace_live_bytes(rest,i,next);
        }
        reveal_with_fuel(live_bytes,2);
    }
    pub proof fn append_live_bytes(slots:Seq<Option<Box<[u8]>>>,next:Option<Box<[u8]>>)
        ensures live_bytes(slots.push(next))==live_bytes(slots)+slot_bytes(next)
    {
        assert(slots.push(next).drop_last() =~= slots);
        assert(slots.push(next).last()==next);
        reveal_with_fuel(live_bytes,2);
    }

    pub open spec fn runs_bytes(runs:Seq<Seq<Option<Box<[u8]>>>>)->int
        decreases runs.len()
    {
        if runs.len()==0 {0}else{runs_bytes(runs.drop_last())+live_bytes(runs.last())}
    }

    /// A change to one allocation run changes the whole resident sum by
    /// exactly its byte delta, regardless of which tree entry was selected.
    pub proof fn replace_run_bytes(runs:Seq<Seq<Option<Box<[u8]>>>>,i:int,next:Seq<Option<Box<[u8]>>>)
        requires 0<=i<runs.len(),
        ensures runs_bytes(runs.update(i,next))==runs_bytes(runs)-live_bytes(runs[i])+live_bytes(next)
        decreases runs.len()
    {
        let rest=runs.drop_last();
        let after=runs.update(i,next);
        if i==runs.len()-1 {
            assert(after.drop_last() =~= rest);
            assert(after.last()==next);
            assert(runs.last()==runs[i]);
        } else {
            assert(after.drop_last() =~= rest.update(i,next));
            assert(after.last()==runs.last());
            assert(rest[i]==runs[i]);
            replace_run_bytes(rest,i,next);
        }
        reveal_with_fuel(runs_bytes,2);
    }
    pub proof fn append_run_bytes(runs:Seq<Seq<Option<Box<[u8]>>>>,next:Seq<Option<Box<[u8]>>>)
        ensures runs_bytes(runs.push(next))==runs_bytes(runs)+live_bytes(next)
    {
        assert(runs.push(next).drop_last() =~= runs);
        assert(runs.push(next).last()==next);
        reveal_with_fuel(runs_bytes,2);
    }

}

/// The free logical capacity includes recycled blocks because they may be
/// reused or dropped. The separate span budget is unchanged.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    requires resident<=budget,
    ensures result.0==budget-resident,
        result.1 as int == if span_limit>=span {span_limit as int-span}else{0int},
))]
pub fn free_budgets(budget:usize,resident:usize,span_limit:usize,span:usize)->(usize,usize) {
    (budget-resident,span_limit.saturating_sub(span))
}

/// Drop only unused recycled blocks so the requested allocation fits even
/// before it is charged. No live payload block is touched.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(
    requires physical(old(pool)@,resident,size,budget),recycle_budget<=budget,
        reserve<=budget-resident,
    ensures valid_pool(final(pool)@,resident,size,budget,recycle_budget),
        resident as int+final(pool)@.len()*size as int+reserve<=budget,
        final(pool)@.len()<=old(pool)@.len(),
        final(pool)@ =~= old(pool)@.take(final(pool)@.len() as int),
))]
pub fn trim(pool:&mut Vec<Box<[u8]>>,resident:usize,size:usize,budget:usize,recycle_budget:usize,reserve:usize) {
    let allowed=recycle_budget.min(budget.saturating_sub(resident).saturating_sub(reserve));
    let count=allowed/size;
    pool.truncate(count);
    #[cfg(qtcp_verus)]
    proof! {
        let a=allowed as int;
        let b=size as int;
        let q=count as int;
        vstd::arithmetic::div_mod::lemma_fundamental_div_mod(a,b);
        assert(q==a/b);
        assert(a==b*(a/b)+a%b);
        assert(q*b<=a) by(nonlinear_arith)
            requires q==a/b,a==b*(a/b)+a%b,0<=a%b,b>0;
        assert(pool@.len()*size as int<=count as int*size as int) by(nonlinear_arith)
            requires pool@.len()<=count,size>0;
        assert forall |i:int| 0<=i<pool.len() implies #[trigger] pool@[i]@.len()==size by {
            assert(pool@[i]==old(pool)@[i]);
        }
    }
}

/// Update the existing one-write recycling allowance. A zero-byte write
/// does not change the allowance. Trim before allocating again.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    requires valid_pool(old(pool)@,resident,size,budget,previous),
    ensures result==if accepted==0 {previous}else{if accepted<budget{accepted}else{budget}},
        valid_pool(final(pool)@,resident,size,budget,result),
        final(pool)@ =~= old(pool)@.take(final(pool)@.len() as int),
))]
pub fn resize_pool(pool:&mut Vec<Box<[u8]>>,resident:usize,size:usize,budget:usize,previous:usize,accepted:usize)->usize {
    if accepted==0 {return previous;}
    let new_budget=accepted.min(budget);
    trim(pool,resident,size,budget,new_budget,0);
    new_budget
}

/// Acquire an owned full-sized recycled allocation, overwrite every byte
/// with the caller's new data, and charge it to resident immediately.
/// No second allocation and no stale byte can survive a successful reuse.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    requires valid_pool(old(pool)@,*old(resident),size,budget,recycle_budget),
        bytes.len()<=budget-*old(resident),
    ensures
        valid_pool(final(pool)@,*final(resident),size,budget,recycle_budget),
        match result {
            Some(b) => bytes.len()==size && old(pool)@.len()>0
                && b@==bytes@ && *final(resident) as int==*old(resident) as int+size
                && final(pool)@ =~= old(pool)@.drop_last()
                && *final(resident) as int+final(pool)@.len()*size as int
                    == *old(resident) as int+old(pool)@.len()*size as int,
            None => (bytes.len()!=size || old(pool)@.len()==0)
                && *final(resident)==*old(resident) && final(pool)@==old(pool)@,
        },
))]
pub fn try_reuse(pool:&mut Vec<Box<[u8]>>,resident:&mut usize,size:usize,budget:usize,recycle_budget:usize,bytes:&[u8])->Option<Box<[u8]>> {
    if bytes.len()==size {
        if let Some(mut block)=pool.pop() {
            #[cfg(qtcp_verus)]
            proof! {
                assert(block@.len()==size);
                assert(pool@==old(pool)@.drop_last());
            }
            block.copy_from_slice(bytes);
            *resident+=size;
            #[cfg(qtcp_verus)]
            proof! {
                assert forall |i:int| 0<=i<pool.len() implies #[trigger] pool@[i]@.len()==size by {
                    assert(pool@[i]==old(pool)@[i]);
                }
                let before_resident=*old(resident);
                let before_n=old(pool)@.len();
                let after_resident=*resident;
                let after_n=pool@.len();
                assert(after_resident as int+after_n*size as int
                    == before_resident as int+before_n*size as int) by(nonlinear_arith)
                    requires after_resident as int==before_resident as int+size,
                        after_n+1==before_n;
            }
            return Some(block);
        }
    }
    None
}

/// Pack the next scatter/gather slice into a reserved block. Preserve the
/// previously written prefix and copy exactly the portion that fits.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    requires old(block).len()<=limit,
    ensures result<=source.len(),
        result as int==if source.len()<=limit-old(block).len() {source.len() as int}
            else {limit as int-old(block).len()},
        final(block)@==old(block)@+source@.take(result as int),
        final(block).len()<=limit,
))]
pub fn gather_piece(block:&mut Vec<u8>,source:&[u8],limit:usize)->usize {
    let n=source.len().min(limit-block.len());
    block.extend_from_slice(&source[..n]);
    n
}

/// A newly allocated payload is charged once against the earlier reservation.
/// In the scatter/gather path the final short allocation can be smaller than
/// the reserved temporary capacity.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(
    requires
        valid_pool(pool@,*old(resident),size,budget,recycle_budget),
        actual<=reserved,
        *old(resident) as int+pool@.len()*size as int+reserved<=budget,
    ensures valid_pool(pool@,*final(resident),size,budget,recycle_budget),
        *final(resident) as int==*old(resident) as int+actual,
))]
pub fn admit(pool:&Vec<Box<[u8]>>,resident:&mut usize,size:usize,budget:usize,recycle_budget:usize,reserved:usize,actual:usize) {
    *resident+=actual;
    let _=(pool,size,budget,recycle_budget,reserved);
}

/// Transfer an already-owned confirmed block out of the resident set. Keeping
/// the full allocation in the recycling pool preserves physical bytes;
/// dropping it decreases physical bytes. Draining the last live byte drops
/// the entire pool as before.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(
    requires valid_pool(old(pool)@,*old(resident),size,budget,recycle_budget),
        block@.len()<=*old(resident),
    ensures valid_pool(final(pool)@,*final(resident),size,budget,recycle_budget),
        *final(resident) as int==*old(resident) as int-block@.len(),
        *final(resident) as int+final(pool)@.len()*size as int
            <= *old(resident) as int+old(pool)@.len()*size as int,
        *final(resident)==0 ==> final(pool)@.len()==0,
        *final(resident)!=0 ==> (
            if block@.len()==size && old(pool)@.len()<recycle_budget as int/size as int {
                final(pool)@==old(pool)@.push(block)
            } else {final(pool)@==old(pool)@}),
))]
pub fn reclaim(pool:&mut Vec<Box<[u8]>>,resident:&mut usize,size:usize,budget:usize,recycle_budget:usize,block:Box<[u8]>) {
    let bytes=block.len();
    *resident-=bytes;
    if bytes==size && pool.len()<recycle_budget/size && *resident!=0 {
        pool.push(block);
        #[cfg(qtcp_verus)]
        proof! {
            vstd::arithmetic::div_mod::lemma_fundamental_div_mod(recycle_budget as int,size as int);
            assert(pool@.len()*size as int<=recycle_budget) by(nonlinear_arith)
                requires pool@.len()<=recycle_budget as int/size as int,size>0,
                    (recycle_budget as int/size as int)*size as int<=recycle_budget;
            let before_resident=*old(resident);
            let before_n=old(pool)@.len();
            let after_resident=*resident;
            let after_n=pool@.len();
            assert(after_resident as int+after_n*size as int
                == before_resident as int+before_n*size as int) by(nonlinear_arith)
                requires after_resident as int+size==before_resident,after_n==before_n+1;
            assert forall |i:int| 0<=i<pool.len() implies #[trigger] pool@[i]@.len()==size by {
                if i<old(pool)@.len() {assert(pool@[i]==old(pool)@[i]);}
                else {assert(pool@[i]@.len()==bytes);}
            }
        }
    }
    if *resident==0 {pool.clear();}
    #[cfg(qtcp_verus)]
    proof! {
        if *resident==0 {
            assert(pool@.len()==0);
            assert(full_blocks(pool@,size));
        } else if pool@==old(pool)@ {
            assert(full_blocks(pool@,size));
            assert(*resident<=*old(resident));
        } else {
            assert(pool@==old(pool)@.push(block));
        }
        assert(physical(pool@,*resident,size,budget));
        assert(valid_pool(pool@,*resident,size,budget,recycle_budget));
    }
    let _=budget;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn payload_budget_and_reused_bytes_match_allocation_oracle_under_churn() {
        for seed in 1..=64u64 {
            let mut state=seed;
            let mut draw=||{
                state=state.wrapping_mul(6364136223846793005).wrapping_add(1);
                (state>>32)as usize
            };
            let size=1+draw()%127;
            let budget=1+draw()%(size*40+1);
            let mut resident=0;
            let mut allowance=0;
            let mut pool=Vec::new();
            let mut live=Vec::<Box<[u8]>>::new();
            for step in 0..3000 {
                if draw()%5==0 {
                    let requested=draw()%(budget*2+1);
                    allowance=resize_pool(&mut pool,resident,size,budget,allowance,requested);
                    assert!(allowance<=budget);
                } else if !live.is_empty()&&(draw()%3==0||resident==budget) {
                    let i=draw()%live.len();
                    let block=live.swap_remove(i);
                    reclaim(&mut pool,&mut resident,size,budget,allowance,block);
                } else if resident<budget {
                    let reserve=size.min(budget-resident);
                    let n=if draw()%3==0 {1+draw()%reserve}else{reserve};
                    let bytes:Vec<_>=(0..n).map(|i|(i as u64^step^seed)as u8).collect();
                    let existing=resident+pool.len()*size;
                    let block=if let Some(block)=try_reuse(&mut pool,&mut resident,size,budget,allowance,&bytes) {
                        assert_eq!(resident+pool.len()*size,existing);
                        block
                    } else {
                        trim(&mut pool,resident,size,budget,allowance,reserve);
                        assert!(resident+pool.len()*size+reserve<=budget);
                        let block:Box<[u8]>=bytes.clone().into();
                        admit(&pool,&mut resident,size,budget,allowance,reserve,block.len());
                        block
                    };
                    assert_eq!(block.as_ref(),bytes.as_slice());
                    live.push(block);
                }
                assert_eq!(resident,live.iter().map(|b|b.len()).sum());
                assert!(pool.iter().all(|b|b.len()==size));
                assert!(resident+pool.len()*size<=budget);
                assert!(pool.len()*size<=allowance);
                if resident==0 {assert!(pool.is_empty());}
            }
            for block in live {reclaim(&mut pool,&mut resident,size,budget,allowance,block);}
            assert_eq!(resident,0);
            assert!(pool.is_empty());
        }
    }

    #[test]
    fn capacity_ledger_works_at_machine_integer_boundary() {
        assert_eq!(free_budgets(usize::MAX,usize::MAX-1,usize::MAX,usize::MAX),(1,0));
        let pool=Vec::new();
        let mut resident=usize::MAX-1;
        admit(&pool,&mut resident,usize::MAX,usize::MAX,0,1,1);
        assert_eq!(resident,usize::MAX);
    }
}
