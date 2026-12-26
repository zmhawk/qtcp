//! Byte coordinates and contiguous payload copying in the sparse send queue.
#![cfg_attr(qtcp_verus, feature(proc_macro_hygiene))]
extern crate alloc;
use alloc::{boxed::Box,vec::Vec};
#[cfg(qtcp_verus)]
use vstd::prelude::*;

#[cfg(qtcp_verus)]
verus! {
    // A run consists of full blocks and at most one short final block.
    // Reclaimed slots have no payload, but keep their original coordinates.
    pub open spec fn block_len(run_len:int,size:int,i:int)->int {
        if run_len-i*size<size {run_len-i*size}else{size}
    }
    pub open spec fn slot_value(slots:Seq<Option<Box<[u8]>>>,i:int,lo:int)->Option<u8> {
        if 0<=i<slots.len() {match slots[i] {
            Some(b)=>if 0<=lo<b@.len(){Some(b@[lo])}else{None},None=>None
        }}else{None}
    }
    pub open spec fn live_byte(slots:Seq<Option<Box<[u8]>>>,size:int,rel:int,byte:u8)->bool {
        exists |i:int,lo:int| 0<=i<slots.len() && 0<=lo<size
            && rel==i*size+lo && #[trigger] slot_value(slots,i,lo)==Some(byte)
    }
    pub open spec fn slot_remaining(slots:Seq<Option<Box<[u8]>>>,i:int,lo:int)->int {
        match slots[i] {Some(b)=>b@.len() as int-lo,None=>0int}
    }
    pub open spec fn stopped_at(slots:Seq<Option<Box<[u8]>>>,size:int,rel:int,mss:int)->bool {
        exists |i:int,lo:int| 0<=i<slots.len() && 0<=lo<size
            && rel==i*size+lo && #[trigger] slot_remaining(slots,i,lo)<mss
    }
    pub open spec fn geometry(slots:Seq<Option<Box<[u8]>>>,run_len:int,size:int)->bool {
        size>0 && run_len>0 && slots.len()>0
        && (slots.len()-1)*size<run_len<=slots.len()*size
        && forall |i:int| 0<=i<slots.len() ==> match #[trigger] slots[i] {
            Some(b)=>b@.len()==block_len(run_len,size,i),None=>true
        }
    }
}

// Append the next actual owned allocation to the run, advancing its
// absolute end by exactly that allocation's bytes. A run can extend only
// while its preceding blocks are full; the caller starts a new run for
// each new application write.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(
    requires size>0, start<=*old(end),
        *old(end) as int-start as int==old(slots)@.len()*size as int,
        old(slots)@.len()==0 || geometry(old(slots)@,*old(end) as int-start,size as int),
        0<block@.len()<=size,
        *old(end) as int+block@.len()<=u64::MAX,
        *old(end) as int-start+block@.len()<=usize::MAX,
    ensures *final(end) as int==*old(end) as int+block@.len(),
        final(slots)@ =~= old(slots)@.push(Some(block)),
        geometry(final(slots)@,*final(end) as int-start,size as int),
))]
pub fn append_slot(slots:&mut Vec<Option<Box<[u8]>>>,end:&mut u64,start:u64,size:usize,block:Box<[u8]>) {
    let _=(start,size);
    #[cfg(qtcp_verus)]
    proof_decl! {let ghost before=slots@; let ghost block_view=block@; let ghost old_end=*end; }
    let n=block.len();
    slots.push(Some(block));
    *end+=n as u64;
    #[cfg(qtcp_verus)]
    proof! {
        assert((before.len()+1)*size as int>=*end as int-start)
            by(nonlinear_arith) requires n<=size, *end as int==old_end as int+n,
                old_end as int-start==before.len()*size as int;
        assert(before.len()*(size as int)<*end as int-start) by(nonlinear_arith)
            requires n>0,*end as int==old_end as int+n,old_end as int-start==before.len()*size as int;
        assert forall |i:int| 0<=i<slots@.len() implies match #[trigger] slots@[i] {
            Some(b)=>b@.len()==block_len(*end as int-start,size as int,i),None=>true
        } by {
            if i<before.len() {
                assert(slots@[i]==before[i]);
                assert((i+1)*size as int<=old_end as int-start) by(nonlinear_arith)
                    requires i+1<=before.len(),size>0,old_end as int-start==before.len()*size as int;
                assert(block_len(old_end as int-start,size as int,i)==size) by(nonlinear_arith)
                    requires (i+1)*size as int<=old_end as int-start;
                assert(block_len(*end as int-start,size as int,i)==size) by(nonlinear_arith)
                    requires (i+1)*size as int<=old_end as int-start,*end>=old_end;
            } else {
                assert(slots@[i].is_some());
                assert(slots@[i].unwrap()@==block_view);
                assert(i==before.len());
                assert(block_len(*end as int-start,size as int,i)==n) by(nonlinear_arith)
                    requires i==before.len(),old_end as int-start==before.len()*size as int,
                        *end as int==old_end as int+n,n<=size;
            }
        }
    }
}

// A short final allocation can grow only if none of its old bytes have
// ever been emitted. Absolute coordinates cannot wrap even when a caller
// supplies an invalid emission offset. A positive result bounds the added
// bytes to the remaining MSS allocation; the caller also applies its
// physical and logical admission budget.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(n =>
    ensures n as int == if 0<block_len<size && run_end==end
        && block_len as int<=run_end as int
        && base as int+emitted as int<=run_end as int-block_len as int
        { size as int-block_len as int } else {0int},
        n>0 ==> base as int+emitted as int<=run_end as int-block_len as int,
        n>0 ==> block_len+n==size,
))]
pub fn unsent_tail_allowance(base:u64,end:u64,run_end:u64,block_len:usize,size:usize,emitted:usize)->usize {
    let Some(frontier)=base.checked_add(emitted as u64) else { return 0; };
    if run_end!=end || block_len==0 || block_len>=size || block_len as u64>run_end
        || frontier>run_end-block_len as u64 { return 0; }
    size-block_len
}

// Validate the logical offset before adding it: an invalid argument must
// never wrap around and alias an earlier live byte.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(r =>
    requires base<=end,
    ensures match r {
        Some(p)=>base<=p<end && p as int==base as int+offset,
        None=>offset as int>=end as int-base,
    }
))]
pub fn position(base:u64,end:u64,offset:usize)->Option<u64> {
    if offset as u64>=end-base {None}else{Some(base+offset as u64)}
}

// The containing run is selected by the caller's tree lookup. The run
// coordinate maps to exactly one slot and one byte within that slot.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(r =>
    requires size>0,start<=end,end as int-start<=usize::MAX,
    ensures match r {
        Some((i,lo))=>start<=pos<end && lo<size
            && pos as int==start as int+i as int*size as int+lo as int,
        None=>pos<start || pos>=end,
    }
))]
pub fn locate(start:u64,end:u64,pos:u64,size:usize)->Option<(usize,usize)> {
    if pos<start || pos>=end {return None;}
    let rel=(pos-start) as usize;
    let i=rel/size;
    let lo=rel%size;
    #[cfg(qtcp_verus)]
    proof! {
        vstd::arithmetic::div_mod::lemma_fundamental_div_mod(rel as int,size as int);
        assert(rel as int==size as int*(rel as int/size as int)+rel as int%size as int);
        assert(i as int==rel as int/size as int);
        assert(lo as int==rel as int%size as int);
        assert(i as int*size as int+lo as int==rel as int) by(nonlinear_arith)
            requires i as int==rel as int/size as int,lo as int==rel as int%size as int,
            rel as int==size as int*(rel as int/size as int)+rel as int%size as int;
    }
    Some((i,lo))
}

// Borrow only from the chosen live allocation; never bridge a hole or the
// boundary of a block. No bytes are copied by this operation.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(r =>
    ensures
        r@ == if start>=slots@.len() {Seq::<u8>::empty()}
            else {match slots@[start as int] {
                None=>Seq::<u8>::empty(),
                Some(b)=>if lo>=b@.len() {Seq::<u8>::empty()}
                    else {b@.subrange(lo as int, if lo as int+limit<=b@.len() {lo as int+limit}else{b@.len() as int})}
            }},
        r.len()<=limit,
))]
pub fn slot_bytes(slots:&[Option<Box<[u8]>>],start:usize,lo:usize,limit:usize)->&[u8] {
    if start>=slots.len() {return &[];}
    let Some(bytes)=slots[start].as_ref() else {return &[];};
    if lo>=bytes.len() {return &[];}
    &bytes[lo..lo+limit.min(bytes.len()-lo)]
}

// Round down to a whole number of segments without overflowing even if MSS
// is larger than half the machine word.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(r =>
    requires mss>0,
    ensures r<=available, r as int==available as int/mss as int*mss as int,
        r % mss==0, available-r<mss,
))]
pub fn whole_segments(available:usize,mss:usize)->usize {
    let n=available/mss;
    #[cfg(qtcp_verus)]
    proof! {
        vstd::arithmetic::div_mod::lemma_fundamental_div_mod(available as int,mss as int);
        vstd::arithmetic::div_mod::lemma_mod_multiples_basic(n as int,mss as int);
    }
    n*mss
}

#[inline]
#[cfg_attr(qtcp_verus, verus_spec(n =>
    requires mss>0, used<=limit<=old(out).len(),
    ensures n<=bytes.len(),n<=limit-used, n%mss==0,
        n as int== (if bytes.len()<=limit-used {bytes.len() as int}else{limit as int-used})/mss as int*mss as int,
        (if bytes.len()<=limit-used {bytes.len() as int}else{limit as int-used})-n<mss,
        final(out)@.len()==old(out)@.len(),
        final(out)@.subrange(0,used as int)==old(out)@.subrange(0,used as int),
        final(out)@.subrange(used as int,used as int+n)==bytes@.subrange(0,n as int),
        final(out)@.subrange(used as int+n,final(out)@.len() as int)==old(out)@.subrange(used as int+n,old(out)@.len() as int),
        forall |j:int| 0<=j<final(out)@.len() ==> #[trigger] final(out)@[j]
            == if used<=j<used+n {bytes@[j-used]}else{old(out)@[j]},
))]
pub fn copy_piece(bytes:&[u8],out:&mut [u8],used:usize,limit:usize,mss:usize)->usize {
    #[cfg(qtcp_verus)]
    proof_decl! {let ghost before=out@;}
    let n=whole_segments(bytes.len().min(limit-used),mss);
    if n!=0 {
        out[used..used+n].copy_from_slice(&bytes[..n]);
    }
    #[cfg(qtcp_verus)]
    proof! {
        assert forall |j:int| 0<=j<out@.len() implies #[trigger] out@[j]
            == if used<=j<used+n {bytes@[j-used]}else{before[j]} by {
            if used<=j<used+n {
                assert(out@.subrange(used as int,used as int+n)[j-used]==bytes@.subrange(0,n as int)[j-used]);
            } else if j<used {
                assert(out@.subrange(0,used as int)[j]==before.subrange(0,used as int)[j]);
            } else {
                assert(out@.subrange(used as int+n,out@.len() as int)[j-used-n]==before.subrange(used as int+n,before.len() as int)[j-used-n]);
            }
        }
    }
    n
}

// Copy across the live slots of one run. The outer map traversal may
// continue only at the exact end of this run. A hole or a non-MSS tail
// stops the train; the ordinary single-packet path can still send it.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(r =>
    requires geometry(slots@,_run_len as int,size as int),
        first<slots.len(),lo<size,
        first as int*size as int+lo<_run_len,
        initial<=limit<=old(out).len(),mss>0,(limit-initial)%(mss as int)==0,
    ensures initial<=r<=limit,
        (r-initial)%(mss as int)==0,
        first as int*size as int+lo+r-initial<=_run_len,
        r==limit || first as int*size as int+lo+r-initial==_run_len ||
            stopped_at(slots@,size as int,first as int*size as int+lo+r-initial,mss as int),
        final(out)@.len()==old(out)@.len(),
        final(out)@.subrange(0,initial as int)==old(out)@.subrange(0,initial as int),
        final(out)@.subrange(r as int, final(out)@.len() as int)==old(out)@.subrange(r as int,old(out)@.len() as int),
        forall |j:int| initial<=j<r ==> live_byte(slots@,size as int,
            first as int*size as int+lo+j-initial,#[trigger] final(out)@[j]),
))]
#[cfg_attr(qtcp_verus, verifier::rlimit(60))]
pub fn copy_run(slots:&[Option<Box<[u8]>>],_run_len:usize,size:usize,first:usize,lo:usize,out:&mut [u8],initial:usize,limit:usize,mss:usize)->usize {
    #[cfg(qtcp_verus)]
    proof_decl! {let ghost original=out@; let ghost origin=first as int*size as int+lo;}
    let _=(size,_run_len);
    let mut used=initial;
    let mut i=first;
    let mut begin=lo;
    #[cfg(qtcp_verus)]
    proof! {assert(0int%(mss as int)==0) by(nonlinear_arith) requires mss>0;}
    #[cfg_attr(qtcp_verus, verus_spec(
        invariant
            geometry(slots@,_run_len as int,size as int),
            first<=i<slots.len(),lo<size,begin<size,
            origin==first as int*size as int+lo,
            i as int*size as int+begin==origin+used-initial,
            origin+used-initial<_run_len,
            initial<=used<=limit<=out.len(),mss>0,
            (used-initial)%(mss as int)==0,
            (limit-initial)%(mss as int)==0,
            original==old(out)@,
            out@.len()==original.len(),
            out@.subrange(0,initial as int)==original.subrange(0,initial as int),
            out@.subrange(used as int,out@.len() as int)==original.subrange(used as int,original.len() as int),
            forall |j:int| initial<=j<used ==> live_byte(slots@,size as int,
                origin+j-initial,#[trigger] out@[j]),
        decreases slots.len()-i,
    ))]
    while i<slots.len() {
        let Some(block)=slots[i].as_ref() else {
            #[cfg(qtcp_verus)]
            proof! {
                assert(slot_remaining(slots@,i as int,begin as int)==0);
                assert(stopped_at(slots@,size as int,origin+used-initial,mss as int));
            }
            return used;
        };
        if begin>=block.len() {
            #[cfg(qtcp_verus)]
            proof! {
                locate_geometry(slots@,_run_len as int,size as int,origin+used-initial,i as int,begin as int);
                assert(false);
            }
            return used;
        }
        let bytes=&block[begin..];
        #[cfg(qtcp_verus)]
        proof_decl! { let ghost previous=out@; }
        let n=copy_piece(bytes,out,used,limit,mss);
        #[cfg(qtcp_verus)]
        proof! {
            block_geometry(slots@,_run_len as int,size as int,i as int);
            assert(block@.len()==block_len(_run_len as int,size as int,i as int));
            assert(origin+used-initial+n<=_run_len) by(nonlinear_arith)
                requires n<=bytes.len(),bytes.len()==block@.len()-begin,
                    i as int*size as int+begin==origin+used-initial,
                    block@.len()==block_len(_run_len as int,size as int,i as int);
            assert forall |j:int| initial<=j<used+n implies live_byte(slots@,size as int,
                origin+j-initial,#[trigger] out@[j]) by {
                if j<used {
                    assert(out@[j]==previous[j]);
                } else {
                    let k=begin as int+j-used;
                    assert(0<=k<block@.len());
                    assert(block@.len()<=size);
                    assert(origin+j-initial==i as int*size as int+k);
                    assert(out@[j]==bytes@[j-used]);
                    assert(bytes@[j-used]==block@[k]);
                    assert(slots@[i as int]==Some(*block));
                    assert(slot_value(slots@,i as int,k)==Some(out@[j]));
                    assert(live_byte(slots@,size as int,origin+j-initial,out@[j]));
                }
            }
            assert(out@.subrange(0,initial as int) =~= original.subrange(0,initial as int)) by {
                assert forall |j:int| 0<=j<initial implies #[trigger] out@.subrange(0,initial as int)[j]==original.subrange(0,initial as int)[j] by {
                    assert(out@[j]==previous[j]);
                    assert(previous.subrange(0,initial as int)[j]==original.subrange(0,initial as int)[j]);
                }
            }
            assert(out@.subrange(used as int+n,out@.len() as int) =~= original.subrange(used as int+n,original.len() as int)) by {
                assert forall |j:int| 0<=j<out@.len()-used-n implies
                    #[trigger] out@.subrange(used as int+n,out@.len() as int)[j]==original.subrange(used as int+n,original.len() as int)[j] by {
                    assert(out@[used as int+n+j]==previous[used as int+n+j]);
                    assert(previous.subrange(used as int,previous.len() as int)[n as int+j]==original.subrange(used as int,original.len() as int)[n as int+j]);
                }
            }
            vstd::arithmetic::div_mod::lemma_mod_adds(used as int-initial,n as int,mss as int);
            assert((used as int-initial+n as int)%mss as int==0);
            if used+n<limit && n<bytes.len() {
                vstd::arithmetic::div_mod::lemma_mod_adds(used as int-initial+n as int,limit as int-used-n,mss as int);
                assert((limit as int-used-n)%mss as int==0);
                vstd::arithmetic::div_mod::lemma_fundamental_div_mod(limit as int-used-n,mss as int);
                assert(limit as int-used-n>=mss) by(nonlinear_arith)
                    requires 0<limit as int-used-n,mss>0,
                        (limit as int-used-n)%(mss as int)==0,
                        limit as int-used-n==mss as int*((limit as int-used-n)/(mss as int))+(limit as int-used-n)%(mss as int);
                assert(bytes.len()-n<mss);
                let k=begin as int+n;
                assert(k<block@.len()<=size);
                assert(slot_remaining(slots@,i as int,k)==bytes.len()-n);
                assert(i as int*size as int+k==origin+used+n-initial);
                assert(stopped_at(slots@,size as int,origin+used+n-initial,mss as int));
            }
            if i+1==slots.len() && n==bytes.len() {
                assert(i as int*size as int+block@.len()==_run_len);
                assert(origin+used+n-initial==_run_len);
            }
        }
        used+=n;
        if used==limit || n<bytes.len() || i+1==slots.len() {return used;}
        #[cfg(qtcp_verus)]
        proof! {
            block_geometry(slots@,_run_len as int,size as int,i as int);
            assert(i as int*size as int+block_len(_run_len as int,size as int,i as int)==(i+1)*size as int);
            assert(block@.len()==size) by(nonlinear_arith)
                requires block@.len()==block_len(_run_len as int,size as int,i as int),
                    i as int*size as int+block_len(_run_len as int,size as int,i as int)==(i+1)*size as int;
            assert(i as int*size as int+size==(i+1)*size as int) by(nonlinear_arith);
            assert((i+1)*(size as int)<_run_len) by(nonlinear_arith)
                requires i+1<slots.len(),(_run_len as int)>(slots.len()-1)*size as int,size>0;
        }
        i+=1;
        begin=0;
    }
    used
}

#[cfg(qtcp_verus)]
verus! {
    // The arithmetic quotient is always a valid slot; its intra-slot
    // coordinate is within even the final short allocation.
    pub proof fn locate_geometry(slots:Seq<Option<Box<[u8]>>>,run_len:int,size:int,rel:int,i:int,lo:int)
        requires geometry(slots,run_len,size),0<=rel<run_len,
            0<=i,0<=lo<size,rel==i*size+lo,
        ensures i<slots.len(),0<=lo<block_len(run_len,size,i),
            match slots[i] {Some(b)=>lo<b@.len(),None=>true}
    {
        assert(i<slots.len()) by(nonlinear_arith)
            requires i>=0,0<=lo,rel==i*size+lo,rel<run_len,run_len<=slots.len()*size,size>0;
        assert(lo<block_len(run_len,size,i)) by(nonlinear_arith)
            requires 0<=lo<size,rel==i*size+lo,rel<run_len;
    }

    // The end of a full block is the start of the next; the short final
    // block ends exactly at run_len. Removing an allocation cannot move
    // another block's logical coordinate.
    pub proof fn block_geometry(slots:Seq<Option<Box<[u8]>>>,run_len:int,size:int,i:int)
        requires geometry(slots,run_len,size),0<=i<slots.len(),
        ensures 0<block_len(run_len,size,i)<=size,
            if i+1<slots.len() {i*size+block_len(run_len,size,i)==(i+1)*size}
            else {i*size+block_len(run_len,size,i)==run_len}
    {
        assert(i*size<run_len) by(nonlinear_arith)
            requires i<=slots.len()-1, size>0,(slots.len()-1)*size<run_len;
        if i+1<slots.len() {
            assert((i+1)*size<run_len) by(nonlinear_arith)
                requires i+1<=slots.len()-1,size>0,(slots.len()-1)*size<run_len;
            assert(block_len(run_len,size,i)==size) by(nonlinear_arith)
                requires (i+1)*size<run_len;
            assert(i*size+size==(i+1)*size) by(nonlinear_arith);
        } else {
            assert(run_len-i*size<=size) by(nonlinear_arith)
                requires i+1==slots.len(),run_len<=slots.len()*size;
        }
    }

    pub proof fn reclaim_geometry(slots:Seq<Option<Box<[u8]>>>,run_len:int,size:int,i:int)
        requires geometry(slots,run_len,size),0<=i<slots.len(),
        ensures geometry(slots.update(i,None),run_len,size)
    {
        assert forall |j:int| 0<=j<slots.len() implies match #[trigger] slots.update(i,None)[j] {
            Some(b)=>b@.len()==block_len(run_len,size,j),None=>true
        } by { if i!=j {assert(slots.update(i,None)[j]==slots[j]);} }
    }
}
