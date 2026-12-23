//! Geometry shared by the production receive ring and its verification.
#[cfg(qtcp_verus)]
use vstd::prelude::*;

#[cfg(qtcp_verus)]
verus! {
    pub open spec fn physical(cap:int, head:int, logical:int) -> int {
        if head + logical < cap { head + logical } else { head + logical - cap }
    }

    // Different live logical positions never alias, even across the physical wrap.
    pub proof fn distinct(cap:int,head:int,a:int,b:int)
        requires cap>0, 0<=head<cap, 0<=a<b<cap
        ensures physical(cap,head,a)!=physical(cap,head,b)
    {}

    // Consuming bytes advances the head but leaves every remaining byte in the same
    // physical slot. Here the unreleased byte may be in the out-of-order region.
    pub proof fn consume_preserves_slot(cap:int,head:int,consume:int,logical:int)
        requires cap>0,0<=head<cap,0<=consume<=logical<cap
        ensures physical(cap,physical(cap,head,consume),logical-consume)
            ==physical(cap,head,logical)
    {}
}

/// Return the circular address of a bounded logical coordinate. Subtract
/// before adding so even a large legal capacity cannot overflow.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    requires cap==0 && head==0 && logical==0
        || cap>0 && head<cap && logical<=cap,
    ensures if cap==0 {result==0} else {
        result<cap && result as int==physical(cap as int,head as int,logical as int)
    },
))]
pub fn ring_index(cap:usize,head:usize,logical:usize)->usize {
    if cap==0 { return 0; }
    let to_end=cap-head;
    if logical>=to_end {logical-to_end} else {head+logical}
}

/// Return a bounded contiguous slice of the unallocated area. Invalid
/// offsets are rejected before addition, including usize::MAX.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    requires len<=cap, (cap==0 && head==0 || cap>0 && head<cap),
    ensures
        result.0<=cap, result.1<=cap-result.0,
        result.1<=requested,
        if offset>cap-len {result==(0usize,0usize)} else {
            result.1<=cap-len-offset
            && (cap==0 || result.0 as int==physical(cap as int,head as int,len as int+offset))
            && (result.1==requested || result.1==cap-len-offset || result.1==cap-result.0)
            && (forall |i:int| 0<=i<result.1 ==> #[trigger] physical(cap as int,head as int,len as int+offset+i)==result.0 as int+i)
        },
))]
pub fn unallocated_chunk(cap:usize,head:usize,len:usize,offset:usize,requested:usize)->(usize,usize) {
    let window=cap-len;
    if offset>window {return (0,0);}
    let start=ring_index(cap,head,len+offset);
    let available=window-offset;
    let contiguous=cap-start;
    let size=if requested<available {requested}else{available};
    let size=if size<contiguous {size}else{contiguous};
    (start,size)
}

/// The actual two-slice write, including crossing the end of the ring.
/// Every other physical byte is left unchanged.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    requires len<=old(storage)@.len(),
        old(storage)@.len()==0 && head==0 || head<old(storage)@.len(),
    ensures
        final(storage)@.len()==old(storage)@.len(),
        if offset>old(storage)@.len()-len {result==0} else {
            result<=data@.len() && result<=old(storage)@.len()-len-offset
            && (result==data@.len() || result==old(storage)@.len()-len-offset)
            && (forall |i:int| 0<=i<result ==>
                #[trigger] final(storage)@[physical(old(storage)@.len() as int,head as int,len as int+offset+i)]==data@[i])
        },
        forall |p:int| 0<=p<old(storage)@.len()
            && !(exists |i:int| 0<=i<result && #[trigger] physical(old(storage)@.len() as int,head as int,len as int+offset+i)==p)
            ==> #[trigger] final(storage)@[p]==old(storage)@[p],
))]
#[cfg_attr(qtcp_verus, verifier::rlimit(30))]
pub fn write_unallocated<T: Copy>(storage:&mut [T],head:usize,len:usize,offset:usize,data:&[T])->usize {
    if offset>storage.len()-len {return 0;}
    let cap=storage.len();
    #[cfg(qtcp_verus)]
    proof_decl! {let ghost before=storage@;}
    let (start,n)=unallocated_chunk(cap,head,len,offset,data.len());
    storage[start..start+n].copy_from_slice(&data[..n]);
    #[cfg(qtcp_verus)]
    proof_decl! {let ghost mid=storage@;}
    let (start2,n2)=unallocated_chunk(cap,head,len,offset+n,data.len()-n);
    storage[start2..start2+n2].copy_from_slice(&data[n..n+n2]);
    #[cfg(qtcp_verus)]
    proof! {
        assert forall |p:int| 0<=p<cap
            && !(exists |i:int| 0<=i<n+n2 && #[trigger] physical(cap as int,head as int,len as int+offset+i)==p)
            implies #[trigger] storage@[p]==before[p] by {
            if start<=p<start+n {
                let i=p-start;
                assert(physical(cap as int,head as int,len as int+offset+i)==p);
                assert(0<=i<n+n2);
                assert(false);
            }
            if start2<=p<start2+n2 {
                let i=n as int+p-start2;
                assert(physical(cap as int,head as int,len as int+offset+i)==p);
                assert(0<=i<n+n2);
                assert(false);
            }
            assert(storage@[p]==mid[p]);
            assert(mid[p]==before[p]);
        }
    }
    n+n2
}

/// The actual prefix retirement used by the receive and transmit ring.
/// All remaining logical bytes retain their previous physical location.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    requires count<=len<=cap, cap==0 && head==0 || cap>0 && head<cap,
    ensures result.1==len-count,
        cap==0 ==> result.0==0,
        cap>0 ==> result.0<cap && result.0 as int==physical(cap as int,head as int,count as int),
        forall |i:int| 0<=i<cap as int-count as int ==>
            #[trigger] physical(cap as int,result.0 as int,i)==physical(cap as int,head as int,count as int+i),
))]
pub fn retire_prefix(cap:usize,head:usize,len:usize,count:usize)->(usize,usize) {
    let new_head=ring_index(cap,head,count);
    #[cfg(qtcp_verus)]
    proof! {
        assert forall |i:int| 0<=i<cap as int-count as int implies
            #[trigger] physical(cap as int,new_head as int,i)==physical(cap as int,head as int,count as int+i) by {
            consume_preserves_slot(cap as int,head as int,count as int,count as int+i);
        }
    }
    (new_head,len-count)
}
