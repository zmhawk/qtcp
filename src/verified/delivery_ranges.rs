//! Incremental absolute-byte range accounting for the nonjournal sampler.
#![cfg_attr(qtcp_verus, feature(proc_macro_hygiene))]
#[cfg(qtcp_verus)]
use vstd::prelude::*;

#[cfg_attr(qtcp_verus, verus_verify)]
#[derive(Clone, Copy)]
pub struct Fresh {
    pub cursor: u64,
    pub bytes: u64,
    pub first: u64,
    pub last: u64,
}

#[cfg(qtcp_verus)]
verus! {
    pub open spec fn valid(f:Fresh,a:u64,b:u64)->bool {
        a<=f.cursor<=b && f.bytes<=f.cursor-a
        && if f.bytes==0 {f.first==b && f.last==a}
           else {a<=f.first<f.last<=f.cursor && f.bytes<=f.last-f.first}
    }
    pub open spec fn inside(lo:u64,hi:u64,x:int)->bool {lo<=x<hi}
    pub open spec fn intersection(a:u64,b:u64,lo:u64,hi:u64)->int {
        let l=if a>lo {a} else {lo};
        let r=if b<hi {b} else {hi};
        if l<r {r as int-l} else {0}
    }

    // Inductive conservation across successive disjoint old ranges. The
    // interval tree supplies the ordered ranges; the verified executable
    // transition supplies the exact local subtraction and new cursor.
    pub proof fn extend_fresh_conservation(
        a:u64,b:u64,f:Fresh,next:Fresh,old_total:int,lo:u64,hi:u64,
    )
        requires valid(f,a,b), valid(next,a,b), a<=b, lo<=hi,
            f.cursor==a || f.cursor<=lo || lo>=b,
            f.bytes as int==f.cursor as int-a-old_total,
            next.bytes as int==f.bytes as int+next.cursor as int-f.cursor
                - intersection(f.cursor,b,lo,hi),
        ensures next.bytes as int==next.cursor as int-a
            -(old_total+intersection(a,b,lo,hi)),
    {
        assert(intersection(f.cursor,b,lo,hi)==intersection(a,b,lo,hi));
    }

}

#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    requires a<b,
    ensures valid(result,a,b), result.cursor==a, result.bytes==0,
))]
pub fn begin(a:u64,b:u64)->Fresh {
    Fresh {cursor:a,bytes:0,first:b,last:a}
}

/// Consume the next ordered old range (or the empty sentinel at report end).
/// Within the not-yet-visited part of the report the gap before this old
/// range is new, while the intersection with the old range is not.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    requires valid(f,a,b), lo<=hi,
    ensures valid(result,a,b),
        result.cursor as int == if hi<=f.cursor {f.cursor as int}
            else if hi>=b {b as int} else {hi as int},
        result.bytes as int == f.bytes as int +
            (if lo<=f.cursor {0int} else if lo>=b {b as int-f.cursor} else {lo as int-f.cursor}),
        result.bytes as int == f.bytes as int + result.cursor as int - f.cursor
            - intersection(f.cursor,b,lo,hi),
        forall |x:int| f.cursor<=x<result.cursor ==>
            (inside(f.cursor, if lo>=b {b} else {lo},x) <==> !inside(lo,hi,x)),
        if result.bytes==f.bytes {result.first==f.first && result.last==f.last}
        else {
            result.first == if f.bytes==0 {f.cursor} else {f.first}
            && result.last as int == if lo>=b {b as int} else {lo as int}
        },
))]
pub fn cover_old(f:Fresh, a:u64, b:u64, lo:u64, hi:u64)->Fresh {
    let _=a; // report lower edge is used only by the contract
    let gap_end=lo.min(b);
    let mut out=f;
    if f.cursor<gap_end {
        out.bytes+=gap_end-f.cursor;
        out.first=out.first.min(f.cursor);
        out.last=gap_end;
    }
    out.cursor=f.cursor.max(hi.min(b));
    out
}

/// Merge exactly the union of two overlapping or adjacent ranges.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    requires a<b,lo<hi,lo<=b,a<=hi,
    ensures result.0<result.1,
        forall |x:int| #[trigger] inside(result.0,result.1,x)
            <==> inside(a,b,x)||inside(lo,hi,x),
        result.0<=a, result.0<=lo, result.1>=b, result.1>=hi,
))]
pub fn merge(a:u64,b:u64,lo:u64,hi:u64)->(u64,u64) {
    (a.min(lo),b.max(hi))
}

/// Running cumulative-ACK fresh balance. The cursor records the last
/// retired/selectively delivered coordinate, not an extra tree traversal.
#[cfg_attr(qtcp_verus, verus_verify)]
#[derive(Clone, Copy)]
pub struct CumCredit {
    pub cursor:u64,
    pub remaining:u64,
}

#[cfg(qtcp_verus)]
verus! {
    pub open spec fn cum_valid(c:CumCredit,base:u64,ack:u64)->bool {
        base<=c.cursor<=ack && ack-c.cursor<=c.remaining<=ack-base
    }
}

#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    requires base<=ack,
    ensures cum_valid(result,base,ack),result.cursor==base,result.remaining==ack-base,
))]
pub fn cumulative(base:u64,ack:u64)->CumCredit {
    CumCredit {cursor:base,remaining:ack-base}
}

/// Deduct just the old intersection with the cumulatively acknowledged
/// prefix. Preserve the old suffix unchanged when ACK cuts through it.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    requires cum_valid(c,base,ack), c.cursor<=lo<ack, lo<hi,
    ensures cum_valid(result.0,base,ack),
        result.0.cursor as int == if hi<ack {hi as int} else {ack as int},
        result.0.remaining as int == c.remaining as int-(result.0.cursor as int-lo),
        forall |x:int| #[trigger] inside(lo,hi,x)
            <==> inside(lo,result.0.cursor,x) || match result.1 {
                Some((a,b)) => inside(a,b,x), None => false,
            },
        match result.1 {Some((a,b)) => a==ack && b==hi && hi>ack,None => hi<=ack},
        result.0.remaining as int==c.remaining as int-intersection(base,ack,lo,hi),
))]
pub fn retire_old(c:CumCredit,base:u64,ack:u64,lo:u64,hi:u64)->(CumCredit,Option<(u64,u64)>) {
    let _=base;
    let cursor=hi.min(ack);
    let out=CumCredit {cursor,remaining:c.remaining-(cursor-lo)};
    (out,if hi>ack {Some((ack,hi))} else {None})
}

#[cfg(test)]
#[test]
fn cumulative_cut_matches_small_byte_map_at_both_absolute_edges() {
    const N: usize=8;
    for base in [0,u64::MAX-N as u64] {
        for mask in 0u16..(1<<N) {
            for end in 0..=N {
                let ack=base+end as u64;
                let mut c=cumulative(base,ack);
                let mut i=0;
                while i<N {
                    if mask&(1<<i)==0 {i+=1;continue;}
                    let lo=i;
                    while i<N && mask&(1<<i)!=0 {i+=1;}
                    if lo>=end {break;}
                    let (next,suffix)=retire_old(c,base,ack,base+lo as u64,base+i as u64);
                    c=next;
                    assert_eq!(suffix,if i>end {Some((ack,base+i as u64))} else {None});
                }
                assert_eq!(c.remaining,(0..end).filter(|&j| mask&(1<<j)==0).count() as u64);
            }
        }
    }
}
