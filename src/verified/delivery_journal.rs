//! Executable record operations for the live delivery journal and FIFO.
#![cfg_attr(qtcp_verus, feature(proc_macro_hygiene))]
#[cfg(qtcp_verus)]
use vstd::prelude::*;

#[cfg_attr(qtcp_verus, verus_verify)]
#[derive(Debug, Clone, Copy)]
pub struct Packet {
    pub end: u64,
    pub sent_us: i64,
    pub first_send_us: i64,
    pub delivered_us: i64,
    pub delivered: u64,
    pub app_limited: bool,
    pub ambiguous: bool,
    pub used: bool,
    pub stride: u16,
}

#[cfg(qtcp_verus)]
verus! {
    pub open spec fn same_sample(a:Packet,b:Packet)->bool {
        a.sent_us==b.sent_us && a.first_send_us==b.first_send_us
        && a.delivered_us==b.delivered_us && a.delivered==b.delivered
        && a.app_limited==b.app_limited && a.ambiguous==b.ambiguous
        && a.used==b.used
    }
    pub open spec fn units(len:int,stride:u16)->int {
        if stride==0 { 1 } else { 1+(len-1)/(stride as int) }
    }
    pub open spec fn inside(lo:u64,hi:u64,x:int)->bool { lo<=x<hi }

    /// At an aligned boundary the number of original records is additive.
    pub proof fn aligned_units(len:int,prefix:int,stride:u16)
        requires 0<prefix<len, stride>0, prefix%(stride as int)==0,
        ensures units(len,stride)==units(prefix,stride)+units(len-prefix,stride),
    {
        let m=stride as int;
        let k=prefix/m;
        let tail=len-prefix-1;
        let q=tail/m;
        let r=tail%m;
        vstd::arithmetic::div_mod::lemma_fundamental_div_mod(prefix,m);
        vstd::arithmetic::div_mod::lemma_fundamental_div_mod(tail,m);
        assert(prefix==k*m);
        assert(0<=r<m);
        assert(len-1==(k+q)*m+r) by(nonlinear_arith)
            requires prefix==k*m,tail==q*m+r,tail==len-prefix-1;
        vstd::arithmetic::div_mod::lemma_fundamental_div_mod_converse(len-1,m,k+q,r);
        assert(prefix-1==(k-1)*m+(m-1)) by(nonlinear_arith)
            requires prefix==k*m;
        vstd::arithmetic::div_mod::lemma_fundamental_div_mod_converse(prefix-1,m,k-1,m-1);
    }

    /// Retiring a full record contributes its as-yet uncredited bytes;
    /// previous credit and the fresh count sum exactly to its length.
    pub proof fn compose_retirement(old_total:int, old_unique:int,
        start:u64,end:u64,previous:u64,fresh:u64)
        requires 0<=old_unique<=old_total, start<end,
            previous<=end-start, fresh==end-start-previous,
        ensures 0<=old_unique+fresh<=old_total+end-start,
            old_total+end-start-(old_unique+fresh)
                == old_total-old_unique+previous,
    {}
}

/// Full cumulative retirement credits only bytes not yet known delivered.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    requires start<p.end, partial<=p.end-start,
    ensures result<=p.end-start,
        result as int + (if p.used {p.end as int-start} else {partial as int})
            == p.end as int-start,
        p.used ==> result==0,
))]
pub fn retire_credit(start:u64,p:Packet,partial:u64)->u64 {
    if p.used { 0 } else { p.end-start-partial }
}

/// Number of original wire records represented by an ordinary or compressed
/// record. The formula avoids overflow at the upper absolute coordinate.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    requires start<p.end,
    ensures 1<=result<=p.end-start,
        result as int==units(p.end as int-start,p.stride),
))]
pub fn record_units(start:u64,p:Packet)->u64 {
    wire_units(p.end-start,p.stride)
}

#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    requires len>0,
    ensures 1<=result<=len,result as int==units(len as int,stride),
))]
pub fn wire_units(len:u64,stride:u16)->u64 {
    if stride==0 { 1 } else { 1+(len-1)/u64::from(stride) }
}

/// Return the next original wire record when materializing a compressed
/// train. All timing and delivery snapshots, and both flags, are unchanged.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    requires start<p.end,
    ensures start<result.end<=p.end, result.stride==0,
        same_sample(result,p),
        result.end as int-start==if p.stride==0 || p.end-start<=p.stride as u64
            {p.end as int-start} else {p.stride as int},
        units(p.end as int-start,p.stride)==1+
            (if result.end==p.end {0int} else {units(p.end as int-result.end,p.stride)}),
        forall |x:int| inside(start,p.end,x) <==>
            inside(start,result.end,x)||inside(result.end,p.end,x),
        forall |x:int| !(inside(start,result.end,x)&&inside(result.end,p.end,x)),
))]
pub fn materialize_next(start:u64,p:Packet)->Packet {
    let end = if p.stride==0 { p.end }
        else {start+(p.end-start).min(u64::from(p.stride))};
    #[cfg(qtcp_verus)]
    proof! {
        if p.stride>0 {
            let m=p.stride as int;
            if end==p.end {
                vstd::arithmetic::div_mod::lemma_fundamental_div_mod_converse(
                    p.end as int-start-1,m,0,p.end as int-start-1);
            } else {
                vstd::arithmetic::div_mod::lemma_fundamental_div_mod_converse(m,m,1,0);
                vstd::arithmetic::div_mod::lemma_fundamental_div_mod_converse(m-1,m,0,m-1);
                aligned_units(p.end as int-start,end as int-start,p.stride);
            }
        }
    }
    Packet {end,stride:0,..p}
}

/// A FIFO ACK may retire part of a compressed train without expanding it
/// only at an actual wire-segment boundary, never inside a segment.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    requires start<p.end,
    ensures
        result.is_some() <==> (p.stride>0 && start<ack<p.end
            && (ack as int-start)%(p.stride as int)==0),
        match result {
            Some(prefix) => prefix.end==ack && prefix.stride==p.stride
                && same_sample(prefix,p)
                && units(p.end as int-start,p.stride)==units(ack as int-start,p.stride)
                    +units(p.end as int-ack,p.stride)
                && (forall |x:int| inside(start,p.end,x) <==>
                    inside(start,ack,x)||inside(ack,p.end,x))
                && (forall |x:int| !(inside(start,ack,x)&&inside(ack,p.end,x))),
            None => true,
        },
))]
pub fn fifo_prefix(start:u64,p:Packet,ack:u64)->Option<Packet> {
    if p.stride==0 || ack<=start || ack>=p.end || (ack-start)%u64::from(p.stride)!=0 {
        None
    } else {
        #[cfg(qtcp_verus)]
        proof! { aligned_units(p.end as int-start,ack as int-start,p.stride); }
        Some(Packet {end:ack,..p})
    }
}

/// Split an emitted range into retransmitted and newly sent bytes at the
/// current high-water mark. In particular a retry cannot create new credit.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    requires start<=end, start<=high,
    ensures start<=result.0<=end, result.1==high,
        result.0<=high,
        result.0==end || result.0==high,
        forall |x:int| inside(start,end,x) <==>
            inside(start,result.0,x)||inside(result.1,end,x),
        forall |x:int| !(inside(start,result.0,x)&&inside(result.1,end,x)),
))]
pub fn split_send(start:u64,end:u64,high:u64)->(u64,u64) {
    (end.min(high),high)
}

/// Preserve the original sample snapshot during conversion to a retry;
/// the sole metadata change is to exclude ambiguous RTT/rate evidence.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(
    ensures final(p).end==old(p).end, final(p).stride==old(p).stride,
        final(p).sent_us==old(p).sent_us,
        final(p).first_send_us==old(p).first_send_us,
        final(p).delivered_us==old(p).delivered_us,
        final(p).delivered==old(p).delivered,
        final(p).app_limited==old(p).app_limited,
        final(p).used==old(p).used, final(p).ambiguous,
))]
pub fn mark_retry(p:&mut Packet) {
    p.ambiguous=true;
}

extern crate alloc;
use alloc::collections::VecDeque;

/// Materialize the actual record deque on promotion from the compressed
/// FIFO. The old prefix of the destination is not touched.
#[cfg_attr(qtcp_verus, verus_spec(
    requires start<p.end,
        old(records)@.len()+units(p.end as int-start,p.stride)<=usize::MAX,
    ensures final(records)@.len()==old(records)@.len()+units(p.end as int-start,p.stride),
        final(records)@.take(old(records)@.len() as int)==old(records)@,
        final(records)@[old(records)@.len() as int].0==start,
        final(records)@[final(records)@.len() as int-1].1.end==p.end,
        forall |i:int| old(records)@.len()<=i<final(records)@.len() ==>
            start<=#[trigger] final(records)@[i].0<final(records)@[i].1.end<=p.end
            && final(records)@[i].1.stride==0
            && same_sample(final(records)@[i].1,p)
            && (i>old(records)@.len() ==> final(records)@[i-1].1.end==final(records)@[i].0)
            && (final(records)@[i].1.end<p.end ==> final(records)@[i].1.end as int-final(records)@[i].0==p.stride),
))]
pub fn materialize_train(records:&mut VecDeque<(u64,Packet)>,start:u64,p:Packet) {
    let mut cursor=start;
    #[cfg(qtcp_verus)]
    proof_decl! {let ghost original=records@;}
    #[cfg_attr(qtcp_verus, verus_spec(
        invariant start<=cursor<=p.end,
            original.len()<=records@.len(),
            records@.take(original.len() as int)==original,
            records@.len()-original.len()+
                (if cursor<p.end {units(p.end as int-cursor,p.stride)} else {0int})
                ==units(p.end as int-start,p.stride),
            original.len()+units(p.end as int-start,p.stride)<=usize::MAX,
            if records@.len()==original.len() {cursor==start} else {
                records@[original.len() as int].0==start
                && records@[records@.len() as int-1].1.end==cursor
            },
            forall |i:int| original.len()<=i<records@.len() ==>
                start<=#[trigger] records@[i].0<records@[i].1.end<=cursor
                && records@[i].1.stride==0 && same_sample(records@[i].1,p)
                && (i>original.len() ==> records@[i-1].1.end==records@[i].0)
                && (records@[i].1.end<p.end ==> records@[i].1.end as int-records@[i].0==p.stride),
        decreases p.end-cursor,
    ))]
    while cursor<p.end {
        #[cfg(qtcp_verus)]
        proof_decl! {let ghost before=records@;}
        let next=materialize_next(cursor,p);
        records.push_back((cursor,next));
        #[cfg(qtcp_verus)]
        proof! {
            assert(records@==before.push((cursor,next)));
            assert(records@.take(original.len() as int)==original) by {
                assert(records@.take(original.len() as int)=~=before.take(original.len() as int));
            }
            assert forall |i:int| original.len()<=i<records@.len() implies
                start<=#[trigger] records@[i].0<records@[i].1.end<=next.end
                && records@[i].1.stride==0 && same_sample(records@[i].1,p)
                && (i>original.len() ==> records@[i-1].1.end==records@[i].0)
                && (records@[i].1.end<p.end ==> records@[i].1.end as int-records@[i].0==p.stride) by {
                if i<before.len() {assert(records@[i]==before[i]);}
                else {
                    assert(i==before.len());
                    assert(records@[i]==(cursor,next));
                    if i>original.len() {
                        assert(records@[i-1]==before[i-1]);
                    }
                }
            }
        }
        cursor=next.end;
    }
}

#[cfg(qtcp_verus)]
verus! {
    pub open spec fn ordered_records(rs:Seq<(u64,Packet)>)->bool {
        (forall |i:int| 0<=i<rs.len() ==> #[trigger] rs[i].0<rs[i].1.end)
        && (forall |i:int,j:int| 0<=i<j<rs.len() ==> #[trigger] rs[i].1.end<=#[trigger] rs[j].0)
        && (forall |i:int| 0<i<rs.len() ==> #[trigger] rs[i-1].1.end==#[trigger] rs[i].0)
    }
    pub open spec fn aligned_cut(rs:Seq<(u64,Packet)>,ack:u64,train:bool)->bool {
        (exists |i:int| 0<=i<rs.len() && #[trigger] rs[i].1.end==ack)
        || (train && exists |i:int| 0<=i<rs.len() && #[trigger] rs[i].0<ack<rs[i].1.end
            && rs[i].1.stride>0 && (ack as int-rs[i].0)%(rs[i].1.stride as int)==0)
    }
}

/// Same logarithmic search used by the FIFO, but with an explicit proof of
/// the drain boundary. An unaligned ACK must promote to the full journal.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    requires ordered_records(records@), records@.len()>0,
        records@[0].0<ack<=records@[records@.len() as int-1].1.end,
    ensures result.is_some() <==> aligned_cut(records@,ack,train),
        match result {
            Some((n,tail)) => n<=records@.len() && tail_valid(records@,n,tail)
                && (forall |i:int| 0<=i<n ==> #[trigger] records@[i].1.end<=ack)
                && (forall |i:int| n<=i<records@.len() ==> #[trigger] records@[i].1.end>ack)
                && match tail {
                    None => n>0 && records@[n as int-1].1.end==ack,
                    Some((lo,prefix)) => train && n<records@.len()
                        && lo==records@[n as int].0 && prefix.end==ack
                        && prefix.stride==records@[n as int].1.stride
                        && same_sample(prefix,records@[n as int].1)
                        && lo<ack<records@[n as int].1.end
                        && prefix.stride>0 && (ack as int-lo)%(prefix.stride as int)==0
                        && units(records@[n as int].1.end as int-lo,prefix.stride)
                            ==units(ack as int-lo,prefix.stride)
                                +units(records@[n as int].1.end as int-ack,prefix.stride),
                },
            None => true,
        },
))]
pub fn fifo_cut(records:&VecDeque<(u64,Packet)>,ack:u64,train:bool)
    ->Option<(usize,Option<(u64,Packet)>)>
{
    let mut lo=0;
    let mut hi=records.len();
    #[cfg_attr(qtcp_verus, verus_spec(
        invariant lo<=hi<=records@.len(), ordered_records(records@),
            records@.len()>0,records@[0].0<ack<=records@[records@.len() as int-1].1.end,
            forall |i:int| 0<=i<lo ==> #[trigger] records@[i].1.end<=ack,
            forall |i:int| hi<=i<records@.len() ==> #[trigger] records@[i].1.end>ack,
        decreases hi-lo,
    ))]
    while lo<hi {
        let mid=lo+(hi-lo)/2;
        if records[mid].1.end<=ack {
            #[cfg(qtcp_verus)]
            proof! {
                assert forall |i:int| 0<=i<=mid implies #[trigger] records@[i].1.end<=ack by {
                    if i<mid { assert(records@[i].1.end<=records@[mid as int].0); }
                }
            }
            lo=mid+1;
        } else {
            #[cfg(qtcp_verus)]
            proof! {
                assert forall |i:int| mid<=i<records@.len() implies #[trigger] records@[i].1.end>ack by {
                    if i>mid { assert(records@[mid as int].1.end<=records@[i].0); }
                }
            }
            hi=mid;
        }
    }
    if lo>0 && records[lo-1].1.end==ack {
        #[cfg(qtcp_verus)]
        proof! { assert(aligned_cut(records@,ack,train)); }
        return Some((lo,None));
    }
    #[cfg(qtcp_verus)]
    proof! {
        assert(lo<records@.len());
        if lo==0 { assert(records@[lo as int].0<ack); }
        else { assert(records@[lo as int-1].1.end==records@[lo as int].0); }
        assert(records@[lo as int].0<ack<records@[lo as int].1.end);
        assert forall |i:int| 0<=i<records@.len() implies #[trigger] records@[i].1.end!=ack by {
            if i<lo {
                if i<lo-1 { assert(records@[i].1.end<=records@[lo as int-1].0); }
            }
        }
        assert forall |i:int| 0<=i<records@.len() && i!=lo implies
            !(#[trigger] records@[i].0<ack<records@[i].1.end) by {
            if i>lo {assert(records@[lo as int].1.end<=records@[i].0);}
        }
    }
    if train && lo<records.len() {
        let (start,p)=records[lo];
        if let Some(prefix)=fifo_prefix(start,p,ack) {
            #[cfg(qtcp_verus)]
            proof! {assert(aligned_cut(records@,ack,train));}
            return Some((lo,Some((start,prefix))));
        }
    }
    None
}

/// Pop the actual oldest full record only when its complete range is
/// cumulatively acknowledged. Partial records stay intact for the bitmap.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures result.is_some() <==> (old(records)@.len()>0 && old(records)@[0].1.end<=ack),
        match result {
            Some(record) => record==old(records)@[0]
                && final(records)@==old(records)@.skip(1),
            None => final(records)@==old(records)@,
        },
))]
pub fn pop_acknowledged(records:&mut VecDeque<(u64,Packet)>,ack:u64)->Option<(u64,Packet)> {
    if records.len()>0 && records[0].1.end<=ack {
        records.pop_front()
    } else {None}
}

/// Move only the front coordinate after a partial aligned FIFO ACK. The
/// compressed record's end and original send snapshot stay unchanged.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(
    requires old(records)@.len()>0,
        old(records)@[0].0<ack<old(records)@[0].1.end,
        old(records)@[0].1.stride>0,
        (ack as int-old(records)@[0].0)%(old(records)@[0].1.stride as int)==0,
    ensures final(records)@==old(records)@.update(0,(ack,old(records)@[0].1)),
        units(old(records)@[0].1.end as int-old(records)@[0].0,old(records)@[0].1.stride)
        ==units(ack as int-old(records)@[0].0,old(records)@[0].1.stride)
            +units(final(records)@[0].1.end as int-ack,final(records)@[0].1.stride),
))]
pub fn trim_fifo_front(records:&mut VecDeque<(u64,Packet)>,ack:u64) {
    #[cfg(qtcp_verus)]
    proof_decl! {let ghost before=records@;}
    #[cfg(qtcp_verus)]
    proof! {
        aligned_units(before[0].1.end as int-before[0].0,ack as int-before[0].0,before[0].1.stride);
    }
    records[0].0=ack;
}

#[cfg(qtcp_verus)]
verus! {
    pub open spec fn retry_result(before:(u64,Packet),after:(u64,Packet),lo:u64,hi:u64)->bool {
        if before.0<hi && lo<before.1.end {
            after.0==before.0 && after.1.end==before.1.end && after.1.stride==before.1.stride
            && after.1.sent_us==before.1.sent_us && after.1.first_send_us==before.1.first_send_us
            && after.1.delivered_us==before.1.delivered_us && after.1.delivered==before.1.delivered
            && after.1.app_limited==before.1.app_limited && after.1.used==before.1.used
            && after.1.ambiguous
        } else {after==before}
    }
}

/// Mark all and only records intersecting a nonempty retransmitted range,
/// using the actual deque. No new record or receipt is created. The
/// caller's standard-library partition search supplies the upper index;
/// reverse traversal stops at the first record wholly before the retry.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(
    requires ordered_records(old(records)@), lo<hi,left<=old(records)@.len(),
        forall |i:int| 0<=i<left ==> #[trigger] old(records)@[i].0<hi,
        forall |i:int| left<=i<old(records)@.len() ==> #[trigger] old(records)@[i].0>=hi,
    ensures final(records)@.len()==old(records)@.len(),
        forall |i:int| 0<=i<final(records)@.len() ==>
            retry_result(old(records)@[i],#[trigger] final(records)@[i],lo,hi),
))]
pub fn mark_retries(records:&mut VecDeque<(u64,Packet)>,lo:u64,hi:u64,left:usize) {
    let _=hi; // used in the verified traversal contract
    #[cfg(qtcp_verus)]
    proof_decl! {let ghost original=records@;}
    #[cfg(qtcp_verus)]
    proof! {
        assert forall |i:int| left<=i<records@.len() implies
            retry_result(original[i],#[trigger] records@[i],lo,hi) by {}
    }
    let mut at=left;
    #[cfg_attr(qtcp_verus, verus_spec(
        invariant at<=left<=records@.len(),records@.len()==original.len(),
            original==old(records)@,
            ordered_records(original),lo<hi,
            forall |i:int| 0<=i<left ==> #[trigger] original[i].0<hi,
            forall |i:int| 0<=i<at ==> #[trigger] records@[i]==original[i],
            forall |i:int| at<=i<records@.len() ==>
                retry_result(original[i],#[trigger] records@[i],lo,hi),
        decreases at,
    ))]
    while at>0 {
        let index=at-1;
        #[cfg(qtcp_verus)]
        proof_decl! {let ghost before=records@;}
        let record=&mut records[index];
        if record.1.end<=lo {
            #[cfg(qtcp_verus)]
            proof! {
                assert forall |i:int| 0<=i<at implies retry_result(original[i],#[trigger] records@[i],lo,hi) by {
                    if i<at-1 {assert(original[i].1.end<=original[at as int-1].0);}
                }
                assert forall |i:int| 0<=i<records@.len() implies
                    retry_result(original[i],#[trigger] records@[i],lo,hi) by {}
            }
            return;
        }
        mark_retry(&mut record.1);
        at=index;
        #[cfg(qtcp_verus)]
        proof! {
            assert forall |i:int| 0<=i<records@.len() && i!=at implies
                #[trigger] records@[i]==before[i] by {}
            assert(records@[at as int].0==before[at as int].0);
            assert(retry_result(original[at as int],records@[at as int],lo,hi));
        }
    }
}

#[cfg(qtcp_verus)]
verus! {
    pub open spec fn total_units(rs:Seq<(u64,Packet)>)->int
        decreases rs.len(),
    {
        if rs.len()==0 {0} else {
            units(rs[0].1.end as int-rs[0].0,rs[0].1.stride)+total_units(rs.skip(1))
        }
    }
    proof fn total_nonnegative(rs:Seq<(u64,Packet)>)
        requires forall |i:int| 0<=i<rs.len() ==> #[trigger] rs[i].0<rs[i].1.end,
        ensures total_units(rs)>=0,
        decreases rs.len(),
    {
        if rs.len()>0 {
            assert forall |i:int| 0<=i<rs.len()-1 implies
                #[trigger] rs.skip(1)[i].0<rs.skip(1)[i].1.end by {
                    assert(rs.skip(1)[i]==rs[i+1]);
                }
            total_nonnegative(rs.skip(1));
            assert(units(rs[0].1.end as int-rs[0].0,rs[0].1.stride)>=1);
        }
    }
    pub open spec fn tail_valid(rs:Seq<(u64,Packet)>,whole:usize,tail:Option<(u64,Packet)>)->bool {
        match tail {
            None=>true,
            Some((lo,p)) => whole<rs.len() && lo==rs[whole as int].0
                && lo<p.end<rs[whole as int].1.end && p.stride>0
                && p.stride==rs[whole as int].1.stride
                && (p.end as int-lo)%(p.stride as int)==0
                && same_sample(p,rs[whole as int].1),
        }
    }
    pub open spec fn drain_suffix(rs:Seq<(u64,Packet)>,whole:usize,tail:Option<(u64,Packet)>)->Seq<(u64,Packet)> {
        if let Some((_,p))=tail {
            rs.skip(whole as int).update(0,(p.end,rs[whole as int].1))
        } else {rs.skip(whole as int)}
    }
}

/// The actual FIFO drain visits each acknowledged record once, including an
/// aligned prefix of a train, and preserves every byte of the live suffix.
/// The callback consumes the original timing snapshot to update the sampler;
/// the callback's rate/RTT math is verified separately.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    requires ordered_records(old(records)@), whole<=old(records)@.len(),
        tail_valid(old(records)@,whole,tail),
        count_units ==> total_units(old(records)@)<=usize::MAX,
        forall |lo:u64,p:Packet| lo<p.end ==> visit.requires((lo,p)),
    ensures final(records)@==drain_suffix(old(records)@,whole,tail),
        if count_units {result as int+total_units(final(records)@)==total_units(old(records)@)}
        else {result==0},
))]
pub fn drain_fifo<F:FnMut(u64,Packet)>(records:&mut VecDeque<(u64,Packet)>,whole:usize,
    tail:Option<(u64,Packet)>,count_units:bool,mut visit:F)->usize {
    #[cfg(qtcp_verus)]
    proof_decl! {let ghost original=records@;}
    let mut i=0;
    let mut drained=0usize;
    #[cfg_attr(qtcp_verus, verus_spec(
        invariant i<=whole<=original.len(),
            original==old(records)@,records@==original.skip(i as int),
            ordered_records(original),tail_valid(original,whole,tail),
            count_units ==> total_units(original)<=usize::MAX,
            if count_units {drained as int+total_units(records@)==total_units(original)}
            else {drained==0},
            forall |lo:u64,p:Packet| lo<p.end ==> visit.requires((lo,p)),
        decreases whole-i,
    ))]
    while i<whole {
        #[cfg(qtcp_verus)]
        proof_decl! {let ghost before=records@;}
        let (start,p)=records.pop_front().unwrap();
        #[cfg(qtcp_verus)]
        proof! {
            assert((start,p)==original[i as int]);
            assert(start<p.end);
            assert(records@=~=original.skip(i as int+1));
            assert(total_units(before)==units(p.end as int-start,p.stride)+total_units(records@));
            assert forall |j:int| 0<=j<records@.len() implies #[trigger] records@[j].0<records@[j].1.end by {
                assert(records@[j]==original[j+i+1]);
            }
            total_nonnegative(records@);
        }
        if count_units {
            let n=record_units(start,p);
            drained+=n as usize;
        }
        visit(start,p);
        i+=1;
    }
    if let Some((start,p))=tail {
        #[cfg(qtcp_verus)]
        proof_decl! {let ghost before=records@;}
        #[cfg(qtcp_verus)]
        proof! {
            assert(start==before[0].0);
            assert(p.end<before[0].1.end);
            assert(p.stride==before[0].1.stride);
        }
        trim_fifo_front(records,p.end);
        #[cfg(qtcp_verus)]
        proof! {
            assert(records@.skip(1)=~=before.skip(1));
            assert(total_units(before)==units(p.end as int-start,p.stride)+total_units(records@));
            assert forall |j:int| 0<=j<records@.len() implies #[trigger] records@[j].0<records@[j].1.end by {
                if j>0 {assert(records@[j]==original[j+whole]);}
            }
            total_nonnegative(records@);
        }
        if count_units {
            let n=record_units(start,p);
            drained+=n as usize;
        }
        visit(start,p);
    }
    drained
}

#[cfg(qtcp_verus)]
verus! {
    proof fn uncompressed_count(rs:Seq<(u64,Packet)>)
        requires forall |i:int| 0<=i<rs.len() ==> #[trigger] rs[i].1.stride==0,
        ensures total_units(rs)==rs.len(),
        decreases rs.len(),
    {
        if rs.len()>0 {
            assert forall |i:int| 0<=i<rs.len()-1 implies #[trigger] rs.skip(1)[i].1.stride==0 by {
                assert(rs.skip(1)[i]==rs[i+1]);
            }
            uncompressed_count(rs.skip(1));
        }
    }
}

/// Enable compressed accounting after ordinary entries already exist.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    requires forall |i:int| 0<=i<records@.len() ==> #[trigger] records@[i].1.stride==0,
    ensures result==records@.len(),result as int==total_units(records@),
))]
pub fn fifo_enable_units(records:&VecDeque<(u64,Packet)>)->usize {
    #[cfg(qtcp_verus)]
    proof! {uncompressed_count(records@);}
    records.len()
}

/// Exact metadata admission: saturation cannot turn an overflowing sum
/// into an accepted count, even with the maximum representable budget.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures result.is_some() <==> used as int+added as int<=limit,
        match result {Some(n)=>n as int==used as int+added as int,None=>true},
))]
pub fn admit_units(used:usize,added:usize,limit:usize)->Option<usize> {
    match used.checked_add(added) { Some(n) if n<=limit=>Some(n),_=>None }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn packet(end:u64,stride:u16,id:i64)->Packet {
        Packet {end,stride,sent_us:id,first_send_us:id-1,delivered_us:id-2,
            delivered:id as u64,app_limited:id%2==0,ambiguous:false,used:id%3==0}
    }

    #[test]
    fn retry_conversion_changes_only_intersecting_records_across_deque_wrap() {
        for base in [0,u64::MAX-30] {
            let mut records=VecDeque::with_capacity(8);
            for _ in 0..6 {records.push_back((base,packet(base+1,0,1)));}
            for _ in 0..6 {records.pop_front();}
            let mut start=base;
            for (id,n) in [1,2,4,1,3,2,5,1].into_iter().enumerate() {
                records.push_back((start,packet(start+n,0,id as i64+4)));
                start+=n;
            }
            for lo in base..start {
                for hi in lo+1..=start {
                    let mut got=records.clone();
                    let cut=got.partition_point(|(start,_)| *start<hi);
                    mark_retries(&mut got,lo,hi,cut);
                    mark_retries(&mut got,lo,hi,cut);
                    for ((a,b),(x,y)) in records.iter().zip(got.iter()) {
                        assert_eq!((a,b.end,b.stride,b.used,b.sent_us,b.first_send_us,b.delivered_us,
                            b.delivered,b.app_limited),(x,y.end,y.stride,y.used,y.sent_us,
                            y.first_send_us,y.delivered_us,y.delivered,y.app_limited));
                        assert_eq!(y.ambiguous,(*a..b.end).any(|n| lo<=n && n<hi));
                    }
                }
            }
        }
        assert_eq!(admit_units(usize::MAX,1,usize::MAX),None);
        assert_eq!(wire_units(u64::MAX,u16::MAX),u64::MAX.div_ceil(u16::MAX as u64));
    }
}
