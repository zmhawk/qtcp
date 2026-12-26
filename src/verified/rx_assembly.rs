//! Relative hole/data range planning for the receive assembler.
#![cfg_attr(qtcp_verus, feature(proc_macro_hygiene))]
#[cfg(qtcp_verus)]
use vstd::prelude::*;

#[cfg_attr(qtcp_verus, verus_verify)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Contig {
    pub hole_size: usize,
    pub data_size: usize,
}

impl Contig {
    pub const fn empty() -> Self { Self { hole_size: 0, data_size: 0 } }
}

#[cfg(qtcp_verus)]
verus! {
    pub open spec fn total(c:Contig)->int {c.hole_size as int+c.data_size as int}
    pub open spec fn prefix(s:Seq<Contig>, i:nat)->int
        decreases i
    {
        if i==0 {0} else {prefix(s,(i-1) as nat)+total(s[i as int-1])}
    }
    pub open spec fn bounds(s:Seq<Contig>,i:int)->(int,int) {
        (prefix(s,i as nat)+s[i].hole_size,prefix(s,(i+1) as nat))
    }
    pub open spec fn inside(r:(int,int),x:int)->bool {r.0<=x<r.1}
    pub open spec fn covered(s:Seq<Contig>,a:int,b:int,x:int)->bool {
        exists |k:int| a<=k<b && #[trigger] inside(bounds(s,k),x)
    }
    pub open spec fn valid(s:Seq<Contig>)->bool {
        (forall |k:int| 0<=k<s.len() ==> (#[trigger] s[k]).data_size>0 && (k==0 || s[k].hole_size>0))
        && (forall |k:int| 0<=k<=s.len() ==> 0<=#[trigger] prefix(s,k as nat)<=usize::MAX)
    }
    pub open spec fn empty_tail(s:Seq<Contig>,used:int)->bool {
        forall |i:int| used<=i<s.len() ==> (#[trigger] s[i]).hole_size==0 && s[i].data_size==0
    }
    pub proof fn prefix_step(s:Seq<Contig>,i:int)
        requires 0<=i<s.len()
        ensures prefix(s,(i+1) as nat)==prefix(s,i as nat)+total(s[i])
    {}
    pub proof fn prefix_monotone(s:Seq<Contig>,a:int,b:int)
        requires 0<=a<=b<=s.len()
        ensures prefix(s,a as nat)<=prefix(s,b as nat)
        decreases b-a
    {
        if a<b {
            prefix_monotone(s,a,b-1);
            prefix_step(s,b-1);
        }
    }
    pub proof fn separated(s:Seq<Contig>,a:int,b:int)
        requires valid(s),0<=a<b<s.len()
        ensures bounds(s,a).1<bounds(s,b).0
    {
        prefix_monotone(s,a+1,b);
        assert(s[b].hole_size>0);
    }
    pub proof fn covered_append(s:Seq<Contig>,first:int,last:int,x:int)
        requires 0<=first<=last<s.len()
        ensures covered(s,first,last+1,x) <==> (covered(s,first,last,x)||inside(bounds(s,last),x))
    {
        if covered(s,first,last+1,x) {
            let k=choose |k:int| first<=k<last+1 && #[trigger] inside(bounds(s,k),x);
            if k!=last {assert(covered(s,first,last,x));}
        } else if covered(s,first,last,x) {
            let k=choose |k:int| first<=k<last && #[trigger] inside(bounds(s,k),x);
            assert(covered(s,first,last+1,x));
        } else if inside(bounds(s,last),x) {
            assert(covered(s,first,last+1,x));
        }
    }

}

#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    requires valid(spans@), i<spans.len(),
    ensures result as int==total(spans@[i as int]),
))]
fn range_size(spans:&[Contig],i:usize)->usize {
    #[cfg(qtcp_verus)] proof! {prefix_step(spans@,i as int);}
    spans[i].hole_size+spans[i].data_size
}

#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    requires valid(spans@), i<spans.len(), base as int==prefix(spans@,i as nat),
    ensures result as int==bounds(spans@,i as int).0,
))]
fn range_start(spans:&[Contig],i:usize,base:usize)->usize {
    #[cfg(qtcp_verus)] proof! {prefix_step(spans@,i as int);}
    base+spans[i].hole_size
}

/// Start near the closer byte edge. A reverse walk stops *before* a
/// touching block so insertion can still coalesce it. A forward search
/// finishes from the returned prefix, including for gaps and duplicates.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    requires valid(spans@), tail as int == prefix(spans@, spans.len() as nat),
    ensures result.0 <= spans.len(), result.1 as int == prefix(spans@, result.0 as nat),
        result.1 <= left, result.0 == 0 || result.1 < left,
        forall |j:int| 0 <= j < result.0 ==> #[trigger] bounds(spans@, j).1 < left,
))]
fn seek(spans: &[Contig], tail: usize, left: usize) -> (usize, usize) {
    if left <= tail / 2 {
        return (0, 0);
    }
    let mut i = spans.len();
    let mut pos = tail;
    #[cfg_attr(qtcp_verus, verus_spec(
        invariant valid(spans@), i <= spans.len(), pos as int == prefix(spans@, i as nat),
        decreases i,
    ))]
    while i > 0 && pos >= left {
        i -= 1;
        #[cfg(qtcp_verus)]
        proof! { prefix_step(spans@, i as int); }
        pos -= range_size(spans, i);
    }
    #[cfg(qtcp_verus)]
    proof! {
        assert forall |j:int| 0 <= j < i implies #[trigger] bounds(spans@, j).1 < left by {
            prefix_monotone(spans@, j+1, i as int);
        }
    }
    (i, pos)
}

#[cfg_attr(qtcp_verus, verus_verify)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Plan {
    pub first: usize,
    pub last: usize,
    pub merged: Contig,
    pub next_hole: usize,
}

#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    requires tail as int == prefix(spans@, spans.len() as nat),
        valid(spans@), left<right,
    ensures
        result.first<=result.last<=spans.len(),
        result.merged.data_size>0,
        result.first==0 || result.merged.hole_size>0,
        prefix(spans@,result.first as nat)+result.merged.hole_size <= left,
        prefix(spans@,result.first as nat)+total(result.merged) >= right,
        prefix(spans@,result.first as nat)+total(result.merged)<=usize::MAX,
        forall |k:int| 0<=k<result.first ==> #[trigger] bounds(spans@,k).1<left,
        if result.last<spans.len() {
            result.next_hole>0
            && bounds(spans@,result.last as int).0==prefix(spans@,result.first as nat)+total(result.merged)+result.next_hole
        } else {result.next_hole==0},
        forall |x:int| #[trigger] inside((prefix(spans@,result.first as nat)+result.merged.hole_size,
            prefix(spans@,result.first as nat)+total(result.merged)),x) <==>
            (inside((left as int,right as int),x)||covered(spans@,result.first as int,result.last as int,x)),
))]
#[cfg_attr(qtcp_verus, verifier::rlimit(40))]
pub(crate) fn merge_plan(spans: &[Contig], tail: usize, left: usize, right: usize) -> Plan {
    let (mut first, skipped) = seek(spans, tail, left);
    let mut remaining = left - skipped;
    #[cfg_attr(qtcp_verus, verus_spec(
        invariant valid(spans@), first<=spans.len(),
            remaining<=left, left as int-remaining==prefix(spans@,first as nat),
            forall |k:int| 0<=k<first ==> #[trigger] bounds(spans@,k).1<left,
            first==0 || remaining>0,
        decreases spans.len()-first,
    ))]
    while first<spans.len() && range_size(spans,first)<remaining {
        #[cfg(qtcp_verus)] proof! {prefix_step(spans@,first as int);}
        remaining-=range_size(spans,first);
        first+=1;
    }
    let base=left-remaining;

    #[cfg(qtcp_verus)] proof! {
        if first>0 {assert(base<left);}
        if first<spans.len() {
            prefix_step(spans@,first as int);
            assert(bounds(spans@,first as int).1>=left);
        }
    }
    let mut lo=left;
    let mut hi=right;
    let mut cursor=base;
    let mut last=first;
    #[cfg_attr(qtcp_verus, verus_spec(
        invariant valid(spans@), first<=last<=spans.len(),
            base as int==prefix(spans@,first as nat), cursor as int==prefix(spans@,last as nat),
            base<=lo<=left<right<=hi,
            first==0 || base<lo,
            forall |k:int| 0<=k<first ==> #[trigger] bounds(spans@,k).1<left,
            last<spans.len() ==> bounds(spans@,last as int).1>=lo,
            forall |x:int| #[trigger] inside((lo as int,hi as int),x) <==>
                (inside((left as int,right as int),x)||covered(spans@,first as int,last as int,x)),
        decreases spans.len()-last,
    ))]
    while last<spans.len() && range_start(spans,last,cursor)<=hi {
        #[cfg(qtcp_verus)] proof! {prefix_step(spans@,last as int);}
        let c=spans[last];
        let a=range_start(spans,last,cursor);
        let b=a+c.data_size;
        #[cfg(qtcp_verus)] proof_decl! {let ghost prev_lo=lo; let ghost prev_hi=hi;}
        lo=lo.min(a);
        hi=hi.max(b);
        #[cfg(qtcp_verus)] proof! {
            assert(a<b);
            assert(b>=prev_lo);
            assert(a<=prev_hi);
            assert(bounds(spans@,last as int)==(a as int,b as int));
            assert forall |x:int| #[trigger] inside((lo as int,hi as int),x) <==>
                (inside((left as int,right as int),x)||covered(spans@,first as int,last as int+1,x)) by {
                covered_append(spans@,first as int,last as int,x);
                assert(inside((lo as int,hi as int),x) <==>
                    (inside((prev_lo as int,prev_hi as int),x)||inside((a as int,b as int),x)));
                assert(inside((prev_lo as int,prev_hi as int),x) <==>
                    (inside((left as int,right as int),x)||covered(spans@,first as int,last as int,x)));
            }
            if last+1<spans.len() {
                separated(spans@,last as int,last as int+1);
                prefix_step(spans@,last as int+1);
                assert(bounds(spans@,last as int+1).1>=lo);
            }
            if first>0 {
                assert(spans@[last as int].hole_size>0);
                prefix_monotone(spans@,first as int,last as int);
                assert(a>base);
            }
        }
        cursor=b;
        last+=1;
    }
    let next_hole=if last<spans.len(){range_start(spans,last,cursor)-hi}else{0};
    Plan {first,last,merged:Contig {hole_size:lo-base,data_size:hi-lo},next_hole}
}

#[cfg(qtcp_verus)]
verus! {
    pub open spec fn splice_shape(before:Seq<Contig>,after:Seq<Contig>,p:Plan)->bool {
        p.first<=p.last<=before.len()
        && after.len()==before.len()-p.last+p.first+1
        && (forall |k:int| 0<=k<p.first ==> #[trigger] after[k]==before[k])
        && after[p.first as int]==p.merged
        && (p.last<before.len() ==> after[p.first as int+1]==
            Contig {hole_size:p.next_hole,data_size:before[p.last as int].data_size})
        && (forall |k:int| p.first+1<k<after.len() ==> #[trigger] after[k]==before[k-p.first-1+p.last])
    }
    pub proof fn same_prefix(a:Seq<Contig>,b:Seq<Contig>,n:int)
        requires 0<=n<=a.len(),n<=b.len(),
            forall |k:int| 0<=k<n ==> #[trigger] a[k]==b[k]
        ensures prefix(a,n as nat)==prefix(b,n as nat)
        decreases n
    {
        if n>0 {
            same_prefix(a,b,n-1);
            prefix_step(a,n-1);
            prefix_step(b,n-1);
        }
    }
    pub proof fn suffix_end(before:Seq<Contig>,after:Seq<Contig>,p:Plan,k:int)
        requires splice_shape(before,after,p),p.first<k<after.len(),
            bounds(before,p.last as int).0==prefix(before,p.first as nat)+total(p.merged)+p.next_hole
        ensures bounds(after,k)==bounds(before,k-p.first-1+p.last)
        decreases k-p.first
    {
        let h=k-p.first-1+p.last;
        prefix_step(after,k);
        prefix_step(before,h);
        if k==p.first+1 {
            same_prefix(before,after,p.first as int);
            prefix_step(after,p.first as int);
            assert(after[k].hole_size==p.next_hole);
        } else {
            suffix_end(before,after,p,k-1);
            assert(after[k]==before[h]);
        }
    }
    pub proof fn splice_geometry(before:Seq<Contig>,after:Seq<Contig>,p:Plan)
        requires valid(before),splice_shape(before,after,p),p.merged.data_size>0,
            p.first==0 || p.merged.hole_size>0,
            prefix(before,p.first as nat)+total(p.merged)<=usize::MAX,
            p.last<before.len() ==> p.next_hole>0 &&
                bounds(before,p.last as int).0==prefix(before,p.first as nat)+total(p.merged)+p.next_hole
        ensures valid(after),
            bounds(after,p.first as int)==(prefix(before,p.first as nat)+p.merged.hole_size,
                prefix(before,p.first as nat)+total(p.merged)),
            forall |k:int| 0<=k<p.first ==> #[trigger] bounds(after,k)==bounds(before,k),
            forall |k:int| p.first<k<after.len() ==> #[trigger] bounds(after,k)==bounds(before,k-p.first-1+p.last),
    {
        same_prefix(before,after,p.first as int);
        prefix_step(after,p.first as int);
        assert forall |k:int| 0<=k<p.first implies #[trigger] bounds(after,k)==bounds(before,k) by {
            same_prefix(before,after,k);
            prefix_step(before,k);
            prefix_step(after,k);
        }
        assert forall |k:int| p.first<k<after.len() implies #[trigger] bounds(after,k)==bounds(before,k-p.first-1+p.last) by {
            suffix_end(before,after,p,k);
        }
        assert forall |k:int| 0<=k<after.len() implies (#[trigger] after[k]).data_size>0 && (k==0 || after[k].hole_size>0) by {
            if k<p.first {
                assert(after[k]==before[k]);
            } else if k==p.first {
                assert(after[k]==p.merged);
            } else if k==p.first+1 {
                assert(after[k].data_size==before[p.last as int].data_size);
            } else {
                assert(after[k]==before[k-p.first-1+p.last]);
            }
        }
        assert forall |k:int| 0<=k<=after.len() implies 0<=#[trigger] prefix(after,k as nat)<=usize::MAX by {
            if k==0 {} else if k<=p.first {
                same_prefix(before,after,k);
            } else if k==p.first+1 {
                prefix_monotone(after,0,k);
                assert(prefix(after,k as nat)==prefix(before,p.first as nat)+total(p.merged));
            } else {
                assert(bounds(after,k-1)==bounds(before,k-1-p.first-1+p.last));
            }
        }
    }
    pub proof fn splice_union(before:Seq<Contig>,after:Seq<Contig>,p:Plan,left:int,right:int)
        requires splice_shape(before,after,p),
            bounds(after,p.first as int)==(prefix(before,p.first as nat)+p.merged.hole_size,
                prefix(before,p.first as nat)+total(p.merged)),
            forall |k:int| 0<=k<p.first ==> #[trigger] bounds(after,k)==bounds(before,k),
            forall |k:int| p.first<k<after.len() ==> #[trigger] bounds(after,k)==bounds(before,k-p.first-1+p.last),
            forall |x:int| #[trigger] inside((prefix(before,p.first as nat)+p.merged.hole_size,
                prefix(before,p.first as nat)+total(p.merged)),x) <==>
                (inside((left,right),x)||covered(before,p.first as int,p.last as int,x))
        ensures forall |x:int| #[trigger] covered(after,0,after.len() as int,x)
            <==> (covered(before,0,before.len() as int,x)||inside((left,right),x))
    {
        assert forall |x:int| #[trigger] covered(after,0,after.len() as int,x)
            <==> (covered(before,0,before.len() as int,x)||inside((left,right),x)) by {
            if covered(after,0,after.len() as int,x) {
                let k=choose |k:int| 0<=k<after.len() && #[trigger] inside(bounds(after,k),x);
                if k<p.first {
                    assert(inside(bounds(before,k),x));
                    assert(covered(before,0,before.len() as int,x));
                } else if k==p.first {
                    assert(inside(bounds(after,p.first as int),x));
                    if covered(before,p.first as int,p.last as int,x) {
                        let h=choose |h:int| p.first<=h<p.last && #[trigger] inside(bounds(before,h),x);
                        assert(covered(before,0,before.len() as int,x));
                    }
                } else {
                    let h=k-p.first-1+p.last;
                    assert(inside(bounds(before,h),x));
                    assert(covered(before,0,before.len() as int,x));
                }
            } else if inside((left,right),x) {
                assert(inside(bounds(after,p.first as int),x));
                assert(covered(after,0,after.len() as int,x));
            } else if covered(before,0,before.len() as int,x) {
                let h=choose |h:int| 0<=h<before.len() && #[trigger] inside(bounds(before,h),x);
                if h<p.first {
                    assert(inside(bounds(after,h),x));
                    assert(covered(after,0,after.len() as int,x));
                } else if h<p.last {
                    assert(covered(before,p.first as int,p.last as int,x));
                    assert(inside(bounds(after,p.first as int),x));
                    assert(covered(after,0,after.len() as int,x));
                } else {
                    let k=h-p.last+p.first+1;
                    assert(inside(bounds(after,k),x));
                    assert(covered(after,0,after.len() as int,x));
                }
            }
        }
    }
}

/// Actual mutation: first find the union, then commit the splice. A full
/// assembler rejects an isolated new range without altering any slot.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    requires tail as int == prefix(old(slots)@.take(used as int), used as nat),
        used<=old(slots).len(),valid(old(slots)@.take(used as int)),empty_tail(old(slots)@,used as int),
    ensures final(slots).len()==old(slots).len(),
        result.is_none() && offset as int+size<=usize::MAX ==>
            used==old(slots).len() && size>0 &&
            (forall |k:int| 0<=k<used ==> #[trigger] bounds(old(slots)@.take(used as int),k).1<offset ||
                bounds(old(slots)@.take(used as int),k).0>offset as int+size),
        result.is_none() && offset==0 && old(slots).len()>0 ==>
            used==old(slots).len() && used>0 && old(slots)@[0].hole_size>size,
        match result {
            None=>final(slots)@==old(slots)@,
            Some(n)=>n<=final(slots).len() && valid(final(slots)@.take(n as int)) && empty_tail(final(slots)@,n as int)
                && (forall |x:int| #[trigger] covered(final(slots)@.take(n as int),0,n as int,x)
                    <==> (covered(old(slots)@.take(used as int),0,used as int,x)
                         || offset as int<=x<offset as int+size)),
        },
))]
#[cfg_attr(qtcp_verus, verifier::rlimit(60))]
pub(crate) fn insert(
    slots: &mut [Contig],
    used: usize,
    tail: usize,
    offset: usize,
    size: usize,
) -> Option<usize> {
    if size==0 {return Some(used);}
    let Some(end)=offset.checked_add(size) else {return None;};
    #[cfg(qtcp_verus)] proof_decl! {let ghost before=slots@.take(used as int); let ghost capacity=slots.len(); let ghost all_before=slots@;}
    let p = merge_plan(&slots[..used], tail, offset, end);
    if p.first==p.last && used==slots.len() {
        #[cfg(qtcp_verus)] proof! {
            assert forall |k:int| 0<=k<used implies #[trigger] bounds(before,k).1<offset ||
                bounds(before,k).0>end by {
                if k<p.first {
                    assert(bounds(before,k).1<offset);
                } else {
                    assert(p.first==p.last);
                    assert(bounds(before,p.last as int).0>end);
                    if k>p.last {
                        separated(before,p.last as int,k);
                        prefix_step(before,p.last as int);
                    }
                }
            }
            if offset==0 && used>0 {
                if p.first>0 {
                    prefix_step(before,0);
                    assert(bounds(before,0).1<offset);
                    assert(bounds(before,0).1>=0);
                    assert(false);
                }
                assert(p.first==0 && p.last==0);
                assert(bounds(before,0).0==before[0].hole_size);
                assert(prefix(before,0)==0);
                assert(total(p.merged)>=end);
                assert(before[0].hole_size>size);
            }
        }
        return None;
    }
    let n=used-p.last+p.first+1;
    // Extending one existing range leaves the following ranges in place.
    // Do not invoke memmove for identical source and destination slices.
    if p.last != p.first + 1 {
        slots.copy_within(p.last..used,p.first+1);
    }
    slots[p.first]=p.merged;
    if p.last<used {
        slots[p.first+1].hole_size=p.next_hole;
    }
    #[cfg(qtcp_verus)] proof! {
        assert forall |k:int| n<=k<slots.len() && used<=k implies (#[trigger] slots@[k]).hole_size==0 && slots@[k].data_size==0 by {
            assert(slots@[k]==all_before[k]);
        }
        assert(splice_shape(before,slots@.take(n as int),p));
        splice_geometry(before,slots@.take(n as int),p);
        splice_union(before,slots@.take(n as int),p,offset as int,end as int);
    }
    // Clear only slots retired by this splice; unused slots were already empty.
    let mut i=n;
    #[cfg(qtcp_verus)] proof_decl! {let ghost kept=slots@.take(n as int);}
    #[cfg_attr(qtcp_verus, verus_spec(
        invariant n<=i, used<=slots.len(), n<=slots.len(), i<=slots.len(),
            slots.len()==capacity,
            slots@.take(n as int)==kept,
            valid(kept),
            forall |k:int| n<=k<i ==> (#[trigger] slots@[k]).hole_size==0 && slots@[k].data_size==0,
            forall |k:int| n<=k<slots.len() && used<=k ==> (#[trigger] slots@[k]).hole_size==0 && slots@[k].data_size==0,
            forall |x:int| #[trigger] covered(kept,0,n as int,x) <==>
                (covered(before,0,used as int,x)||offset as int<=x<end as int),
        decreases if i<used {used-i}else{0},
    ))]
    while i<used {
        slots[i]=Contig {hole_size:0,data_size:0};
        i+=1;
    }
    Some(n)
}

#[cfg(qtcp_verus)]
verus! {
    pub proof fn pop_prefix(before:Seq<Contig>,after:Seq<Contig>,k:int)
        requires before.len()>0,after==before.skip(1),0<=k<=after.len()
        ensures prefix(after,k as nat)+total(before[0])==prefix(before,(k+1) as nat)
        decreases k
    {
        if k==0 {prefix_step(before,0);}
        else {
            pop_prefix(before,after,k-1);
            prefix_step(after,k-1);
            prefix_step(before,k);
            assert(after[k-1]==before[k]);
        }
    }
    pub proof fn pop_geometry(before:Seq<Contig>,after:Seq<Contig>,d:int)
        requires valid(before),before.len()>0,before[0].hole_size==0,
            d==before[0].data_size,after==before.skip(1)
        ensures valid(after),d>0,
            after.len()==0 || after[0].hole_size>0,
            forall |x:int| #[trigger] covered(before,0,before.len() as int,x)
                <==> (0<=x<d||covered(after,0,after.len() as int,x-d))
    {
        assert forall |k:int| 0<=k<=after.len() implies 0<=#[trigger] prefix(after,k as nat)<=usize::MAX by {
            pop_prefix(before,after,k);
            prefix_monotone(after,0,k);
        }
        assert forall |k:int| 0<=k<after.len() implies (#[trigger] after[k]).data_size>0 && after[k].hole_size>0 by {
            assert(after[k]==before[k+1]);
        }
        assert forall |k:int| 0<=k<after.len() implies #[trigger] bounds(after,k)==
            (bounds(before,k+1).0-d,bounds(before,k+1).1-d) by {
            pop_prefix(before,after,k);
            pop_prefix(before,after,k+1);
        }
        prefix_step(before,0);
        assert(bounds(before,0)==(0int,d));
        assert forall |x:int| #[trigger] covered(before,0,before.len() as int,x)
                <==> (0<=x<d||covered(after,0,after.len() as int,x-d)) by {
            if covered(before,0,before.len() as int,x) {
                let k=choose |k:int| 0<=k<before.len() && #[trigger] inside(bounds(before,k),x);
                if k>0 {
                    assert(inside(bounds(after,k-1),x-d));
                    assert(covered(after,0,after.len() as int,x-d));
                }
            } else if 0<=x<d {
                assert(inside(bounds(before,0),x));
                assert(covered(before,0,before.len() as int,x));
            } else if covered(after,0,after.len() as int,x-d) {
                let k=choose |k:int| 0<=k<after.len() && #[trigger] inside(bounds(after,k),x-d);
                assert(inside(bounds(before,k+1),x));
                assert(covered(before,0,before.len() as int,x));
            }
        }
    }
}

/// Exactly the leading contiguous bytes, or none if a hole remains.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    requires used<=old(slots).len(), valid(old(slots)@.take(used as int)),empty_tail(old(slots)@,used as int),
    ensures final(slots).len()==old(slots).len(),
        result.0<=used,valid(final(slots)@.take(result.0 as int)),empty_tail(final(slots)@,result.0 as int),
        result.0==0 || final(slots)@[0].hole_size>0,
        if used==0 || old(slots)@[0].hole_size>0 {
            result==(used,0usize) && final(slots)@==old(slots)@
        } else {
            result.0+1==used && result.1==old(slots)@[0].data_size && result.1>0
        },
        forall |x:int| #[trigger] covered(old(slots)@.take(used as int),0,used as int,x)
            <==> (0<=x<result.1 || covered(final(slots)@.take(result.0 as int),0,result.0 as int,x-result.1)),
))]
pub(crate) fn pop_front(slots:&mut [Contig],used:usize)->(usize,usize) {
    if used==0 || slots[0].hole_size>0 {return (used,0);}
    #[cfg(qtcp_verus)] proof_decl! {let ghost before=slots@.take(used as int);}
    let count=slots[0].data_size;
    slots.copy_within(1..used,0);
    slots[used-1]=Contig {hole_size:0,data_size:0};
    #[cfg(qtcp_verus)] proof! {
        assert(slots@.take((used-1) as int)=~=before.skip(1));
        pop_geometry(before,slots@.take((used-1) as int),count as int);
    }
    (used-1,count)
}

#[cfg(qtcp_verus)]
verus! {
    pub proof fn gap_prefix(before:Seq<Contig>,after:Seq<Contig>,size:int,k:int)
        requires before.len()>0,after.len()==before.len(),0<=k<=after.len(),
            0<=size<before[0].hole_size,
            after[0]==(Contig {hole_size:(before[0].hole_size-size) as usize,data_size:before[0].data_size}),
            forall |i:int| 0<i<before.len() ==> #[trigger] after[i]==before[i],
        ensures k>0 ==> prefix(after,k as nat)+size==prefix(before,k as nat)
        decreases k
    {
        if k==1 {
            prefix_step(before,0);
            prefix_step(after,0);
        } else if k>1 {
            gap_prefix(before,after,size,k-1);
            prefix_step(before,k-1);
            prefix_step(after,k-1);
        }
    }
    pub proof fn gap_geometry(before:Seq<Contig>,after:Seq<Contig>,size:int)
        requires valid(before),before.len()>0,after.len()==before.len(),
            0<=size<before[0].hole_size,
            after[0]==(Contig {hole_size:(before[0].hole_size-size) as usize,data_size:before[0].data_size}),
            forall |i:int| 0<i<before.len() ==> #[trigger] after[i]==before[i],
        ensures valid(after),after[0].hole_size>0,
            forall |x:int| #[trigger] covered(before,0,before.len() as int,x)
                <==> covered(after,0,after.len() as int,x-size)
    {
        assert forall |k:int| 0<=k<=after.len() implies 0<=#[trigger] prefix(after,k as nat)<=usize::MAX by {
            gap_prefix(before,after,size,k);
            prefix_monotone(after,0,k);
        }
        assert forall |k:int| 0<=k<after.len() implies (#[trigger] after[k]).data_size>0 && after[k].hole_size>0 by {}
        assert forall |k:int| 0<=k<after.len() implies #[trigger] bounds(after,k)==
            (bounds(before,k).0-size,bounds(before,k).1-size) by {
            gap_prefix(before,after,size,k);
            gap_prefix(before,after,size,k+1);
        }
        assert forall |x:int| #[trigger] covered(before,0,before.len() as int,x)
                <==> covered(after,0,after.len() as int,x-size) by {
            if covered(before,0,before.len() as int,x) {
                let k=choose |k:int| 0<=k<before.len() && #[trigger] inside(bounds(before,k),x);
                assert(inside(bounds(after,k),x-size));
                assert(covered(after,0,after.len() as int,x-size));
            } else if covered(after,0,after.len() as int,x-size) {
                let k=choose |k:int| 0<=k<after.len() && #[trigger] inside(bounds(after,k),x-size);
                assert(inside(bounds(before,k),x));
                assert(covered(before,0,before.len() as int,x));
            }
        }
    }
    pub open spec fn delivery_union(before:Seq<Contig>,after:Seq<Contig>,offset:int,size:int,d:int)->bool {
        forall |x:int| (#[trigger] covered(before,0,before.len() as int,x)||offset<=x<offset+size)
            <==> (0<=x<d || covered(after,0,after.len() as int,x-d))
    }

    pub proof fn compose_delivery(before:Seq<Contig>,inserted:Seq<Contig>,out:Seq<Contig>,offset:int,size:int,d:int)
        requires
            forall |x:int| #[trigger] covered(inserted,0,inserted.len() as int,x) <==>
                (covered(before,0,before.len() as int,x)||offset<=x<offset+size),
            forall |x:int| #[trigger] covered(inserted,0,inserted.len() as int,x) <==>
                (0<=x<d || covered(out,0,out.len() as int,x-d))
        ensures delivery_union(before,out,offset,size,d)
    {
        assert forall |x:int| (#[trigger] covered(before,0,before.len() as int,x)||offset<=x<offset+size)
            <==> (0<=x<d || covered(out,0,out.len() as int,x-d)) by {
                assert(covered(inserted,0,inserted.len() as int,x) <==>
                    (covered(before,0,before.len() as int,x)||offset<=x<offset+size));
                assert(covered(inserted,0,inserted.len() as int,x) <==>
                    (0<=x<d || covered(out,0,out.len() as int,x-d)));
            }
    }

}

/// Add and immediately consume an in-order prefix which cannot create a
/// discontiguous range, even when every range slot is occupied.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    requires tail as int == prefix(old(slots)@.take(used as int), used as nat),
        used<=old(slots).len(),valid(old(slots)@.take(used as int)),empty_tail(old(slots)@,used as int),
    ensures final(slots).len()==old(slots).len(),
        offset==0 && old(slots).len()>0 ==> result.is_some(),
        result.is_none() ==> final(slots)@==old(slots)@,
        result.is_some() ==> result.unwrap().0<=final(slots).len(),
        result.is_some() ==> valid(final(slots)@.take(result.unwrap().0 as int)),
        result.is_some() ==> empty_tail(final(slots)@,result.unwrap().0 as int),
        result.is_some() ==> (result.unwrap().0==0 || final(slots)@[0].hole_size>0),
        result.is_some() ==> delivery_union(old(slots)@.take(used as int),
            final(slots)@.take(result.unwrap().0 as int),offset as int,size as int,result.unwrap().1 as int),
))]
#[cfg_attr(qtcp_verus, verifier::rlimit(40))]
pub(crate) fn insert_then_pop(
    slots: &mut [Contig],
    used: usize,
    tail: usize,
    offset: usize,
    size: usize,
) -> Option<(usize, usize)> {
    #[cfg(qtcp_verus)] proof_decl! {let ghost before=slots@.take(used as int);}
    if used==0 && offset==0 {
        return Some((0,size));
    }
    if used>0 && offset==0 && size<slots[0].hole_size {
        slots[0].hole_size-=size;
        #[cfg(qtcp_verus)] proof! {
            gap_geometry(before,slots@.take(used as int),size as int);
            assert(delivery_union(before,slots@.take(used as int),offset as int,size as int,size as int));
        }
        return Some((used,size));
    }
    let Some(n) = insert(slots, used, tail, offset, size) else {
        return None;
    };
    #[cfg(qtcp_verus)] proof_decl! {let ghost inserted=slots@.take(n as int);}
    let result=pop_front(slots,n);
    #[cfg(qtcp_verus)] proof! {
        let out=slots@.take(result.0 as int);
        assert(result.0<=slots.len());
        assert(before.len()==used);
        assert(out.len()==result.0);
        assert(valid(out));
        assert(result.0==0 || slots@[0].hole_size>0);
        compose_delivery(before,inserted,out,offset as int,size as int,result.1 as int);
    }
    Some(result)
}

#[cfg(qtcp_verus)]
verus! {
    pub open spec fn reportable(r:(int,int),limit:int)->bool {
        0<r.0<r.1<=limit && r.1<=i32::MAX
    }
    pub open spec fn preferred(r:(int,int),hint:Option<u32>)->bool {
        match hint {Some(h)=>inside(r,h as int),None=>false}
    }
    pub open spec fn available(s:Seq<Contig>,i:int,limit:int)->bool {
        reportable(bounds(s,i),limit)
    }
    pub open spec fn wanted(s:Seq<Contig>,i:int,limit:int,hint:Option<u32>)->bool {
        available(s,i,limit) && preferred(bounds(s,i),hint)
    }
}

/// First reportable block. A zero-offset range cannot be reported; all
/// following ranges have positive gaps. If the first eligible candidate
/// exceeds the upper bound, every later interval exceeds it as well.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    requires valid(spans@),
    ensures match result {
        Some((i,a,b))=>i<spans.len() && bounds(spans@,i as int)==(a as int,b as int)
            && available(spans@,i as int,limit as int)
            && (forall |j:int| 0<=j<i ==> !#[trigger] available(spans@,j,limit as int)),
        None=>forall |j:int| 0<=j<spans.len() ==> !#[trigger] available(spans@,j,limit as int),
    },
))]
fn first_report(spans:&[Contig],limit:usize)->Option<(usize,usize,usize)> {
    if spans.is_empty(){return None;}
    let (i,base)=if spans[0].hole_size==0 {(1,spans[0].data_size)}else{(0,0)};
    #[cfg(qtcp_verus)] proof! {
        prefix_step(spans@,0);
        assert(base as int==prefix(spans@,i as nat));
        assert forall |j:int| 0<=j<i implies !#[trigger] available(spans@,j,limit as int) by {
            assert(j==0);
            assert(bounds(spans@,j).0==0);
        }
    }
    if i==spans.len() {return None;}
    let a=range_start(spans,i,base);
    let b=a+spans[i].data_size;
    #[cfg(qtcp_verus)] proof! {prefix_step(spans@,i as int);assert(a>0);}
    if b>limit || b>i32::MAX as usize {
        #[cfg(qtcp_verus)] proof! {
            assert forall |j:int| 0<=j<spans.len() implies !#[trigger] available(spans@,j,limit as int) by {
                if j>=i {
                    if j>i {separated(spans@,i as int,j);prefix_step(spans@,j);}
                }
            }
        }
        return None;
    }
    Some((i,a,b))
}

/// Use one relative scan to locate the triggering byte. The hot search
/// subtracts complete ranges, and checks/report bounds only at the result.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    requires tail as int == prefix(spans@, spans.len() as nat),
        valid(spans@),
    ensures match result {
        Some((i,a,b))=>
            i<spans.len() && bounds(spans@,i as int)==(a as int,b as int)
            && reportable((a as int,b as int),limit as int)
            && (preferred((a as int,b as int),hint) ||
                (forall |j:int| 0<=j<spans.len() ==> !#[trigger] wanted(spans@,j,limit as int,hint)))
            && (!preferred((a as int,b as int),hint) ==>
                (forall |j:int| 0<=j<i ==> !#[trigger] available(spans@,j,limit as int))),
        None=>forall |j:int| 0<=j<spans.len() ==> !#[trigger] available(spans@,j,limit as int),
    },
))]
#[cfg_attr(qtcp_verus, verifier::rlimit(40))]
fn select_offsets(
    spans: &[Contig],
    tail: usize,
    hint: Option<u32>,
    limit: usize,
) -> Option<(usize, usize, usize)> {
    let Some(fallback)=first_report(spans,limit) else {return None;};
    let Some(h)=hint else {return Some(fallback);};
    let h=h as usize;
    if h>=limit || h>i32::MAX as usize || h<fallback.1 {
        #[cfg(qtcp_verus)] proof! {
            assert forall |j:int| 0<=j<spans.len() implies !#[trigger] wanted(spans@,j,limit as int,hint) by {
                if h<fallback.1 {
                    if j<fallback.0 {assert(!available(spans@,j,limit as int));}
                    else if j>fallback.0 {separated(spans@,fallback.0 as int,j);}
                }
            }
        }
        return Some(fallback);
    }
    if h<fallback.2 {
        return Some(fallback);
    }
    let (start, base) = seek(spans, tail, h);
    let (mut i, mut remaining) = if start > fallback.0 {
        (start, h - base)
    } else {
        (fallback.0 + 1, h - fallback.2)
    };
    #[cfg(qtcp_verus)] proof! {
        assert forall |j:int| 0<=j<i implies !#[trigger] wanted(spans@,j,limit as int,hint) by {
            if j<fallback.0 {assert(!available(spans@,j,limit as int));}
        }
    }
    #[cfg_attr(qtcp_verus, verus_spec(
        invariant valid(spans@),i<=spans.len(),remaining<=h,
            h as int-remaining==prefix(spans@,i as nat),
            forall |j:int| 0<=j<i ==> !#[trigger] wanted(spans@,j,limit as int,hint),
            fallback.0<spans.len(),bounds(spans@,fallback.0 as int)==(fallback.1 as int,fallback.2 as int),
            available(spans@,fallback.0 as int,limit as int),
            forall |j:int| 0<=j<fallback.0 ==> !#[trigger] available(spans@,j,limit as int),
            hint==Some(h as u32),h<=u32::MAX as usize,
        decreases spans.len()-i,
    ))]
    while i<spans.len() && range_size(spans,i)<=remaining {
        #[cfg(qtcp_verus)] proof! {
            prefix_step(spans@,i as int);
            assert(bounds(spans@,i as int).1<=h);
            assert(!wanted(spans@,i as int,limit as int,hint));
        }
        remaining-=range_size(spans,i);
        i+=1;
    }
    if i<spans.len() {
        let base=h-remaining;
        let a=range_start(spans,i,base);
        let b=a+spans[i].data_size;
        #[cfg(qtcp_verus)] proof! {prefix_step(spans@,i as int);}
        if a>0 && a<=h && b<=limit && b<=i32::MAX as usize {
            return Some((i,a,b));
        }
        #[cfg(qtcp_verus)] proof! {
            assert(!wanted(spans@,i as int,limit as int,hint));
            assert forall |j:int| i<j<spans.len() implies !#[trigger] wanted(spans@,j,limit as int,hint) by {
                separated(spans@,i as int,j);
                assert(bounds(spans@,i as int).1>h);
            }
        }
    }
    #[cfg(qtcp_verus)] proof! {
        assert forall |j:int| 0<=j<spans.len() implies !#[trigger] wanted(spans@,j,limit as int,hint) by {}
    }
    Some(fallback)
}

/// Build the actual wire range from the receiver's cumulative ACK and one
/// admitted assembler block. Sequence positions are relative to the ACK,
/// never ordered as unsigned absolute wire numbers.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    requires tail as int == prefix(spans@, spans.len() as nat),
        valid(spans@),
    ensures match result {
        Some((a,b))=>exists |i:int| 0<=i<spans.len()
            && reportable(#[trigger] bounds(spans@,i),limit as int)
            && (a as int-ack as int)%4294967296==bounds(spans@,i).0
            && (b as int-ack as int)%4294967296==bounds(spans@,i).1,
        None=>forall |i:int| 0<=i<spans.len() ==> !#[trigger] available(spans@,i,limit as int),
    },
))]
pub(crate) fn sack_report(
    spans: &[Contig],
    tail: usize,
    ack: u32,
    last: Option<u32>,
    limit: usize,
) -> Option<(u32, u32)> {
    let hint=match last {Some(last)=>Some(last.wrapping_sub(ack)),None=>None};
    let Some((i, a, b)) = select_offsets(spans, tail, hint, limit) else {
        return None;
    };
    let left=ack.wrapping_add(a as u32);
    let right=ack.wrapping_add(b as u32);
    let _=i;
    #[cfg(qtcp_verus)] proof! {
        assert((left as int-ack as int)%4294967296==a);
        assert((right as int-ack as int)%4294967296==b);
        assert(reportable(bounds(spans@,i as int),limit as int));
    }
    Some((left,right))
}

/// Is there admitted data beyond the proposed end of the stream?
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    requires valid(spans@),
    ensures result <==> prefix(spans@,spans.len() as nat)>offset,
))]
pub(crate) fn has_data_after(spans:&[Contig],offset:usize)->bool {
    let mut i=0;
    let mut remaining=offset;
    #[cfg_attr(qtcp_verus, verus_spec(
        invariant valid(spans@),i<=spans.len(),remaining<=offset,
            offset as int-remaining==prefix(spans@,i as nat),
        decreases spans.len()-i,
    ))]
    while i<spans.len() {
        let n=range_size(spans,i);
        #[cfg(qtcp_verus)] proof! {prefix_step(spans@,i as int);}
        if n>remaining {
            #[cfg(qtcp_verus)] proof! {prefix_monotone(spans@,i as int+1,spans.len() as int);}
            return true;
        }
        remaining-=n;
        i+=1;
    }
    false
}

// Walk only the previously unreceived portions of an incoming interval.
// The normal receive path uses these exact ranges when writing into the
// receive ring before committing newly admitted receipt metadata.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(
    requires tail as int == prefix(spans@, spans.len() as nat),
        valid(spans@),left<=right,
        forall |lo:usize,hi:usize| left<=lo<hi<=right ==> cb.requires((lo,hi)),
))]
#[cfg_attr(qtcp_verus, verifier::rlimit(100))]
pub fn visit_missing<F: FnMut(usize, usize)>(
    spans: &[Contig],
    tail: usize,
    left: usize,
    right: usize,
    mut cb: F,
) {
    let (mut i, mut pos) = seek(spans, tail, left);
    let mut cursor = left;
    #[cfg(qtcp_verus)] proof_decl! {
        let ghost mut written:ISet<int>=ISet::empty();
    }
    #[cfg_attr(qtcp_verus,verus_spec(
        invariant valid(spans@),left<=cursor<=right,i<=spans.len(),
            pos as int==prefix(spans@,i as nat),
            cursor as int==if pos<left {left as int}else if pos>right {right as int}else{pos as int},
            forall |lo:usize,hi:usize| left<=lo<hi<=right ==> cb.requires((lo,hi)),
            forall |x:int| #[trigger] written.contains(x) <==>
                left<=x<cursor && !covered(spans@,0,i as int,x),
        decreases spans.len()-i,
    ))]
    while i<spans.len() && cursor<right {
        let start=range_start(spans,i,pos);
        let end=pos+range_size(spans,i);
        let gap_end=cursor.max(right.min(start));
        let next=gap_end.max(right.min(end));
        #[cfg(qtcp_verus)] proof! {
            assert(cursor as int==if pos<left {left as int}else{pos as int});
            assert(end as int==bounds(spans@,i as int).1);
            assert(start as int==bounds(spans@,i as int).0);
            assert forall |x:int| cursor<=x<gap_end implies !covered(spans@,0,spans.len() as int,x) by {
                if covered(spans@,0,spans.len() as int,x) {
                    let k=choose |k:int| 0<=k<spans.len() && #[trigger] inside(bounds(spans@,k),x);
                    if k<i {separated(spans@,k,i as int);prefix_monotone(spans@,(k+1) as int,i as int);}
                    else if k>i {separated(spans@,i as int,k);}
                    assert(false);
                }
            }
        }
        if gap_end>cursor {
            cb(cursor,gap_end);
            #[cfg(qtcp_verus)] proof! {
                written=written.union(ISet::new(|x:int| cursor<=x<gap_end));
            }
        }
        #[cfg(qtcp_verus)] proof! {
            assert forall |x:int| #[trigger] written.contains(x) <==>
                left<=x<next && !covered(spans@,0,i as int+1,x) by {
                covered_append(spans@,0,i as int,x);
                if x<cursor {
                    if x>=left {
                        assert(cursor==pos);
                        assert(x<start);
                    }
                } else if cursor<=x<gap_end {
                    assert(!covered(spans@,0,i as int,x)) by {
                        if covered(spans@,0,i as int,x) {
                            let k=choose |k:int| 0<=k<i && #[trigger] inside(bounds(spans@,k),x);
                            prefix_monotone(spans@,k+1,i as int);
                            assert(false);
                        }
                    }
                } else if gap_end<=x<next {
                    assert(inside(bounds(spans@,i as int),x));
                }
            }
        }
        cursor=next;
        pos=end;
        i+=1;
    }
    if cursor<right {
        #[cfg(qtcp_verus)] proof! {
            assert(i==spans.len());
            assert(cursor>=pos);
            assert forall |x:int| cursor<=x<right implies !covered(spans@,0,spans.len() as int,x) by {
                if covered(spans@,0,spans.len() as int,x) {
                    let k=choose |k:int| 0<=k<spans.len() && #[trigger] inside(bounds(spans@,k),x);
                    prefix_monotone(spans@,k+1,i as int);
                    assert(false);
                }
            }
        }
        cb(cursor,right);
        #[cfg(qtcp_verus)] proof! {written=written.union(ISet::new(|x:int|cursor<=x<right));}
        cursor=right;
    }
    #[cfg(qtcp_verus)] proof! {
        assert forall |x:int| #[trigger] written.contains(x) <==>
            left<=x<right && !covered(spans@,0,spans.len() as int,x) by {
            if i<spans.len() {
                assert(cursor==right);
                if left<=x<right && covered(spans@,0,spans.len() as int,x)&&!covered(spans@,0,i as int,x) {
                    assert(left<right);
                    assert(pos>=right);
                    let k=choose |k:int| 0<=k<spans.len() && #[trigger] inside(bounds(spans@,k),x);
                    assert(k>=i);
                    prefix_monotone(spans@,i as int,k);
                    assert(false);
                }
            }
        }
    }
}

#[cfg(qtcp_verus)]
verus! {
    pub proof fn last_byte(s: Seq<Contig>, x: int)
        requires valid(s)
        ensures
            covered(s, 0, s.len() as int, x) ==> 0 <= x < prefix(s, s.len()),
            0 < prefix(s, s.len()) && x == prefix(s, s.len()) - 1 ==> covered(s, 0, s.len() as int, x),
    {
        if covered(s, 0, s.len() as int, x) {
            let k = choose |k:int| 0 <= k < s.len() && #[trigger] inside(bounds(s,k), x);
            prefix_monotone(s, k+1, s.len() as int);
        }
        if prefix(s, s.len()) > 0 {
            assert(s.len() > 0);
            let k = s.len() - 1;
            prefix_step(s, k);
            assert(s[k].data_size > 0);
            if x == prefix(s, s.len()) - 1 {
                assert(inside(bounds(s,k), x));
            }
        }
    }

    // The last byte of the union may have been delivered or still be
    // buffered. Both cases yield the same new relative right edge.
    pub proof fn tail_after_delivery(before: Seq<Contig>, after: Seq<Contig>, offset: int, size: int, d: int)
        requires valid(before), valid(after), offset >= 0, size >= 0, d >= 0,
            delivery_union(before, after, offset, size, d)
        ensures prefix(after, after.len()) + d ==
            if size > 0 && offset + size > prefix(before, before.len()) {
                offset + size
            } else { prefix(before, before.len()) },
    {
        let old_end = prefix(before, before.len());
        let end = if size > 0 && offset + size > old_end { offset + size } else { old_end };
        let new_end = prefix(after, after.len()) + d;
        prefix_monotone(before, 0, before.len() as int);
        prefix_monotone(after, 0, after.len() as int);
        assert(old_end >= 0);
        assert(prefix(after, after.len()) >= 0);
        if end > new_end {
            let x = end - 1;
            last_byte(before, x);
            last_byte(after, x-d);
            assert(covered(before, 0, before.len() as int, x) || offset <= x < offset + size);
            assert(false);
        }
        if new_end > end {
            let x = new_end - 1;
            last_byte(before, x);
            last_byte(after, x-d);
            assert(0 <= x < d || covered(after, 0, after.len() as int, x-d));
            assert(false);
        }
    }
}
