//! Actual SACK option packing in network byte order.
#![cfg_attr(qtcp_verus, feature(proc_macro_hygiene))]
#[cfg(qtcp_verus)]
use vstd::prelude::*;

#[cfg(qtcp_verus)]
verus! {
    pub open spec fn count_prefix(r:Seq<Option<(u32,u32)>>,n:nat)->nat
        decreases n
    {
        if n==0 {0} else {count_prefix(r,(n-1) as nat)+if r[n as int-1].is_some(){1nat}else{0nat}}
    }
    pub proof fn count_step(r:Seq<Option<(u32,u32)>>,n:int)
        requires 0<=n<r.len()
        ensures count_prefix(r,(n+1) as nat)==count_prefix(r,n as nat)+if r[n].is_some(){1nat}else{0nat}
    {}
    pub proof fn count_bound(r:Seq<Option<(u32,u32)>>,a:int,b:int)
        requires 0<=a<=b<=r.len()
        ensures count_prefix(r,a as nat)<=count_prefix(r,b as nat)<=count_prefix(r,a as nat)+b-a
        decreases b-a
    {
        if a<b {
            count_bound(r,a,b-1);
            count_step(r,b-1);
        }
    }
    pub open spec fn be32(s:Seq<u8>,p:int)->int {
        s[p] as int*16777216+s[p+1] as int*65536+s[p+2] as int*256+s[p+3] as int
    }
}

#[inline(always)]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    ensures result as int==2+8*count_prefix(ranges@,3),
        2<=result<=26,
))]
pub(crate) fn sack_option_len(ranges:&[Option<(u32,u32)>;3])->usize {
    let n0=if ranges[0].is_some(){1}else{0};
    let n1=if ranges[1].is_some(){1}else{0};
    let n2=if ranges[2].is_some(){1}else{0};
    #[cfg(qtcp_verus)] proof! {
        count_step(ranges@,0);
        count_step(ranges@,1);
        count_step(ranges@,2);
    }
    2+8*(n0+n1+n2)
}

#[inline(always)]
#[cfg_attr(qtcp_verus, verus_spec(
    requires pos<=old(dst).len(), old(dst).len()-pos>=4,
    ensures final(dst).len()==old(dst).len(),be32(final(dst)@,pos as int)==value,
        forall |i:int| 0<=i<old(dst).len() && (i<pos || i>=pos+4) ==> #[trigger] final(dst)@[i]==old(dst)@[i],
))]
fn write_be32(dst:&mut [u8],pos:usize,value:u32) {
    let q1=value/256;
    let q2=q1/256;
    let q3=q2/256;
    let a=q3 as u8;
    let b=(q2%256) as u8;
    let c=(q1%256) as u8;
    let d=(value%256) as u8;
    #[cfg(qtcp_verus)] proof! {
        assert(q3<=255);
        assert(value as int==q1 as int*256+d as int);
        assert(q1 as int==q2 as int*256+c as int);
        assert(q2 as int==a as int*256+b as int);
        assert(value as int==a as int*16777216+b as int*65536+c as int*256+d as int);
    }
    dst[pos..pos+4].copy_from_slice(&[a,b,c,d]);
}

/// Dense packing: absent entries never write bytes, and every present
/// entry occupies one distinct eight-byte block in its original order.
#[inline(always)]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    requires old(dst).len() as int>=2+8*count_prefix(ranges@,3),
    ensures result as int==2+8*count_prefix(ranges@,3),final(dst).len()==old(dst).len(),
        final(dst)@[0]==5,final(dst)@[1] as int==result,
        forall |i:int| 0<=i<3 && (#[trigger] ranges@[i]).is_some() ==>
            be32(final(dst)@,2+8*count_prefix(ranges@,i as nat) as int)==ranges@[i].unwrap().0
            && be32(final(dst)@,6+8*count_prefix(ranges@,i as nat) as int)==ranges@[i].unwrap().1,
        forall |p:int| result<=p<old(dst).len() ==> #[trigger] final(dst)@[p]==old(dst)@[p],
))]
#[cfg_attr(qtcp_verus, verifier::rlimit(40))]
pub(crate) fn emit_sack(dst:&mut [u8],ranges:&[Option<(u32,u32)>;3])->usize {
    let length=sack_option_len(ranges);
    dst[0]=5;
    dst[1]=length as u8;
    let mut i=0;
    let mut pos=2;
    #[cfg(qtcp_verus)] proof_decl! {let ghost original=dst@;}
    #[cfg_attr(qtcp_verus, verus_spec(
        invariant i<=3,pos as int==2+8*count_prefix(ranges@,i as nat),pos<=length<=dst.len(),
            length as int==2+8*count_prefix(ranges@,3),dst.len()==original.len(),
            dst@[0]==5,dst@[1] as int==length,
            forall |k:int| 0<=k<i && (#[trigger] ranges@[k]).is_some() ==>
                be32(dst@,2+8*count_prefix(ranges@,k as nat) as int)==ranges@[k].unwrap().0
                && be32(dst@,6+8*count_prefix(ranges@,k as nat) as int)==ranges@[k].unwrap().1,
            forall |p:int| pos<=p<dst.len() ==> #[trigger] dst@[p]==original[p],
        decreases 3-i,
    ))]
    while i<3 {
        #[cfg(qtcp_verus)] proof! {count_step(ranges@,i as int);count_bound(ranges@,i as int+1,3);}
        if let Some((a,b))=ranges[i] {
            #[cfg(qtcp_verus)] proof_decl! {let ghost prior=dst@;}
            write_be32(dst,pos,a);
            write_be32(dst,pos+4,b);
            #[cfg(qtcp_verus)] proof! {
                assert forall |k:int| 0<=k<i && (#[trigger] ranges@[k]).is_some() implies
                    be32(dst@,2+8*count_prefix(ranges@,k as nat) as int)==ranges@[k].unwrap().0
                    && be32(dst@,6+8*count_prefix(ranges@,k as nat) as int)==ranges@[k].unwrap().1 by {
                    count_step(ranges@,k);
                    count_bound(ranges@,k+1,i as int);
                    let p=2+8*count_prefix(ranges@,k as nat) as int;
                    assert(p+8<=pos);
                    assert(be32(dst@,p)==be32(prior,p));
                    assert(be32(dst@,p+4)==be32(prior,p+4));
                }
            }
            pos+=8;
        }
        i+=1;
    }
    length
}

#[inline(always)]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    requires pos<=src.len(),src.len()-pos>=4,
    ensures result as int==be32(src@,pos as int),
))]
fn read_be32(src:&[u8],pos:usize)->u32 {
    let bytes=&src[pos..pos+4];
    bytes[0] as u32*16777216+bytes[1] as u32*65536+bytes[2] as u32*256+bytes[3] as u32
}

#[inline(always)]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    requires data.len()%8==0, i<3,
    ensures result==if i as int*8<data.len() {
        Some((be32(data@,i as int*8) as u32,be32(data@,i as int*8+4) as u32))
    } else {None},
))]
fn parse_block(data:&[u8],i:usize)->Option<(u32,u32)> {
    let pos=i*8;
    if pos<data.len() {
        #[cfg(qtcp_verus)] proof! {assert(pos+8<=data.len());}
        Some((read_be32(data,pos),read_be32(data,pos+4)))
    } else {None}
}

/// Read at most the three supported blocks, in wire order. Invalid
/// option lengths are rejected by the TCP option parser before this call.
#[inline(always)]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    requires data.len()%8==0,
    ensures forall |i:int| 0<=i<3 ==> (#[trigger] result@[i])==
        (if i*8<data.len() {
            Some((be32(data@,i*8) as u32,be32(data@,i*8+4) as u32))
        } else {None}),
))]
pub(crate) fn parse_sack(data:&[u8])->[Option<(u32,u32)>;3] {
    [parse_block(data,0),parse_block(data,1),parse_block(data,2)]
}
