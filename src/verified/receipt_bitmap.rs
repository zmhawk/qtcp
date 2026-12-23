//! Partial-byte delivery accounting used by the live delivery journal.
#![cfg_attr(qtcp_verus, feature(proc_macro_hygiene))]
#[cfg(qtcp_verus)]
use vstd::prelude::*;

#[cfg(qtcp_verus)]
verus! {
    proof fn count_bound(word:u64,n:int)
        requires 0<=n<=64, n<64 ==> word>>(n as u64)==0,
        ensures vstd::bits::nat_count_ones(word as nat)<=n,
        decreases n,
    {
        if n==0 {
            assert(word==0) by(bit_vector) requires word>>0u64==0;
        } else {
            let rest=word>>1u64;
            let b=(n-1) as u64;
            if n==64 {
                assert(rest>>b==0) by(bit_vector) requires rest==word>>1u64,b==63;
            } else {
                assert(rest>>b==0) by(bit_vector) requires rest==word>>1u64,b<63,word>>(b+1)==0;
            }
            count_bound(rest,n-1);
            assert(rest==word/2u64) by(bit_vector) requires rest==word>>1u64;
            assert(rest as nat==word as nat/2);
            assert(vstd::bits::nat_count_ones(word as nat)
                ==word as nat%2+vstd::bits::nat_count_ones(rest as nat));
        }
    }
}

#[inline]
#[cfg_attr(qtcp_verus, verus_spec(mask =>
    requires 0<span<=64, off<64, off as int+span as int<=64,
    ensures forall |bit:u64| bit<64 ==>
        (((#[trigger] (mask>>bit))&1u64)==1u64 <==> off<=bit<off as int+span as int),
))]
fn range_mask(off:usize,span:usize)->u64 {
    let mask=(u64::MAX>>(64-span))<<off;
    #[cfg(qtcp_verus)]
    proof! {
        assert forall |bit:u64| bit<64 implies
            (((#[trigger] (mask>>bit))&1u64)==1u64 <==> off<=bit<off as int+span as int) by {
                assert((((mask>>bit)&1u64)==1u64) == (off as u64<=bit && bit<(off+span) as u64)) by(bit_vector)
                    requires 0<span<=64,off<64,off as int+span as int<=64,bit<64,
                        mask==(u64::MAX>>((64-span) as usize))<<off;
            }
    }
    mask
}

/// Add the exact requested byte positions to one bitmap word and charge
/// only newly set bits. Repeated or overlapping receipts cannot earn
/// duplicate credit, and unrelated byte positions remain unchanged.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    requires 0<span<=64, off<64, off as int+span as int<=64,
    ensures
        forall |bit:u64| bit<64 ==>
            (((#[trigger] (result.0>>bit))&1u64)==1u64
            <==> (((old>>bit)&1u64)==1u64 || off<=bit<off as int+span as int)),
        result.1 as nat==vstd::bits::nat_count_ones((result.0 & !old) as nat),
        result.1<=64,
))]
pub fn add_word(old:u64,off:usize,span:usize)->(u64,u32) {
    let mask=range_mask(off,span);
    let fresh=mask & !old;
    let count=fresh.count_ones();
    let updated=old | mask;
    #[cfg(qtcp_verus)]
    proof! {
        assert(fresh==updated & !old) by(bit_vector)
            requires fresh==mask & !old, updated==old | mask;
        vstd::std_specs::bits::axiom_u64_count_ones(fresh);
        assert(count==fresh.count_ones());
        count_bound(fresh,64);
        assert(vstd::bits::nat_count_ones(fresh as nat)<=64);
        assert(fresh.count_ones()==vstd::bits::nat_count_ones(fresh as nat) as u32);
        assert(count as nat==vstd::bits::nat_count_ones(fresh as nat));
        assert forall |bit:u64| bit<64 implies
            (((#[trigger] (updated>>bit))&1u64)==1u64
            <==> (((old>>bit)&1u64)==1u64 || off<=bit<off as int+span as int)) by {
            assert((((mask>>bit)&1u64)==1u64 <==> off<=bit<off as int+span as int));
            assert((((updated>>bit)&1u64)==1u64) == ((((old>>bit)&1u64)==1u64) || (((mask>>bit)&1u64)==1u64))) by(bit_vector)
                requires updated==old | mask,bit<64;
        }
    }
    (updated,count)
}

/// Query exactly the same bit interval; no receipt can be invented by
/// comparing only the number of set bits in an arbitrary word.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    requires 0<span<=64, off<64, off as int+span as int<=64,
    ensures result == (forall |bit:u64| off<=bit<off as int+span as int ==>
        ((#[trigger] (word>>bit))&1u64)==1u64),
))]
pub fn contains_word(word:u64,off:usize,span:usize)->bool {
    let mask=range_mask(off,span);
    let result=word & mask==mask;
    #[cfg(qtcp_verus)]
    proof! {
        if result {
            assert forall |bit:u64| off<=bit<off as int+span as int implies
                ((#[trigger] (word>>bit))&1u64)==1u64 by {
                assert(bit<64);
                assert(((mask>>bit)&1u64)==1u64);
                assert(((word>>bit)&1u64)==1u64) by(bit_vector)
                    requires word & mask==mask,bit<64,((mask>>bit)&1u64)==1u64;
            }
        } else {
            let missing=mask & !word;
            assert(missing!=0) by(bit_vector) requires word & mask!=mask,missing==mask & !word;
            let bit=missing.trailing_zeros() as u64;
            vstd::std_specs::bits::axiom_u64_trailing_zeros(missing);
            assert(bit<64);
            assert(((missing>>bit)&1u64)==1u64);
            assert(((mask>>bit)&1u64)==1u64 && ((word>>bit)&1u64)==0u64) by(bit_vector)
                requires missing==mask & !word,bit<64,((missing>>bit)&1u64)==1u64;
            assert(off<=bit<off as int+span as int);
        }
    }
    result
}

#[cfg(test)]
#[test]
fn all_word_ranges_match_independent_bit_oracle() {
    for initial in [0,u64::MAX,0x5555555555555555,0xabcdef7585920ae1] {
        for off in 0..64 {
            for span in 1..=64-off {
                let (next,fresh)=add_word(initial,off,span);
                let mut oracle=initial;
                let mut expected=0;
                for bit in off..off+span {
                    if (oracle>>bit)&1==0 {expected+=1;oracle|=1<<bit;}
                }
                assert_eq!((next,fresh),(oracle,expected));
                assert_eq!(contains_word(initial,off,span),expected==0);
                assert!(contains_word(next,off,span));
                assert_eq!(add_word(next,off,span),(next,0));
            }
        }
    }
}

#[cfg(qtcp_verus)]
verus! {
    pub open spec fn fresh_prefix(old:Seq<u64>, new:Seq<u64>, n:nat)->nat
        decreases n,
    {
        if n==0 {0} else {
            fresh_prefix(old,new,(n-1) as nat)
                + vstd::bits::nat_count_ones((new[n as int-1] & !old[n as int-1]) as nat)
        }
    }

    proof fn prefix_stable(old:Seq<u64>,a:Seq<u64>,b:Seq<u64>,n:nat)
        requires n<=old.len(), n<=a.len(), n<=b.len(),
            forall |i:int| 0<=i<n ==> #[trigger] a[i]==b[i],
        ensures fresh_prefix(old,a,n)==fresh_prefix(old,b,n),
        decreases n,
    {
        if n!=0 {prefix_stable(old,a,b,(n-1) as nat);}
    }
}

/// Cover a whole byte interval, across word boundaries. Each word is
/// visited once and its fresh bits contribute once to the returned count.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    requires a<=b, b as int<=old(words).len() as int*64,
        old(words).len()<=usize::MAX/64,
    ensures final(words).len()==old(words).len(),
        result as nat==fresh_prefix(old(words)@,final(words)@,old(words).len() as nat),
        forall |i:int,bit:u64| 0<=i<old(words).len() && bit<64 ==>
            (((#[trigger] (final(words)@[i]>>bit))&1u64)==1u64
            <==> (((old(words)@[i]>>bit)&1u64)==1u64 || a<=i*64+bit<b)),
))]
#[cfg_attr(qtcp_verus, verifier::rlimit(40))]
pub fn cover_range(words:&mut [u64],a:usize,b:usize)->u64 {
    #[cfg(qtcp_verus)] proof_decl! {let ghost before=words@;}
    let mut at=a;
    let mut fresh=0u64;
    // Track the prefix by the number of words touched (including a final
    // partial word); untouched words are unchanged on either side.
    let mut idx=a/64;
    #[cfg(qtcp_verus)] proof! {
        prefix_stable(before,before,words@,idx as nat);
        unchanged_prefix(before,idx as nat);
    }
    #[cfg_attr(qtcp_verus, verus_spec(
        invariant words.len()==before.len(), words.len()<=usize::MAX/64,
            a<=at<=b, b as int<=words.len() as int*64,
            idx<=words.len(), idx>=a/64,
            (at==b || idx==at/64),
            idx==a/64 ==> at==a,
            idx!=a/64 ==> at==(idx as int)*64 || (at==b && (idx as int-1)*64<at<=idx as int*64),
            fresh as int<=idx as int*64,
            fresh as nat==fresh_prefix(before,words@,idx as nat),
            forall |i:int| idx<=i<words.len() ==> #[trigger] words@[i]==before[i],
            forall |i:int,bit:u64| 0<=i<idx && bit<64 ==>
                (((#[trigger] (words@[i]>>bit))&1u64)==1u64
                <==> (((before[i]>>bit)&1u64)==1u64 || a<=i*64+bit<at)),
        decreases b-at,
    ))]
    while at<b {
        let off=at%64;
        let span=(64-off).min(b-at);
        #[cfg(qtcp_verus)] proof_decl! {let ghost prev=words@; let ghost old_at=at;}
        let (updated,added)=add_word(words[idx],off,span);
        words[idx]=updated;
        #[cfg(qtcp_verus)] proof! {
            prefix_stable(before,prev,words@,idx as nat);
            assert(words@[idx as int]==updated);
            assert(prev[idx as int]==before[idx as int]);
            assert(fresh_prefix(before,words@,(idx+1) as nat)
                ==fresh_prefix(before,words@,idx as nat)+added);
        }
        fresh+=u64::from(added);
        at+=span;
        idx+=1;
        #[cfg(qtcp_verus)] proof! {
            assert forall |i:int,bit:u64| 0<=i<idx && bit<64 implies
                (((#[trigger] (words@[i]>>bit))&1u64)==1u64
                <==> (((before[i]>>bit)&1u64)==1u64 || a<=i*64+bit<at)) by {
                if i==idx as int-1 {
                    assert(i*64+off==old_at);
                    assert(i*64+bit<at <==> bit<off as int+span);
                    if old_at!=a {assert(off==0);}
                } else {
                    assert(words@[i]==prev[i]);
                    assert(i*64+bit<old_at);
                }
            }
        }
    }
    #[cfg(qtcp_verus)] proof! {
        unchanged_suffix(before,words@,idx as nat,words.len() as nat);
        assert forall |i:int,bit:u64| 0<=i<words.len() && bit<64 implies
            (((#[trigger] (words@[i]>>bit))&1u64)==1u64
            <==> (((before[i]>>bit)&1u64)==1u64 || a<=i*64+bit<b)) by {
            if i>=idx {assert(words@[i]==before[i]); assert(!(a<=i*64+bit<b));}
        }
    }
    fresh
}

#[cfg(qtcp_verus)]
verus! {
    proof fn unchanged_prefix(a:Seq<u64>,n:nat)
        requires n<=a.len(),
        ensures fresh_prefix(a,a,n)==0,
        decreases n,
    {
        if n!=0 {
            unchanged_prefix(a,(n-1) as nat);
            let x=a[n as int-1];
            assert(x & !x==0u64) by(bit_vector);
        }
    }
    proof fn unchanged_suffix(a:Seq<u64>,b:Seq<u64>,start:nat,n:nat)
        requires start<=n<=a.len(), n<=b.len(),
            forall |i:int| start<=i<n ==> #[trigger] b[i]==a[i],
        ensures fresh_prefix(a,b,n)==fresh_prefix(a,b,start),
        decreases n-start,
    {
        if n>start {
            unchanged_suffix(a,b,start,(n-1) as nat);
            let x=a[n as int-1]; let y=b[n as int-1];
            assert(x==y);
            assert(y & !x==0u64) by(bit_vector) requires x==y;
        }
    }
}

#[cfg(test)]
#[test]
fn cross_word_coverage_matches_byte_oracle() {
    let initial=[0x0123456789abcdef,u64::MAX,0,0x5555555555555555];
    for a in 0..=256 {
        for b in a..=256 {
            let mut words=initial;
            let mut expected=initial;
            let mut count=0;
            for i in a..b {
                let mask=1u64<<(i%64);
                if expected[i/64]&mask==0 {count+=1;expected[i/64]|=mask;}
            }
            assert_eq!(cover_range(&mut words,a,b),count);
            assert_eq!(words,expected);
            assert_eq!(cover_range(&mut words,a,b),0);
        }
    }
}
