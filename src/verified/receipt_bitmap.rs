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
