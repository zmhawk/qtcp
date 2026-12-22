//! Executable RACK bitmap primitives. Verification preserves the existing
//! hardware bit scans and single-word operations; the proof is erased.
#[cfg(qtcp_verus)]
use vstd::prelude::*;
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(mask =>
    ensures forall |bit:u64| bit < 64 ==> ((#[trigger] (mask >> bit)) & 1u64 == 1u64 <==> bit < n as u64)
))]
pub fn low_mask(n: usize) -> u64 {
    let mask = if n == 0 { 0 } else if n < 64 {
        let shifted = 1u64 << n;
        #[cfg(qtcp_verus)]
    proof! { assert(shifted > 0) by(bit_vector) requires shifted == 1u64 << n, n < 64; }
        shifted - 1
    } else { u64::MAX };
    #[cfg(qtcp_verus)]
    proof! {
        assert forall |bit:u64| bit < 64 implies ((#[trigger] (mask >> bit)) & 1u64 == 1u64 <==> bit < n as u64)
        by {
            if n == 0 {
                assert((mask >> bit) & 1u64 == 0) by(bit_vector) requires mask == 0, bit < 64;
            } else if n < 64 {
                assert((mask >> bit) & 1u64 == 1u64 <==> bit < n as u64) by(bit_vector)
                    requires 0 < n < 64, bit < 64, mask == (1u64 << n) - 1u64;
            } else {
                assert((mask >> bit) & 1u64 == 1u64) by(bit_vector) requires mask == u64::MAX, bit < 64;
            }
        }
    }
    mask
}
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    requires word != 0,
    ensures result.0 < 64,
        ((word >> result.0 as u64) & 1u64) == 1u64,
        result.1 == word & !(1u64 << result.0),
        result.1 < word,
        forall |bit:u64| result.0 < bit < 64 ==> #[trigger] ((word >> bit) & 1u64) == 0u64,
))]
pub fn pop_highest(word: u64) -> (u32, u64) {
    let bit = 63 - word.leading_zeros();
    let rest = word & !(1u64 << bit);
    #[cfg(qtcp_verus)]
    proof! {
        vstd::std_specs::bits::axiom_u64_leading_zeros(word);
        assert((word >> bit as u64) & 1u64 == 1u64) by(bit_vector)
            requires bit < 64, (word >> bit as u64) & 1u64 != 0u64;
        assert(rest < word) by(bit_vector)
            requires rest == word & !(1u64 << bit), bit < 64, (word >> bit as u64) & 1 == 1;
    }
    (bit, rest)
}
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    requires word != 0,
    ensures result.0 < 64,
        ((word >> result.0 as u64) & 1u64) == 1u64,
        result.1 == word & !(1u64 << result.0),
        result.1 < word,
        forall |bit:u64| bit < result.0 ==> #[trigger] ((word >> bit) & 1u64) == 0u64,
))]
pub fn pop_lowest(word: u64) -> (u32, u64) {
    let bit = word.trailing_zeros();
    let rest = word & (word - 1);
    #[cfg(qtcp_verus)]
    proof! {
        vstd::std_specs::bits::axiom_u64_trailing_zeros(word);
        assert(rest == word & !(1u64 << bit)) by(bit_vector)
            requires word != 0, bit < 64,
                (word >> bit as u64) & 1u64 == 1u64,
                word << ((64u64 - bit as u64) as u64) == 0u64,
                rest == word & ((word - 1u64) as u64);
        assert(rest < word) by(bit_vector)
            requires rest == word & !(1u64 << bit), bit < 64, (word >> bit as u64) & 1 == 1;
    }
    (bit, rest)
}
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    requires bit < 64,
    ensures (result >> bit) & 1u64 == 1u64,
        forall |i:u64| i < 64 && i != bit ==> #[trigger] ((result >> i) & 1u64) == (word >> i) & 1u64,
))]
pub fn set_bit(word: u64, bit: usize) -> u64 {
    let result = word | (1u64 << bit);
    #[cfg(qtcp_verus)]
    proof! {
        assert((result >> bit) & 1u64 == 1u64) by(bit_vector)
            requires bit < 64, result == word | (1u64 << bit);
        assert forall |i:u64| i < 64 && i != bit implies
            #[trigger] ((result >> i) & 1u64) == (word >> i) & 1u64 by {
            assert((result >> i) & 1u64 == (word >> i) & 1u64) by(bit_vector)
                requires i < 64, bit < 64, i != bit, result == word | (1u64 << bit);
        }
    }
    result
}
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    requires bit < 64,
    ensures (result >> bit) & 1u64 == 0u64,
        forall |i:u64| i < 64 && i != bit ==> #[trigger] ((result >> i) & 1u64) == (word >> i) & 1u64,
))]
pub fn clear_bit(word: u64, bit: usize) -> u64 {
    let result = word & !(1u64 << bit);
    #[cfg(qtcp_verus)]
    proof! {
        assert((result >> bit) & 1u64 == 0u64) by(bit_vector)
            requires bit < 64, result == word & !(1u64 << bit);
        assert forall |i:u64| i < 64 && i != bit implies
            #[trigger] ((result >> i) & 1u64) == (word >> i) & 1u64 by {
            assert((result >> i) & 1u64 == (word >> i) & 1u64) by(bit_vector)
                requires i < 64, bit < 64, i != bit, result == word & !(1u64 << bit);
        }
    }
    result
}
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    requires front < 64,
    ensures result.0 < 64,
        result.1 <==> front == 63,
        if result.1 { result.0 == 0 } else { result.0 == front + 1 },
))]
pub fn advance_front(front: usize) -> (usize,bool) {
    let next = front + 1;
    if next == 64 { (0,true) } else { (next,false) }
}


#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn enumeration_matches_scalar_scan_at_every_word_boundary() {
        for word in [1, 2, 1u64 << 63, 0xaaaa_aaaa_aaaa_aaaa, 0x5555_5555_5555_5555, u64::MAX] {
            for limit in 0..=65 {
                let masked = word & low_mask(limit);
                let expected: Vec<_> = (0..64u32)
                    .filter(|i| (*i as usize) < limit && word & (1 << i) != 0).collect();
                let mut lo = masked;
                let mut hi = masked;
                let mut forward = Vec::new();
                let mut reverse = Vec::new();
                while lo != 0 {
                    let (bit, rest) = pop_lowest(lo);
                    forward.push(bit);
                    lo = rest;
                }
                while hi != 0 {
                    let (bit, rest) = pop_highest(hi);
                    reverse.push(bit);
                    hi = rest;
                }
                assert_eq!(forward, expected);
                assert_eq!(reverse, expected.iter().rev().copied().collect::<Vec<_>>());
            }
        }
        for bit in 0..64 {
            assert_eq!(clear_bit(set_bit(0, bit), bit), 0);
            assert_eq!(advance_front(bit), if bit == 63 { (0, true) } else { (bit+1, false) });
        }
    }
}
