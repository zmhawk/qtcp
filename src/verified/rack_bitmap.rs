//! Executable RACK bitmap primitives. Verification preserves the existing
//! hardware bit scans and single-word operations; the proof is erased.
#![cfg_attr(qtcp_verus, feature(proc_macro_hygiene))]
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

// The bitmap itself is a real VecDeque of packed words. The logical length is
// supplied by the journal (not kept as redundant mutable runtime state).
extern crate alloc;
use alloc::collections::VecDeque;

#[cfg(qtcp_verus)]
verus! {
    pub open spec fn bit_at(words:Seq<u64>,pos:int) -> bool {
        ((words[pos / 64] >> ((pos % 64) as u64)) & 1u64) == 1u64
    }
    pub open spec fn journal_bits(words:Seq<u64>,front:usize,len:nat) -> Seq<bool> {
        Seq::new(len,|i:int| bit_at(words,front as int+i))
    }
    pub open spec fn layout(words:Seq<u64>,front:usize,len:int) -> bool {
        front < 64 && 0 <= len && front as int + len <= usize::MAX
        && front as int + len <= words.len()*64
        && (words.len() == 0 || (words.len()-1)*64 < front as int + len)
        // All non-journal positions, including the consumed prefix and the
        // unallocated tail slots in the last word, must be clear.
        && (forall |p:int| 0 <= p < words.len()*64
            && (p < front || p >= front as int + len) ==> !#[trigger] bit_at(words,p))
    }
    pub open spec fn same_except(before:Seq<u64>,after:Seq<u64>,pos:int,one:bool) -> bool {
        before.len() == after.len()
        && 0 <= pos < after.len()*64
        && (forall |p:int| 0 <= p < after.len()*64 ==>
            #[trigger] bit_at(after,p) == if p == pos {one} else {bit_at(before,p)})
    }
    proof fn word_change(before:Seq<u64>,after:Seq<u64>,pos:int,one:bool)
        requires before.len() == after.len(),0 <= pos < before.len()*64,
            forall |w:int| 0 <= w < before.len() && w != pos/64 ==> #[trigger] after[w] == before[w],
            (after[pos/64] >> ((pos%64) as u64)) & 1u64 == if one {1u64} else {0u64},
            forall |b:u64| b < 64 && b != pos%64 ==> #[trigger] ((after[pos/64] >> b) & 1u64) == (before[pos/64] >> b) & 1u64,
        ensures same_except(before,after,pos,one)
    {
        assert forall |p:int| 0 <= p < after.len()*64 implies
            #[trigger] bit_at(after,p) == if p == pos {one} else {bit_at(before,p)} by {
            if p/64 == pos/64 {
                if p != pos {
                    assert(p%64 != pos%64);
                    assert(((after[pos/64] >> ((p%64) as u64)) & 1u64) ==
                           ((before[pos/64] >> ((p%64) as u64)) & 1u64));
                }
            } else { assert(after[p/64] == before[p/64]); }
        }
    }
}

/// Append one unsacked journal record; the existing words and bit numbering
/// are preserved. This is the actual production update, not a shadow model.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(
    requires layout(old(words)@,front,len as int), front as int+len < usize::MAX,
    ensures layout(final(words)@,front,len as int+1),
        bit_at(final(words)@,front as int+len),
        journal_bits(final(words)@,front,(len+1) as nat) == journal_bits(old(words)@,front,len as nat).push(true),
        forall |p:int| 0 <= p < front as int+len ==> #[trigger] bit_at(final(words)@,p) == bit_at(old(words)@,p),
))]
pub fn push_record(words:&mut VecDeque<u64>,front:usize,len:usize) {
    #[cfg(qtcp_verus)]
    proof_decl! { let ghost before=words@; }
    let pos = front+len;
    let w = pos/64;
    if words.len() <= w {
        #[cfg(qtcp_verus)]
        proof! { assert(w == words.len()); }
        words.push_back(0);
    }
    #[cfg(qtcp_verus)]
    proof_decl! { let ghost expanded=words@; }
    let value = set_bit(words[w],pos%64);
    words[w] = value;
    #[cfg(qtcp_verus)]
    proof! {
        assert(words@ == expanded.update(w as int,value));
        word_change(expanded,words@,pos as int,true);
        assert forall |p:int| 0 <= p < before.len()*64 implies
            #[trigger] bit_at(expanded,p) == bit_at(before,p) by {
            assert(expanded[p/64] == before[p/64]);
        }
        assert forall |p:int| before.len()*64 <= p < expanded.len()*64 implies !#[trigger] bit_at(expanded,p) by {
            assert(expanded[p/64] == 0);
            let b = (p%64) as u64;
            assert(b < 64);
            assert((0u64 >> b) & 1u64 == 0) by(bit_vector) requires b < 64;
        }
        assert forall |p:int| 0 <= p < words.len()*64 && (p < front || p >= pos+1)
            implies !#[trigger] bit_at(words@,p) by {
            assert(p != pos);
            assert(bit_at(words@,p) == bit_at(expanded,p));
            if p < before.len()*64 { assert(!bit_at(before,p)); }
        }
        assert(layout(words@,front,len as int+1));
        assert forall |p:int| 0 <= p < pos implies
            #[trigger] bit_at(words@,p) == bit_at(before,p) by {
            assert(p < before.len()*64);
            assert(bit_at(words@,p) == bit_at(expanded,p));
        }
        let after_flags=journal_bits(words@,front,(len+1) as nat);
        let before_flags=journal_bits(before,front,len as nat);
        assert(after_flags =~= before_flags.push(true));
    }
}

/// Selectively acknowledge one journal record. The record position remains
/// occupied but its unsacked bit is cleared. Repeated removal is idempotent.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(
    requires layout(old(words)@,front,_len as int),offset < _len,
    ensures layout(final(words)@,front,_len as int),
        !bit_at(final(words)@,front as int+offset),
        journal_bits(final(words)@,front,_len as nat) == journal_bits(old(words)@,front,_len as nat).update(offset as int,false),
        forall |p:int| 0 <= p < final(words)@.len()*64 && p != front as int+offset ==>
            #[trigger] bit_at(final(words)@,p) == bit_at(old(words)@,p),
))]
pub fn remove_record(words:&mut VecDeque<u64>,front:usize,_len:usize,offset:usize) {
    #[cfg(qtcp_verus)]
    proof_decl! { let ghost before=words@; }
    let pos = front+offset;
    let w = pos/64;
    let value = clear_bit(words[w],pos%64);
    words[w] = value;
    #[cfg(qtcp_verus)]
    proof! {
        assert(words@ == before.update(w as int,value));
        word_change(before,words@,pos as int,false);
        assert forall |p:int| 0 <= p < words.len()*64 && (p < front || p >= front as int+_len)
            implies !#[trigger] bit_at(words@,p) by {
            assert(p != pos);
            assert(!bit_at(before,p));
        }
        assert(layout(words@,front,_len as int));
        let after_flags=journal_bits(words@,front,_len as nat);
        let before_flags=journal_bits(before,front,_len as nat);
        assert(after_flags =~= before_flags.update(offset as int,false));
    }
}

/// Cumulative acknowledgement consumes the first record, rolling the word
/// deque only after all 64 slots in its leading word have been consumed.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    requires _len > 0,layout(old(words)@,front,_len as int),
    ensures layout(final(words)@,result,_len as int-1),
        journal_bits(final(words)@,result,(_len-1) as nat) == journal_bits(old(words)@,front,_len as nat).skip(1),
        forall |i:int| 0 <= i < _len-1 ==>
            #[trigger] bit_at(final(words)@,result as int+i) == bit_at(old(words)@,front as int+i+1),
))]
pub fn pop_record(words:&mut VecDeque<u64>,front:usize,_len:usize) -> usize {
    #[cfg(qtcp_verus)]
    proof_decl! { let ghost before=words@; }
    let value = clear_bit(words[0],front);
    words[0] = value;
    #[cfg(qtcp_verus)]
    proof! { word_change(before,words@,front as int,false); }
    #[cfg(qtcp_verus)]
    proof_decl! { let ghost cleared=words@; }
    let (next,rollover) = advance_front(front);
    if rollover {
        words.pop_front();
    }
    #[cfg(qtcp_verus)]
    proof! {
        if rollover {
            assert(words@ =~= cleared.skip(1));
            assert forall |p:int| 0 <= p < words.len()*64 implies
                #[trigger] bit_at(words@,p) == bit_at(cleared,p+64) by {
                assert((p+64)/64 == p/64+1);
                assert((p+64)%64 == p%64);
                assert(words@[p/64] == cleared[(p+64)/64]);
            }
        }
        assert forall |p:int| 0 <= p < words.len()*64 && (p < next || p >= next as int+_len-1)
            implies !#[trigger] bit_at(words@,p) by {
            if rollover {
                assert(p+64 >= front as int+_len);
                assert(!bit_at(before,p+64));
                assert(bit_at(words@,p) == bit_at(cleared,p+64));
            } else {
                assert(p <= front || p >= front as int+_len);
                if p != front { assert(!bit_at(before,p)); }
            }
        }
        assert(layout(words@,next,_len as int-1));
        assert forall |i:int| 0 <= i < _len-1 implies
            #[trigger] bit_at(words@,next as int+i) == bit_at(before,front as int+i+1) by {
            if rollover {
                assert(next as int+i+64 == front as int+i+1);
                assert(bit_at(words@,next as int+i) == bit_at(cleared,front as int+i+1));
                assert(bit_at(cleared,front as int+i+1) == bit_at(before,front as int+i+1));
            } else {
                assert(next as int+i == front as int+i+1);
                assert(bit_at(cleared,next as int+i) == bit_at(before,front as int+i+1));
            }
        }
        let after_flags=journal_bits(words@,next,(_len-1) as nat);
        let before_flags=journal_bits(before,front,_len as nat);
        assert(after_flags =~= before_flags.skip(1));
    }
    next
}

#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result => ensures result == 0, layout(final(words)@,result,0)))]
pub fn clear_records(words:&mut VecDeque<u64>) -> usize {
    words.clear();
    0
}

#[cfg(test)]
mod journal_tests {
    use super::*;

    #[test]
    fn packed_queue_matches_record_flags_across_random_lifetimes() {
        for seed in 1..=32u64 {
            let mut state = seed;
            let mut flags = VecDeque::new();
            let mut words = VecDeque::new();
            let mut front = 0;
            for step in 0..10_000 {
                state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
                // Keep enough live records to exercise multiple packed words,
                // with periodic drains and reuse at every partial front offset.
                match (state >> 32)%16 {
                    0 if step % 101 == 0 => {
                        front = clear_records(&mut words);
                        flags.clear();
                    }
                    1..=5 if !flags.is_empty() => {
                        front = pop_record(&mut words,front,flags.len());
                        flags.pop_front();
                    }
                    6..=10 if !flags.is_empty() => {
                        let i = ((state >> 16) as usize)%flags.len();
                        remove_record(&mut words,front,flags.len(),i);
                        flags[i] = false;
                        // Repeated SACK must not alter any other record.
                        remove_record(&mut words,front,flags.len(),i);
                    }
                    _ => {
                        push_record(&mut words,front,flags.len());
                        flags.push_back(true);
                    }
                }
                assert!(front < 64);
                assert_eq!(words.len(),(front+flags.len()).div_ceil(64));
                for pos in 0..words.len()*64 {
                    let got = (words[pos/64] >> (pos%64)) & 1 != 0;
                    let want=pos.checked_sub(front).and_then(|i| flags.get(i)).copied().unwrap_or(false);
                    assert_eq!(got,want,"seed={seed} step={step} position={pos}");
                }
            }
        }
    }

    #[test]
    fn packed_queue_drains_and_reuses_each_partial_head() {
        for consumed in 1..=130 {
            let mut words = VecDeque::new();
            let mut front=0;
            for i in 0..consumed { push_record(&mut words,front,i); }
            for i in (1..=consumed).rev() { front=pop_record(&mut words,front,i); }
            assert_eq!(front,consumed%64);
            assert!(words.iter().all(|&w|w==0));
            push_record(&mut words,front,0);
            assert_eq!(words[0],1u64<<front);
            remove_record(&mut words,front,1,0);
            assert_eq!(words[0],0);
        }
    }
}

// Count set bits in a positional interval. This mathematical specification
// is erased; the executable scanner uses hardware popcount and bit scans.
#[cfg(qtcp_verus)]
verus! {
    pub open spec fn count_range(words:Seq<u64>,lo:int,hi:int) -> int
        decreases hi-lo
    {
        if lo >= hi { 0 } else {
            (if bit_at(words,lo) {1int} else {0int}) + count_range(words,lo+1,hi)
        }
    }
    proof fn count_bound(words:Seq<u64>,lo:int,hi:int)
        requires lo <= hi
        ensures 0 <= count_range(words,lo,hi) <= hi-lo
        decreases hi-lo
    {
        if lo < hi { count_bound(words,lo+1,hi); }
    }
    proof fn count_split(words:Seq<u64>,lo:int,mid:int,hi:int)
        requires lo <= mid <= hi
        ensures count_range(words,lo,hi) == count_range(words,lo,mid)+count_range(words,mid,hi)
        decreases mid-lo
    {
        if lo < mid { count_split(words,lo+1,mid,hi); }
    }
    proof fn count_zero(words:Seq<u64>,lo:int,hi:int)
        requires lo <= hi,forall |p:int| lo <= p < hi ==> !#[trigger] bit_at(words,p)
        ensures count_range(words,lo,hi) == 0
        decreases hi-lo
    {
        if lo < hi { count_zero(words,lo+1,hi); }
    }
    pub open spec fn word_ones(word:u64,n:int) -> int
        decreases n
    {
        if n <= 0 {0} else { (if word & 1u64 == 1 {1int} else {0int})
            + word_ones(word >> 1u64,n-1) }
    }
    proof fn word_ones_nat(word:u64,n:int)
        requires 0 <= n <= 64, n < 64 ==> word >> (n as u64) == 0
        ensures word_ones(word,n) == vstd::bits::nat_count_ones(word as nat)
        decreases n
    {
        if n == 0 {
            assert(word == 0) by(bit_vector) requires word >> 0u64 == 0;
        } else {
            let rest = word >> 1u64;
            if n-1 < 64 {
                let b = (n-1) as u64;
                assert(b < 64);
                if n == 64 {
                    assert(rest >> b == 0) by(bit_vector) requires rest == word >> 1u64,b == 63;
                } else {
                    assert(rest >> b == 0) by(bit_vector) requires
                        rest == word >> 1u64,b < 63,word >> (b+1) == 0;
                }
            }
            word_ones_nat(rest,n-1);
            assert(rest == word / 2u64) by(bit_vector) requires rest == word >> 1u64;
            assert(rest as nat == word as nat/2);
            assert(word & 1u64 == word % 2) by(bit_vector);
            if word < 2 {
                assert(rest == 0);
            }
            assert(vstd::bits::nat_count_ones(word as nat)
                == word as nat%2 + vstd::bits::nat_count_ones(rest as nat));
        }
    }
    // Relate popcount's binary recurrence to positions in the packed deque.
    proof fn word_ones_range(words:Seq<u64>,wi:int,lo:int,hi:int)
        requires 0 <= wi < words.len(),0 <= lo <= hi <= 64
        ensures count_range(words,wi*64+lo,wi*64+hi)
            == word_ones(words[wi] >> (lo as u64),hi-lo)
        decreases hi-lo
    {
        if lo < hi {
            assert(lo < 64);
            assert((wi*64+lo)/64 == wi);
            assert((wi*64+lo)%64 == lo);
            word_ones_range(words,wi,lo+1,hi);
            let value = words[wi];
            let s = value >> (lo as u64);
            if lo+1 < 64 {
                let l=lo as u64;
                let r=(lo+1) as u64;
                assert(s >> 1u64 == value >> r) by(bit_vector)
                    requires l<63,s == value >> l,r == l+1;
            } else {
                assert(hi-lo-1 == 0);
            }
            reveal_with_fuel(count_range,2);
            reveal_with_fuel(word_ones,2);
            assert(bit_at(words,wi*64+lo) == (s & 1u64 == 1));
            assert(count_range(words,wi*64+lo+1,wi*64+hi) == word_ones(s >> 1u64,hi-lo-1));
        }
    }
    proof fn word_suffix_count(words:Seq<u64>,wi:int,lo:int)
        requires 0 <= wi < words.len(),0 <= lo < 64
        ensures count_range(words,wi*64+lo,(wi+1)*64)
            == vstd::bits::nat_count_ones((words[wi] >> (lo as u64)) as nat)
    {
        word_ones_range(words,wi,lo,64);
        let value=words[wi];
        let w = value >> (lo as u64);
        if lo > 0 {
            let l=lo as u64;
            let n=(64-lo) as u64;
            assert(w >> n == 0) by(bit_vector) requires
                w == value >> l,0 < l < 64,n == 64-l;
        }
        word_ones_nat(w,64-lo);
    }
}

#[cfg(qtcp_verus)]
verus! {
    proof fn count_translated(a:Seq<u64>,b:Seq<u64>,lo:int,hi:int,shift:int)
        requires lo <= hi,
            forall |p:int| lo <= p < hi ==> #[trigger] bit_at(a,p) == bit_at(b,p+shift)
        ensures count_range(a,lo,hi) == count_range(b,lo+shift,hi+shift)
        decreases hi-lo
    {
        if lo < hi { count_translated(a,b,lo+1,hi,shift); }
    }
    proof fn masked_suffix_count(words:Seq<u64>,wi:int,cut:int,mask:u64,masked:u64)
        requires 0 <= wi < words.len(),0 <= cut <= 64,
            masked == words[wi] & !mask,
            forall |b:u64| b < 64 ==> (((#[trigger] (mask >> b)) & 1u64 == 1) <==> b < cut),
        ensures count_range(words,wi*64+cut,(wi+1)*64) == vstd::bits::nat_count_ones(masked as nat)
    {
        let one=Seq::empty().push(masked);
        let word=words[wi];
        assert forall |p:int| 0 <= p < 64 implies
            #[trigger] bit_at(one,p) == (p >= cut && bit_at(words,wi*64+p)) by {
            assert(p/64 == 0 && p%64 == p);
            assert((wi*64+p)/64 == wi && (wi*64+p)%64 == p);
            let b=p as u64;
            assert(b < 64);
            assert(one[0] == masked);
            assert(bit_at(one,p) == ((masked >> b)&1 == 1));
            assert(bit_at(words,wi*64+p) == ((word >> b)&1 == 1));
            assert(((mask >> b)&1 == 1) <==> b < cut);
            assert((mask >> b)&1 == 0 || (mask >> b)&1 == 1) by(bit_vector) requires b < 64;
            assert((mask >> b)&1 == 0 <==> p >= cut);
            assert(((masked >> b)&1 == 1) <==> ((word >> b)&1 == 1 && (mask >> b)&1 == 0))
                by(bit_vector) requires masked == word & !mask,b < 64;
        }
        count_zero(one,0,cut);
        count_split(one,0,cut,64);
        count_translated(one,words,cut,64,wi*64);
        word_suffix_count(one,0,0);
        assert(masked >> 0u64 == masked) by(bit_vector);
    }

    pub open spec fn unvisited_prefix(word:u64,remaining:u64,cap:int) -> bool {
        0 <= cap <= 64 &&
        (forall |b:u64| b < 64 ==> (((#[trigger] (remaining >> b)) & 1u64 == 1)
            <==> ((word >> b) & 1u64 == 1 && b < cap)))
    }
}

/// Visit every unsacked record below the scan frontier exactly once, newest
/// first, with the number of later SACKed records in the *entire* journal.
/// The callback is the normal RACK mark operation; its congestion decisions
/// and mutable journal effects are intentionally outside this traversal proof.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(
    requires layout(words@,front,len as int), scan_end <= len,
        forall |i:usize,n:usize| i < len && n < len-i ==> cb.requires((i,n)),
))]
#[cfg_attr(qtcp_verus, verifier::rlimit(150))]
pub fn scan_reverse<F:FnMut(usize,usize)>(words:&VecDeque<u64>,front:usize,len:usize,scan_end:usize,mut cb:F) {
    let limit = front + scan_end;
    let mut wi = words.len();
    let mut later_unsacked = 0usize;
    #[cfg(qtcp_verus)]
    proof_decl! { let ghost mut visited:Set<int> = Set::empty(); }
    #[cfg_attr(qtcp_verus, verus_spec(
        invariant
            layout(words@,front,len as int), scan_end <= len, limit == front+scan_end,
            wi <= words.len(),
            forall |i:usize,n:usize| i < len && n < len-i ==> cb.requires((i,n)),
            later_unsacked as int == count_range(words@,wi as int*64,words.len() as int*64),
            later_unsacked <= len,
            forall |p:int| #[trigger] visited.contains(p) <==>
                wi as int*64 <= p < limit && bit_at(words@,p),
        decreases wi,
    ))]
    while wi > 0 {
        wi -= 1;
        let base = wi * 64;
        let word = words[wi];
        let mask = low_mask(limit.saturating_sub(base));
        let masked = word & !mask;
        let mut remaining = word & mask;
        #[cfg(qtcp_verus)]
        proof_decl! {
            let ghost extent = words.len() as int*64;
            let ghost cap = if limit <= base {0int} else { if limit-base >= 64 {64int} else {limit as int-base} };
            let ghost mut cut=cap;
        }
        #[cfg(qtcp_verus)]
        proof! {
            masked_suffix_count(words@,wi as int,cap,mask,masked);
            assert forall |b:u64| b < 64 implies
                (((#[trigger] (remaining >> b)) & 1u64 == 1)
                <==> ((word >> b)&1 == 1 && b < cap)) by {
                assert(((remaining >> b)&1 == 1) <==> ((word >> b)&1 == 1 && (mask >> b)&1 == 1))
                    by(bit_vector) requires remaining == word & mask,b < 64;
            }
            assert(unvisited_prefix(word,remaining,cap));
            count_split(words@,base as int+cap,(wi as int+1)*64,extent);
            // Prefix and suffix padding contain no live records.
            count_zero(words@,front as int+len,extent);
        }
        let excluded = masked.count_ones() as usize;
        #[cfg(qtcp_verus)]
        proof! {
            vstd::std_specs::bits::axiom_u64_count_ones(masked);
            assert(excluded as int == masked.count_ones());
            assert(masked.count_ones() == vstd::bits::nat_count_ones(masked as nat) as u32);
            assert(count_range(words@,base as int+cap,(wi as int+1)*64) == vstd::bits::nat_count_ones(masked as nat));
            count_bound(words@,base as int+cap,(wi as int+1)*64);
            assert(vstd::bits::nat_count_ones(masked as nat) <= 64);
            assert(excluded as int == count_range(words@,base as int+cap,(wi as int+1)*64));
            assert(later_unsacked as int+excluded == count_range(words@,base as int+cap,extent));
            if base as int+cap >= front as int+len {
                count_zero(words@,base as int+cap,extent);
            } else {
                count_split(words@,base as int+cap,front as int+len,extent);
                count_bound(words@,base as int+cap,front as int+len);
                if base as int+cap < front {
                    count_zero(words@,base as int+cap,front as int);
                    count_split(words@,base as int+cap,front as int,front as int+len);
                    count_bound(words@,front as int,front as int+len);
                }
            }
            assert(later_unsacked as int+excluded <= len);
        }
        later_unsacked += excluded;
        #[cfg_attr(qtcp_verus, verus_spec(
            invariant
                layout(words@,front,len as int), scan_end <= len, limit == front+scan_end,
                wi < words.len(),base == wi*64,word == words@[wi as int],
                extent == words.len() as int*64,
                0 <= cut <= cap <= 64,
                cap == if limit <= base {0int} else { if limit-base >= 64 {64int} else {limit as int-base} },
                unvisited_prefix(word,remaining,cut),
                later_unsacked as int == count_range(words@,base as int+cut,extent),
                later_unsacked <= len,
                forall |i:usize,n:usize| i < len && n < len-i ==> cb.requires((i,n)),
                forall |p:int| #[trigger] visited.contains(p) <==>
                    base as int+cut <= p < limit && bit_at(words@,p),
            decreases remaining,
        ))]
        while remaining != 0 {
            let (bit, rest) = pop_highest(remaining);
            #[cfg(qtcp_verus)]
            proof! {
                let b=bit as u64;
                assert(b < cut);
                assert((word >> b)&1 == 1);
                let p=base as int+bit;
                assert(p/64 == wi && p%64 == bit);
                assert(bit_at(words@,p));
                assert(front <= p < front as int+len);
                assert(p < limit);
                // All set bits strictly between this record and the old
                // cursor would have been present in remaining, contradicting
                // the highest-bit scan.
                assert forall |x:int| p+1 <= x < base as int+cut implies !#[trigger] bit_at(words@,x) by {
                    let j=(x-base) as u64;
                    assert(x/64 == wi && x%64 == j);
                    assert(j > b && j < cut);
                    assert((remaining >> j)&1 == 0);
                }
                count_zero(words@,p+1,base as int+cut);
                count_split(words@,p+1,base as int+cut,extent);
                count_split(words@,p+1,front as int+len,extent);
                count_zero(words@,front as int+len,extent);
                count_bound(words@,p+1,front as int+len);
                assert(later_unsacked as int == count_range(words@,p+1,front as int+len));
                assert(later_unsacked <= front as int+len-1-p);
                // Exact complement of the later unsacked records, not just
                // the ones below the scan frontier.
                assert(len as int-1-(p-front)-later_unsacked
                    == front as int+len-p-1-count_range(words@,p+1,front as int+len));
                assert(!visited.contains(p));
                assert forall |x:int| visited.contains(x) implies x > p by {}
                visited=visited.insert(p);
                assert forall |x:int| #[trigger] visited.contains(x) <==>
                    p <= x < limit && bit_at(words@,x) by {
                    if p < x < base as int+cut { assert(!bit_at(words@,x)); }
                }
                assert forall |j:u64| j < 64 implies
                    (((#[trigger] (rest >> j)) & 1u64 == 1)
                    <==> ((word >> j)&1 == 1 && j < b)) by {
                    assert(((rest >> j)&1 == 1) <==> ((remaining >> j)&1 == 1 && j != b))
                        by(bit_vector) requires rest == remaining & !(1u64<<b),b<64,j<64;
                    if j>b { assert((remaining >> j)&1 == 0); }
                }
                assert(unvisited_prefix(word,rest,bit as int));
                count_split(words@,p,p+1,extent);
                assert(count_range(words@,p,p+1)==1);
                assert(count_range(words@,p,extent)==later_unsacked+1);
                cut=bit as int;
            }
            remaining = rest;
            let i = base + bit as usize - front;
            let later_sacked = len - 1 - i - later_unsacked;
            #[cfg(qtcp_verus)]
            proof! {
                assert(i < scan_end);
                assert(later_sacked as int == len as int-1-i
                    - count_range(words@,front as int+i+1,front as int+len));
                assert(later_sacked < len-i);
            }
            cb(i,later_sacked);
            later_unsacked += 1;
        }
        #[cfg(qtcp_verus)]
        proof! {
            assert forall |p:int| base <= p < base as int+cut implies !#[trigger] bit_at(words@,p) by {
                let b=(p-base) as u64;
                assert(p/64 == wi && p%64 == b);
                assert((remaining >> b)&1 == 0) by(bit_vector) requires remaining==0,b<64;
            }
            count_zero(words@,base as int,base as int+cut);
            count_split(words@,base as int,base as int+cut,extent);
            assert forall |p:int| #[trigger] visited.contains(p) <==>
                base <= p < limit && bit_at(words@,p) by {
                if base <= p < base as int+cut { assert(!bit_at(words@,p)); }
            }
        }
    }
    #[cfg(qtcp_verus)]
    proof! {
        assert forall |i:int| 0 <= i < scan_end implies
            #[trigger] visited.contains(front as int+i) == bit_at(words@,front as int+i) by {}
    }
}

#[cfg(test)]
mod scan_tests {
    use super::*;

    #[test]
    fn reverse_scan_matches_scalar_suffix_count_for_every_front_and_cut() {
        let mut state=20261222u64;
        for front in 0..64usize {
            for _ in 0..512 {
                state=state.wrapping_mul(6364136223846793005).wrapping_add(1);
                let len=(state>>32) as usize%1025;
                let mut words=VecDeque::from(vec![0u64;(front+len).div_ceil(64)]);
                let mut flags=Vec::new();
                for i in 0..len {
                    state=state.wrapping_mul(6364136223846793005).wrapping_add(1);
                    let unsacked=(state>>32)%5<2;
                    flags.push(unsacked);
                    if unsacked {
                        let p=front+i;
                        words[p/64]|=1u64<<(p%64);
                    }
                }
                for limit in [0,len,(state>>32) as usize%(len+1)] {
                    let mut expected=Vec::new();
                    let mut later_sacked=0;
                    for i in (0..len).rev() {
                        if !flags[i] { later_sacked+=1; }
                        else if i<limit { expected.push((i,later_sacked)); }
                    }
                    let mut actual=Vec::new();
                    scan_reverse(&words,front,len,limit,|i,n| actual.push((i,n)));
                    assert_eq!(actual,expected,"front={front} len={len} limit={limit}");
                }
            }
        }
    }
}

// Visit each originally unsacked record in increasing order; a successful
// receipt decision clears just its bit. This is the actual ACK bitmap walk,
// with the record mutation in its caller-supplied callback.
#[inline]
#[cfg_attr(qtcp_verus,verus_spec(
    requires layout(old(words)@,front,len as int),
        forall |i:usize| i<len ==> observe.requires((i,)),
    ensures layout(final(words)@,front,len as int),
        final(words)@.len()==old(words)@.len(),
        forall |p:int| 0<=p<final(words)@.len()*64 && #[trigger] bit_at(final(words)@,p)
            ==> bit_at(old(words)@,p),
))]
#[cfg_attr(qtcp_verus,verifier::rlimit(150))]
pub fn scan_forward_receipts<F:FnMut(usize)->bool>(words:&mut VecDeque<u64>,front:usize,len:usize,mut observe:F) {
    let mut wi=0usize;
    #[cfg(qtcp_verus)] proof_decl! {
        let ghost before=words@;
        let ghost mut visited:ISet<int>=ISet::empty();
        let ghost mut cleared:ISet<int>=ISet::empty();
    }
    #[cfg_attr(qtcp_verus,verus_spec(
        invariant layout(words@,front,len as int),layout(before,front,len as int),
            words.len()==before.len(),wi<=words.len(),
            forall |i:usize| i<len ==> observe.requires((i,)),
            forall |p:int| 0<=p<before.len()*64 ==>
                (#[trigger] visited.contains(p) <==> (p<wi as int*64 && bit_at(before,p))),
            forall |p:int| 0<=p<before.len()*64 && #[trigger] cleared.contains(p) ==> visited.contains(p),
            forall |p:int| 0<=p<before.len()*64 ==>
                (#[trigger] bit_at(words@,p) <==> (bit_at(before,p)&&!cleared.contains(p))),
        decreases words.len()-wi,
    ))]
    while wi<words.len() {
        #[cfg(qtcp_verus)] proof! {
            assert((wi as int)*64<front as int+len) by {
                assert(wi as int<=words.len()-1);
            }
        }
        let base=wi*64;
        let mut remaining=words[wi];
        #[cfg(qtcp_verus)] proof! {
            assert forall |b:u64| b<64 implies
                (((#[trigger] (remaining >> b))&1u64)==1u64 <==> bit_at(before,base as int+b as int)) by {
                let p=base as int+b as int;
                assert(p/64==wi as int && p%64==b as int);
                assert(!visited.contains(p));
                assert(!cleared.contains(p));
                assert(bit_at(words@,p)==bit_at(before,p));
            }
        }
        #[cfg_attr(qtcp_verus,verus_spec(
            invariant layout(words@,front,len as int),layout(before,front,len as int),
                words.len()==before.len(),wi<words.len(),base==wi*64,
                forall |i:usize| i<len ==> observe.requires((i,)),
                forall |p:int| 0<=p<before.len()*64 ==>
                    (#[trigger] visited.contains(p) <==> (bit_at(before,p) &&
                        (p<base || (base<=p<base as int+64 && ((remaining>>((p-base) as u64))&1)==0)))),
                forall |p:int| 0<=p<before.len()*64 && #[trigger] cleared.contains(p) ==> visited.contains(p),
                forall |p:int| 0<=p<before.len()*64 ==>
                    (#[trigger] bit_at(words@,p) <==> (bit_at(before,p)&&!cleared.contains(p))),
                forall |b:u64| b<64 && (#[trigger] (remaining>>b))&1==1
                    ==> bit_at(before,base as int+b as int),
            decreases remaining,
        ))]
        while remaining!=0 {
            let (bit,rest)=pop_lowest(remaining);
            let bit=bit as usize;
            #[cfg(qtcp_verus)] proof! {
                let p=base as int+bit as int;
                assert(bit_at(before,p));
                assert(front<=p<front as int+len);
                assert(!visited.contains(p));
                assert(!cleared.contains(p));
                assert(bit_at(words@,p));
            }
            let offset=base+bit-front;
            #[cfg(qtcp_verus)] proof_decl! {
                let ghost previous=words@;
                let ghost prior_visited=visited;
                let ghost prior_cleared=cleared;
            }
            let received=observe(offset);
            if received {
                remove_record(words,front,len,offset);
            }
            #[cfg(qtcp_verus)] proof! {
                let p=base as int+bit as int;
                visited=visited.insert(p);
                if received {cleared=cleared.insert(p);}
                assert forall |b:u64| b<64 implies
                    ((#[trigger] (rest>>b))&1==1 <==>
                    (((remaining>>b)&1==1)&&b!=bit as u64)) by {
                    assert(((rest>>b)&1==1 <==> ((remaining>>b)&1==1&&b!=bit as u64))) by(bit_vector)
                        requires rest==remaining&!(1u64<<bit),bit<64,b<64;
                }
                assert forall |x:int| 0<=x<before.len()*64 implies
                    (#[trigger] visited.contains(x) <==> (bit_at(before,x) &&
                        (x<base || (base<=x<base as int+64 && ((rest>>((x-base) as u64))&1)==0)))) by {
                    assert(visited.contains(x)==(prior_visited.contains(x)||x==p));
                    assert(prior_visited.contains(x) <==> (bit_at(before,x) &&
                        (x<base || (base<=x<base as int+64 && ((remaining>>((x-base) as u64))&1)==0))));
                    if x==p {
                        assert(bit_at(before,p));
                        assert((rest>>bit)&1==0) by(bit_vector)
                            requires rest==remaining&!(1u64<<bit),bit<64;
                        assert(((x-base) as u64)==bit as u64);
                    }else if base<=x<base as int+64 {
                        let b=((x-base) as u64);
                        assert(b<64);
                        assert(b!=bit as u64);
                        assert((rest>>b)&1==(remaining>>b)&1) by(bit_vector)
                            requires rest==remaining&!(1u64<<bit),bit<64,b<64,b!=bit as u64;
                    }
                }
                assert forall |x:int| 0<=x<before.len()*64 && #[trigger] cleared.contains(x) implies visited.contains(x) by {
                    assert(cleared.contains(x)==(prior_cleared.contains(x)||(x==p&&received)));
                    if x!=p {assert(prior_visited.contains(x));}
                }
                assert forall |x:int| 0<=x<before.len()*64 implies
                    (#[trigger] bit_at(words@,x)<==>(bit_at(before,x)&&!cleared.contains(x))) by {
                    assert(cleared.contains(x)==(prior_cleared.contains(x)||(x==p&&received)));
                    if x==p && received {assert(!bit_at(words@,x));}
                    else {
                        assert(bit_at(words@,x)==bit_at(previous,x));
                    }
                }
            }
            remaining=rest;
        }
        #[cfg(qtcp_verus)] proof! {
            assert(remaining==0);
            assert forall |p:int| 0<=p<before.len()*64 implies
                (#[trigger] visited.contains(p) <==> (p<(wi as int+1)*64 && bit_at(before,p))) by {
                if base<=p<base as int+64 {
                    let b=((p-base) as u64);
                    assert(b<64);
                    assert((remaining>>b)&1==0) by(bit_vector) requires remaining==0,b<64;
                }
            }
        }
        wi+=1;
    }
    #[cfg(qtcp_verus)] proof! {
        assert forall |p:int| 0<=p<before.len()*64 implies
            (#[trigger] visited.contains(p) <==> bit_at(before,p)) by {}
        assert forall |p:int| 0<=p<words.len()*64 && #[trigger] bit_at(words@,p) implies bit_at(before,p) by {}
    }
}

#[cfg(test)]
#[test]
fn forward_receipt_walk_matches_scalar_map_after_partial_word_reuse() {
    for consumed in 0..=130 {
        for remaining in [0,1,2,63,64,65,129] {
            let mut words=VecDeque::new();
            let mut front=0;
            for i in 0..(consumed+remaining) {
                push_record(&mut words,front,i);
            }
            for left in ((remaining+1)..=(consumed+remaining)).rev() {
                front=pop_record(&mut words,front,left);
            }
            let mut expected=vec![true;remaining];
            for i in 0..remaining {
                if i%3==1 {remove_record(&mut words,front,remaining,i);expected[i]=false;}
            }
            let mut visited=Vec::new();
            scan_forward_receipts(&mut words,front,remaining,|i|{visited.push(i);i%2==0});
            assert_eq!(visited,expected.iter().enumerate().filter(|(_,v)|**v).map(|(i,_)|i).collect::<Vec<_>>());
            for p in 0..words.len()*64 {
                let actual=words[p/64]&(1<<(p%64))!=0;
                let want=p>=front&&p<front+remaining&&expected[p-front]&&(p-front)%2==1;
                assert_eq!(actual,want);
            }
        }
    }
}
