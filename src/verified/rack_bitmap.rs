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
