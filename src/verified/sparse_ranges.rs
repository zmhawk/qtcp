//! Whole-block selection for the production sparse TCP transmit queue.
//! Offsets are relative to the beginning of one allocation run.
#[cfg(qtcp_verus)]
use vstd::prelude::*;
/// Select only allocations entirely covered by the receipt interval; a short
/// final block ends at run_len. first_live excludes previously reclaimed
/// slots. The queue still checks each slot's occupancy before reclaiming it.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    requires size > 0,
    ensures
        result.0 >= first_live,
        result.1 <= slots,
        forall |i:int| result.0 <= i < result.1 ==>
            #[trigger] (i * size as int) >= lo as int
            && (hi >= run_len || (i + 1) * (size as int) <= hi as int),
        forall |i:int| first_live <= i < slots
            && #[trigger] (i * size as int) >= lo as int
            && (hi >= run_len || (i + 1) * (size as int) <= hi as int)
            ==> result.0 <= i < result.1,
))]
pub fn whole_blocks(run_len: usize, slots: usize, size: usize, lo: usize, hi: usize, first_live: usize) -> (usize, usize) {
    let q = lo / size;
    let rem = lo % size;
    #[cfg(qtcp_verus)]
    proof! {
        vstd::arithmetic::div_mod::lemma_fundamental_div_mod(lo as int, size as int);
        assert(q as int == lo as int / size as int);
        assert(rem as int == lo as int % size as int);
        assert(q as int * size as int + rem as int == lo as int) by(nonlinear_arith)
            requires q as int == lo as int / size as int, rem as int == lo as int % size as int,
                (lo as int / size as int)*size as int + lo as int % size as int == lo as int;
        assert(q as int * size as int >= q as int) by(nonlinear_arith) requires q >= 0, size > 0;
        if rem != 0 {
            assert(q < lo);
        }
    }
    let ceil = if rem == 0 { q } else { q+1 };
    let first = ceil.max(first_live);
    let count = if hi >= run_len { slots } else { (hi / size).min(slots) };
    #[cfg(qtcp_verus)]
    proof! {
        assert(ceil as int * size as int >= lo as int) by(nonlinear_arith)
            requires ceil as int == if rem == 0 { q as int } else { q+1 },
                size > 0, rem < size,
                lo as int == q as int * size as int + rem as int;
        assert forall |i:int| first <= i < count implies
            #[trigger] (i * size as int) >= lo as int
            && (hi >= run_len || (i + 1) * (size as int) <= hi as int)
        by {
            assert(i * size as int >= ceil as int * size as int) by(nonlinear_arith) requires i >= ceil, size > 0;
            if hi < run_len {
                vstd::arithmetic::div_mod::lemma_fundamental_div_mod(hi as int, size as int);
                assert((hi as int / size as int) * size as int <= hi as int);
                assert((i+1) * size as int <= (hi as int / size as int) * size as int) by(nonlinear_arith)
                    requires i+1 <= hi as int / size as int, size > 0;
            }
        }
        assert forall |i:int| first_live <= i < slots
            && #[trigger] (i * size as int) >= lo as int
            && (hi >= run_len || (i + 1) * (size as int) <= hi as int)
            implies first <= i < count by {
            if i < ceil {
                assert(i * (size as int) < lo as int) by(nonlinear_arith)
                    requires i < ceil,
                        ceil as int == if rem == 0 { q as int } else { q+1 },
                        lo as int == q as int * size as int + rem as int,
                        size > 0, rem < size;
                assert(false);
            }
            if hi < run_len {
                vstd::arithmetic::div_mod::lemma_fundamental_div_mod(hi as int, size as int);
                if i >= hi as int / size as int {
                    assert((i+1)*size as int > hi as int) by(nonlinear_arith)
                        requires i >= hi as int / size as int, size > 0,
                            hi as int == (hi as int / size as int)*size as int + hi as int % size as int,
                            0 <= (hi as int) % (size as int) < size;
                    assert(false);
                }
            }
        }
    }
    (first, count)
}


/// A slot can transfer its owned payload at most once. The occupancy
/// counter changes exactly when there is an actual owned allocation.
/// The enclosing run maintains live > 0 for every occupied slot.
#[inline]
#[cfg_attr(qtcp_verus, verus_spec(result =>
    requires old(slot).is_some() ==> *old(live) > 0,
    ensures
        final(slot).is_none(),
        result == *old(slot),
        *final(live) == if old(slot).is_some() { *old(live) as int - 1 } else { *old(live) as int },
))]
pub fn take_slot<T>(slot: &mut Option<T>, live: &mut usize) -> Option<T> {
    let result = slot.take();
    if result.is_some() { *live -= 1; }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repeated_release_cannot_take_or_decrement_twice() {
        let mut slot = Some(7u32);
        let mut live = 1;
        assert_eq!(take_slot(&mut slot, &mut live), Some(7));
        assert_eq!(take_slot(&mut slot, &mut live), None);
        assert_eq!(live, 0);
    }

    #[test]
    fn whole_block_selection_matches_exhaustive_interval_reference() {
        for size in 1..=8usize {
            for run_len in 1..=24usize {
                let slots = run_len.div_ceil(size);
                for lo in 0..=run_len + 1 {
                    for hi in 0..=run_len + 1 {
                        for first_live in 0..=slots {
                            let (first, count) = whole_blocks(run_len, slots, size, lo, hi, first_live);
                            let expected: Vec<_> = (first_live..slots)
                                .filter(|&i| i * size >= lo && ((i + 1) * size).min(run_len) <= hi)
                                .collect();
                            assert_eq!((first..count).collect::<Vec<_>>(), expected);
                        }
                    }
                }
            }
        }
    }
}
