use core::fmt;

use crate::config::ASSEMBLER_MAX_SEGMENT_COUNT;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TooManyHolesError;

impl fmt::Display for TooManyHolesError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "too many holes")
    }
}

impl core::error::Error for TooManyHolesError {}

#[path = "../verified/rx_assembly.rs"]
mod rx_assembly;
use rx_assembly::Contig;

impl fmt::Display for Contig {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        if self.has_hole() {
            write!(f, "({})", self.hole_size)?;
        }
        if self.has_hole() && self.has_data() {
            write!(f, " ")?;
        }
        if self.has_data() {
            write!(f, "{}", self.data_size)?;
        }
        Ok(())
    }
}

#[cfg(feature = "defmt")]
impl defmt::Format for Contig {
    fn format(&self, fmt: defmt::Formatter) {
        if self.has_hole() {
            defmt::write!(fmt, "({})", self.hole_size);
        }
        if self.has_hole() && self.has_data() {
            defmt::write!(fmt, " ");
        }
        if self.has_data() {
            defmt::write!(fmt, "{}", self.data_size);
        }
    }
}

impl Contig {
    fn has_hole(&self) -> bool {
        self.hole_size != 0
    }
    fn has_data(&self) -> bool {
        self.data_size != 0
    }
}

/// A buffer (re)assembler.
///
/// The configured number of discontiguous receive ranges can be tracked.
#[derive(Debug, PartialEq, Eq, Clone)]
pub struct Assembler {
    contigs: [Contig; ASSEMBLER_MAX_SEGMENT_COUNT],
    used: usize,
    // Exclusive end of the last admitted block, relative to the current head.
    tail: usize,
}

impl fmt::Display for Assembler {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "[ ")?;
        for contig in self.contigs.iter() {
            if !contig.has_data() {
                break;
            }
            write!(f, "{contig} ")?;
        }
        write!(f, "]")?;
        Ok(())
    }
}

#[cfg(feature = "defmt")]
impl defmt::Format for Assembler {
    fn format(&self, fmt: defmt::Formatter) {
        defmt::write!(fmt, "[ ");
        for contig in self.contigs.iter() {
            if !contig.has_data() {
                break;
            }
            defmt::write!(fmt, "{} ", contig);
        }
        defmt::write!(fmt, "]");
    }
}

// Invariant on Assembler::contigs:
// - All contigs before `used` have data; all following slots are empty.
// - All contigs with data must have hole_size != 0, except the first.

impl Assembler {
    /// Create a new buffer assembler.
    pub const fn new() -> Assembler {
        const EMPTY: Contig = Contig::empty();
        Assembler {
            contigs: [EMPTY; ASSEMBLER_MAX_SEGMENT_COUNT],
            used: 0,
            tail: 0,
        }
    }

    pub fn clear(&mut self) {
        self.contigs.fill(Contig::empty());
        self.used = 0;
        self.tail = 0;
    }

    fn front(&self) -> Contig {
        self.contigs[0]
    }

    /// Return length of the front contiguous range without removing it from the assembler
    pub fn peek_front(&self) -> usize {
        let front = self.front();
        if front.has_hole() { 0 } else { front.data_size }
    }

    /// Return whether the assembler contains no data.
    pub fn is_empty(&self) -> bool {
        self.used == 0
    }

    /// Add a new contiguous range to the assembler. Reject an isolated
    /// range when all slots are occupied, or a nonrepresentable endpoint,
    /// without changing any existing range.
    pub fn add(&mut self, offset: usize, size: usize) -> Result<(), TooManyHolesError> {
        self.used = rx_assembly::insert(&mut self.contigs, self.used, self.tail, offset, size)
            .ok_or(TooManyHolesError)?;
        if size != 0 {
            self.tail = self.tail.max(offset + size);
        }
        Ok(())
    }

    /// Remove a contiguous range from the front of the assembler.
    /// If no such range, return 0.
    pub fn remove_front(&mut self) -> usize {
        let (used, count) = rx_assembly::pop_front(&mut self.contigs, self.used);
        self.used = used;
        self.tail -= count;
        count
    }

    /// Add a segment, then remove_front. The in-order path cannot exhaust
    /// the range slots because it can immediately deliver the leading data.
    pub fn add_then_remove_front(
        &mut self,
        offset: usize,
        size: usize,
    ) -> Result<usize, TooManyHolesError> {
        let (used, count) =
            rx_assembly::insert_then_pop(&mut self.contigs, self.used, self.tail, offset, size)
                .ok_or(TooManyHolesError)?;
        self.used = used;
        if size != 0 {
            self.tail = self.tail.max(offset + size);
        }
        self.tail -= count;
        Ok(count)
    }

    /// Visit the exact unreceived portions of a bounded incoming interval
    /// without changing any existing receipt metadata.
    #[cfg(feature = "socket-tcp")]
    pub(crate) fn visit_missing(&self, left: usize, right: usize, visit: impl FnMut(usize, usize)) {
        rx_assembly::visit_missing(&self.contigs[..self.used], self.tail, left, right, visit)
    }

    /// Report a complete admitted block using the current cumulative ACK.
    #[cfg(feature = "socket-tcp")]
    pub(crate) fn sack_report(
        &self,
        ack: u32,
        last: Option<u32>,
        window: usize,
    ) -> Option<(u32, u32)> {
        rx_assembly::sack_report(&self.contigs[..self.used], self.tail, ack, last, window)
    }

    /// A proposed FIN cannot precede bytes we have already admitted.
    #[cfg(feature = "socket-tcp")]
    pub(crate) fn has_data_after(&self, offset: usize) -> bool {
        rx_assembly::has_data_after(&self.contigs[..self.used], offset)
    }

    /// Iterate over all of the contiguous data ranges.
    ///
    /// Returns half-open `(start, end)` tuples relative to the assembler head.
    ///
    ///    Data        Hole        Data
    /// |--- 100 ---|--- 200 ---|--- 100 ---|
    ///
    /// Would return the ranges: ``(0, 100), (300, 400)``
    pub fn iter_data(&self) -> impl Iterator<Item = (usize, usize)> + '_ {
        let mut offset = 0;
        self.contigs[..self.used].iter().map(move |contig| {
            offset += contig.hole_size;
            let left = offset;
            offset += contig.data_size;
            (left, offset)
        })
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use std::vec::Vec;

    impl From<Vec<(usize, usize)>> for Assembler {
        fn from(vec: Vec<(usize, usize)>) -> Assembler {
            const EMPTY: Contig = Contig::empty();

            let mut contigs = [EMPTY; ASSEMBLER_MAX_SEGMENT_COUNT];
            for (i, &(hole_size, data_size)) in vec.iter().enumerate() {
                contigs[i] = Contig {
                    hole_size,
                    data_size,
                };
            }
            Assembler {
                tail: contigs.iter().map(|c| c.hole_size + c.data_size).sum(),
                used: contigs.iter().take_while(|c| c.has_data()).count(),
                contigs,
            }
        }
    }

    macro_rules! contigs {
        [$( $x:expr ),*] => ({
            Assembler::from(vec![$( $x ),*])
        })
    }

    #[cfg(feature = "socket-tcp")]
    #[test]
    fn missing_interval_walk_matches_every_small_receipt_map() {
        for mask in 0u16..256 {
            let mut a = Assembler::new();
            for i in 0..8 {
                if mask & (1 << i) != 0 {
                    a.add(i, 1).unwrap();
                }
            }
            for lo in 0..=8 {
                for hi in lo..=8 {
                    let mut writes = [0u8; 8];
                    a.visit_missing(lo, hi, |a, b| {
                        assert!(lo <= a && a < b && b <= hi);
                        for i in a..b {
                            writes[i] += 1;
                        }
                    });
                    for i in 0..8 {
                        assert_eq!(
                            writes[i],
                            u8::from(lo <= i && i < hi && mask & (1 << i) == 0)
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn receive_assembler_preserves_all_admitted_ranges_until_contiguous_delivery() {
        // A reference per-byte receipt map, not an alternate interval algorithm.
        // Failed admission must leave the ENTIRE old state unchanged.
        const W: usize = 97;
        let mut rng = 0x28aa_76b1_04c9_52d3u64;
        let mut next = || {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            rng as usize
        };
        let mut rejected = 0;
        for _ in 0..128 {
            let mut a = Assembler::new();
            let mut present = [false; W];
            for _ in 0..512 {
                let start = next() % W;
                let n = (next() % 13 + 1).min(W - start);
                let old = a.clone();
                match a.add_then_remove_front(start, n) {
                    Ok(delivered) => {
                        present[start..start + n].fill(true);
                        let prefix = present.iter().take_while(|&&x| x).count();
                        assert_eq!(delivered, prefix);
                        present.copy_within(prefix.., 0);
                        present[W - prefix..].fill(false);
                    }
                    Err(_) => {
                        rejected += 1;
                        assert_ne!(start, 0, "must accept the next expected byte");
                        assert_eq!(a, old);
                    }
                }
                let mut actual = [false; W];
                for (lo, hi) in a.iter_data() {
                    assert!(lo < hi && hi <= W);
                    assert!(actual[lo..hi].iter().all(|&x| !x));
                    actual[lo..hi].fill(true);
                }
                assert_eq!(actual, present);
                assert_eq!(a.tail, a.iter_data().last().map_or(0, |(_, end)| end));
            }
        }
        assert!(rejected > 0);
    }

    #[test]
    fn extending_one_range_preserves_suffix_with_no_splice() {
        let mut a = Assembler::new();
        a.add(8, 8).unwrap();
        a.add(32, 8).unwrap();
        a.add(48, 8).unwrap();

        a.add(16, 4).unwrap();
        assert_eq!(a.iter_data().collect::<Vec<_>>(), vec![(8, 20), (32, 40), (48, 56)]);
        a.add(4, 4).unwrap();
        assert_eq!(a.iter_data().collect::<Vec<_>>(), vec![(4, 20), (32, 40), (48, 56)]);
        a.add(34, 2).unwrap();
        assert_eq!(a.iter_data().collect::<Vec<_>>(), vec![(4, 20), (32, 40), (48, 56)]);
        assert_eq!(a.add_then_remove_front(0, 4).unwrap(), 20);
        assert_eq!(a.iter_data().collect::<Vec<_>>(), vec![(12, 20), (28, 36)]);
    }

    #[test]
    fn overflowing_receive_range_is_rejected_transactionally() {
        let mut a = Assembler::new();
        assert_eq!(a.add(usize::MAX, 1), Err(TooManyHolesError));
        assert!(a.is_empty());
        a.add(4, 8).unwrap();
        let old = a.clone();
        assert_eq!(a.add(5, usize::MAX), Err(TooManyHolesError));
        assert_eq!(a, old);
        assert_eq!(
            a.add_then_remove_front(usize::MAX, 2),
            Err(TooManyHolesError)
        );
        assert_eq!(a, old);
    }

    #[cfg(feature = "socket-tcp")]
    #[test]
    fn sack_selection_uses_half_open_relative_ranges_and_bounded_window() {
        let mut a = Assembler::new();
        a.add(4, 4).unwrap();
        a.add(12, 4).unwrap();
        for ack in [0u32, 0xffff_fffa, 0x7fff_fffa, 0x8000_0000] {
            let seq = |offset: u32| ack.wrapping_add(offset);
            let first = Some((seq(4), seq(8)));
            let second = Some((seq(12), seq(16)));
            assert_eq!(a.sack_report(ack, None, 64), first);
            assert_eq!(a.sack_report(ack, Some(seq(12)), 64), second);
            assert_eq!(a.sack_report(ack, Some(seq(15)), 64), second);
            assert_eq!(a.sack_report(ack, Some(seq(16)), 64), first);
            assert_eq!(a.sack_report(ack, Some(seq(u32::MAX)), 64), first);
            assert_eq!(a.sack_report(ack, Some(seq(12)), 15), first);
            assert_eq!(a.sack_report(ack, None, 7), None);
        }
        assert!(a.has_data_after(15));
        assert!(!a.has_data_after(16));
        let mut b = Assembler::new();
        b.add(i32::MAX as usize, 1).unwrap();
        assert_eq!(b.sack_report(0, None, usize::MAX), None);
    }

    #[cfg(feature = "socket-tcp")]
    #[test]
    fn bidirectional_search_preserves_preferred_sack_across_wrap_and_pop() {
        let mut assembler = Assembler::new();
        for n in 0..ASSEMBLER_MAX_SEGMENT_COUNT.min(512) {
            assembler.add(n * 9 + 3, 3).unwrap();
        }
        let mut ack = u32::MAX - 12;
        for _ in 0..3 {
            let ranges: Vec<_> = assembler.iter_data().collect();
            let end = ranges.last().map_or(0, |range| range.1);
            assert_eq!(assembler.tail, end);
            for hint in 0..=end + 1 {
                for window in [end, end.saturating_sub(1)] {
                    let first = ranges.iter().find(|&&(a, b)| a > 0 && b <= window);
                    let expected = ranges
                        .iter()
                        .find(|&&(a, b)| a > 0 && a <= hint && hint < b && b <= window)
                        .or(first)
                        .map(|&(a, b)| (ack.wrapping_add(a as u32), ack.wrapping_add(b as u32)));
                    assert_eq!(
                        assembler.sack_report(ack, Some(ack.wrapping_add(hint as u32)), window),
                        expected
                    );
                }
            }
            let delivered = assembler.add_then_remove_front(0, 15).unwrap();
            ack = ack.wrapping_add(delivered as u32);
        }
        assembler.clear();
        assert_eq!(assembler.tail, 0);
        assembler.add(usize::MAX - 4, 4).unwrap();
        assembler.add(usize::MAX - 6, 2).unwrap();
        assert_eq!(
            assembler.iter_data().last(),
            Some((usize::MAX - 6, usize::MAX))
        );
    }

    #[test]
    fn test_new() {
        let assr = Assembler::new();
        assert_eq!(assr, contigs![]);
    }

    #[test]
    fn test_empty_add_full() {
        let mut assr = Assembler::new();
        assert_eq!(assr.add(0, 16), Ok(()));
        assert_eq!(assr, contigs![(0, 16)]);
    }

    #[test]
    fn test_empty_add_front() {
        let mut assr = Assembler::new();
        assert_eq!(assr.add(0, 4), Ok(()));
        assert_eq!(assr, contigs![(0, 4)]);
    }

    #[test]
    fn test_empty_add_back() {
        let mut assr = Assembler::new();
        assert_eq!(assr.add(12, 4), Ok(()));
        assert_eq!(assr, contigs![(12, 4)]);
    }

    #[test]
    fn test_empty_add_mid() {
        let mut assr = Assembler::new();
        assert_eq!(assr.add(4, 8), Ok(()));
        assert_eq!(assr, contigs![(4, 8)]);
    }

    #[test]
    fn test_partial_add_front() {
        let mut assr = contigs![(4, 8)];
        assert_eq!(assr.add(0, 4), Ok(()));
        assert_eq!(assr, contigs![(0, 12)]);
    }

    #[test]
    fn test_partial_add_back() {
        let mut assr = contigs![(4, 8)];
        assert_eq!(assr.add(12, 4), Ok(()));
        assert_eq!(assr, contigs![(4, 12)]);
    }

    #[test]
    fn test_partial_add_front_overlap() {
        let mut assr = contigs![(4, 8)];
        assert_eq!(assr.add(0, 8), Ok(()));
        assert_eq!(assr, contigs![(0, 12)]);
    }

    #[test]
    fn test_partial_add_front_overlap_split() {
        let mut assr = contigs![(4, 8)];
        assert_eq!(assr.add(2, 6), Ok(()));
        assert_eq!(assr, contigs![(2, 10)]);
    }

    #[test]
    fn test_partial_add_back_overlap() {
        let mut assr = contigs![(4, 8)];
        assert_eq!(assr.add(8, 8), Ok(()));
        assert_eq!(assr, contigs![(4, 12)]);
    }

    #[test]
    fn test_partial_add_back_overlap_split() {
        let mut assr = contigs![(4, 8)];
        assert_eq!(assr.add(10, 4), Ok(()));
        assert_eq!(assr, contigs![(4, 10)]);
    }

    #[test]
    fn test_partial_add_both_overlap() {
        let mut assr = contigs![(4, 8)];
        assert_eq!(assr.add(0, 16), Ok(()));
        assert_eq!(assr, contigs![(0, 16)]);
    }

    #[test]
    fn test_partial_add_both_overlap_split() {
        let mut assr = contigs![(4, 8)];
        assert_eq!(assr.add(2, 12), Ok(()));
        assert_eq!(assr, contigs![(2, 12)]);
    }

    #[test]
    fn test_rejected_add_keeps_state() {
        let mut assr = Assembler::new();
        for c in 1..=ASSEMBLER_MAX_SEGMENT_COUNT {
            assert_eq!(assr.add(c * 10, 3), Ok(()));
        }
        // Maximum of allowed holes is reached
        let assr_before = assr.clone();
        assert_eq!(assr.add(1, 3), Err(TooManyHolesError));
        assert_eq!(assr_before, assr);
    }

    #[test]
    fn test_empty_remove_front() {
        let mut assr = contigs![];
        assert_eq!(assr.remove_front(), 0);
    }

    #[test]
    fn test_trailing_hole_remove_front() {
        let mut assr = contigs![(0, 4)];
        assert_eq!(assr.remove_front(), 4);
        assert_eq!(assr, contigs![]);
    }

    #[test]
    fn test_trailing_data_remove_front() {
        let mut assr = contigs![(0, 4), (4, 4)];
        assert_eq!(assr.remove_front(), 4);
        assert_eq!(assr, contigs![(4, 4)]);
    }

    #[test]
    fn test_boundary_case_remove_front() {
        let mut vec = vec![(1, 1); ASSEMBLER_MAX_SEGMENT_COUNT];
        vec[0] = (0, 2);
        let mut assr = Assembler::from(vec);
        assert_eq!(assr.remove_front(), 2);
        let mut vec = vec![(1, 1); ASSEMBLER_MAX_SEGMENT_COUNT];
        vec[ASSEMBLER_MAX_SEGMENT_COUNT - 1] = (0, 0);
        let exp_assr = Assembler::from(vec);
        assert_eq!(assr, exp_assr);
    }

    #[test]
    fn test_shrink_next_hole() {
        let mut assr = Assembler::new();
        assert_eq!(assr.add(100, 10), Ok(()));
        assert_eq!(assr.add(50, 10), Ok(()));
        assert_eq!(assr.add(40, 30), Ok(()));
        assert_eq!(assr, contigs![(40, 30), (30, 10)]);
    }

    #[test]
    fn test_join_two() {
        let mut assr = Assembler::new();
        assert_eq!(assr.add(10, 10), Ok(()));
        assert_eq!(assr.add(50, 10), Ok(()));
        assert_eq!(assr.add(15, 40), Ok(()));
        assert_eq!(assr, contigs![(10, 50)]);
    }

    #[test]
    fn test_join_two_reversed() {
        let mut assr = Assembler::new();
        assert_eq!(assr.add(50, 10), Ok(()));
        assert_eq!(assr.add(10, 10), Ok(()));
        assert_eq!(assr.add(15, 40), Ok(()));
        assert_eq!(assr, contigs![(10, 50)]);
    }

    #[test]
    fn test_join_two_overlong() {
        let mut assr = Assembler::new();
        assert_eq!(assr.add(50, 10), Ok(()));
        assert_eq!(assr.add(10, 10), Ok(()));
        assert_eq!(assr.add(15, 60), Ok(()));
        assert_eq!(assr, contigs![(10, 65)]);
    }

    #[test]
    fn test_iter_empty() {
        let assr = Assembler::new();
        let segments: Vec<_> = assr.iter_data().collect();
        assert_eq!(segments, vec![]);
    }

    #[test]
    fn test_iter_full() {
        let mut assr = Assembler::new();
        assert_eq!(assr.add(0, 16), Ok(()));
        let segments: Vec<_> = assr.iter_data().collect();
        assert_eq!(segments, vec![(0, 16)]);
    }

    #[test]
    fn test_iter_one_front() {
        let mut assr = Assembler::new();
        assert_eq!(assr.add(0, 4), Ok(()));
        let segments: Vec<_> = assr.iter_data().collect();
        assert_eq!(segments, vec![(0, 4)]);
    }

    #[test]
    fn test_iter_one_back() {
        let mut assr = Assembler::new();
        assert_eq!(assr.add(12, 4), Ok(()));
        let segments: Vec<_> = assr.iter_data().collect();
        assert_eq!(segments, vec![(12, 16)]);
    }

    #[test]
    fn test_iter_one_mid() {
        let mut assr = Assembler::new();
        assert_eq!(assr.add(4, 8), Ok(()));
        let segments: Vec<_> = assr.iter_data().collect();
        assert_eq!(segments, vec![(4, 12)]);
    }

    #[test]
    fn test_iter_one_trailing_gap() {
        let assr = contigs![(4, 8)];
        let segments: Vec<_> = assr.iter_data().collect();
        assert_eq!(segments, vec![(4, 12)]);
    }

    #[test]
    fn test_iter_two_split() {
        let assr = contigs![(2, 6), (4, 1)];
        let segments: Vec<_> = assr.iter_data().collect();
        assert_eq!(segments, vec![(2, 8), (12, 13)]);
    }

    #[test]
    fn test_iter_three_split() {
        let assr = contigs![(2, 6), (2, 1), (2, 2)];
        let segments: Vec<_> = assr.iter_data().collect();
        assert_eq!(segments, vec![(2, 8), (10, 11), (13, 15)]);
    }

    #[test]
    fn test_issue_694() {
        let mut assr = Assembler::new();
        assert_eq!(assr.add(0, 1), Ok(()));
        assert_eq!(assr.add(2, 1), Ok(()));
        assert_eq!(assr.add(1, 1), Ok(()));
    }

    #[test]
    fn test_add_then_remove_front() {
        let mut assr = Assembler::new();
        assert_eq!(assr.add(50, 10), Ok(()));
        assert_eq!(assr.add_then_remove_front(10, 10), Ok(0));
        assert_eq!(assr, contigs![(10, 10), (30, 10)]);
    }

    #[test]
    fn test_add_then_remove_front_at_front() {
        let mut assr = Assembler::new();
        assert_eq!(assr.add(50, 10), Ok(()));
        assert_eq!(assr.add_then_remove_front(0, 10), Ok(10));
        assert_eq!(assr, contigs![(40, 10)]);
    }

    #[test]
    fn test_add_then_remove_front_at_front_touch() {
        let mut assr = Assembler::new();
        assert_eq!(assr.add(50, 10), Ok(()));
        assert_eq!(assr.add_then_remove_front(0, 50), Ok(60));
        assert_eq!(assr, contigs![]);
    }

    #[test]
    fn test_add_then_remove_front_at_front_full() {
        let mut assr = Assembler::new();
        for c in 1..=ASSEMBLER_MAX_SEGMENT_COUNT {
            assert_eq!(assr.add(c * 10, 3), Ok(()));
        }
        // Maximum of allowed holes is reached
        let assr_before = assr.clone();
        assert_eq!(assr.add_then_remove_front(1, 3), Err(TooManyHolesError));
        assert_eq!(assr_before, assr);
    }

    #[test]
    fn test_add_then_remove_front_at_front_full_offset_0() {
        let mut assr = Assembler::new();
        for c in 1..=ASSEMBLER_MAX_SEGMENT_COUNT {
            assert_eq!(assr.add(c * 10, 3), Ok(()));
        }
        assert_eq!(assr.add_then_remove_front(0, 3), Ok(3));
    }

    // Test against an obviously-correct but inefficient bitmap impl.
    #[test]
    fn test_random() {
        use rand::Rng;

        const MAX_INDEX: usize = 256;

        for max_size in [2, 5, 10, 100] {
            for _ in 0..300 {
                //println!("===");
                let mut assr = Assembler::new();
                let mut map = [false; MAX_INDEX];

                for _ in 0..60 {
                    let offset = rand::thread_rng().gen_range(0..MAX_INDEX - max_size - 1);
                    let size = rand::thread_rng().gen_range(1..=max_size);

                    //println!("add {}..{} {}", offset, offset + size, size);
                    // Real impl
                    let res = assr.add(offset, size);

                    // Bitmap impl
                    let mut map2 = map;
                    map2[offset..][..size].fill(true);

                    let mut contigs = vec![];
                    let mut hole: usize = 0;
                    let mut data: usize = 0;
                    for b in map2 {
                        if b {
                            data += 1;
                        } else {
                            if data != 0 {
                                contigs.push((hole, data));
                                hole = 0;
                                data = 0;
                            }
                            hole += 1;
                        }
                    }

                    // Compare.
                    let wanted_res = if contigs.len() > ASSEMBLER_MAX_SEGMENT_COUNT {
                        Err(TooManyHolesError)
                    } else {
                        Ok(())
                    };
                    assert_eq!(res, wanted_res);
                    if res.is_ok() {
                        map = map2;
                        assert_eq!(assr, Assembler::from(contigs));
                    }
                }
            }
        }
    }
}
