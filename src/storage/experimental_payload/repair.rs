//! Trace-only estimate of cold TX block read amplification. Model aligned
//! extents already fully emitted, with a new read at the first touch in
//! each 10 ms epoch. No storage operation or recovery decision occurs here.
use std::collections::BTreeSet;

pub const BLOCKS: [u64; 4] = [64 << 10, 256 << 10, 1 << 20, 4 << 20];
const EPOCH_US: i64 = 10_000;

#[derive(Debug, Default)]
pub struct RepairReads {
    acked: u64,
    epoch: Option<i64>,
    seen: [BTreeSet<u64>; 4],
    // All repeated payload; old bytes with full block eligible; full-block
    // reads with no caching; full-block reads with same-epoch reuse.
    counts: [[u64; 4]; 4],
    invalid: bool,
}
impl RepairReads {
    pub fn acknowledge(&mut self, bytes: usize) {
        match self.acked.checked_add(bytes as u64) {
            Some(n) => self.acked = n,
            None => self.invalid = true,
        }
    }
    pub fn emitted(&mut self, offset: usize, len: usize, previous_high: usize, now_us: i64) {
        if self.invalid || len == 0 || offset >= previous_high {
            return;
        }
        let Some(lo) = self.acked.checked_add(offset as u64) else {
            self.invalid = true;
            return;
        };
        let Some(high) = self.acked.checked_add(previous_high as u64) else {
            self.invalid = true;
            return;
        };
        let Some(end) = lo.checked_add(len as u64) else {
            self.invalid = true;
            return;
        };
        let end = end.min(high);
        let epoch = now_us.div_euclid(EPOCH_US);
        if self.epoch != Some(epoch) {
            self.epoch = Some(epoch);
            for s in &mut self.seen {
                s.clear();
            }
        }
        for (i, block) in BLOCKS.into_iter().enumerate() {
            let c = &mut self.counts[i];
            c[0] = c[0].saturating_add(end - lo);
            let eligible_end = end.min(high / block * block);
            if eligible_end <= lo {
                continue;
            }
            c[1] = c[1].saturating_add(eligible_end - lo);
            for b in lo / block..=(eligible_end - 1) / block {
                c[2] = c[2].saturating_add(block);
                if self.seen[i].insert(b) {
                    c[3] = c[3].saturating_add(block);
                }
            }
            // Bounded diagnostic state; never affect transport admission.
            if self.seen[i].len() > 65_536 {
                self.invalid = true;
                return;
            }
        }
    }
    pub fn snapshot(&self) -> Option<[[u64; 4]; 4]> {
        (!self.invalid).then_some(self.counts)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_repeated_emitted_full_blocks_count_and_reuse_is_epoch_bounded() {
        let mut t = RepairReads::default();
        let b = BLOCKS[0] as usize;
        t.emitted(2 * b, 1500, 2 * b, 0);
        assert_eq!(t.snapshot().unwrap()[0], [0; 4]);
        t.emitted(b - 1000, 1500, 2 * b, 0);
        assert_eq!(
            t.snapshot().unwrap()[0],
            [1500, 1500, 2 * b as u64, 2 * b as u64]
        );
        t.acknowledge(b - 500);
        t.emitted(0, 1000, b + 500, 1_000);
        assert_eq!(
            t.snapshot().unwrap()[0],
            [2500, 2500, 4 * b as u64, 2 * b as u64]
        );
        t.emitted(0, 1000, b + 500, 10_000);
        assert_eq!(
            t.snapshot().unwrap()[0],
            [3500, 3500, 6 * b as u64, 4 * b as u64]
        );
        t.emitted(b + 400, 200, b + 500, 11_000);
        assert_eq!(
            t.snapshot().unwrap()[0],
            [3600, 3600, 7 * b as u64, 4 * b as u64]
        );
    }
    #[test]
    fn partial_frontier_is_hot() {
        let mut t = RepairReads::default();
        t.emitted(65536, 1000, 66000, 0);
        assert_eq!(t.snapshot().unwrap()[0], [464, 0, 0, 0]);
    }
}
