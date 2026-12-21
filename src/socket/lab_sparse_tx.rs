// Test-only payload backing for an explicitly negotiated irrevocable receipt.
use alloc::{boxed::Box, collections::BTreeMap};
use super::LabSackBoard;

#[derive(Debug)]
pub(super) struct Queue {
    blocks: BTreeMap<u64, Box<[u8]>>,
    budget: usize,
    span_limit: usize,
    pub(super) enabled: bool,
    base: u64,
    end: u64,
    freed_end: u64,
    resident: usize,
    pub(super) peak: usize,
    pub(super) early: usize,
}

impl Queue {
    pub(super) fn new(budget: usize, span_limit: usize) -> Self {
        Self { blocks: BTreeMap::new(), budget, span_limit, enabled: false, base: 0,
            end: 0, freed_end: 0, resident: 0, peak: 0, early: 0 }
    }

    pub(super) fn len(&self) -> usize {
        (self.end - self.base) as usize
    }

    pub(super) fn capacity(&self) -> usize {
        self.budget
    }

    pub(super) fn budgets(&self) -> [usize; 2] {
        [self.budget - self.resident, self.span_limit.saturating_sub(self.len())]
    }

    pub(super) fn room(&self) -> usize {
        let [bytes, span] = self.budgets();
        bytes.min(span)
    }

    pub(super) fn has_freed_holes(&self) -> bool {
        self.freed_end > self.base
    }

    pub(super) fn append(&mut self, data: &[u8]) -> usize {
        let n = data.len().min(self.room());
        for chunk in data[..n].chunks(1400) {
            self.blocks.insert(self.end, chunk.into());
            self.end += chunk.len() as u64;
        }
        self.resident += n;
        self.peak = self.peak.max(self.resident);
        n
    }

    pub(super) fn release(&mut self, n: usize) {
        self.base += n as u64;
        debug_assert!(self.base <= self.end);
        while self.blocks.first_key_value().is_some_and(|(&start, b)| start + b.len() as u64 <= self.base) {
            self.resident -= self.blocks.pop_first().unwrap().1.len();
        }
    }

    pub(super) fn selective_release(&mut self, board: &LabSackBoard) -> bool {
        if !self.enabled || board.len == 0 {
            return false;
        }
        let before = self.resident;
        // The scoreboard validated ranges against the sent frontier.
        // Visit only allocations inside those ranges, not the entire queue.
        for &(lo, hi) in &board.spans[..board.len] {
            let lo = self.base + u64::from(lo);
            let hi = self.base + u64::from(hi);
            while let Some((&start, data)) = self.blocks.range(lo..hi).next() {
                let end = start + data.len() as u64;
                if end > hi { break; }
                self.resident -= self.blocks.remove(&start).unwrap().len();
                self.freed_end = self.freed_end.max(end);
            }
        }
        self.early += before - self.resident;
        before != self.resident
    }

    pub(super) fn bytes(&self, offset: usize, limit: usize) -> &[u8] {
        let pos = self.base + offset as u64;
        let Some((&start, bytes)) = self.blocks.range(..=pos).next_back() else {
            return &[];
        };
        let lo = (pos - start) as usize;
        if lo >= bytes.len() { return &[]; }
        &bytes[lo..bytes.len().min(lo.saturating_add(limit))]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::TcpSeqNumber;

    #[test]
    fn only_negotiated_whole_sacked_blocks_release_storage_behind_head() {
        let mut q = Queue::new(4200, 8400);
        let data = [1u8; 1400];
        assert_eq!(q.append(&data), 1400);
        assert_eq!(q.append(&[2u8; 1400]), 1400);
        assert_eq!(q.append(&[3u8; 1400]), 1400);
        let mut board = LabSackBoard::default();
        board.observe(TcpSeqNumber(100), TcpSeqNumber(4300), [Some((1500, 2899)), None, None]);
        assert!(!q.selective_release(&board));
        q.enabled = true;
        assert!(!q.selective_release(&board)); // one byte of this allocation remains unseen
        board.observe(TcpSeqNumber(100), TcpSeqNumber(4300), [Some((2899, 2900)), None, None]);
        assert!(q.selective_release(&board));
        assert_eq!(q.bytes(1400, 1400), &[]);
        assert_eq!(q.len(), 4200); // not a cumulative ACK
        assert_eq!(q.early, 1400);
        assert_eq!(q.append(&[4u8; 1400]), 1400);
        assert_eq!(q.len(), 5600);
        assert_eq!(q.peak, 4200);
        assert_eq!(q.bytes(0, 1400), &data);
        assert_eq!(q.bytes(2800, 8), &[3u8; 8]);
        assert_eq!(q.bytes(4200, 8), &[4u8; 8]);
        assert!(q.has_freed_holes());
        q.release(2900);
        assert_eq!(q.bytes(0, 8), &[3u8; 8]);
        assert!(!q.has_freed_holes());
        let next = Queue::new(q.capacity(), 8400);
        assert!(!next.enabled);
        assert_eq!(next.room(), 4200);
    }
}
