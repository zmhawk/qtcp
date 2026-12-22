// Test-only payload backing for an explicitly negotiated irrevocable receipt.
use alloc::{boxed::Box, collections::BTreeMap, vec::Vec};
use super::{LAB_SACK_RANGE_CAPACITY, LabSackBoard};

pub(super) const BLOCK_BYTES: usize = 1400;
#[cfg(feature = "segmentation-offload")]
pub(super) const TRAIN_BYTES: usize = 8 * BLOCK_BYTES;

#[derive(Clone, Copy, Debug, Default)]
struct ReleaseCursor {
    start: u64,
    end: u64,
    resume_at: u64,
}

#[derive(Debug)]
pub(super) struct Queue {
    blocks: BTreeMap<u64, Box<[u8]>>,
    release_cursors: Box<[ReleaseCursor; LAB_SACK_RANGE_CAPACITY]>,
    budget: usize,
    block_size: usize,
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
        Self { blocks: BTreeMap::new(), release_cursors: Box::new(Default::default()), budget, block_size: BLOCK_BYTES, span_limit, enabled: false, base: 0,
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

    pub(super) fn set_block_size(&mut self, segment_bytes: usize) {
        debug_assert_eq!(self.end, 0);
        if segment_bytes != 0 {
            self.block_size = segment_bytes;
        }
    }

    pub(super) fn append(&mut self, data: &[u8]) -> usize {
        let n = data.len().min(self.room());
        for chunk in data[..n].chunks(self.block_size) {
            self.blocks.insert(self.end, chunk.into());
            self.end += chunk.len() as u64;
        }
        self.resident += n;
        self.peak = self.peak.max(self.resident);
        n
    }

    /// Append a scatter/gather write in wire-sized blocks across slice
    /// boundaries. No temporary concatenation and no short TCP segment just
    /// because a TLS record or HTTP frame ended within this write.
    pub(super) fn append_slices<'b>(&mut self, slices: impl IntoIterator<Item = &'b [u8]>) -> usize {
        let mut it = slices.into_iter().filter(|s| !s.is_empty());
        let mut current = it.next().unwrap_or(&[]);
        let mut remaining = self.room();
        let mut written = 0;
        while remaining != 0 && !current.is_empty() {
            let limit = self.block_size.min(remaining);
            let block: Box<[u8]> = if current.len() >= limit {
                let (head, rest) = current.split_at(limit);
                current = rest;
                head.into()
            } else {
                let mut block = Vec::with_capacity(limit);
                while block.len() < limit {
                    if current.is_empty() {
                        let Some(next) = it.next() else { break; };
                        current = next;
                    }
                    let n = current.len().min(limit - block.len());
                    block.extend_from_slice(&current[..n]);
                    current = &current[n..];
                }
                block.into_boxed_slice()
            };
            let n = block.len();
            self.blocks.insert(self.end, block);
            self.end += n as u64;
            written += n;
            remaining -= n;
            if current.is_empty() { current = it.next().unwrap_or(&[]); }
        }
        self.resident += written;
        self.peak = self.peak.max(self.resident);
        written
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
        for (cursor, &(lo, hi)) in self.release_cursors.iter_mut().zip(&board.spans[..board.len]) {
            let lo = self.base + u64::from(lo);
            let hi = (self.base + u64::from(hi)).min(self.end);
            if lo >= hi {
                continue;
            }
            // The absolute offsets do not change when the cumulative ACK advances.
            // Appends never populate an earlier offset, and removed blocks cannot
            // return. An identical span has nothing new to reclaim. A right-growing
            // span only needs to revisit its former partial tail and the extension.
            let mut next = lo;
            if cursor.start == lo {
                if hi <= cursor.end {
                    continue;
                }
                next = cursor.resume_at;
            }
            let mut resume_at = hi;
            while let Some((&start, data)) = self.blocks.range(next..hi).next() {
                let end = start + data.len() as u64;
                if end > hi {
                    resume_at = start;
                    break;
                }
                self.resident -= self.blocks.remove(&start).unwrap().len();
                self.freed_end = self.freed_end.max(end);
                next = end;
            }
            *cursor = ReleaseCursor { start: lo, end: hi, resume_at };
        }
        self.early += before - self.resident;
        before != self.resident
    }

    /// Copy a train only when every wire segment is contained in one
    /// existing allocation. A subsequent exact retransmission can still
    /// borrow its original segment directly. Stop at holes or short tails.
    #[cfg(feature = "segmentation-offload")]
    pub(super) fn copy_train(&self, offset: usize, limit: usize, mss: usize, out: &mut [u8]) -> usize {
        if mss == 0 { return 0; }
        let limit = limit.min(out.len()) / mss * mss;
        if limit < 2 * mss { return 0; }
        let pos = self.base + offset as u64;
        let Some((&start, first)) = self.blocks.range(..=pos).next_back() else { return 0; };
        let offset = (pos - start) as usize;
        let Some(bytes) = first.get(offset..) else { return 0; };
        let n = (bytes.len().min(limit) / mss) * mss;
        if n == 0 { return 0; }
        // Don't gather a lone segment with a short remainder before the next
        // allocation or an actual hole: ordinary dispatch already borrows it.
        let end = pos + bytes.len() as u64;
        if n == mss && (n < bytes.len() || !self.blocks.get(&end).is_some_and(|b| b.len() >= mss)) {
            return 0;
        }
        out[..n].copy_from_slice(&bytes[..n]);
        let mut used = n;
        if n < bytes.len() { return used; }
        for (&start, block) in self.blocks.range(end..) {
            if start != pos + used as u64 || used == limit { break; }
            let count = (block.len().min(limit - used) / mss) * mss;
            out[used..used + count].copy_from_slice(&block[..count]);
            used += count;
            if count < block.len() { break; }
        }
        used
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
    fn vectored_append_packs_slice_edges_and_respects_existing_budget() {
        let mut q = Queue::new(11, 22);
        q.set_block_size(4);
        assert_eq!(q.append_slices([b"ab".as_slice(), b"", b"cdefg", b"hijklmn"]), 11);
        assert_eq!(q.len(), 11);
        assert_eq!(q.bytes(0, 99), b"abcd");
        assert_eq!(q.bytes(4, 99), b"efgh");
        assert_eq!(q.bytes(8, 99), b"ijk");
        assert_eq!(q.append_slices([b"lmn".as_slice()]), 0);
        q.release(8);
        assert_eq!(q.append_slices([b"l".as_slice(), b"mn"]), 3);
        assert_eq!(q.bytes(3, 99), b"lmn");
    }

    #[cfg(feature = "segmentation-offload")]
    #[test]
    fn train_joins_independent_blocks_without_crossing_holes_or_short_tails() {
        let mut q = Queue::new(20_000, 30_000);
        for byte in 1..=4 { q.append(&[byte; BLOCK_BYTES]); }
        q.append(&[5; 119]);
        q.append(&[6; BLOCK_BYTES]);
        let mut out = [0; TRAIN_BYTES];
        assert_eq!(q.copy_train(0, TRAIN_BYTES, BLOCK_BYTES, &mut out), 4 * BLOCK_BYTES);
        for i in 0..4 {
            assert_eq!(&out[i * BLOCK_BYTES..(i + 1) * BLOCK_BYTES], &[1 + i as u8; BLOCK_BYTES]);
        }
        assert_eq!(q.copy_train(1, TRAIN_BYTES, BLOCK_BYTES, &mut out), 0);
        assert_eq!(q.copy_train(0, 2 * BLOCK_BYTES - 1, BLOCK_BYTES, &mut out), 0);
        q.enabled = true;
        let mut board = LabSackBoard::default();
        board.observe(TcpSeqNumber(0), TcpSeqNumber(q.len() as i32),
            [Some((1400, 2800)), None, None]);
        assert!(q.selective_release(&board));
        assert_eq!(q.copy_train(0, TRAIN_BYTES, BLOCK_BYTES, &mut out), 0);
        assert_eq!(q.copy_train(2800, TRAIN_BYTES, BLOCK_BYTES, &mut out), 2800);
        assert_eq!(q.bytes(2800, BLOCK_BYTES), &[3; BLOCK_BYTES]);
        assert_eq!(q.room(), 20_000 - 4 * BLOCK_BYTES - 119);
    }

    #[test]
    fn reclaim_cursor_matches_full_scan_across_shifting_and_growing_spans() {
        let mut q = Queue::new(100_000, 100_000);
        let mut expected = BTreeMap::new();
        for i in 0..64u64 {
            let len = 83 + (i as usize * 613) % BLOCK_BYTES;
            let mut offset = q.end;
            let data = vec![i as u8; len];
            for bytes in data.chunks(BLOCK_BYTES) {
                expected.insert(offset, bytes.len());
                offset += bytes.len() as u64;
            }
            assert_eq!(q.append(&data), len);
        }
        let mut base = 0;
        let mut board = LabSackBoard::default();
        // Start offsets shift, old spans shrink, resume with an extended
        // right edge, and slots are reused after an empty ACK.
        for step in 0..256u64 {
            if step % 8 == 0 {
                let n = 44;
                q.release(n);
                base += n as u64;
                expected.retain(|start, len| start + *len as u64 > base);
            }
            let lo = 1000 + (step / 17) * 219;
            let hi = lo + 400 + step % 17 * 317;
            let mid = 12_000 - (step / 16) * 152;
            let spans = if step % 11 == 0 { vec![] }
                else if step % 7 == 0 { vec![(mid, mid + 1800)] }
                else { vec![(lo, hi), (mid, mid + 1800)] };
            board.len = spans.len();
            for (slot, &(a,b)) in board.spans.iter_mut().zip(&spans) {
                *slot = ((a - base) as u32, (b - base) as u32);
            }
            expected.retain(|start, len| !spans.iter().any(|&(a,b)| {
                a <= *start && start + *len as u64 <= b
            }));
            q.enabled = true;
            q.selective_release(&board);
            assert!(q.blocks.iter().map(|(start, b)| (*start, b.len()))
                .eq(expected.iter().map(|(start, len)| (*start, *len))));
            assert_eq!(q.resident, expected.values().sum());
        }
    }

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
