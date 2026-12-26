// Payload backing for an explicitly configured irrevocable receipt.
use alloc::{boxed::Box, collections::BTreeMap, vec::Vec};
use super::{LAB_SACK_RANGE_CAPACITY, LabSackBoard, TcpSeqNumber, tx_admission};

#[path = "../verified/sparse_ranges.rs"]
mod sparse_ranges;
pub(super) use sparse_ranges::retirement_base;

#[path = "../verified/sparse_memory.rs"]
mod sparse_memory;

#[path = "../verified/sparse_layout.rs"]
mod sparse_layout;
pub(super) use sparse_layout::position;

pub(super) const BLOCK_BYTES: usize = 1400;
#[cfg(feature = "segmentation-offload")]
pub(super) const TRAIN_BYTES: usize = 8 * BLOCK_BYTES;

#[derive(Clone, Copy, Debug, Default)]
struct ReleaseCursor {
    start: u64,
    end: u64,
    resume_at: u64,
}

/// One application enqueue is a run of independently reclaimable MSS
/// allocations. A single tree entry indexes the run; block offsets are
/// arithmetic, so bulk writes and cumulative ACKs avoid one tree operation
/// per wire packet. The final block may be short.
#[derive(Debug)]
struct Run {
    end: u64,
    slots: Vec<Option<Box<[u8]>>>,
    first_live: usize,
    live: usize,
}

impl Run {
    fn new(end: u64, slots: Vec<Option<Box<[u8]>>>) -> Self {
        let live = sparse_ranges::initial_live(&slots);
        Self { end, slots, first_live: 0, live }
    }

    fn advance(&mut self) {
        self.first_live = sparse_ranges::advance_first_live(&self.slots, self.first_live);
    }
}

#[derive(Debug)]
pub(super) struct Queue {
    runs: BTreeMap<u64, Run>,
    // Reuse at most one actual application write's worth of freed MSS blocks.
    // These bytes count against the physical allocation budget while cached.
    recycled: Vec<Box<[u8]>>,
    recycle_budget: usize,
    release_cursors: Box<[ReleaseCursor; LAB_SACK_RANGE_CAPACITY]>,
    budget: usize,
    block_size: usize,
    span_limit: usize,
    pub(super) enabled: bool,
    base: u64,
    /// Cumulative wire coordinate independent of the local absolute epoch.
    receipt_base: Option<TcpSeqNumber>,
    end: u64,
    freed_end: u64,
    resident: usize,
    pub(super) peak: usize,
    pub(super) early: usize,
    pub(super) tail_packed: usize,
}

impl Queue {
    pub(super) fn new(budget: usize, span_limit: usize) -> Self {
        Self { runs: BTreeMap::new(), recycled: Vec::new(), recycle_budget: 0, release_cursors: Box::new(Default::default()), budget, block_size: BLOCK_BYTES, span_limit, enabled: false, base: 0, receipt_base:None,
            end: 0, freed_end: 0, resident: 0, peak: 0, early: 0, tail_packed: 0 }
    }

    pub(super) fn bind_receipt_base(&mut self,ack:TcpSeqNumber) {
        debug_assert_eq!(self.len(),0);
        self.receipt_base=Some(ack);
    }

    pub(super) fn cumulative_origin_matches(&self,ack:TcpSeqNumber)->bool {
        !self.enabled || self.receipt_base==Some(ack)
    }

    /// Check before a recovery journal or cache consumes the board.
    pub(super) fn receipt_board_matches(&self,board:&LabSackBoard,ack:TcpSeqNumber,high:TcpSeqNumber)->bool {
        if !self.enabled {return true;}
        tx_admission::same_receipt_origin(self.receipt_base.map(|a|a.0),board.ack.map(|a|a.0),ack.0)
            && board.spans[..board.len].iter().all(|&(lo,hi)|
                tx_admission::receipt_within_emitted(ack.0,high.0,self.len(),lo,hi))
    }

    pub(super) fn len(&self) -> usize {
        (self.end - self.base) as usize
    }

    pub(super) fn capacity(&self) -> usize {
        self.budget
    }

    pub(super) fn budgets(&self) -> [usize; 2] {
        let (bytes,span) = sparse_memory::free_budgets(self.budget,self.resident,self.span_limit,self.len());
        [bytes,span]
    }

    pub(super) fn room(&self) -> usize {
        let [bytes, span] = self.budgets();
        tx_admission::available(self.end,bytes.min(span))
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

    fn trim_recycled(&mut self, reserve: usize) {
        sparse_memory::trim(&mut self.recycled,self.resident,self.block_size,self.budget,self.recycle_budget,reserve);
    }

    fn set_recycle_budget(&mut self, accepted: usize) {
        self.recycle_budget = sparse_memory::resize_pool(&mut self.recycled,self.resident,self.block_size,
            self.budget,self.recycle_budget,accepted);
    }

    // Both reuse and a fresh allocation charge resident here, so callers
    // cannot accidentally credit a block twice.
    fn copy_block(&mut self, bytes: &[u8]) -> Box<[u8]> {
        if let Some(block) = sparse_memory::try_reuse(&mut self.recycled,&mut self.resident,
            self.block_size,self.budget,self.recycle_budget,bytes)
        {
            return block;
        }
        self.trim_recycled(bytes.len());
        let block: Box<[u8]> = bytes.into();
        sparse_memory::admit(&self.recycled,&mut self.resident,self.block_size,self.budget,
            self.recycle_budget,bytes.len(),block.len());
        block
    }

    /// Fill the last short allocation only if its entire old contents
    /// are strictly at or beyond the highest emitted payload coordinate.
    /// Once any byte has been sent, retain its original allocation shape:
    /// a recovery record and an irrevocable receipt may depend on it.
    fn extend_unsent_tail(&mut self, data: &[u8], emitted: usize) -> usize {
        let Some((&key,run))=self.runs.last_key_value() else { return 0; };
        let Some(Some(block))=run.slots.last() else { return 0; };
        let allowance=sparse_layout::unsent_tail_allowance(self.base,self.end,run.end,
            block.len(),self.block_size,emitted);
        let n=data.len().min(allowance).min(self.room());
        if n==0 { return 0; }
        self.trim_recycled(n);
        let run=self.runs.get_mut(&key).unwrap();
        let slot=run.slots.last_mut().unwrap();
        let mut bytes=Vec::from(slot.take().unwrap());
        let added=sparse_memory::gather_piece(&mut bytes,&data[..n],self.block_size);
        debug_assert_eq!(added,n);
        *slot=Some(bytes.into_boxed_slice());
        run.end+=n as u64;
        self.end+=n as u64;
        sparse_memory::admit(&self.recycled,&mut self.resident,self.block_size,self.budget,
            self.recycle_budget,n,n);
        self.tail_packed=self.tail_packed.saturating_add(n);
        n
    }

    #[cfg(test)]
    pub(super) fn append(&mut self, data: &[u8]) -> usize { self.append_with_tail(data,None) }

    pub(super) fn append_with_tail(&mut self, data: &[u8], emitted: Option<usize>) -> usize {
        let n = data.len().min(self.room());
        self.set_recycle_budget(n);
        let packed=emitted.map_or(0,|frontier|self.extend_unsent_tail(&data[..n],frontier));
        let start = self.end;
        let mut slots = Vec::with_capacity((n-packed).div_ceil(self.block_size));
        for chunk in data[packed..n].chunks(self.block_size) {
            let block = self.copy_block(chunk);
            sparse_layout::append_slot(&mut slots, &mut self.end, start, self.block_size, block);
        }
        if !slots.is_empty() {
            self.runs.insert(start, Run::new(self.end, slots));
        }
        self.peak = self.peak.max(self.resident);
        n
    }

    /// Append a scatter/gather write in wire-sized blocks across slice
    /// boundaries. No temporary concatenation and no short TCP segment just
    /// because a TLS record or HTTP frame ended within this write.
    #[cfg(test)]
    pub(super) fn append_slices<'b>(&mut self, slices: impl IntoIterator<Item = &'b [u8]>) -> usize {
        self.append_slices_with_tail(slices,None)
    }

    pub(super) fn append_slices_with_tail<'b>(&mut self, slices: impl IntoIterator<Item = &'b [u8]>,
        emitted: Option<usize>) -> usize {
        let mut remaining = self.room();
        if remaining==0 {
            self.set_recycle_budget(0);
            return 0
        }
        let mut it = slices.into_iter().filter(|s| !s.is_empty());
        let mut current = it.next().unwrap_or(&[]);
        let admitted=remaining;
        if let Some(frontier)=emitted {
            while remaining!=0 && !current.is_empty() {
                let n=self.extend_unsent_tail(&current[..current.len().min(remaining)],frontier);
                if n==0 { break; }
                current=&current[n..];
                remaining=tx_admission::commit_prefix(remaining,n);
                if remaining!=0 && current.is_empty() { current=it.next().unwrap_or(&[]); }
            }
        }
        let start = self.end;
        let mut slots = Vec::new();
        while remaining != 0 && !current.is_empty() {
            let limit = self.block_size.min(remaining);
            let block: Box<[u8]> = if current.len() >= limit {
                let (head, rest) = current.split_at(limit);
                current = rest;
                self.copy_block(head)
            } else {
                self.trim_recycled(limit);
                let mut block = Vec::with_capacity(limit);
                while block.len() < limit {
                    if current.is_empty() {
                        let Some(next) = it.next() else { break; };
                        current = next;
                    }
                    let n = sparse_memory::gather_piece(&mut block,current,limit);
                    current = &current[n..];
                }
                let block = block.into_boxed_slice();
                sparse_memory::admit(&self.recycled,&mut self.resident,self.block_size,self.budget,
                    self.recycle_budget,limit,block.len());
                block
            };
            let n = block.len();
            sparse_layout::append_slot(&mut slots, &mut self.end, start, self.block_size, block);
            remaining=tx_admission::commit_prefix(remaining,n);
            if remaining!=0 && current.is_empty() { current = it.next().unwrap_or(&[]); }
        }
        if !slots.is_empty() {
            self.runs.insert(start, Run::new(self.end, slots));
        }
        let written=admitted-remaining;
        self.set_recycle_budget(written);
        self.peak = self.peak.max(self.resident);
        written
    }

    pub(super) fn release(&mut self, n: usize) {
        self.base = retirement_base(self.base, self.end, n).expect("invalid cumulative TX retirement");
        self.receipt_base=self.receipt_base.map(|base|base+n);
        let size = self.block_size;
        while let Some((&start, _)) = self.runs.first_key_value() {
            if start >= self.base { break; }
            let run = self.runs.get_mut(&start).unwrap();
            let count = sparse_ranges::cumulative_count(
                (run.end - start) as usize, run.slots.len(), size, self.base - start,
            );
            let first = run.first_live;
            sparse_ranges::release_slots(&mut run.slots, &mut run.live, first, count, |_, block| {
                sparse_memory::reclaim(&mut self.recycled,&mut self.resident,size,self.budget,self.recycle_budget,block);
            });
            run.first_live = sparse_ranges::advance_cumulative(&run.slots, run.first_live, count);
            if run.live == 0 {
                self.runs.remove(&start);
            } else {
                break;
            }
        }
        if tx_admission::exhausted_drained(self.base,self.end) {
            debug_assert!(self.runs.is_empty() && self.resident==0);
            self.base=0;
            self.end=0;
            self.freed_end=0;
            self.release_cursors.fill(ReleaseCursor::default());
        }
        debug_assert!(self.resident + self.recycled.len() * size <= self.budget);
    }

    pub(super) fn selective_release(&mut self, board: &LabSackBoard) -> bool {
        if !self.enabled || board.len == 0 { return false; }
        let before = self.resident;
        let size = self.block_size;
        for (index, &(lo, hi)) in board.spans[..board.len].iter().enumerate() {
            let cursor = self.release_cursors[index];
            let Some((lo,hi))=tx_admission::receipt_interval(self.base,self.end,lo,hi)
                else {continue};
            let Some(next) = sparse_ranges::resume_after(cursor.start, cursor.end, cursor.resume_at, lo, hi)
                else { continue; };
            let mut resume_at = hi;
            // Include a run containing the left edge, but never free a
            // partially covered MSS allocation. Iterate subsequent runs
            // once rather than doing a tree search for every MSS.
            let mut key = self.runs.range(..=next).next_back()
                .filter(|(_, r)| r.end > next).map(|(&k, _)| k)
                .or_else(|| self.runs.range(next..hi).next().map(|(&k, _)| k));
            while let Some(start) = key {
                if start >= hi { break; }
                let run = self.runs.get_mut(&start).unwrap();
                let (run_len,lo,hi_relative) = sparse_ranges::clipped_offsets(start,run.end,next,hi);
                let (first, count) = sparse_ranges::whole_blocks(
                    run_len, run.slots.len(), size, lo, hi_relative, run.first_live,
                );
                sparse_ranges::release_slots(&mut run.slots, &mut run.live, first, count, |i, block| {
                    self.freed_end = self.freed_end.max(start + (i * size + block.len()) as u64);
                    sparse_memory::reclaim(&mut self.recycled,&mut self.resident,size,self.budget,self.recycle_budget,block);
                });
                if count >= first && count < run.slots.len() {
                    resume_at = sparse_ranges::update_resume(
                        next, hi, start, run_len, size, run.slots.len(), first, count,
                        run.slots[count].is_some(), resume_at,
                    );
                }
                run.advance();
                let end = run.end;
                if run.live == 0 { self.runs.remove(&start); }
                if end >= hi { break; }
                key = self.runs.range(end..hi).next().map(|(&k, _)| k);
            }
            self.release_cursors[index] = ReleaseCursor { start: lo, end: hi, resume_at };
        }
        self.early = self.early.saturating_add(before-self.resident);
        debug_assert!(self.resident + self.recycled.len() * size <= self.budget);
        before != self.resident
    }

    /// Copy a train only when every wire segment is contained in one
    /// existing allocation. A subsequent exact retransmission can still
    /// borrow its original segment directly. Stop at holes or short tails.
    #[cfg(feature = "segmentation-offload")]
    pub(super) fn copy_train(&self, offset: usize, limit: usize, mss: usize, out: &mut [u8]) -> usize {
        if mss == 0 { return 0; }
        let limit = sparse_layout::whole_segments(limit.min(out.len()), mss);
        if mss > limit / 2 { return 0; }
        let Some(pos) = sparse_layout::position(self.base, self.end, offset) else { return 0; };
        let Some((&start, _)) = self.runs.range(..=pos).next_back() else { return 0; };
        let size = self.block_size;
        let mut used = 0;
        let mut expected = pos;
        for (&key, run) in self.runs.range(start..) {
            let Some((first, lo)) = sparse_layout::locate(key, run.end, expected, size) else { break; };
            let before = used;
            used = sparse_layout::copy_run(&run.slots, (run.end - key) as usize,
                size, first, lo, out, used, limit, mss);
            expected += (used - before) as u64;
            if used == limit || expected != run.end { break; }
        }
        if mss <= used / 2 { used } else { 0 }
    }

    pub(super) fn bytes(&self, offset: usize, limit: usize) -> &[u8] {
        let Some(pos) = sparse_layout::position(self.base, self.end, offset) else { return &[]; };
        let Some((&start, run)) = self.runs.range(..=pos).next_back() else { return &[]; };
        let Some((i, lo)) = sparse_layout::locate(start, run.end, pos, self.block_size) else { return &[]; };
        sparse_layout::slot_bytes(&run.slots, i, lo, limit)
    }

    #[cfg(test)]
    fn blocks(&self) -> impl Iterator<Item = (u64, &Box<[u8]>)> + '_ {
        self.runs.iter().flat_map(move |(&start, run)| run.slots.iter().enumerate().filter_map(move |(i, b)|
            b.as_ref().map(|b| (start + (i * self.block_size) as u64, b))))
    }

}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::TcpSeqNumber;

    #[test]
    fn tx_coordinate_regression_vectored_does_not_pull_unaccepted_slices() {
        let mut q=Queue::new(4,8);
        let mut input=[b"abcd".as_slice(),b"efgh"].into_iter();
        assert_eq!(q.append_slices(&mut input),4);
        assert_eq!(input.next(),Some(b"efgh".as_slice()));
        let mut input=[b"ij".as_slice()].into_iter();
        assert_eq!(q.append_slices(&mut input),0);
        assert_eq!(input.next(),Some(b"ij".as_slice()));
    }

    #[test]
    fn tx_coordinate_regression_contiguous_admission_at_last_offset() {
        let mut q=Queue::new(16,32);
        q.set_block_size(4);
        q.base=u64::MAX-3;
        q.end=q.base;
        assert_eq!(q.append(b"abcdef"),3);
        assert_eq!(q.end,u64::MAX);
        assert_eq!(q.bytes(0,16),b"abc");
        assert_eq!(q.room(),0);
        q.release(3);
        assert_eq!(q.room(),16);
        assert_eq!(q.append(b"def"),3);
        assert_eq!(q.bytes(0,16),b"def");
    }

    #[test]
    fn tx_coordinate_regression_vectored_admission_at_last_offset() {
        let mut q=Queue::new(16,32);
        q.set_block_size(4);
        q.base=u64::MAX-5;
        q.end=q.base;
        assert_eq!(q.append_slices([b"ab".as_slice(),b"",b"cdef",b"gh"]),5);
        assert_eq!(q.bytes(0,16),b"abcd");
        assert_eq!(q.bytes(4,16),b"e");
        assert_eq!(q.room(),0);
        q.release(4);
        assert_eq!(q.bytes(0,16),b"e");
        assert_eq!(q.room(),0);
        q.release(1);
        assert_eq!(q.append_slices([b"f".as_slice(),b"gh"]),3);
        assert_eq!(q.bytes(0,16),b"fgh");
    }

    #[test]
    fn tx_coordinate_regression_sack_clamps_before_absolute_add() {
        let mut q=Queue::new(16,32);
        q.set_block_size(4);
        q.enabled=true;
        q.base=u64::MAX-8;
        q.end=q.base;
        assert_eq!(q.append(b"abcdefgh"),8);
        let mut board=LabSackBoard::default();
        board.len=1;
        board.spans[0]=(4,12); // an injected overlong receipt; only the live prefix is eligible
        assert!(q.selective_release(&board));
        assert_eq!(q.bytes(0,8),b"abcd");
        assert!(q.bytes(4,8).is_empty());
        assert_eq!(q.resident,4);
        board.spans[0]=(10,12);
        assert!(!q.selective_release(&board));
        q.release(8);
        assert!(!q.has_freed_holes());
        assert!(q.release_cursors.iter().all(|c| c.start==0 && c.end==0 && c.resume_at==0));
        assert_eq!(q.append(b"wxyz"),4);
        assert_eq!(q.bytes(0,8),b"wxyz");
    }

    #[test]
    fn recycled_mss_storage_is_reused_without_exceeding_budget() {
        let mut q = Queue::new(12, 32);
        q.set_block_size(4);
        assert_eq!(q.append(b"abcdefghijkl"), 12);
        let addr = q.bytes(0, 4).as_ptr();
        q.release(4);
        assert_eq!(q.recycled.len(), 1);
        assert_eq!(q.append(b"mnop"), 4);
        assert_eq!(q.bytes(8, 4).as_ptr(), addr);
        assert_eq!(q.bytes(8, 4), b"mnop");
        q.release(12);
        assert!(q.recycled.is_empty());
        assert_eq!(q.room(), 12);
    }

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
    fn only_wholly_unsent_short_tail_can_be_packed() {
        let mut q=Queue::new(20,40);
        q.set_block_size(4);
        q.enabled=true;
        assert_eq!(q.append(b"abcdef"),6);
        // The first block has been emitted; the short second block has not.
        assert_eq!(q.append_slices_with_tail([b"g".as_slice(), b"hijk"],Some(4)),5);
        assert_eq!(q.bytes(4,99),b"efgh");
        assert_eq!(q.bytes(8,99),b"ijk");
        assert_eq!(q.tail_packed,2);
        // One byte of the short third block has been emitted.
        assert_eq!(q.append_with_tail(b"lmn",Some(9)),3);
        assert_eq!(q.bytes(8,99),b"ijk");
        assert_eq!(q.bytes(11,99),b"lmn");
        assert_eq!(q.tail_packed,2);
        // Confirm and release the original whole second allocation. Its
        // reclaimed bytes are never resurrected by later enqueues.
        let mut board=LabSackBoard::default();
        board.len=1; board.spans[0]=(4,8);
        assert!(q.selective_release(&board));
        assert!(q.bytes(4,99).is_empty());
        assert_eq!(q.append_with_tail(b"op",Some(14)),2);
        assert_eq!(q.bytes(11,99),b"lmn");
        assert_eq!(q.bytes(14,99),b"op");
        assert_eq!(q.resident,12);
        q.release(q.len());
        assert_eq!(q.resident,0);
    }

    #[test]
    fn packed_tail_does_not_consume_unadmitted_iterator_or_wrap() {
        let mut q=Queue::new(7,16);
        q.set_block_size(4);
        q.base=u64::MAX-7; q.end=q.base;
        assert_eq!(q.append(b"abc"),3);
        let mut input=[b"d".as_slice(),b"efg",b"h"].into_iter();
        assert_eq!(q.append_slices_with_tail(&mut input,Some(0)),4);
        assert_eq!(q.bytes(0,99),b"abcd");
        assert_eq!(q.bytes(4,99),b"efg");
        assert_eq!(q.end,u64::MAX);
        assert_eq!(q.room(),0);
        assert_eq!(input.next(),Some(b"h".as_slice()));
        assert_eq!(q.append_with_tail(b"x",Some(usize::MAX)),0);
        assert_eq!(q.tail_packed,1);
        q.release(7);
        assert_eq!(q.room(),7);
    }

    #[test]
    fn invalid_logical_offset_cannot_wrap_into_a_live_run() {
        let mut q = Queue::new(32,64);
        q.set_block_size(4);
        q.append(b"abcdefgh");
        q.release(1);
        // The previous unchecked addition wrapped this to absolute zero,
        // a still-live allocation containing a cumulatively ACKed byte.
        assert_eq!(q.bytes(usize::MAX,4),b"");
        q.release(3);
        q.append(b"ijklmnop");
        assert_eq!(q.bytes(usize::MAX,4),b"");
        assert_eq!(q.bytes(q.len(),4),b"");
        assert_eq!(q.bytes(0,4),b"efgh");
        // The final representable absolute coordinate is a valid exclusive
        // end, not a reason for an out-of-range lookup to overflow.
        let mut edge=Queue::new(16,16);
        edge.set_block_size(4);
        edge.base=u64::MAX-8;
        edge.end=edge.base;
        assert_eq!(edge.append(b"abcdefgh"),8);
        assert_eq!(edge.end,u64::MAX);
        assert_eq!(edge.bytes(7,usize::MAX),b"h");
        assert_eq!(edge.bytes(9,4),b"");
        #[cfg(feature = "segmentation-offload")]
        {
            let mut out=[0;8];
            assert_eq!(q.copy_train(usize::MAX,8,4,&mut out),0);
            assert_eq!(q.copy_train(0,8,usize::MAX,&mut out),0);
            assert_eq!(edge.copy_train(0,8,4,&mut out),8);
            assert_eq!(&out,b"abcdefgh");
        }
    }

    #[test]
    fn sparse_runs_and_cursors_match_independent_multi_range_lifetimes() {
        for seed in 1..=48u64 {
            let mut state=seed;
            let mut draw=|| {
                state=state.wrapping_mul(6364136223846793005).wrapping_add(1);
                (state>>32) as usize
            };
            let size=1+draw()%97;
            let mut q=Queue::new(size*80+size/2,size*180);
            q.set_block_size(size);
            // Exercise the 32-bit wire wrap while the logical queue offsets
            // continue forward as u64.
            q.base=u32::MAX as u64-300;
            q.end=q.base;
            q.enabled=true;
            let mut reference=BTreeMap::<u64,Vec<u8>>::new();
            let mut board=LabSackBoard::default();
            for step in 0..600 {
                let data:Vec<u8>=(0..(1+draw()%(size*40))).map(|i|(i as u64^step^seed) as u8).collect();
                let start=q.end;
                let emitted=if seed%2==0 {Some(draw()%(q.len()+1))} else {None};
                let accepted=if step%2==0 {q.append_with_tail(&data,emitted)}
                    else {q.append_slices_with_tail(data.chunks(1+draw()%size),emitted)};
                let mut packed=0;
                if let Some(frontier)=emitted && let Some(mut tail)=reference.last_entry() {
                    let lo=*tail.key();
                    let bytes=tail.get_mut();
                    if lo+bytes.len() as u64==start && lo>=q.base+frontier as u64 {
                        packed=accepted.min(size-bytes.len());
                        bytes.extend_from_slice(&data[..packed]);
                    }
                }
                let mut pos=start+packed as u64;
                for chunk in data[packed..accepted].chunks(size) {
                    reference.insert(pos,chunk.to_vec());
                    pos+=chunk.len() as u64;
                }
                // Frequent zero/partial cumulative ACKs, multiple disjoint
                // and overlapping SACKs, and repeated reports.
                let advance=if step%3==0 {0} else {draw()%(q.len().min(size*35)+1)};
                q.release(advance);
                reference.retain(|a,b|*a+b.len() as u64>q.base);
                let ack=TcpSeqNumber(q.base as u32 as i32);
                let high=TcpSeqNumber(q.end as u32 as i32);
                let reports=if q.len()>2 && step%7!=0 {
                    core::array::from_fn(|_|{
                        let a=1+draw()%(q.len()-1);
                        let b=a+1+draw()%(q.len()-a);
                        Some(((q.base+a as u64)as u32,(q.base+b as u64)as u32))
                    })
                } else {[None;3]};
                board.observe(ack,high,reports);
                // Only the board's actually retained intervals can free
                // storage; independently evaluate each original block.
                reference.retain(|a,b|!board.spans[..board.len].iter().any(|&(lo,hi)| {
                    q.base+u64::from(lo)<=*a &&
                        *a+b.len() as u64<=q.base+u64::from(hi)
                }));
                q.selective_release(&board);
                assert!(!q.selective_release(&board),"duplicate receipt changed occupancy");
                assert!(q.blocks().map(|(a,b)|(a,b.as_ref()))
                    .eq(reference.iter().map(|(a,b)|(*a,b.as_slice()))),"seed {seed} step {step}");
                assert_eq!(q.resident,reference.values().map(Vec::len).sum());
                assert!(q.resident+q.recycled.len()*size<=q.budget);
                let mut previous_end = 0;
                for (&start, run) in &q.runs {
                    assert!(previous_end <= start && start < run.end && run.end <= q.end);
                    previous_end = run.end;
                    let run_len = (run.end - start) as usize;
                    assert_eq!(run.slots.len(), run_len.div_ceil(size));
                    for (i, slot) in run.slots.iter().enumerate() {
                        if let Some(block) = slot {
                            assert_eq!(block.len(), size.min(run_len - i*size));
                        }
                    }
                    assert_eq!(run.live,run.slots.iter().filter(|s|s.is_some()).count());
                    assert_eq!(run.first_live,run.slots.iter().position(Option::is_some).unwrap_or(run.slots.len()));
                    assert!(run.live>0);
                }
                assert!(q.release_cursors.iter().all(|c|c.start<=c.resume_at&&c.resume_at<=c.end));
                for _ in 0..4 {
                    if q.len()==0 {break;}
                    let offset=draw()%q.len();
                    let pos=q.base+offset as u64;
                    let expected=reference.range(..=pos).next_back().and_then(|(a,b)|b.get((pos-a)as usize..)).unwrap_or(&[]);
                    assert_eq!(q.bytes(offset,usize::MAX),expected);
                    let limit=draw()%(size*3+1);
                    assert_eq!(q.bytes(offset,limit),&expected[..limit.min(expected.len())]);
                    #[cfg(feature = "segmentation-offload")]
                    {
                        let mss=1+draw()%(size+1);
                        let limit=draw()%(size*12+1);
                        let mut out=vec![0x7f;size*8];
                        let mut wanted=out.clone();
                        let cap=limit.min(out.len())/mss*mss;
                        let mut used=0;
                        if cap/mss>=2 {
                            while used<cap {
                                let next=pos+used as u64;
                                let bytes=reference.range(..=next).next_back()
                                    .and_then(|(a,b)|b.get((next-a)as usize..)).unwrap_or(&[]);
                                let n=bytes.len().min(cap-used)/mss*mss;
                                if n==0 {break;}
                                wanted[used..used+n].copy_from_slice(&bytes[..n]);
                                used+=n;
                                if n<bytes.len(){break;}
                            }
                        }
                        let count=if used/mss>=2 {used}else{0};
                        assert_eq!(q.copy_train(offset,limit,mss,&mut out),count,"seed {seed}, step {step}");
                        assert_eq!(out,wanted,"seed {seed}, step {step}");
                    }
                }
            }
            q.release(q.len());
            assert_eq!(q.resident,0);
            assert!(q.runs.is_empty()&&q.recycled.is_empty());
        }
    }

    #[test]
    fn runs_match_flat_payload_map_under_mixed_acks_and_enqueues() {
        let mut q = Queue::new(16_384, 32_768);
        q.set_block_size(127);
        q.enabled = true;
        let mut reference = BTreeMap::<u64, Vec<u8>>::new();
        let mut board = LabSackBoard::default();
        let mut seed = 91u64;
        let mut random = || {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            (seed >> 32) as usize
        };
        for step in 0..1000 {
            let n = random() % 8192 + 1;
            let data: Vec<u8> = (0..n).map(|i| (i as u32 ^ step) as u8).collect();
            let start = q.end;
            let accepted = if step % 2 == 0 { q.append(&data) } else {
                q.append_slices(data.chunks(53))
            };
            let mut pos = start;
            for chunk in data[..accepted].chunks(127) {
                reference.insert(pos, chunk.to_vec());
                pos += chunk.len() as u64;
            }
            let ack = random() % (q.len() + 1);
            q.release(ack);
            reference.retain(|start, bytes| *start + bytes.len() as u64 > q.base);
            if q.len() != 0 {
                let lo = random() % q.len();
                let hi = lo + random() % (q.len() - lo) + 1;
                board.len = 1;
                board.spans[0] = (lo as u32, hi as u32);
                q.selective_release(&board);
                reference.retain(|start, bytes| !(
                    q.base + lo as u64 <= *start && *start + bytes.len() as u64 <= q.base + hi as u64));
            }
            assert!(q.blocks().map(|(start, b)| (start, b.as_ref()))
                .eq(reference.iter().map(|(start, b)| (*start, b.as_slice()))), "step {step}");
            assert_eq!(q.resident, reference.values().map(Vec::len).sum::<usize>());
            assert!(q.resident + q.recycled.len() * q.block_size <= q.budget);
            for _ in 0..4 {
                if q.len() == 0 { break; }
                let offset = random() % q.len();
                let pos = q.base + offset as u64;
                let expected = reference.range(..=pos).next_back()
                    .and_then(|(start, b)| b.get((pos-start) as usize..)).unwrap_or(&[]);
                assert_eq!(q.bytes(offset, 999), expected);
            }
        }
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
            assert!(q.blocks().map(|(start, b)| (start, b.len()))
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
