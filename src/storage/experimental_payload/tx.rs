//! Experimental sender queue. Sequence accounting is independent of
//! residency; only cumulative acknowledgement removes the last copy.
use super::{
    ExtentId, SpillPolicy, LookaheadRate,
    worker::{Operation, Outcome, RequestId, SubmitError, Worker},
};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    io,
    sync::{Arc, mpsc},
};

#[derive(Clone, Copy, Debug)]
pub struct Config {
    pub logical_bytes: usize,
    pub hot_bytes: usize,
    pub block_bytes: usize,
    pub delay_threshold_ms: u64,
}
enum Data {
    Hot(Vec<u8>),
    Writing(Arc<[u8]>, RequestId),
    Cold(ExtentId),
}
struct Block {
    len: usize,
    data: Data,
}
pub struct TxQueue {
    cfg: Config,
    worker: Worker,
    base: u64,
    end: u64,
    blocks: BTreeMap<u64, Block>,
    hot_blocks: usize,
    releases: VecDeque<ExtentId>,
    reads: Vec<(RequestId, u64, ExtentId)>,
    writes: Vec<(RequestId,u64)>,
    spill_ahead: usize,
    demand: Option<u64>,
    io_stats: [u64; 7],
    wait_since: Option<std::time::Instant>,
    prime: bool,
    gap_prefetch: Option<LookaheadRate>,
    gap_primed: BTreeSet<u64>,
    gap_prefetch_reads: u64,
    gap_probe: Option<(u64,u64,usize,u64,u64,usize,usize,usize)>,
    pressure_only: bool,
    next_spill: u64,
    prefetch: bool,
    cache: BTreeMap<u64, Vec<(usize, Vec<u8>)>>,
    cache_fifo: VecDeque<u64>,
    cache_bytes: usize,
    repair_budget: usize,
    whole_cache: bool,
    cache_unconfirmed: bool,
    trim_resolved: bool,
    untrimmed: BTreeSet<u64>,
    waiting: bool,
    nonblocking_repair: bool,
    bypassed_repair: std::cell::Cell<[u64;2]>,
    failed: bool,
    spill_bytes: u64,
    read_bytes: u64,
}
impl std::fmt::Debug for TxQueue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TxQueue")
            .field("base", &self.base)
            .field("end", &self.end)
            .field("hot_blocks", &self.hot_blocks)
            .field("waiting", &self.waiting)
            .finish()
    }
}
impl TxQueue {
    pub fn new(cfg: Config, worker: Worker) -> io::Result<Self> {
        if cfg.block_bytes == 0
            || cfg.logical_bytes < cfg.block_bytes
            || cfg.logical_bytes > i32::MAX as usize / 2
            || cfg.hot_bytes < cfg.block_bytes
            || cfg.hot_bytes > cfg.logical_bytes
            || worker.max_pending().bytes < cfg.block_bytes.saturating_mul(2)
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        Ok(Self {
            cfg,
            worker,
            base: 0,
            end: 0,
            blocks: BTreeMap::new(),
            hot_blocks: 0,
            releases: VecDeque::new(),
            reads: Vec::new(),
            writes: Vec::new(),
            spill_ahead:1,
            demand: None,
            io_stats: [0; 7],
            wait_since: None,
            prime: false,
            gap_prefetch: None,
            gap_primed: BTreeSet::new(),
            gap_prefetch_reads: 0,
            gap_probe: None,
            pressure_only: false,
            next_spill: 0,
            prefetch: true,
            cache: BTreeMap::new(),
            cache_fifo: VecDeque::new(),
            cache_bytes: 0,
            repair_budget: cfg.hot_bytes,
            whole_cache: false,
            cache_unconfirmed: false,
            trim_resolved: false,
            untrimmed: BTreeSet::new(),
            waiting: false,
            nonblocking_repair: true,
            bypassed_repair: std::cell::Cell::new([0;2]),
            failed: false,
            spill_bytes: 0,
            read_bytes: 0,
        })
    }
    pub fn capacity(&self) -> usize {
        self.cfg.logical_bytes
    }
    pub fn len(&self) -> usize {
        (self.end - self.base) as usize
    }
    pub fn waiting(&self) -> bool {
        self.waiting
    }
    pub fn set_nonblocking_repair(&mut self,enabled:bool){self.nonblocking_repair=enabled;}
    pub fn nonblocking_repair(&self)->bool{self.nonblocking_repair}
    pub fn bypassed_repair_stats(&self)->[u64;2]{self.bypassed_repair.get()}
    pub fn note_bypassed_repair(&self,new_bytes:usize,repair_bytes:usize){
        let [a,b]=self.bypassed_repair.get();
        self.bypassed_repair.set([a.saturating_add(new_bytes as u64),b.saturating_add(repair_bytes as u64)]);
    }

    pub fn failed(&self) -> bool {
        self.failed
    }
    pub fn stats(&self) -> [u64; 5] {
        [
            self.len() as u64,
            (self.hot_blocks * self.cfg.block_bytes) as u64,
            self.cache_bytes as u64,
            self.spill_bytes,
            self.read_bytes,
        ]
    }
    pub fn room(&self) -> usize {
        if self.failed {
            return 0;
        }
        let tail = self
            .blocks
            .last_key_value()
            .and_then(|(_, b)| {
                matches!(b.data, Data::Hot(_)).then_some(self.cfg.block_bytes - b.len)
            })
            .unwrap_or(0);
        let free_blocks = self.cfg.hot_bytes / self.cfg.block_bytes - self.hot_blocks;
        let bytes = tail.saturating_add(free_blocks * self.cfg.block_bytes);
        bytes
            .min(self.capacity() - self.len())
            .min((u64::MAX - self.end).min(usize::MAX as u64) as usize)
    }
    pub fn append(&mut self, mut src: &[u8]) -> usize {
        let n = src.len().min(self.room());
        src = &src[..n];
        while !src.is_empty() {
            let tail = self.blocks.last_entry().and_then(|e| {
                (e.get().len < self.cfg.block_bytes && matches!(e.get().data, Data::Hot(_)))
                    .then_some(e)
            });
            if let Some(mut e) = tail {
                let b = e.get_mut();
                let count = (self.cfg.block_bytes - b.len).min(src.len());
                let Data::Hot(data) = &mut b.data else {
                    unreachable!()
                };
                data.extend_from_slice(&src[..count]);
                b.len += count;
                self.end += count as u64;
                src = &src[count..];
            } else {
                let count = self.cfg.block_bytes.min(src.len());
                let mut data = Vec::with_capacity(self.cfg.block_bytes);
                data.extend_from_slice(&src[..count]);
                self.blocks.insert(
                    self.end,
                    Block {
                        len: count,
                        data: Data::Hot(data),
                    },
                );
                self.hot_blocks += 1;
                self.end += count as u64;
                src = &src[count..];
            }
        }
        n
    }
    fn position(&self, offset: usize) -> Option<(u64, usize, &Block)> {
        let pos = self.base.checked_add(offset as u64)?;
        let (&start, b) = self.blocks.range(..=pos).next_back()?;
        let inner = (pos - start) as usize;
        (inner < b.len).then_some((start, inner, b))
    }
    pub fn available(&self, offset: usize, len: usize) -> usize {
        self.position(offset)
            .map_or(0, |(_, p, b)| len.min(b.len - p))
    }
    pub fn bytes(&self, offset: usize, len: usize) -> Option<&[u8]> {
        if len == 0 || offset >= self.len() {
            return Some(&[]);
        }
        let (start, p, b) = self.position(offset)?;
        let end = p + len.min(b.len - p);
        match &b.data {
            Data::Hot(data) => Some(&data[p..end]),
            Data::Writing(data, _) => Some(&data[p..end]),
            Data::Cold(_) => self.cache.get(&start).and_then(|pieces| {
                let i = pieces.partition_point(|(lo, _)| *lo <= p).checked_sub(1)?;
                let (lo, bytes) = &pieces[i];
                (end - *lo <= bytes.len()).then(|| &bytes[p - *lo..end - *lo])
            }),
        }
    }
    // Range relative to current cumulative ACK; a partially ACKed block
    // can start before that coordinate but still exists in storage.
    pub fn block_bounds(&self, offset: usize) -> Option<(usize, usize)> {
        let (start, _, b) = self.position(offset)?;
        Some((
            start.saturating_sub(self.base) as usize,
            (start + b.len as u64 - self.base) as usize,
        ))
    }
    /// Two-phase repair residency: keep a block whole when first read;
    /// once the journal has a first recovery disposition for every live
    /// byte, trim confirmed bytes. Call at a natural read boundary, not
    /// on a timer and never delaying the next actual demanded read.
    pub fn trim_resolved_blocks(
        &mut self,
        mut resolved: impl FnMut(usize, usize) -> Option<Vec<(usize, usize)>>,
    ) {
        if !self.trim_resolved || !self.whole_cache {
            return;
        }
        let keys: Vec<_> = self.untrimmed.iter().copied().collect();
        for start in keys {
            let Some(b) = self.blocks.get(&start) else {
                self.evict(start);
                continue;
            };
            let len = b.len;
            let lo = start.saturating_sub(self.base) as usize;
            let hi = (start + len as u64 - self.base) as usize;
            let Some(ranges) = resolved(lo, hi) else {
                continue;
            };
            let parts = self.block_ranges(start, len, &ranges);
            let Some(old) = self.cache.remove(&start) else {
                self.untrimmed.remove(&start);
                continue;
            };
            let old_bytes: usize = old.iter().map(|(_, p)| p.len()).sum();
            let mut kept = Vec::new();
            // The untrimmed entry was returned as one full extent.
            if let Some((off, full)) = old.first() {
                for (a, b) in parts {
                    let a = a.max(*off);
                    let b = b.min(*off + full.len());
                    if a < b {
                        kept.push((a, full[a - *off..b - *off].to_vec()))
                    }
                }
            }
            self.cache_bytes -= old_bytes;
            self.cache_bytes += kept.iter().map(|(_, p)| p.len()).sum::<usize>();
            self.untrimmed.remove(&start);
            if kept.is_empty() {
                self.cache_fifo.retain(|&k| k != start);
            } else {
                self.cache.insert(start, kept);
            }
        }
    }
    fn evict(&mut self, start: u64) {
        self.untrimmed.remove(&start);
        if let Some(pieces) = self.cache.remove(&start) {
            self.cache_bytes -= pieces.iter().map(|(_, p)| p.len()).sum::<usize>();
        }
        self.cache_fifo.retain(|&k| k != start);
    }
    pub fn set_prefetch(&mut self, enable: bool) {
        self.prefetch = enable;
    }
    /// Optional control for the selected-read experiment. Budget is
    /// independent of the hot write queue and includes completed read
    /// payload; the physical disk always reads the same whole extent.
    pub fn configure_repair_cache(&mut self, bytes: usize, whole: bool) -> io::Result<()> {
        if bytes < self.cfg.block_bytes
            || bytes > self.cfg.logical_bytes
            || !self.reads.is_empty()
            || self.cache_bytes != 0
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        self.repair_budget = bytes;
        self.whole_cache = whole;
        Ok(())
    }
    pub fn set_trim_resolved(&mut self, enable: bool) {
        self.trim_resolved = enable;
    }
    pub fn set_cache_unconfirmed(&mut self, enable: bool) {
        self.cache_unconfirmed = enable;
    }
    pub fn set_pressure_only(&mut self, enable: bool) {
        self.pressure_only = enable;
    }
    pub fn set_prime(&mut self, enable: bool) {
        self.prime = enable;
    }
    pub fn set_gap_prefetch(&mut self, horizon_ms: u64) {
        self.gap_prefetch = (horizon_ms != 0).then(|| LookaheadRate::new(horizon_ms));
    }
    pub fn gap_prefetch_enabled(&self) -> bool { self.gap_prefetch.is_some() }
    pub fn gap_prefetch_stats(&self) -> [u64;2] {
        [self.gap_prefetch_reads, self.gap_prefetch.as_ref().map_or(0,|r|r.bytes(self.cfg.block_bytes,self.repair_budget) as u64)]
    }
    /// Use a valid later SACK only as a speculative payload-read hint.
    /// No send, loss mark, timer or sequence decision is made here.
    /// Each cold extent is primed at most once; ordinary demand can read it
    /// again if speculation expired or new evidence changes its disposition.
    pub fn prime_gap(
        &mut self, evidence_end: usize,
        mut missing: impl FnMut(usize,usize)->Vec<(usize,usize)>,
    ) {
        let Some(rate)=self.gap_prefetch.as_ref() else{return};
        if self.waiting || self.failed || evidence_end==0 {return}
        let horizon=rate.bytes(self.cfg.block_bytes,self.repair_budget);
        let blocks=(horizon/self.cfg.block_bytes).max(1);
        let end=self.base.saturating_add(evidence_end.min(self.len()) as u64);
        let pending=self.worker.pending(); let max=self.worker.max_pending();
        // Skip dispatch-path rescans unless the SACK/ACK evidence, current
        // horizon, storage completions or memory/worker quota has changed.
        let key=(self.base,end,blocks,self.spill_bytes,self.read_bytes,
            pending.ops,pending.bytes,self.cache_bytes);
        if self.gap_probe==Some(key){return}
        self.gap_probe=Some(key);
        // The lookahead budget counts speculative resident/in-flight
        // extents, not distance from SND.UNA. Cached old blocks must not
        // prevent reading the next unresolved cold extent farther ahead.
        let live=self.gap_primed.iter().filter(|&&start|self.cache.contains_key(&start)||self.pending_block(start)).count();
        let mut remaining=blocks.saturating_sub(live);
        if remaining==0 || pending.ops.saturating_add(1)>=max.ops
            || max.bytes.saturating_sub(pending.bytes)<self.cfg.block_bytes.saturating_mul(4)
            || self.cache_bytes.saturating_add((self.reads.len()+1).saturating_mul(self.cfg.block_bytes))>self.repair_budget {return}
        let candidates:Vec<_>=self.blocks.range(..end)
            .filter_map(|(&start,b)| (matches!(b.data,Data::Cold(_))
                && start+b.len as u64>self.base && !self.gap_primed.contains(&start)
                && !self.cache.contains_key(&start) && !self.pending_block(start)).then_some((start,b.len))).collect();
        for (start,len) in candidates {
            let pending=self.worker.pending();
            if remaining==0 || self.cache_bytes.saturating_add((self.reads.len()+1).saturating_mul(self.cfg.block_bytes))>self.repair_budget
                || pending.ops.saturating_add(1)>=max.ops
                || max.bytes.saturating_sub(pending.bytes)<self.cfg.block_bytes.saturating_mul(4) {break}
            let lo=start.saturating_sub(self.base) as usize;
            let hi=(start+len as u64-self.base) as usize;
            let suspect=missing(lo,hi.min(evidence_end));
            if suspect.is_empty(){continue}
            // The whole physical extent is read anyway. Retain the other
            // still-unconfirmed bytes in it, but never read a second extent
            // without its own evidence-backed gap.
            let parts=missing(lo,hi);
            let ranges=self.block_ranges(start,len,&parts);
            if !ranges.is_empty() && self.submit_block(start,ranges,false){
                self.gap_primed.insert(start);
                self.gap_prefetch_reads=self.gap_prefetch_reads.saturating_add(1);
                remaining-=1;
            }else{break}
        }
    }
    pub fn execution_peak(&self)->usize{self.worker.execution_peak()}
    pub fn priority_bypasses(&self)->usize{self.worker.priority_bypasses()}
    pub fn set_spill_ahead(&mut self,ops:usize)->io::Result<()>{
        let max=self.worker.max_pending();
        if self.base!=0||self.end!=0||ops==0||ops>max.ops
            ||ops>1&&(ops>=max.ops||max.bytes<self.cfg.block_bytes.saturating_mul(3)){
            return Err(io::ErrorKind::InvalidInput.into())
        }
        self.spill_ahead=ops;Ok(())
    }
    pub fn io_stats(&self) -> [u64; 7] {
        self.io_stats
    }
    fn begin_wait(&mut self) {
        if !self.waiting {
            self.wait_since = Some(std::time::Instant::now());
        }
        self.waiting = true;
    }
    fn finish_wait(&mut self) {
        self.waiting = false;
        if let Some(at) = self.wait_since.take() {
            let us = at.elapsed().as_micros().min(u64::MAX as u128) as u64;
            self.io_stats[4] = self.io_stats[4].saturating_add(us);
            self.io_stats[5] = self.io_stats[5].max(us);
        }
    }
    /// On a fresh RACK declaration, start the oldest missing cold block
    /// before the pacer chooses its exact retransmission. This is storage
    /// prefetch only: no packet can be sent until normal dispatch selects it.
    pub fn prime_loss(
        &mut self,
        offset: usize,
        mut losses: impl FnMut(usize, usize) -> Vec<(usize, usize)>,
    ) {
        if !self.prime || self.failed || self.waiting || !self.reads.is_empty() {
            return;
        }
        let Some((start, _, b)) = self.position(offset) else {
            return;
        };
        if !matches!(b.data, Data::Cold(_)) || !self.can_queue_read(b.len) {
            return;
        }
        let len = b.len;
        let lo = start.saturating_sub(self.base) as usize;
        let hi = (start + len as u64 - self.base) as usize;
        let parts = losses(lo, hi);
        if parts.is_empty()
            || parts
                .iter()
                .all(|&(a, b)| self.bytes(a, b.saturating_sub(a)).is_some())
        {
            return;
        }
        let ranges = self.block_ranges(start, len, &parts);
        if !ranges.is_empty() && self.submit_block(start, ranges,false) {
            self.io_stats[6] += 1;
        }
    }
    fn pending_block(&self, start: u64) -> bool {
        self.reads.iter().any(|(_, k, _)| *k == start)
    }
    fn can_queue_read(&self, len: usize) -> bool {
        let max = self.worker.max_pending();
        let pending = self.worker.pending();
        self.reads.len() < self.repair_budget / self.cfg.block_bytes
            && pending.ops < max.ops
            && len.saturating_mul(2) <= max.bytes.saturating_sub(pending.bytes)
    }
    // Read once per touched cold extent, retaining old requested fragments
    // in the same block when it is read again. Their bytes are immutable.
    fn submit_block(&mut self, start: u64, mut ranges: Vec<(usize, usize)>, urgent:bool) -> bool {
        if self.pending_block(start) {
            return true;
        }
        let Some(b) = self.blocks.get(&start) else {
            return false;
        };
        let Data::Cold(extent) = b.data else {
            return false;
        };
        let len = b.len;
        if !self.can_queue_read(len) {
            return false;
        }
        if self.whole_cache {
            ranges.clear();
            ranges.push((0, len));
        } else if let Some(pieces) = self.cache.get(&start) {
            ranges.extend(pieces.iter().map(|(lo, p)| (*lo, *lo + p.len())));
        }
        ranges.sort_unstable();
        // Merge sorted extents in their existing allocation. No read,
        // retention or retry policy changes; the worker receives the exact
        // same disjoint, ordered byte intervals.
        let mut written=0;
        for index in 0..ranges.len() {
            let (lo,hi)=ranges[index];
            if written!=0 && lo<=ranges[written-1].1 {
                ranges[written-1].1=ranges[written-1].1.max(hi);
            } else {
                ranges[written]=(lo,hi);
                written+=1;
            }
        }
        ranges.truncate(written);
        match self.worker.try_submit_priority(Operation::ReadSelected {
            extent,
            len,
            ranges,
        },urgent) {
            Ok(id) => {
                self.reads.push((id, start, extent));
                self.io_stats[0] += 1;
                true
            }
            Err(SubmitError::Full(_)) => false,
            Err(_) => {
                self.failed = true;
                false
            }
        }
    }
    fn block_ranges(
        &self,
        start: u64,
        len: usize,
        others: &[(usize, usize)],
    ) -> Vec<(usize, usize)> {
        others
            .iter()
            .filter_map(|&(lo, hi)| {
                let left = (self.base + lo.min(self.len()) as u64).max(start);
                let right = (self.base + hi.min(self.len()) as u64).min(start + len as u64);
                (left < right).then(|| ((left - start) as usize, (right - start) as usize))
            })
            .collect()
    }
    #[cfg(test)]
    pub fn request(&mut self, offset: usize, requested: usize, others: &[(usize, usize)]) {
        self.request_batch(offset, requested, |_, _, _| others.to_vec())
    }
    /// Submit the demanded cold block immediately, followed by only
    /// currently declared loss in later cold blocks within the existing
    /// worker/cache budgets. No timer or new delivery decision is involved.
    pub fn request_batch(
        &mut self,
        offset: usize,
        requested: usize,
        mut losses: impl FnMut(usize, usize, bool) -> Vec<(usize, usize)>,
    ) {
        if self.bytes(offset, requested).is_some() {
            return;
        }
        self.begin_wait();
        self.io_stats[1] += 1;
        let Some((start, p, b)) = self.position(offset) else {
            self.failed = true;
            return;
        };
        let Data::Cold(_) = b.data else {
            self.failed = true;
            return;
        };
        let len = b.len;
        if let Some((id,_,_))=self.reads.iter().find(|(_,k,_)|*k==start){
            if self.demand!=Some(start){self.worker.promote(*id);}
            self.demand=Some(start);
            self.io_stats[2]+=1;
            return
        }
        let lo = start.saturating_sub(self.base) as usize;
        let hi = (start + len as u64 - self.base) as usize;
        let mut ranges = self.block_ranges(start, len, &losses(lo, hi, self.cache_unconfirmed));
        ranges.push((p, p + requested.min(len - p)));
        if !self.submit_block(start, ranges,true) {
            self.demand = None;
            return;
        }
        self.demand = Some(start);
        // Walk later blocks in wire order. Partition-point journal lookup
        // is provided by the caller; skip already-resident/full hits.
        let mut cursor = start;
        while self.prefetch && self.can_queue_read(self.cfg.block_bytes) {
            use std::ops::Bound::{Excluded, Unbounded};
            let Some((&next, b)) = self
                .blocks
                .range((Excluded(cursor), Unbounded))
                .find(|(k, b)| matches!(b.data, Data::Cold(_)) && !self.pending_block(**k))
            else {
                break;
            };
            cursor = next;
            let len = b.len;
            let lo = next.saturating_sub(self.base) as usize;
            let hi = (next + len as u64 - self.base) as usize;
            let parts = losses(lo, hi, false);
            if parts.is_empty()
                || parts
                    .iter()
                    .all(|&(a, b)| self.bytes(a, b.saturating_sub(a)).is_some())
            {
                continue;
            }
            let ranges = if self.cache_unconfirmed {
                self.block_ranges(next, len, &losses(lo, hi, true))
            } else {
                self.block_ranges(next, len, &parts)
            };
            if ranges.is_empty() {
                continue;
            }
            if !self.submit_block(next, ranges,false) {
                break;
            }
            self.io_stats[3] += 1;
        }
    }
    pub fn retire(&mut self, count: usize) {
        assert!(count <= self.len());
        self.base += count as u64;
        if self.gap_prefetch.is_some() {
            self.gap_primed.retain(|&k| k.saturating_add(self.cfg.block_bytes as u64)>self.base);
        }
        while self
            .blocks
            .first_key_value()
            .is_some_and(|(&k, b)| k + b.len as u64 <= self.base)
        {
            let (k, b) = self.blocks.pop_first().unwrap();
            match b.data {
                Data::Hot(_) | Data::Writing(_, _) => self.hot_blocks -= 1,
                Data::Cold(id) => self.releases.push_back(id),
            }
            self.evict(k);
            if self.demand == Some(k) {
                self.demand = None;
                self.finish_wait();
            }
        }
    }
    pub fn service(&mut self, emitted: usize, rtt: Option<u64>) {
        let sent=self.base.saturating_add(emitted.min(self.len()) as u64);
        if let Some(rate)=self.gap_prefetch.as_mut(){rate.observe(sent,std::time::Instant::now());}
        if self.failed {
            return;
        }
        loop {
            match self.worker.try_complete() {
                Ok(c) => match c.outcome {
                    Outcome::Spilled { data, result } => {
                        let Some(i)=self.writes.iter().position(|(id,_)|*id==c.id) else{
                            self.failed=true;return
                        };
                        let (_,start)=self.writes.swap_remove(i);
                        let key=self.blocks.get(&start).map(|b| {
                            matches!(&b.data,Data::Writing(_,id) if *id==c.id).then_some(start)
                        });
                        let key=match key{
                            Some(Some(k))=>Some(k),
                            None=>None, // ACK retired this block during the write
                            Some(None)=>{self.failed=true;return}
                        };
                        match result {
                            Ok(extent) => {
                                self.spill_bytes =
                                    self.spill_bytes.saturating_add(data.len() as u64);
                                if let Some(k) = key {
                                    self.blocks.get_mut(&k).unwrap().data = Data::Cold(extent);
                                    self.hot_blocks -= 1;
                                } else {
                                    self.releases.push_back(extent);
                                }
                            }
                            // A failure never silently discards accepted data.
                            // A live writing block still holds the original Arc.
                            Err(_) => self.failed = true,
                        }
                    }
                    Outcome::Selected {
                        extent,
                        len,
                        result,
                    } => {
                        let Some(index) = self.reads.iter().position(|(id, _, _)| *id == c.id)
                        else {
                            self.failed = true;
                            return;
                        };
                        let (_, start, want) = self.reads.swap_remove(index);
                        if want != extent {
                            self.failed = true;
                            return;
                        }
                        match result {
                            Ok(pieces) => {
                                self.read_bytes = self.read_bytes.saturating_add(len as u64);
                                if self.blocks.get(&start).is_some_and(|b| {
                                    matches!(b.data,Data::Cold(x) if x==extent) && b.len == len
                                }) {
                                    let n = pieces.iter().map(|(_, p)| p.len()).sum::<usize>();
                                    self.evict(start);
                                    while self.cache_bytes + n > self.repair_budget {
                                        let Some(k) = self.cache_fifo.front().copied() else {
                                            self.failed = true;
                                            return;
                                        };
                                        self.evict(k);
                                    }
                                    self.cache_bytes += n;
                                    if self.whole_cache && self.trim_resolved {
                                        self.untrimmed.insert(start);
                                    }
                                    self.cache.insert(start, pieces);
                                    self.cache_fifo.push_back(start);
                                }
                            }
                            Err(_) => self.failed = true,
                        }
                        if let Some(trace) = c.read_trace {
                            trace.report("tx", c.id, start, if self.demand == Some(start) { self.wait_since } else { None });
                        }
                        if self.demand == Some(start) {
                            self.demand = None;
                            self.finish_wait();
                        }
                    }
                    Outcome::Released { result, .. } => {
                        if result.is_err() {
                            self.failed = true
                        }
                    }
                    _ => self.failed = true,
                },
                Err(mpsc::TryRecvError::Empty) => break,
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.failed = true;
                    break;
                }
            }
        }
        if self.failed {
            return;
        }
        // A queued release is always sent before further allocation.
        while let Some(&extent) = self.releases.front() {
            match self.worker.try_submit(Operation::Release { extent }) {
                Ok(_) => {
                    self.releases.pop_front();
                }
                Err(SubmitError::Full(_)) => return,
                Err(_) => {
                    self.failed = true;
                    return;
                }
            }
        }
        if self.waiting && self.demand.is_none() && self.can_queue_read(self.cfg.block_bytes) {
            if self.worker.trace_reads() && let Some(at) = self.wait_since {
                let us = at.elapsed().as_micros();
                if us >= 10_000 { eprintln!("SSD-READ-WAIT-QUEUE side=tx us={us}"); }
            }
            self.finish_wait();
        }
        // No new writes can overtake a missing read. The worker owns the
        // disk; all of these calls are bounded nonblocking channel operations.
        if self.waiting {
            return;
        }
        // Avoid walking already spilled blocks on every packet. Successful
        // writes are queued in absolute stream order; a partially emitted
        // or incomplete next block must be reconsidered, never skipped.
        if self.pressure_only && self.hot_blocks < self.cfg.hot_bytes / self.cfg.block_bytes {
            return;
        }
        let policy = SpillPolicy {
            delay_threshold_ms: self.cfg.delay_threshold_ms,
            min_block_bytes: self.cfg.block_bytes,
        };
        if !policy.tx_eligible(rtt, self.cfg.block_bytes) {
            return;
        }
        let high = self.base + emitted.min(self.len()) as u64;
        for (&start, b) in self.blocks.range_mut(self.next_spill..) {
            if start + b.len as u64 > high {
                break;
            }
            if b.len != self.cfg.block_bytes {
                break;
            }
            if !matches!(b.data, Data::Hot(_)) {
                continue;
            }
            // Preserve the historical one-write policy by default. An
            // explicit spill-ahead policy may keep independent writes in
            // flight, but leaves a slot and two-block byte charge for a
            // later urgent ReadSelected (one full block + selected copies).
            let pending=self.worker.pending();
            let max=self.worker.max_pending();
            if self.spill_ahead==1 && pending.ops!=0
                ||self.spill_ahead>1&&(self.writes.len()>=self.spill_ahead
                  ||pending.ops.saturating_add(1)>=max.ops
                  ||self.cfg.block_bytes.saturating_mul(3)>max.bytes.saturating_sub(pending.bytes)){
                break
            }
            let Data::Hot(data) = &mut b.data else {
                unreachable!()
            };
            let arc: Arc<[u8]> = std::mem::take(data).into();
            match self
                .worker
                .try_submit(Operation::Spill { data: arc.clone() })
            {
                Ok(id) => {
                    b.data = Data::Writing(arc, id);
                    self.writes.push((id,start));
                    self.next_spill = start + b.len as u64;
                }
                Err(SubmitError::Full(_)) => {
                    b.data = Data::Hot(arc.as_ref().to_vec());
                    break;
                }
                Err(_) => {
                    b.data = Data::Hot(arc.as_ref().to_vec());
                    self.failed = true;
                    break;
                }
            }
            if self.spill_ahead==1{break}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::experimental_payload::{RamBackend, Store, worker::Pending};

    fn queue() -> TxQueue {
        TxQueue::new(
            Config {
                logical_bytes: 32,
                hot_bytes: 8,
                block_bytes: 8,
                delay_threshold_ms: 10,
            },
            Worker::spawn(
                Store::new(RamBackend::new(40).unwrap()),
                Pending { ops: 4, bytes: 32 },
            )
            .unwrap(),
        )
        .unwrap()
    }
    fn until(q: &mut TxQueue, mut condition: impl FnMut(&TxQueue) -> bool) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while !condition(q) {
            q.service(q.len(), Some(300));
            assert!(!q.failed());
            assert!(std::time::Instant::now() < deadline);
            std::thread::yield_now();
        }
    }
    #[test]
    fn multiple_pending_spills_preserve_ack_retirement_and_read_headroom() {
        let mut q = TxQueue::new(
            Config { logical_bytes: 64, hot_bytes: 32, block_bytes: 8, delay_threshold_ms: 10 },
            Worker::spawn(Store::new(RamBackend::new(64).unwrap()), Pending { ops: 4, bytes: 48 }).unwrap(),
        ).unwrap();
        q.set_spill_ahead(3).unwrap();
        assert_eq!(q.append(b"12345678abcdefghABCDEFGH01234567"), 32);
        q.service(32, Some(300));
        assert_eq!(q.writes.len(), 3);
        assert_eq!(q.worker.pending().ops, 3);
        q.retire(16);
        until(&mut q, |q| q.writes.is_empty() && q.hot_blocks == 0);
        assert_eq!(q.len(), 16);
        q.request(0, 8, &[]);
        until(&mut q, |q| !q.waiting());
        assert_eq!(q.bytes(0, 8), Some(&b"ABCDEFGH"[..]));
        assert_eq!(q.append(b"new-data"), 8);
        until(&mut q, |q| q.writes.is_empty() && q.hot_blocks == 0);
        q.request(16, 8, &[]);
        until(&mut q, |q| !q.waiting());
        assert_eq!(q.bytes(16, 8), Some(&b"new-data"[..]));
    }
    #[test]
    fn cumulative_ack_during_write_and_read_never_reuses_old_payload() {
        let mut q = queue();
        assert_eq!(q.append(b"old-data"), 8);
        q.service(8, Some(300)); // queued write, completion not consumed
        q.retire(8);
        assert_eq!(q.append(b"new-data"), 8);
        until(&mut q, |q| q.stats()[3] >= 16 && q.hot_blocks == 0);
        assert_eq!(q.len(), 8);
        assert!(q.bytes(0, 8).is_none());
        q.request(0, 8, &[]);
        assert!(q.waiting());
        // Cumulative ACK before the worker completion is consumed.
        q.retire(8);
        assert_eq!(q.append(b"third---"), 8);
        until(&mut q, |q| !q.waiting() && q.hot_blocks == 0);
        assert!(q.bytes(0, 8).is_none());
        q.request(0, 8, &[]);
        until(&mut q, |q| !q.waiting());
        assert_eq!(q.bytes(0, 8), Some(&b"third---"[..]));
    }
    #[test]
    fn one_read_keeps_only_declared_ranges_and_demand() {
        let mut q = queue();
        assert_eq!(q.append(b"abcdefgh"), 8);
        until(&mut q, |q| q.hot_blocks == 0);
        q.request(1, 1, &[(4, 6), (5, 7)]);
        until(&mut q, |q| !q.waiting());
        assert_eq!(q.bytes(1, 1), Some(&b"b"[..]));
        assert_eq!(q.bytes(4, 3), Some(&b"efg"[..]));
        assert_eq!(q.bytes(0, 1), None);
        assert_eq!(q.bytes(2, 1), None);
        assert_eq!(q.stats(), [8, 0, 4, 8, 8]);
        // New evidence can require a formerly cold byte; no stale
        // receipt is assumed to keep it permanently out of the repair set.
        q.request(2, 1, &[]);
        until(&mut q, |q| !q.waiting());
        assert_eq!(q.bytes(2, 1), Some(&b"c"[..]));
        assert_eq!(q.stats(), [8, 0, 5, 8, 16]);
    }
    #[test]
    fn prefetch_queues_two_cold_blocks_and_retired_demand_does_not_block() {
        let mut q = TxQueue::new(
            Config {
                logical_bytes: 32,
                hot_bytes: 16,
                block_bytes: 8,
                delay_threshold_ms: 10,
            },
            Worker::spawn(
                Store::new(RamBackend::new(40).unwrap()),
                Pending { ops: 4, bytes: 32 },
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(q.append(b"abcdefgh12345678"), 16);
        until(&mut q, |q| q.hot_blocks == 0);
        q.request_batch(1, 1, |lo, hi, _| {
            [(4, 6), (9, 11)]
                .into_iter()
                .filter(|&(a, b)| a < hi && b > lo)
                .collect()
        });
        assert_eq!(q.reads.len(), 2);
        assert_eq!(&q.io_stats()[..4], &[2, 1, 0, 1]);
        assert!(q.waiting());
        q.retire(8);
        assert!(!q.waiting());
        until(&mut q, |q| q.reads.is_empty());
        assert_eq!(q.bytes(1, 2), Some(&b"23"[..]));
        assert_eq!(q.bytes(0, 1), None);
        assert_eq!(q.stats(), [8, 0, 2, 16, 16]);
    }
    #[test]
    fn gap_budget_finds_evidenced_cold_block_beyond_ack_prefix() {
        let mut q=queue();
        q.set_gap_prefetch(50);
        q.configure_repair_cache(16,false).unwrap();
        for data in [b"abcdefgh",b"12345678",b"ABCDEFGH"]{
            assert_eq!(q.append(data),8);
            until(&mut q,|q|q.hot_blocks==0);
        }
        // The two leading blocks are not candidates. The one-block initial
        // speculation budget applies to the next evidenced cold block.
        q.prime_gap(24,|lo,hi|if lo<=17&&hi>=18{vec![(17,18)]}else{vec![]});
        assert_eq!(q.gap_prefetch_stats()[0],1);
        until(&mut q,|q|q.reads.is_empty());
        assert_eq!(q.bytes(17,1),Some(&b"B"[..]));
        assert!(!q.waiting());
    }
    #[test]
    fn sack_gap_hint_only_reads_without_waiting_and_never_repeats_extent() {
        let mut q = queue();
        q.set_gap_prefetch(50);
        assert_eq!(q.append(b"abcdefgh"),8);
        until(&mut q,|q|q.hot_blocks==0);
        q.prime_gap(4,|lo,hi| if lo<2 && hi>1 {vec![(1,2)]}else{vec![]});
        assert_eq!(q.gap_prefetch_stats()[0],1);
        assert!(!q.waiting());
        until(&mut q,|q|q.reads.is_empty());
        assert_eq!(q.bytes(1,1),Some(&b"b"[..]));
        assert_eq!(q.bytes(0,1),None);
        q.prime_gap(8,|_,_|vec![(4,5)]);
        assert_eq!(q.gap_prefetch_stats()[0],1);
        // An actual later demand still reloads the unprefetched byte.
        q.request(4,1,&[]);
        until(&mut q,|q|!q.waiting());
        assert_eq!(q.bytes(4,1),Some(&b"e"[..]));
        q.retire(8);
        assert!(q.gap_primed.is_empty());
    }
    #[test]
    fn early_prime_reads_declared_ranges_without_waiting_or_emitting() {
        let mut q = queue();
        q.set_prime(true);
        assert_eq!(q.append(b"abcdefgh"), 8);
        until(&mut q, |q| q.hot_blocks == 0);
        q.prime_loss(1, |_, _| vec![(1, 2), (4, 6)]);
        assert!(!q.waiting());
        assert_eq!(q.reads.len(), 1);
        until(&mut q, |q| q.reads.is_empty());
        assert_eq!(q.bytes(1, 1), Some(&b"b"[..]));
        assert_eq!(q.bytes(4, 2), Some(&b"ef"[..]));
        assert!(q.bytes(0, 1).is_none());
        assert_eq!(q.io_stats()[6], 1);
    }
    #[test]
    fn read_failure_never_supplies_fake_bytes() {
        use crate::storage::experimental_payload::Backend;
        struct BrokenRead(RamBackend);
        impl Backend for BrokenRead {
            fn capacity(&self) -> u64 {
                self.0.capacity()
            }
            fn write_at(&mut self, offset: u64, data: &[u8]) -> io::Result<()> {
                self.0.write_at(offset, data)
            }
            fn read_at(&mut self, _: u64, _: &mut [u8]) -> io::Result<()> {
                Err(io::ErrorKind::Other.into())
            }
        }
        let mut q = TxQueue::new(
            Config {
                logical_bytes: 32,
                hot_bytes: 16,
                block_bytes: 8,
                delay_threshold_ms: 10,
            },
            Worker::spawn(
                Store::new(BrokenRead(RamBackend::new(40).unwrap())),
                Pending { ops: 4, bytes: 32 },
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(q.append(b"abcdefgh12345678"), 16);
        until(&mut q, |q| q.hot_blocks == 0);
        q.request_batch(0, 1, |lo, _, _| vec![(lo, lo + 1)]);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while !q.failed() {
            q.service(16, Some(300));
            assert!(std::time::Instant::now() < deadline);
            std::thread::yield_now();
        }
        assert_eq!(q.len(), 16);
        assert!(q.bytes(0, 1).is_none());
        assert_eq!(q.room(), 0);
    }
    #[test]
    fn pressure_mode_leaves_light_flows_hot_and_spill_cursor_revisits_partial_tail() {
        let mut q = TxQueue::new(
            Config {
                logical_bytes: 32,
                hot_bytes: 16,
                block_bytes: 8,
                delay_threshold_ms: 10,
            },
            Worker::spawn(
                Store::new(RamBackend::new(40).unwrap()),
                Pending { ops: 4, bytes: 32 },
            )
            .unwrap(),
        )
        .unwrap();
        q.set_pressure_only(true);
        assert_eq!(q.append(b"abcdefgh"), 8);
        q.service(8, Some(300));
        assert_eq!(q.stats()[3], 0);
        assert_eq!(q.append(b"1234"), 4);
        until(&mut q, |q| q.stats()[3] == 8);
        assert_eq!(q.bytes(8, 4), Some(&b"1234"[..]));
        assert_eq!(q.append(b"5678"), 4);
        assert_eq!(q.append(b"ABCDEFGH"), 8);
        until(&mut q, |q| q.stats()[3] == 16);
        assert!(q.bytes(8, 8).is_none());
        assert_eq!(q.bytes(16, 8), Some(&b"ABCDEFGH"[..]));
    }
    #[test]
    fn unconfirmed_control_keeps_future_repair_bytes_without_prefetching_nonloss_blocks() {
        let mut q = TxQueue::new(
            Config {
                logical_bytes: 32,
                hot_bytes: 16,
                block_bytes: 8,
                delay_threshold_ms: 10,
            },
            Worker::spawn(
                Store::new(RamBackend::new(40).unwrap()),
                Pending { ops: 4, bytes: 32 },
            )
            .unwrap(),
        )
        .unwrap();
        q.set_cache_unconfirmed(true);
        assert_eq!(q.append(b"abcdefgh12345678"), 16);
        until(&mut q, |q| q.hot_blocks == 0);
        q.request_batch(1, 1, |lo, _, unconfirmed| match (lo, unconfirmed) {
            (0, true) => vec![(1, 2), (4, 6)],
            (0, false) => vec![(1, 2)],
            (8, true) => vec![(8, 16)],
            _ => vec![],
        });
        assert_eq!(q.reads.len(), 1);
        until(&mut q, |q| !q.waiting());
        assert_eq!(q.bytes(4, 2), Some(&b"ef"[..]));
        assert_eq!(q.bytes(0, 1), None);
        assert_eq!(q.stats(), [16, 0, 3, 16, 8]);
    }
    #[test]
    fn whole_extent_control_uses_one_read_for_new_later_loss() {
        let mut q = queue();
        q.configure_repair_cache(8, true).unwrap();
        assert_eq!(q.append(b"abcdefgh"), 8);
        until(&mut q, |q| q.hot_blocks == 0);
        q.request(1, 1, &[]);
        until(&mut q, |q| !q.waiting());
        assert_eq!(q.bytes(1, 1), Some(&b"b"[..]));
        assert_eq!(q.bytes(5, 2), Some(&b"fg"[..]));
        assert_eq!(q.stats(), [8, 0, 8, 8, 8]);
        q.request(5, 2, &[]);
        assert!(!q.waiting());
        assert_eq!(q.io_stats()[0], 1);
    }
    #[test]
    fn whole_block_trims_only_after_all_live_bytes_have_disposition() {
        let mut q = queue();
        q.configure_repair_cache(8, true).unwrap();
        q.set_trim_resolved(true);
        assert_eq!(q.append(b"abcdefgh"), 8);
        until(&mut q, |q| q.hot_blocks == 0);
        q.request(1, 1, &[]);
        until(&mut q, |q| !q.waiting());
        q.trim_resolved_blocks(|_, _| None);
        assert_eq!(q.stats()[2], 8);
        q.trim_resolved_blocks(|_, _| Some(vec![(1, 2), (4, 6)]));
        assert_eq!(q.stats()[2], 3);
        assert_eq!(q.bytes(1, 1), Some(&b"b"[..]));
        assert_eq!(q.bytes(4, 2), Some(&b"ef"[..]));
        assert!(q.bytes(0, 1).is_none());
        assert_eq!(q.len(), 8);
        q.request(0, 1, &[]);
        until(&mut q, |q| !q.waiting());
        assert_eq!(q.bytes(0, 1), Some(&b"a"[..]));
        assert_eq!(q.stats()[4], 16);
    }
    #[test]
    fn unsent_and_low_rtt_stay_hot() {
        let mut q = queue();
        assert_eq!(q.append(b"payload!"), 8);
        q.service(7, Some(300));
        q.service(8, Some(2));
        assert_eq!(q.stats(), [8, 8, 0, 0, 0]);
        assert_eq!(q.bytes(0, 8), Some(&b"payload!"[..]));
        assert_eq!(q.worker.pending().ops, 0);
    }
}
