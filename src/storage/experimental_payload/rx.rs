//! Hosted cold receive payload queue. The protocol assembler continues to
//! decide which bytes have been admitted; this queue owns their payload.
//! Hot memory is demand allocated and a soft measured target, not a hard
//! receive-window cap: a gap-filling packet must not be deadlocked by a
//! quota full of incomplete out-of-order blocks.
use super::{
    ExtentId, LookaheadRate,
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
    pub block_bytes: usize,
    pub delay_ms: u64,
}
enum Data {
    Hot(Vec<u8>),
    Writing(Vec<u8>, RequestId, bool),
    Cold(ExtentId),
    Loaded(ExtentId, Vec<u8>),
}
struct Block {
    data: Data,
    filled: usize,
    youngest_ms: i64,
}
pub struct RxQueue {
    cfg: Config,
    worker: Worker,
    base: u64,
    ready: usize,
    blocks: BTreeMap<u64, Block>,
    candidates: BTreeSet<(i64, u64)>,
    hot: usize,
    peak: usize,
    cold: usize,
    releases: VecDeque<ExtentId>,
    writes: Vec<(RequestId, u64)>,
    spill_ahead: usize,
    reads: Vec<(RequestId, u64, ExtentId)>,
    urgent_head: Option<RequestId>,
    head_wait_since:Option<std::time::Instant>,
    head_wait_notify: Option<Arc<dyn Fn(bool)+Send+Sync>>,
    head_wait:[u64;3],
    #[cfg(feature="repair-fec-experiment")]
    trace_head_gate: Option<(u64,usize)>,
    cold_index: BTreeSet<u64>,
    loaded: usize,
    read_ahead_bytes: usize,
    gap_prefetch: Option<LookaheadRate>,
    received_bytes: u64,
    gap_prefetch_reads: u64,
    failed: bool,
    spill_bytes: u64,
    read_bytes: u64,
}
impl std::fmt::Debug for RxQueue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RxQueue")
            .field("base", &self.base)
            .field("ready", &self.ready)
            .field("hot", &self.hot)
            .field("cold", &self.cold)
            .finish()
    }
}
impl RxQueue {
    pub fn new(cfg: Config, worker: Worker) -> io::Result<Self> {
        if cfg.block_bytes == 0
            || cfg.logical_bytes < cfg.block_bytes
            || cfg.logical_bytes > i32::MAX as usize / 2
            || cfg.delay_ms > i64::MAX as u64
            || worker.max_pending().bytes < cfg.block_bytes
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        Ok(Self {
            cfg,
            worker,
            base: 0,
            ready: 0,
            blocks: BTreeMap::new(),
            candidates: BTreeSet::new(),
            hot: 0,
            peak: 0,
            cold: 0,
            releases: VecDeque::new(),
            writes: Vec::new(),
            spill_ahead: 1,
            reads: Vec::new(),
            urgent_head:None,
            head_wait_since:None,
            head_wait_notify:None,
            head_wait:[0;3],
            #[cfg(feature="repair-fec-experiment")]
            trace_head_gate: None,
            cold_index: BTreeSet::new(),
            loaded: 0,
            read_ahead_bytes: cfg.block_bytes,
            gap_prefetch: None,
            received_bytes: 0,
            gap_prefetch_reads: 0,
            failed: false,
            spill_bytes: 0,
            read_bytes: 0,
        })
    }
    pub fn capacity(&self) -> usize {
        self.cfg.logical_bytes
    }
    pub fn len(&self) -> usize {
        self.ready
    }
    pub fn window(&self) -> usize {
        self.capacity() - self.ready
    }
    pub fn failed(&self) -> bool {
        self.failed
    }
    pub fn pristine(&self) -> bool {
        self.base == 0
            && self.ready == 0
            && self.blocks.is_empty()
            && self.writes.is_empty()
            && self.reads.is_empty()
            && !self.failed
    }
    pub fn execution_peak(&self)->usize{self.worker.execution_peak()}
    pub fn priority_bypasses(&self)->usize{self.worker.priority_bypasses()}
    /// Service/consume-observed time with contiguous data held behind a
    /// cold head (count, total/max microseconds), not network gap wait.
    pub fn head_wait_stats(&self)->[u64;3]{
        let mut s=self.head_wait;
        if let Some(since)=self.head_wait_since{
            let us=since.elapsed().as_micros().min(u64::MAX as u128) as u64;
            s[1]=s[1].saturating_add(us);s[2]=s[2].max(us);
        }
        s
    }
    /// Signal cold-head transitions to an event-driven adapter. The
    /// adapter can yield ingress and drain outstanding I/O completions,
    /// without polling the file or delaying network admission.
    pub fn set_head_wait_notify(&mut self,notify:Arc<dyn Fn(bool)+Send+Sync>)->io::Result<()>{
        if !self.pristine(){return Err(io::ErrorKind::InvalidInput.into());}
        self.head_wait_notify=Some(notify);Ok(())
    }
    fn observe_head_wait(&mut self){
        let cold=self.ready!=0&&!self.failed&&self.blocks.get(&self.head()).is_some_and(|b|matches!(b.data,Data::Cold(_)));
        if cold{
            if self.head_wait_since.is_none(){
                self.head_wait_since=Some(std::time::Instant::now());self.head_wait[0]+=1;
                if let Some(notify)=&self.head_wait_notify{notify(true);}
            }
            #[cfg(feature="repair-fec-experiment")]
            if crate::rx_trace::phases_enabled(){
                let max=self.worker.max_pending();let pending=self.worker.pending();
                let gate=if self.pending_read(self.head()){2}
                    else if self.loaded+self.reads.len()>=self.read_ahead_bytes/self.cfg.block_bytes{1}
                    else if pending.ops>=max.ops || self.cfg.block_bytes>max.bytes.saturating_sub(pending.bytes){3}
                    else if !self.cold_index.contains(&self.head()){6}
                    else if !self.releases.is_empty(){4}else{5};
                if self.trace_head_gate!=Some((self.head(),gate)) {
                    self.trace_head_gate=Some((self.head(),gate));
                    let packed=((self.loaded.min(65535) as u64)<<48)|((self.reads.len().min(65535) as u64)<<32)|((pending.ops.min(65535) as u64)<<16)|(self.releases.len().min(65535) as u64);
                    crate::rx_trace::phase_event('Y',self.head() as u32,gate,packed as usize);
                }
            }
        }else if let Some(since)=self.head_wait_since.take(){
            if let Some(notify)=&self.head_wait_notify{notify(false);}
            #[cfg(feature="repair-fec-experiment")]
            {self.trace_head_gate=None;}
            let us=since.elapsed().as_micros().min(u64::MAX as u128) as u64;
            self.head_wait[1]=self.head_wait[1].saturating_add(us);self.head_wait[2]=self.head_wait[2].max(us);
            #[cfg(feature="repair-fec-experiment")]
            if us>=5_000 && crate::rx_trace::phases_enabled() {
                crate::rx_trace::phase_event('Z',self.base as u32,us as usize,self.ready);
            }
        }
    }
    pub fn stats(&self) -> [u64; 6] {
        [
            self.ready as u64,
            (self.hot * self.cfg.block_bytes) as u64,
            (self.cold * self.cfg.block_bytes) as u64,
            self.spill_bytes,
            self.read_bytes,
            (self.peak * self.cfg.block_bytes) as u64,
        ]
    }
    fn key(&self, pos: u64) -> u64 {
        pos / (self.cfg.block_bytes as u64) * (self.cfg.block_bytes as u64)
    }
    fn head(&self) -> u64 {
        self.key(self.base)
    }
    fn hot_added(&mut self) {
        self.hot += 1;
        self.peak = self.peak.max(self.hot)
    }
    // Allocate before modifying protocol receipt metadata. A rejected
    // assembler update can discard these unfilled blocks.
    pub fn reserve(&mut self, offset: usize, len: usize) -> bool {
        self.collect_retired();
        if self.failed
            || offset
                .checked_add(len)
                .is_none_or(|end| end > self.window())
        {
            return false;
        }
        if len == 0 {
            return true;
        }
        let Some(lo) = self
            .base
            .checked_add(self.ready as u64)
            .and_then(|x| x.checked_add(offset as u64))
        else {
            return false;
        };
        let Some(hi) = lo.checked_add(len as u64) else {
            return false;
        };
        let mut k = self.key(lo);
        loop {
            if k.checked_add(self.cfg.block_bytes as u64).is_none() {
                self.discard_empty();
                return false;
            }
            if !self.blocks.contains_key(&k) {
                let mut v = Vec::new();
                if v.try_reserve_exact(self.cfg.block_bytes).is_err() {
                    self.discard_empty();
                    return false;
                }
                v.resize(self.cfg.block_bytes, 0);
                self.blocks.insert(
                    k,
                    Block {
                        data: Data::Hot(v),
                        filled: 0,
                        youngest_ms: i64::MIN,
                    },
                );
                self.hot_added();
            }
            if hi - k <= self.cfg.block_bytes as u64 {
                break;
            }
            k += self.cfg.block_bytes as u64;
        }
        true
    }
    pub fn discard_empty(&mut self) {
        let before = self.blocks.len();
        self.blocks.retain(|_, b| b.filled != 0);
        self.hot -= before - self.blocks.len();
    }
    // Caller supplies only holes from the old assembler. No previously
    // admitted byte may be overwritten by a late conflicting retransmit.
    pub fn write_missing(&mut self, offset: usize, mut bytes: &[u8], now_us: i64) -> bool {
        let Some(mut pos) = self
            .base
            .checked_add(self.ready as u64)
            .and_then(|x| x.checked_add(offset as u64))
        else {
            return false;
        };
        let ms = now_us
            .div_euclid(1000)
            .saturating_add((now_us.rem_euclid(1000) != 0) as i64);
        while !bytes.is_empty() {
            let k = self.key(pos);
            let inner = (pos - k) as usize;
            let n = bytes.len().min(self.cfg.block_bytes - inner);
            let Some(b) = self.blocks.get_mut(&k) else {
                return false;
            };
            let Data::Hot(v) = &mut b.data else {
                return false;
            };
            if b.filled
                .checked_add(n)
                .is_none_or(|v| v > self.cfg.block_bytes)
            {
                return false;
            }
            v[inner..inner + n].copy_from_slice(&bytes[..n]);
            b.filled += n;
            if self.gap_prefetch.is_some(){self.received_bytes=self.received_bytes.saturating_add(n as u64);}
            b.youngest_ms = b.youngest_ms.max(ms);
            if b.filled == self.cfg.block_bytes {
                self.candidates.insert((b.youngest_ms, k));
            }
            pos += n as u64;
            bytes = &bytes[n..];
        }
        true
    }
    pub fn enqueue(&mut self, n: usize) {
        assert!(n <= self.window());
        self.ready += n;
        self.observe_head_wait();
    }
    pub fn readable(&self) -> bool {
        self.ready != 0
            && !self.failed
            && self
                .blocks
                .get(&self.head())
                .is_some_and(|b| !matches!(b.data, Data::Cold(_)))
    }
    pub fn set_spill_ahead(&mut self, ops: usize) -> io::Result<()> {
        if ops == 0 || ops > self.worker.max_pending().ops || !self.pristine() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        self.spill_ahead = ops;
        Ok(())
    }
    fn can_spill(&self) -> bool {
        let pending = self.worker.pending();
        let max = self.worker.max_pending();
        if self.writes.len() >= self.spill_ahead || self.needs_read() {
            return false;
        }
        if self.spill_ahead == 1 {
            return pending.ops == 0;
        }
        // Reserve a worker slot and a block of payload quota for the
        // next read of the head. New writes always queue after read work.
        pending.ops.saturating_add(1) < max.ops
            && self.cfg.block_bytes.saturating_mul(2) <= max.bytes.saturating_sub(pending.bytes)
    }
    pub fn set_read_ahead(&mut self, bytes: usize) -> io::Result<()> {
        if bytes < self.cfg.block_bytes || bytes > self.cfg.logical_bytes || !self.pristine() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        self.read_ahead_bytes = bytes;
        Ok(())
    }
    pub fn set_gap_prefetch(&mut self, horizon_ms:u64)->io::Result<()>{
        if !self.pristine(){return Err(io::ErrorKind::InvalidInput.into());}
        self.gap_prefetch=(horizon_ms!=0).then(||LookaheadRate::new(horizon_ms));
        Ok(())
    }
    pub fn gap_prefetch_stats(&self)->[u64;2]{
        [self.gap_prefetch_reads,self.gap_prefetch.as_ref().map_or(0,|r|r.bytes(self.cfg.block_bytes,self.read_ahead_bytes) as u64)]
    }
    fn gap_band(&self)->Option<(u64,u64)>{
        let rate=self.gap_prefetch.as_ref()?;
        let frontier=self.base.saturating_add(self.ready as u64);
        let start=self.key(frontier);
        // Include one extent crossing the frontier; exact admitted bytes
        // still remain inaccessible until the transport advances ready.
        let end=start.saturating_add(rate.bytes(self.cfg.block_bytes,self.read_ahead_bytes) as u64)
            .saturating_add(self.cfg.block_bytes as u64);
        Some((frontier,end))
    }
    fn gap_protected(&self,k:u64)->bool{
        self.gap_band().is_some_and(|(lo,hi)| k>=lo&&k<hi)
    }
    fn pending_read(&self, key: u64) -> bool {
        self.reads.iter().any(|(_, k, _)| *k == key)
    }
    pub fn needs_read(&self) -> bool {
        self.ready != 0
            && !self.failed
            && !self.pending_read(self.head())
            && self.cold_index.contains(&self.head())
    }
    fn next_read(&self) -> Option<u64> {
        if self.failed
            || (self.ready == 0 && self.gap_prefetch.is_none())
            || self.loaded + self.reads.len() >= self.read_ahead_bytes / self.cfg.block_bytes
        {
            return None;
        }
        let max = self.worker.max_pending();
        let pending = self.worker.pending();
        if pending.ops == max.ops || self.cfg.block_bytes > max.bytes.saturating_sub(pending.bytes)
        {
            return None;
        }
        if self.needs_read() {
            return Some(self.head());
        }
        // Reserve one read residency slot for the application head:
        // an in-flight spill could become the head before it finishes.
        // A later speculative load must not prevent that demanded read.
        let head_charged = self.pending_read(self.head())
            || self
                .blocks
                .get(&self.head())
                .is_some_and(|b| matches!(b.data, Data::Loaded(_, _)));
        let limit = self.read_ahead_bytes / self.cfg.block_bytes - usize::from(!head_charged);
        if self.loaded + self.reads.len() >= limit {
            return None;
        }
        // Read only already-contiguous admitted data, in application order.
        // A cold out-of-order block is not a demand until its preceding gap
        // is filled, so it cannot consume speculative read-ahead residency.
        let end = self.base + self.ready as u64;
        if let Some(k)=self.cold_index
            .range(self.head()..end)
            .copied()
            .find(|&k| !self.pending_read(k)){return Some(k)}
        let (lo,hi)=self.gap_band()?;
        // Reserve space for the true contiguous demand even if prefetch
        // is crossing a gap; only fully admitted cold extents can be read.
        if pending.ops.saturating_add(1)>=max.ops
            || self.cfg.block_bytes.saturating_mul(2)>max.bytes.saturating_sub(pending.bytes){return None}
        self.cold_index.range(lo..hi).copied().find(|&k|!self.pending_read(k))
    }
    /// The caller verifies full receipt in the assembler. A cold block is
    /// an erasure for FEC, never a reason to enqueue synchronous disk work.
    #[cfg(feature = "repair-fec-experiment")]
    pub(crate) fn copy_resident(&self, offset: usize, len: usize) -> Option<Vec<u8>> {
        if self.failed || offset.checked_add(len)? > self.capacity() {
            return None;
        }
        let mut out = Vec::with_capacity(len);
        while out.len() < len {
            let at = self.base.checked_add((offset + out.len()) as u64)?;
            let pos = (at % self.cfg.block_bytes as u64) as usize;
            let block = self.blocks.get(&(at - pos as u64))?;
            let n = (len - out.len()).min(self.cfg.block_bytes - pos);
            match &block.data {
                Data::Hot(v) | Data::Writing(v, _, _) | Data::Loaded(_, v) => {
                    out.extend_from_slice(&v[pos..pos + n])
                }
                Data::Cold(_) => return None,
            }
        }
        Some(out)
    }

    pub fn bytes(&self, size: usize) -> &[u8] {
        if !self.readable() {
            return &[];
        }
        let k = self.head();
        let pos = (self.base - k) as usize;
        let n = size.min(self.ready).min(self.cfg.block_bytes - pos);
        match &self.blocks[&k].data {
            Data::Hot(v) | Data::Writing(v, _, _) | Data::Loaded(_, v) => &v[pos..pos + n],
            Data::Cold(_) => &[],
        }
    }
    pub fn bytes_mut(&mut self) -> &mut [u8] {
        if !self.readable() {
            return &mut [];
        }
        let k = self.head();
        let pos = (self.base - k) as usize;
        let n = self.ready.min(self.cfg.block_bytes - pos);
        match &mut self.blocks.get_mut(&k).unwrap().data {
            Data::Hot(v) | Data::Loaded(_, v) => &mut v[pos..pos + n],
            // The worker owns an immutable spill copy. Keep this hot
            // copy if the application has accessed the mutable slice.
            Data::Writing(v, _, touched) => {
                *touched = true;
                &mut v[pos..pos + n]
            }
            Data::Cold(_) => &mut [],
        }
    }
    pub fn consume(&mut self, n: usize) {
        assert!(n <= self.ready);
        self.ready -= n;
        self.base += n as u64;
        self.collect_retired();
        self.observe_head_wait();
    }
    // A recv callback may return a reference into the consumed bytes.
    // Retire only logical coordinates until the next mutable operation.
    pub fn dequeue_with<'b, F, R>(&'b mut self, f: F) -> (usize, R)
    where
        F: FnOnce(&'b mut [u8]) -> (usize, R),
    {
        self.collect_retired();
        if !self.readable() {
            let (n, result) = f(&mut []);
            assert_eq!(n, 0);
            return (0, result);
        }
        let k = self.head();
        let pos = (self.base - k) as usize;
        let max = self.ready.min(self.cfg.block_bytes - pos);
        let data = match &mut self.blocks.get_mut(&k).unwrap().data {
            Data::Hot(v) | Data::Loaded(_, v) => v,
            Data::Writing(v, _, touched) => {
                *touched = true;
                v
            }
            Data::Cold(_) => unreachable!(),
        };
        let (n, result) = f(&mut data[pos..pos + max]);
        assert!(n <= max);
        self.ready -= n;
        self.base += n as u64;
        (n, result)
    }
    fn collect_retired(&mut self) {
        while self.blocks.first_key_value().is_some_and(|(&k, _)| {
            k.checked_add(self.cfg.block_bytes as u64)
                .is_some_and(|end| end <= self.base)
        }) {
            let (k, b) = self.blocks.pop_first().unwrap();
            self.candidates.remove(&(b.youngest_ms, k));
            match b.data {
                Data::Hot(_) | Data::Writing(_, _, _) => self.hot -= 1,
                Data::Cold(id) => {
                    self.cold -= 1;
                    self.cold_index.remove(&k);
                    self.releases.push_back(id);
                }
                Data::Loaded(id, _) => {
                    self.hot -= 1;
                    self.cold -= 1;
                    self.loaded -= 1;
                    self.releases.push_back(id);
                }
            }
        }
    }
    pub fn service_deadline(&self, now_us: i64) -> Option<i64> {
        if self.failed {
            return None;
        }
        let pending = self.worker.pending();
        let max = self.worker.max_pending();
        if (!self.releases.is_empty() && pending.ops < max.ops) || self.next_read().is_some() {
            return Some(now_us);
        }
        if !self.can_spill() {
            return None;
        }
        self.candidates
            .iter()
            .find(|(_, k)| *k > self.base && !self.gap_protected(*k))
            .map(|(ms, _)| {
                ms.saturating_add(self.cfg.delay_ms as i64)
                    .saturating_mul(1000)
            })
    }
    pub fn service(&mut self, now_us: i64) {
        self.collect_retired();
        if let Some(rate)=self.gap_prefetch.as_mut(){rate.observe(self.received_bytes,std::time::Instant::now());}
        self.observe_head_wait();
        if self.failed {
            return;
        }
        loop {
            match self.worker.try_complete() {
                Err(mpsc::TryRecvError::Empty) => break,
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.failed = true;
                    return;
                }
                Ok(c) => match c.outcome {
                    Outcome::Spilled { result, .. } => {
                        let Some(index) = self.writes.iter().position(|(req, _)| *req == c.id)
                        else {
                            self.failed = true;
                            return;
                        };
                        let (req, k) = self.writes.swap_remove(index);
                        match result {
                            Ok(id) => {
                                self.spill_bytes =
                                    self.spill_bytes.saturating_add(self.cfg.block_bytes as u64);
                                if let Some(b) = self.blocks.get_mut(&k) {
                                    let Data::Writing(v, wr, touched) =
                                        std::mem::replace(&mut b.data, Data::Cold(id))
                                    else {
                                        self.failed = true;
                                        return;
                                    };
                                    if wr != req {
                                        self.failed = true;
                                        return;
                                    }
                                    if touched {
                                        b.data = Data::Hot(v);
                                        self.releases.push_back(id)
                                    } else {
                                        self.hot -= 1;
                                        self.cold += 1;
                                        self.cold_index.insert(k);
                                    }
                                } else {
                                    self.releases.push_back(id)
                                }
                            }
                            Err(_) => {
                                self.failed = true;
                                return;
                            }
                        }
                    }
                    Outcome::Read { extent, result } => {
                        let Some(index) = self.reads.iter().position(|(req, _, _)| *req == c.id)
                        else {
                            self.failed = true;
                            return;
                        };
                        let (_, k, id) = self.reads.swap_remove(index);
                        if id != extent {
                            self.failed = true;
                            return;
                        }
                        let wait = if self.ready != 0 && k == self.head() { self.head_wait_since } else { None };
                        match result {
                            Ok(v) => {
                                if v.len() != self.cfg.block_bytes {
                                    self.failed = true;
                                    return;
                                }
                                self.read_bytes = self.read_bytes.saturating_add(v.len() as u64);
                                if let Some(b) = self.blocks.get_mut(&k) {
                                    if !matches!(b.data,Data::Cold(x) if x==id) {
                                        self.failed = true;
                                        return;
                                    }
                                    b.data = Data::Loaded(id, v);
                                    self.cold_index.remove(&k);
                                    self.loaded += 1;
                                    self.hot_added();
                                }
                            }
                            Err(_) => {
                                self.failed = true;
                                return;
                            }
                        }
                        if let Some(trace) = c.read_trace { trace.report("rx", c.id, k, wait); }
                    }
                    Outcome::Released { result, .. } => {
                        if result.is_err() {
                            self.failed = true;
                            return;
                        }
                    }
                    _ => {
                        self.failed = true;
                        return;
                    }
                },
            }
        }
        self.observe_head_wait();
        // A previously prefetched block can become the contiguous app head
        // while it is still queued. Promote once per such request.
        if self.ready!=0 && let Some((id,_,_))=self.reads.iter().find(|(_,k,_)|*k==self.head()){
            if self.urgent_head!=Some(*id){self.worker.promote(*id);self.urgent_head=Some(*id);}
        }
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
        // The contiguous head read always has precedence over new spill.
        while let Some(k) = self.next_read() {
            let Data::Cold(id) = self.blocks[&k].data else {
                unreachable!()
            };
            let urgent=self.ready!=0&&k==self.head();
            let speculative=self.gap_prefetch.is_some() && k>=self.base.saturating_add(self.ready as u64);
            match self.worker.try_submit_priority(Operation::Read {
                extent: id,
                offset: 0,
                len: self.cfg.block_bytes,
            },urgent) {
                Ok(req) => {self.reads.push((req,k,id));if urgent{self.urgent_head=Some(req);}if speculative{self.gap_prefetch_reads=self.gap_prefetch_reads.saturating_add(1);}},
                Err(SubmitError::Full(_)) => return,
                Err(_) => {
                    self.failed = true;
                    return;
                }
            }
        }
        if !self.can_spill() {
            return;
        }
        // Keep the application head hot. Behind it, only fully admitted
        // stable blocks with no younger bytes are candidates.
        let cutoff = now_us
            .div_euclid(1000)
            .saturating_sub(self.cfg.delay_ms as i64);
        while self.can_spill() {
            let Some((age, k)) = self
                .candidates
                .iter()
                .copied()
                .take_while(|(age, _)| *age <= cutoff)
                .find(|(_, k)| *k > self.base && !self.gap_protected(*k))
            else {
                return;
            };
            let b = self.blocks.get_mut(&k).unwrap();
            let Data::Hot(v) = &mut b.data else {
                self.failed = true;
                return;
            };
            let arc: Arc<[u8]> = v.as_slice().into();
            match self.worker.try_submit(Operation::Spill { data: arc }) {
                Ok(req) => {
                    let v = std::mem::take(v);
                    b.data = Data::Writing(v, req, false);
                    self.candidates.remove(&(age, k));
                    self.writes.push((req, k));
                }
                Err(SubmitError::Full(_)) => return,
                Err(_) => {
                    self.failed = true;
                    return;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::experimental_payload::{Backend, RamBackend, Store, worker::Pending};
    fn queue<B: Backend + Send + 'static>(backend: B) -> RxQueue {
        RxQueue::new(
            Config {
                logical_bytes: 32,
                block_bytes: 8,
                delay_ms: 5,
            },
            Worker::spawn(Store::new(backend), Pending { ops: 4, bytes: 32 }).unwrap(),
        )
        .unwrap()
    }
    fn until(q: &mut RxQueue, mut f: impl FnMut(&RxQueue) -> bool) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while !f(q) {
            q.service(20_000);
            assert!(!q.failed());
            assert!(std::time::Instant::now() < deadline);
            std::thread::yield_now();
        }
    }
    fn fill(q: &mut RxQueue) {
        assert!(q.reserve(8, 8));
        assert!(q.write_missing(8, b"abcdefgh", 1));
        assert!(q.reserve(0, 8));
        assert!(q.write_missing(0, b"12345678", 1));
        q.enqueue(16)
    }
    #[test]
    fn cold_head_notifies_on_demand_and_residency_without_changing_bytes() {
        let mut q=queue(RamBackend::new(40).unwrap());
        let state=Arc::new(std::sync::Mutex::new(Vec::new()));
        let observed=state.clone();
        q.set_head_wait_notify(Arc::new(move |waiting| observed.lock().unwrap().push(waiting))).unwrap();
        fill(&mut q);
        until(&mut q,|q|q.stats()[3]==8);
        assert!(state.lock().unwrap().is_empty());
        q.consume(8);
        assert!(!q.readable());
        assert_eq!(*state.lock().unwrap(),vec![true]);
        until(&mut q,|q|q.readable());
        assert_eq!(*state.lock().unwrap(),vec![true,false]);
        assert_eq!(q.bytes(8),b"abcdefgh");
    }
    #[test]
    fn application_access_while_spill_in_flight_preserves_remaining_hot_data() {
        let mut q = queue(RamBackend::new(40).unwrap());
        fill(&mut q);
        q.service(20_000);
        assert!(!q.writes.is_empty());
        q.consume(8);
        assert_eq!(q.bytes_mut(), b"abcdefgh");
        q.bytes_mut().copy_from_slice(b"ABCDEFGH");
        q.consume(4);
        until(&mut q, |q| q.writes.is_empty());
        assert_eq!(q.bytes(4), b"EFGH");
        assert_eq!(q.stats()[2], 0);
        q.consume(4);
        assert_eq!(q.len(), 0);
        assert_eq!(q.stats()[1], 0);
    }
    #[test]
    fn absolute_block_end_never_wraps_at_stream_limit() {
        let mut q = queue(RamBackend::new(40).unwrap());
        q.base = u64::MAX - 3;
        assert!(!q.reserve(0, 1));
        assert_eq!(q.stats()[1], 0);
    }
    #[test]
    fn reserve_rejects_outside_window_and_uncommitted_blocks_can_be_discarded() {
        let mut q = queue(RamBackend::new(40).unwrap());
        assert!(!q.reserve(30, 3));
        assert_eq!(q.stats()[1], 0);
        assert!(q.reserve(7, 2));
        assert_eq!(q.stats()[1], 16);
        q.discard_empty();
        assert_eq!(q.stats()[1], 0);
        assert_eq!(q.len(), 0);
    }
    #[test]
    fn gap_read_ahead_never_delivers_unadmitted_prefix() {
        let mut q=queue(RamBackend::new(40).unwrap());
        q.set_read_ahead(24).unwrap();
        q.set_gap_prefetch(50).unwrap();
        assert!(q.reserve(16,8));
        assert!(q.write_missing(16,b"ABCDEFGH",1));
        until(&mut q,|q|q.stats()[3]==8);
        assert_eq!(q.stats()[4],0);
        assert!(q.reserve(0,8));
        assert!(q.write_missing(0,b"12345678",20_000));
        q.enqueue(8); // gap at 8..16, prior cold extent is now near the frontier
        until(&mut q,|q|q.gap_prefetch_stats()[0]==1&&q.reads.is_empty());
        assert_eq!(q.stats()[4],8);
        assert_eq!(q.bytes(8),b"12345678");
        q.consume(8);
        assert!(!q.readable());
        assert_eq!(q.len(),0);
        assert!(q.reserve(0,8));
        assert!(q.write_missing(0,b"abcdefgh",20_000));
        q.enqueue(16);
        assert_eq!(q.bytes(8),b"abcdefgh");
        q.consume(8);
        assert_eq!(q.bytes(8),b"ABCDEFGH");
        q.consume(8);
        assert_eq!(q.len(),0);
    }
    #[test]
    fn sequential_read_ahead_respects_contiguous_frontier_and_budget() {
        let mut q = queue(RamBackend::new(40).unwrap());
        q.set_read_ahead(24).unwrap();
        assert!(q.reserve(8, 16));
        assert!(q.write_missing(8, b"abcdefghABCDEFGH", 1));
        until(&mut q, |q| q.stats()[3] == 16);
        assert_eq!(q.stats()[4], 0);
        assert_eq!(q.len(), 0);
        assert!(q.reserve(0, 8));
        assert!(q.write_missing(0, b"12345678", 20_000));
        q.enqueue(24);
        q.service(20_000);
        assert_eq!(q.reads.len(), 2);
        until(&mut q, |q| q.reads.is_empty());
        assert_eq!(q.stats()[4], 16);
        assert_eq!(q.loaded, 2);
        assert_eq!(q.bytes(8), b"12345678");
        q.consume(8);
        assert_eq!(q.bytes(8), b"abcdefgh");
        q.consume(8);
        assert_eq!(q.bytes(8), b"ABCDEFGH");
        q.consume(8);
        assert_eq!(q.loaded, 0);
    }
    #[test]
    fn queued_spills_reserve_room_for_head_read() {
        let mut q = queue(RamBackend::new(40).unwrap());
        q.set_spill_ahead(4).unwrap();
        assert!(q.reserve(8, 24));
        assert!(q.write_missing(8, b"abcdefghABCDEFGH01234567", 1));
        q.service(20_000);
        assert_eq!(q.writes.len(), 3);
        assert_eq!(q.worker.pending().ops, 3);
        assert!(q.reserve(0, 8));
        assert!(q.write_missing(0, b"12345678", 20_000));
        q.enqueue(32);
        q.consume(8);
        until(&mut q, |q| q.readable());
        assert_eq!(q.bytes(8), b"abcdefgh");
    }
    #[test]
    fn failed_read_does_not_convert_accepted_tail_to_eof() {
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
        let mut q = queue(BrokenRead(RamBackend::new(40).unwrap()));
        fill(&mut q);
        until(&mut q, |q| q.stats()[3] == 8);
        q.consume(8);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while !q.failed() {
            q.service(20_000);
            assert!(std::time::Instant::now() < deadline);
            std::thread::yield_now();
        }
        assert_eq!(q.len(), 8);
        assert!(!q.readable());
        assert!(q.bytes(8).is_empty());
    }
}
