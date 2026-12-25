//! Nonblocking submission boundary for the experimental payload store.
//! The caller owns the hot TCP copy and metadata until the corresponding
//! completion is consumed. The worker serializes I/O and extent release.

use super::{Backend, ExtentId, Store};
use std::{
    io,
    time::Instant,
    sync::{Arc, mpsc, atomic::{AtomicUsize, Ordering}},
};

#[derive(Debug)]
pub enum Operation {
    Reserve {
        len: usize,
    },
    /// One worker request atomically reserves and publishes a new extent.
    Spill {
        data: Arc<[u8]>,
    },
    Write {
        extent: ExtentId,
        data: Arc<[u8]>,
    },
    Read {
        extent: ExtentId,
        offset: u64,
        len: usize,
    },
    /// Read the physical extent once, return only the selected byte slices.
    ReadSelected {
        extent: ExtentId,
        len: usize,
        ranges: Vec<(usize,usize)>,
    },
    Release {
        extent: ExtentId,
    },
}
impl Operation {
    fn charge(&self) -> usize {
        match self {
            Self::Write { data, .. } | Self::Spill { data } => data.len(),
            Self::Read { len, .. } => *len,
            Self::ReadSelected {len,..} => len.saturating_mul(2),
            _ => 0,
        }
    }
}

#[derive(Debug)]
pub enum Outcome {
    Reserved(io::Result<ExtentId>),
    Spilled {
        data: Arc<[u8]>,
        result: io::Result<ExtentId>,
    },
    Written {
        extent: ExtentId,
        data: Arc<[u8]>,
        result: io::Result<()>,
    },
    Read {
        extent: ExtentId,
        result: io::Result<Vec<u8>>,
    },
    Selected {
        extent: ExtentId,
        len: usize,
        result: io::Result<Vec<(usize,Vec<u8>)>>,
    },
    Released {
        extent: ExtentId,
        result: io::Result<()>,
    },
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RequestId(u64);
/// Process-wide monotonic trace origin shared with the hosted reactor.
pub fn trace_clock_us(at: Instant) -> u64 {
    static ORIGIN: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    at.saturating_duration_since(*ORIGIN.get_or_init(|| at)).as_micros().min(u64::MAX as u128) as u64
}
/// Opt-in observation across the asynchronous read path. Stamps use one
/// process monotonic clock. No tracing or logging occurs in the normal mode.
#[derive(Clone, Copy, Debug)]
pub struct ReadTrace {
    stamps: [Instant; 9],
    io_sample: Option<FileReadSample>,
}
#[derive(Clone, Copy, Debug)]
struct FileReadSample {
    start: Instant,
    end: Instant,
    tid: u64,
    mono_start_ns: u64,
    mono_end_ns: u64,
    cpu_start_ns: u64,
    cpu_end_ns: u64,
}
#[cfg(all(target_os = "linux", feature = "libc"))]
#[allow(unsafe_code)]
fn file_clock_ns(clock: libc::clockid_t) -> u64 {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: a valid writable timespec is passed to clock_gettime.
    if unsafe { libc::clock_gettime(clock, &mut ts) } != 0 { return 0; }
    (ts.tv_sec as u64).saturating_mul(1_000_000_000).saturating_add(ts.tv_nsec as u64)
}
#[cfg(all(target_os = "linux", feature = "libc"))]
#[allow(unsafe_code)]
fn file_thread_id() -> u64 {
    // SAFETY: gettid takes no arguments and has no memory side effects.
    unsafe { libc::syscall(libc::SYS_gettid) as u64 }
}
impl FileReadSample {
    fn begin() -> Self {
        let now = Instant::now();
        #[cfg(all(target_os = "linux", feature = "libc"))]
        let (tid, mono, cpu) = (file_thread_id(),
            file_clock_ns(libc::CLOCK_MONOTONIC), file_clock_ns(libc::CLOCK_THREAD_CPUTIME_ID));
        #[cfg(not(all(target_os = "linux", feature = "libc")))]
        let (tid, mono, cpu) = (0, 0, 0);
        Self { start: now, end: now, tid, mono_start_ns: mono, mono_end_ns: mono,
            cpu_start_ns: cpu, cpu_end_ns: cpu }
    }
    fn finish(&mut self) {
        #[cfg(all(target_os = "linux", feature = "libc"))]
        {
            self.cpu_end_ns = file_clock_ns(libc::CLOCK_THREAD_CPUTIME_ID);
            self.mono_end_ns = file_clock_ns(libc::CLOCK_MONOTONIC);
        }
        self.end = Instant::now();
    }
}
impl ReadTrace {
    fn new() -> Self {
        let now = Instant::now();
        trace_clock_us(now);
        Self { stamps: [now; 9], io_sample: None }
    }
    fn mark(&mut self, stage: usize) { self.stamps[stage] = Instant::now(); }
    fn file_call(&mut self, starting: bool) {
        if starting { self.io_sample = Some(FileReadSample::begin()); }
        else if let Some(sample) = &mut self.io_sample { sample.finish(); }
    }

    fn us(d: std::time::Duration) -> u64 { d.as_micros().min(u64::MAX as u128) as u64 }
    /// The nine stamps are submit, coordinator received, dispatch,
    /// lane start, file read start/end, lane done, completion published,
    /// reactor dequeued. Report only outliers; the wait can have started
    /// before the request was submitted or after a speculative submission.
    pub fn report(self, side: &str, id: RequestId, start: u64, wait: Option<Instant>) {
        let now = Instant::now();
        let elapsed = Self::us(now.saturating_duration_since(self.stamps[0]));
        let waited = wait.map(|at| Self::us(now.saturating_duration_since(at)));
        if elapsed < 10_000 && waited.unwrap_or(0) < 10_000 { return; }
        let all: [u64; 9] = std::array::from_fn(|i| {
            let end = if i == 8 { now } else { self.stamps[i+1] };
            Self::us(end.saturating_duration_since(self.stamps[i]))
        });
        let during = wait.map(|at| {
            let before = Self::us(self.stamps[0].saturating_duration_since(at));
            let parts: [u64; 9] = std::array::from_fn(|i| {
                let end = if i == 8 { now } else { self.stamps[i+1] };
                Self::us(end.saturating_duration_since(self.stamps[i].max(at)))
            });
            (before, parts)
        });
        let published = trace_clock_us(self.stamps[7]);
        let dequeued = trace_clock_us(self.stamps[8]);
        let demand_at = wait.map(trace_clock_us);
        let thread = std::thread::current();
        let sample = self.io_sample.map(|io| (
            io.tid, io.mono_start_ns, io.mono_end_ns,
            Self::us(io.start.saturating_duration_since(self.stamps[4])),
            Self::us(io.end.saturating_duration_since(io.start)),
            io.cpu_end_ns.saturating_sub(io.cpu_start_ns) / 1000,
            Self::us(self.stamps[5].saturating_duration_since(io.end)),
        ));
        eprintln!("SSD-READ-TRACE side={side} id={id:?} block={start} total_us={elapsed} stages_us={all:?} demand_us={waited:?} demand_parts={during:?} published_us={published} dequeued_us={dequeued} demand_at_us={demand_at:?} consumer={} io_sample={sample:?}", thread.name().unwrap_or("unnamed"));
    }
}
#[derive(Debug)]
pub struct Completion {
    pub id: RequestId,
    pub outcome: Outcome,
    charge: usize,
    pub read_trace: Option<ReadTrace>,
}
struct Request {
    id: RequestId,
    op: Operation,
    charge: usize,
    urgent: bool,
    read_trace: Option<ReadTrace>,
}

#[derive(Debug)]
pub enum SubmitError {
    Full(Operation),
    Exhausted(Operation),
    Disconnected(Operation),
}

/// A per-worker bound on total outstanding operations and bytes retained
/// by pending operations AND ready-but-unconsumed completions. It is
/// distinct from backend capacity and socket-side resident memory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pending {
    pub ops: usize,
    pub bytes: usize,
}
#[cfg(unix)]
#[path="parallel.rs"]
mod parallel;
enum RequestChannel {
    Serial(mpsc::SyncSender<Request>),
    #[cfg(unix)]
    Parallel(mpsc::Sender<parallel::Event>),
}
pub struct Worker {
    requests: RequestChannel,
    completions: mpsc::Receiver<Completion>,
    max: Pending,
    pending: Pending,
    next: u64,
    execution_peak: Arc<AtomicUsize>,
    priority_bypasses: Arc<AtomicUsize>,
    trace_reads: bool,
}
impl Worker {
    pub fn spawn<B: Backend + Send + 'static>(store: Store<B>, max: Pending) -> io::Result<Self> {
        Self::spawn_notifying(store, max, || {})
    }

    /// Wake the caller's reactor after a completion is queued. The callback
    /// must not block or panic; it may signal the hosted reactor's notifier.
    pub fn spawn_notifying<B: Backend + Send + 'static>(
        store: Store<B>,
        max: Pending,
        notify: impl Fn() + Send + 'static,
    ) -> io::Result<Self> {
        Self::spawn_factory(move || Ok(store), max, notify)
    }
    /// Open a potentially slow file backend on the worker, never with the
    /// protocol reactor lock held. Failure disconnects the worker and wakes
    /// the caller, which must fail the affected connection explicitly.
    pub fn spawn_factory<B: Backend + Send + 'static>(
        factory: impl FnOnce() -> io::Result<Store<B>> + Send + 'static,
        max: Pending,
        notify: impl Fn() + Send + 'static,
    ) -> io::Result<Self> {
        Self::spawn_factory_read_notifying(factory, max, move |_| notify())
    }
    /// Like spawn_factory, but distinguish a queued read completion from
    /// other wakeups. A read may have become demanded while in flight.
    pub fn spawn_factory_read_notifying<B: Backend + Send + 'static>(
        factory: impl FnOnce() -> io::Result<Store<B>> + Send + 'static,
        max: Pending,
        notify: impl Fn(bool) + Send + 'static,
    ) -> io::Result<Self> {
        if max.ops == 0 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let (tx, rx) = mpsc::sync_channel::<Request>(max.ops);
        let (complete_tx, complete_rx) = mpsc::sync_channel(max.ops);
        let execution_peak=Arc::new(AtomicUsize::new(0));
        let peak=execution_peak.clone();
        std::thread::Builder::new()
            .name("qtcp-payload-io".into())
            .spawn(move || {
                let mut store=match factory(){
                    Ok(store)=>store,
                    Err(_)=>{drop(rx);drop(complete_tx);notify(false);return}
                };
                while let Ok(Request { id, op, charge, .. }) = rx.recv() {
                    peak.store(1,Ordering::Relaxed);
                    let outcome = match op {
                        Operation::Reserve { len } => Outcome::Reserved(store.reserve(len)),
                        Operation::Spill { data } => {
                            // Reserve and publish as a single ordered request.
                            // A failed write rolls back its reservation before
                            // returning the untouched original to the reactor.
                            let result = store.reserve(data.len()).and_then(|extent| {
                                match store.write(extent, &data) {
                                    Ok(()) => Ok(extent),
                                    Err(error) => {
                                        store.release(extent).expect(
                                            "unpublished reservation still owned by worker",
                                        );
                                        Err(error)
                                    }
                                }
                            });
                            Outcome::Spilled { data, result }
                        }
                        Operation::Write { extent, data } => {
                            let result = store.write(extent, &data);
                            // The data comes back on failures too; do not make a
                            // failed disk write the last owner of accepted bytes.
                            Outcome::Written {
                                extent,
                                data,
                                result,
                            }
                        }
                        Operation::Read {
                            extent,
                            offset,
                            len,
                        } => {
                            let result = (|| {
                                let mut out = Vec::new();
                                out.try_reserve_exact(len).map_err(io::Error::other)?;
                                out.resize(len, 0);
                                store.read(extent, offset, &mut out)?;
                                Ok(out)
                            })();
                            Outcome::Read { extent, result }
                        }
                        Operation::ReadSelected{extent,len,ranges}=>{
                            let result=(||{
                                let mut end=0;
                                for &(lo,hi) in &ranges {
                                    if lo<end || lo>=hi || hi>len{return Err(io::ErrorKind::InvalidInput.into())}
                                    end=hi;
                                }
                                if ranges.is_empty(){return Err(io::ErrorKind::InvalidInput.into())}
                                let mut full=Vec::new();
                                full.try_reserve_exact(len).map_err(io::Error::other)?;
                                full.resize(len,0);
                                store.read(extent,0,&mut full)?;
                                if ranges.as_slice()==[(0,len)]{Ok(vec![(0,full)])}
                                else{Ok(ranges.into_iter().map(|(lo,hi)|(lo,full[lo..hi].to_vec())).collect())}
                            })();
                            Outcome::Selected{extent,len,result}
                        }
                        Operation::Release { extent } => Outcome::Released {
                            extent,
                            result: store.release(extent),
                        },
                    };
                    let read = matches!(&outcome, Outcome::Read {..} | Outcome::Selected {..});
                    if complete_tx
                        .send(Completion {
                            id,
                            outcome,
                            charge,
                            read_trace: None,
                        })
                        .is_err()
                    {
                        break; // caller/connection is gone
                    }
                    notify(read);
                }
            })?;
        Ok(Self {
            requests: RequestChannel::Serial(tx),
            completions: complete_rx,
            max,
            pending: Pending { ops: 0, bytes: 0 },
            next: 0,
            execution_peak,
            priority_bypasses:Arc::new(AtomicUsize::new(0)),
            trace_reads: false,
        })
    }

    /// Actual maximum concurrently executing lane requests, not the
    /// pending queue depth. The serial worker reports one after doing I/O.
    pub fn execution_peak(&self)->usize{self.execution_peak.load(Ordering::Relaxed)}
    pub fn priority_bypasses(&self)->usize{self.priority_bypasses.load(Ordering::Relaxed)}

    /// The coordinator retains sole ownership of extent allocation and
    /// publication; independent file lanes execute positional I/O.
    #[cfg(unix)]
    pub fn spawn_parallel_file_factory(
        factory:impl FnOnce()->io::Result<Store<super::FileBackend>>+Send+'static,
        max:Pending, lanes:usize, read_first:bool,
        notify:impl Fn()+Send+'static,
    )->io::Result<Self>{
        parallel::spawn(factory,max,lanes,read_first,notify)
    }
    #[cfg(unix)]
    pub fn spawn_parallel_file_factory_read_notifying(
        factory:impl FnOnce()->io::Result<Store<super::FileBackend>>+Send+'static,
        max:Pending, lanes:usize, read_first:bool,
        notify:impl Fn(bool)+Send+'static,
    )->io::Result<Self>{
        parallel::spawn_read_notifying(factory,max,lanes,read_first,notify)
    }

    pub fn max_pending(&self) -> Pending {self.max}
    pub fn trace_reads(&self) -> bool { self.trace_reads }

    pub fn pending(&self) -> Pending {
        self.pending
    }

    /// Nonblocking. Rejected requests retain all input ownership. Charge
    /// before returning a successful submission, retire only when the
    /// reactor consumes its completion (not when the worker finishes I/O).
    pub fn try_submit(&mut self, op: Operation) -> Result<RequestId, SubmitError> {
        self.try_submit_priority(op,false)
    }
    pub fn try_submit_priority(&mut self, op: Operation, urgent:bool) -> Result<RequestId, SubmitError> {
        let charge = op.charge();
        if self.pending.ops == self.max.ops
            || charge > self.max.bytes.saturating_sub(self.pending.bytes)
        {
            return Err(SubmitError::Full(op));
        }
        let Some(next) = self.next.checked_add(1) else {
            return Err(SubmitError::Exhausted(op));
        };
        let id = RequestId(self.next);
        let read_trace = (self.trace_reads && matches!(&op, Operation::Read{..}|Operation::ReadSelected{..})).then(ReadTrace::new);
        let req=Request{id,op,charge,urgent,read_trace};
        match &self.requests {
            RequestChannel::Serial(tx)=>match tx.try_send(req){
                Ok(())=>{},
                Err(mpsc::TrySendError::Full(req))=>return Err(SubmitError::Full(req.op)),
                Err(mpsc::TrySendError::Disconnected(req))=>return Err(SubmitError::Disconnected(req.op)),
            },
            #[cfg(unix)]
            RequestChannel::Parallel(tx)=>{
                // The caller's existing pending/byte budget bounds this
                // event channel, including queued completions.
                if let Err(mpsc::SendError(parallel::Event::Request(req)))=tx.send(parallel::Event::Request(req)){
                    return Err(SubmitError::Disconnected(req.op))
                }
            }
        }
        self.next=next;
        self.pending.ops+=1;
        self.pending.bytes+=charge;
        Ok(id)
    }

    /// A prefetched request can become the demanded head while queued.
    /// Active/completed requests need no change. Serial mode is unchanged.
    pub fn promote(&self,id:RequestId){
        #[cfg(unix)]
        if let RequestChannel::Parallel(tx)=&self.requests{
            let _=tx.send(parallel::Event::Promote(id));
        }
        #[cfg(not(unix))]
        let _=id;
    }

    /// Nonblocking. The returned buffers now belong to the caller and must
    /// be included in its independent resident memory budget. Disconnection
    /// is a connection/storage fault, never a successful completion.
    pub fn try_complete(&mut self) -> Result<Completion, mpsc::TryRecvError> {
        let mut completion = self.completions.try_recv()?;
        if let Some(trace) = &mut completion.read_trace { trace.mark(8); }
        self.pending.ops -= 1;
        self.pending.bytes -= completion.charge;
        Ok(completion)
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        #[cfg(unix)]
        if let RequestChannel::Parallel(tx)=&self.requests{
            let _=tx.send(parallel::Event::Shutdown);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::experimental_payload::RamBackend;

    fn complete(w: &mut Worker) -> Completion {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        loop {
            match w.try_complete() {
                Ok(c) => return c,
                Err(mpsc::TryRecvError::Empty) => {
                    assert!(std::time::Instant::now() < deadline);
                    std::thread::yield_now();
                }
                Err(e) => panic!("worker stopped: {e:?}"),
            }
        }
    }

    #[test]
    fn read_notification_follows_publication_and_distinguishes_write() {
        let (tx, rx) = mpsc::channel();
        let mut w = Worker::spawn_factory_read_notifying(
            || Ok(Store::new(RamBackend::new(16).unwrap())),
            Pending { ops: 2, bytes: 16 }, move |read| { tx.send(read).unwrap(); },
        ).unwrap();
        w.try_submit(Operation::Spill { data: Arc::from(&b"abcdefgh"[..]) }).unwrap();
        assert!(!rx.recv_timeout(std::time::Duration::from_secs(2)).unwrap());
        let c = w.try_complete().unwrap();
        let Outcome::Spilled { result: Ok(extent), .. } = c.outcome else { panic!("spill"); };
        w.try_submit(Operation::Read { extent, offset: 0, len: 8 }).unwrap();
        assert!(rx.recv_timeout(std::time::Duration::from_secs(2)).unwrap());
        assert!(matches!(w.try_complete().unwrap().outcome, Outcome::Read { result: Ok(data), .. } if data == b"abcdefgh"));
    }
    #[test]
    fn pending_counts_include_ready_completions_and_rejected_ops_keep_data() {
        let mut w = Worker::spawn(
            Store::new(RamBackend::new(16).unwrap()),
            Pending { ops: 2, bytes: 8 },
        )
        .unwrap();
        let id = w.try_submit(Operation::Reserve { len: 8 }).unwrap();
        let c = complete(&mut w);
        assert_eq!(c.id, id);
        let Outcome::Reserved(Ok(extent)) = c.outcome else {
            panic!("reserve failed");
        };
        let original: Arc<[u8]> = Arc::from(&b"abcdefgh"[..]);
        let id = w
            .try_submit(Operation::Write {
                extent,
                data: original.clone(),
            })
            .unwrap();
        assert_eq!(w.pending(), Pending { ops: 1, bytes: 8 });
        let err = w
            .try_submit(Operation::Write {
                extent,
                data: original.clone(),
            })
            .unwrap_err();
        let SubmitError::Full(Operation::Write { data, .. }) = err else {
            panic!("wrong rejection");
        };
        assert_eq!(&*data, &*original);
        let c = complete(&mut w);
        assert_eq!(c.id, id);
        let Outcome::Written {
            result: Ok(()),
            data,
            ..
        } = c.outcome
        else {
            panic!("write failed");
        };
        assert_eq!(&*data, &*original);
        assert_eq!(w.pending(), Pending { ops: 0, bytes: 0 });
        let read = w
            .try_submit(Operation::Read {
                extent,
                offset: 2,
                len: 4,
            })
            .unwrap();
        let release = w.try_submit(Operation::Release { extent }).unwrap();
        assert_eq!(w.pending(), Pending { ops: 2, bytes: 4 });
        assert!(matches!(
            w.try_submit(Operation::Reserve { len: 1 }),
            Err(SubmitError::Full(_))
        ));
        let c = complete(&mut w);
        assert_eq!(c.id, read);
        let Outcome::Read {
            result: Ok(data), ..
        } = c.outcome
        else {
            panic!("read failed");
        };
        assert_eq!(&data, b"cdef");
        let c = complete(&mut w);
        assert_eq!(c.id, release);
        assert!(matches!(
            c.outcome,
            Outcome::Released { result: Ok(()), .. }
        ));
        assert_eq!(w.pending(), Pending { ops: 0, bytes: 0 });
    }

    #[test]
    fn one_step_spill_releases_quota_on_failure_and_reuses_storage() {
        struct FailOnce {
            ram: RamBackend,
            fail: bool,
        }
        impl Backend for FailOnce {
            fn capacity(&self) -> u64 {
                self.ram.capacity()
            }
            fn write_at(&mut self, offset: u64, data: &[u8]) -> io::Result<()> {
                if self.fail {
                    self.fail = false;
                    return Err(io::ErrorKind::StorageFull.into());
                }
                self.ram.write_at(offset, data)
            }
            fn read_at(&mut self, offset: u64, out: &mut [u8]) -> io::Result<()> {
                self.ram.read_at(offset, out)
            }
        }
        let mut w = Worker::spawn(
            Store::new(FailOnce {
                ram: RamBackend::new(8).unwrap(),
                fail: true,
            }),
            Pending { ops: 1, bytes: 8 },
        )
        .unwrap();
        let original: Arc<[u8]> = Arc::from(&b"abcdefgh"[..]);
        w.try_submit(Operation::Spill {
            data: original.clone(),
        })
        .unwrap();
        let Outcome::Spilled {
            data,
            result: Err(_),
        } = complete(&mut w).outcome
        else {
            panic!("failure");
        };
        assert_eq!(&*data, &*original);
        assert_eq!(w.pending(), Pending { ops: 0, bytes: 0 });
        w.try_submit(Operation::Spill { data }).unwrap();
        let Outcome::Spilled {
            data,
            result: Ok(extent),
        } = complete(&mut w).outcome
        else {
            panic!("retry");
        };
        assert_eq!(&*data, &*original);
        w.try_submit(Operation::Read {
            extent,
            offset: 0,
            len: 8,
        })
        .unwrap();
        let Outcome::Read {
            result: Ok(out), ..
        } = complete(&mut w).outcome
        else {
            panic!("read");
        };
        assert_eq!(&out, &*original);
    }

    #[test]
    fn reactor_is_notified_after_completion_is_available() {
        let (wake_tx, wake_rx) = mpsc::sync_channel(1);
        let mut w = Worker::spawn_notifying(
            Store::new(RamBackend::new(16).unwrap()),
            Pending { ops: 1, bytes: 16 },
            move || {
                let _ = wake_tx.try_send(());
            },
        )
        .unwrap();
        let expected = w.try_submit(Operation::Reserve { len: 8 }).unwrap();
        wake_rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .unwrap();
        let c = w.try_complete().unwrap();
        assert_eq!(c.id, expected);
        assert!(matches!(c.outcome, Outcome::Reserved(Ok(_))));
    }

    #[test]
    fn failed_write_returns_original_bytes_and_cannot_publish() {
        struct Failing;
        impl Backend for Failing {
            fn capacity(&self) -> u64 {
                8
            }
            fn write_at(&mut self, _: u64, _: &[u8]) -> io::Result<()> {
                Err(io::ErrorKind::StorageFull.into())
            }
            fn read_at(&mut self, _: u64, _: &mut [u8]) -> io::Result<()> {
                panic!("unpublished range read")
            }
        }
        let mut w = Worker::spawn(Store::new(Failing), Pending { ops: 2, bytes: 8 }).unwrap();
        w.try_submit(Operation::Reserve { len: 8 }).unwrap();
        let Outcome::Reserved(Ok(extent)) = complete(&mut w).outcome else {
            panic!("reserve");
        };
        w.try_submit(Operation::Write {
            extent,
            data: Arc::from(&b"payload!"[..]),
        })
        .unwrap();
        let Outcome::Written {
            data,
            result: Err(error),
            ..
        } = complete(&mut w).outcome
        else {
            panic!("write");
        };
        assert_eq!(&*data, b"payload!");
        assert_eq!(error.kind(), io::ErrorKind::StorageFull);
        w.try_submit(Operation::Read {
            extent,
            offset: 0,
            len: 8,
        })
        .unwrap();
        assert!(matches!(
            complete(&mut w).outcome,
            Outcome::Read { result: Err(_), .. }
        ));
        w.try_submit(Operation::Release { extent }).unwrap();
        assert!(matches!(
            complete(&mut w).outcome,
            Outcome::Released { result: Ok(()), .. }
        ));
    }
}
