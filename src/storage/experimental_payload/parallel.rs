//! Experimental parallel positioned file I/O. One coordinator exclusively
//! owns extent metadata. Jobs on distinct reserved extents may overlap;
//! same-extent operations retain their original submission order, including
//! release. The allocator cannot recycle a physical range while I/O is live.
use super::super::{ExtentId, FileBackend, Store};
use super::{
    Completion, Operation, Outcome, Pending, ReadTrace, Request, RequestChannel, RequestId, Worker,
};
use std::{
    collections::{BTreeSet, VecDeque},
    io,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
        mpsc,
    },
};

pub(super) enum Event {
    Request(Request),
    Promote(RequestId),
    Done(Done),
    Shutdown,
}
struct Job {
    request: Request,
    extent: ExtentId,
    offset: u64,
}
pub(super) struct Done {
    lane: usize,
    extent: ExtentId,
    completion: Completion,
}
fn extent_of(op: &Operation) -> Option<ExtentId> {
    match op {
        Operation::Write { extent, .. }
        | Operation::Read { extent, .. }
        | Operation::ReadSelected { extent, .. }
        | Operation::Release { extent } => Some(*extent),
        _ => None,
    }
}
fn file_job(op: &Operation) -> bool {
    !matches!(op, Operation::Reserve { .. } | Operation::Release { .. })
}
fn write_offset(store: &Store<FileBackend>, extent: ExtentId, len: usize) -> io::Result<u64> {
    let e = store.extents.get(&extent).ok_or(io::ErrorKind::NotFound)?;
    if e.published || e.len != len as u64 {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    Ok(e.offset)
}
fn read_offset(
    store: &Store<FileBackend>,
    extent: ExtentId,
    offset: u64,
    len: usize,
) -> io::Result<u64> {
    let e = store.extents.get(&extent).ok_or(io::ErrorKind::NotFound)?;
    if !e.published || offset.checked_add(len as u64).is_none_or(|end| end > e.len) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    Ok(e.offset + offset)
}
fn valid_ranges(len: usize, ranges: &[(usize, usize)]) -> io::Result<()> {
    if ranges.is_empty() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mut end = 0;
    for &(lo, hi) in ranges {
        if lo < end || lo >= hi || hi > len {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        end = hi;
    }
    Ok(())
}
/// Immediate allocator ops and rejected requests never occupy an I/O lane.
fn prepare(store: &mut Store<FileBackend>, req: Request) -> Result<Job, Completion> {
    let Request {
        id,
        op,
        charge,
        urgent,
        read_trace,
    } = req;
    let done = |outcome| Completion {
        id,
        outcome,
        charge,
        read_trace: None, // rejected or metadata-only operation
    };
    match op {
        Operation::Reserve { len } => Err(done(Outcome::Reserved(store.reserve(len)))),
        Operation::Release { extent } => Err(done(Outcome::Released {
            extent,
            result: store.release(extent),
        })),
        Operation::Spill { data } => match store.reserve(data.len()) {
            Ok(extent) => {
                let offset = store.extents[&extent].offset;
                Ok(Job {
                    request: Request {
                        id,
                        op: Operation::Spill { data },
                        charge,
                        urgent,
                        read_trace,
                    },
                    extent,
                    offset,
                })
            }
            Err(e) => Err(done(Outcome::Spilled {
                data,
                result: Err(e),
            })),
        },
        Operation::Write { extent, data } => match write_offset(store, extent, data.len()) {
            Ok(offset) => Ok(Job {
                request: Request {
                    id,
                    op: Operation::Write { extent, data },
                    charge,
                    urgent,
                    read_trace,
                },
                extent,
                offset,
            }),
            Err(e) => Err(done(Outcome::Written {
                extent,
                data,
                result: Err(e),
            })),
        },
        Operation::Read {
            extent,
            offset,
            len,
        } => match read_offset(store, extent, offset, len) {
            Ok(physical) => Ok(Job {
                request: Request {
                    id,
                    op: Operation::Read {
                        extent,
                        offset,
                        len,
                    },
                    charge,
                    urgent,
                    read_trace,
                },
                extent,
                offset: physical,
            }),
            Err(e) => Err(done(Outcome::Read {
                extent,
                result: Err(e),
            })),
        },
        Operation::ReadSelected {
            extent,
            len,
            ranges,
        } => match valid_ranges(len, &ranges).and_then(|_| read_offset(store, extent, 0, len)) {
            Ok(offset) => Ok(Job {
                request: Request {
                    id,
                    op: Operation::ReadSelected {
                        extent,
                        len,
                        ranges,
                    },
                    charge,
                    urgent,
                    read_trace,
                },
                extent,
                offset,
            }),
            Err(e) => Err(done(Outcome::Selected {
                extent,
                len,
                result: Err(e),
            })),
        },
    }
}
fn read(
    file: &mut FileBackend,
    offset: u64,
    len: usize,
    trace: &mut Option<ReadTrace>,
) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    out.try_reserve_exact(len).map_err(io::Error::other)?;
    out.resize(len, 0);
    if let Some(t) = trace {
        t.mark(4);
    }
    let result = file.read_positioned(offset, &mut out, |starting| {
        if let Some(t) = trace {
            t.file_call(starting);
        }
    });
    if let Some(t) = trace {
        t.mark(5);
    }
    result?;
    Ok(out)
}
fn execute(file: &mut FileBackend, job: Job) -> Completion {
    let Job {
        request:
            Request {
                id,
                op,
                charge,
                mut read_trace,
                ..
            },
        extent,
        offset,
    } = job;
    let outcome = match op {
        Operation::Spill { data } => {
            let result = file.write_positioned(offset, &data).map(|_| extent);
            Outcome::Spilled { data, result }
        }
        Operation::Write { data, .. } => {
            let result = file.write_positioned(offset, &data);
            Outcome::Written {
                extent,
                data,
                result,
            }
        }
        Operation::Read { len, .. } => Outcome::Read {
            extent,
            result: read(file, offset, len, &mut read_trace),
        },
        Operation::ReadSelected { len, ranges, .. } => {
            let result = read(file, offset, len, &mut read_trace).map(|full| {
                if ranges.as_slice() == [(0, len)] {
                    vec![(0, full)]
                } else {
                    ranges
                        .into_iter()
                        .map(|(lo, hi)| (lo, full[lo..hi].to_vec()))
                        .collect()
                }
            });
            Outcome::Selected {
                extent,
                len,
                result,
            }
        }
        _ => unreachable!("allocator operation dispatched to file lane"),
    };
    if let Some(t) = &mut read_trace {
        t.mark(6);
    }
    // A failed read may never have reached the file; only successful
    // positioned reads have a meaningful complete timing breakdown.
    if matches!(
        &outcome,
        Outcome::Read { result: Err(_), .. } | Outcome::Selected { result: Err(_), .. }
    ) {
        read_trace = None;
    }
    Completion {
        id,
        outcome,
        charge,
        read_trace,
    }
}
fn publish(store: &mut Store<FileBackend>, extent: ExtentId) {
    let e = store
        .extents
        .get_mut(&extent)
        .expect("coordinator retains busy extent");
    assert!(!e.published);
    e.published = true;
    store.published += e.len;
}
fn finish(store: &mut Store<FileBackend>, extent: ExtentId, outcome: &Outcome) {
    match outcome {
        Outcome::Spilled { result: Ok(id), .. } => {
            assert_eq!(*id, extent);
            publish(store, extent)
        }
        Outcome::Spilled { result: Err(_), .. } => store
            .release(extent)
            .expect("unpublished failed spill still owned"),
        Outcome::Written { result: Ok(()), .. } => publish(store, extent),
        _ => {}
    }
}
// A demanded read may bypass unrelated queued work only on an already
// published, non-busy extent, with no preceding request for that identity.
// Allocation/free ordering and every same-extent dependency stay FIFO.
fn select_ready(
    store: &Store<FileBackend>,
    pending: &VecDeque<Request>,
    busy: &BTreeSet<ExtentId>,
    lane: bool,
    read_first: bool,
) -> Option<usize> {
    if read_first && lane {
        let mut earlier = BTreeSet::new();
        for (index, r) in pending.iter().enumerate() {
            if let Some(id) = extent_of(&r.op) {
                if r.urgent
                    && matches!(
                        r.op,
                        Operation::Read { .. } | Operation::ReadSelected { .. }
                    )
                    && !earlier.contains(&id)
                    && !busy.contains(&id)
                    && store.extents.get(&id).is_some_and(|e| e.published)
                {
                    return Some(index);
                }
                earlier.insert(id);
            }
        }
    }
    let r = pending.front()?;
    (!extent_of(&r.op).is_some_and(|e| busy.contains(&e)) && (!file_job(&r.op) || lane))
        .then_some(0)
}
pub(super) fn spawn<F, N>(
    factory: F,
    max: Pending,
    lanes: usize,
    read_first: bool,
    notify: N,
) -> io::Result<Worker>
where
    F: FnOnce() -> io::Result<Store<FileBackend>> + Send + 'static,
    N: Fn() + Send + 'static,
{
    spawn_read_notifying(factory, max, lanes, read_first, move |_| notify())
}
pub(super) fn spawn_read_notifying<F, N>(
    factory: F,
    max: Pending,
    lanes: usize,
    read_first: bool,
    notify: N,
) -> io::Result<Worker>
where
    F: FnOnce() -> io::Result<Store<FileBackend>> + Send + 'static,
    N: Fn(bool) + Send + 'static,
{
    spawn_inner(
        factory,
        max,
        lanes,
        read_first,
        notify,
        #[cfg(test)]
        None,
    )
}
fn spawn_inner<F, N>(
    factory: F,
    max: Pending,
    lanes: usize,
    read_first: bool,
    notify: N,
    #[cfg(test)] on_start: Option<Arc<dyn Fn() + Send + Sync>>,
) -> io::Result<Worker>
where
    F: FnOnce() -> io::Result<Store<FileBackend>> + Send + 'static,
    N: Fn(bool) + Send + 'static,
{
    if lanes == 0 || lanes > max.ops {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let trace_reads = std::env::var("QTCP_LAB_STORAGE_TRACE_READS").as_deref() == Ok("1");
    let (tx, rx) = mpsc::channel::<Event>();
    let (complete_tx, complete_rx) = mpsc::sync_channel(max.ops);
    let peak = Arc::new(AtomicUsize::new(0));
    let actual = Arc::new(AtomicUsize::new(0));
    let bypasses = Arc::new(AtomicUsize::new(0));
    let bypass_coord = bypasses.clone();
    let (peak_coord, actual_coord) = (peak.clone(), actual.clone());
    let coord_tx = tx.clone();
    std::thread::Builder::new()
        .name("qtcp-file-coordinator".into())
        .spawn(move || {
            let mut store = match factory() {
                Ok(s) => s,
                Err(_) => {
                    drop(rx);
                    drop(complete_tx);
                    notify(false);
                    return;
                }
            };
            let mut senders = Vec::with_capacity(lanes);
            for lane in 0..lanes {
                let mut file = match store.backend.clone_for_positioned_io() {
                    Ok(f) => f,
                    Err(_) => {
                        drop(rx);
                        drop(complete_tx);
                        notify(false);
                        return;
                    }
                };
                let (job_tx, job_rx) = mpsc::sync_channel::<Job>(1);
                let done_tx = coord_tx.clone();
                let peak = peak_coord.clone();
                let actual = actual_coord.clone();
                #[cfg(test)]
                let on_start = on_start.clone();
                let result = std::thread::Builder::new()
                    .name(format!("qtcp-file-lane-{lane}"))
                    .spawn(move || {
                        while let Ok(mut job) = job_rx.recv() {
                            if let Some(t) = &mut job.request.read_trace {
                                t.mark(3);
                            }
                            let n = actual.fetch_add(1, Ordering::Relaxed) + 1;
                            peak.fetch_max(n, Ordering::Relaxed);
                            #[cfg(test)]
                            if let Some(hook) = &on_start {
                                hook()
                            }
                            let extent = job.extent;
                            let completion = execute(&mut file, job);
                            actual.fetch_sub(1, Ordering::Relaxed);
                            if done_tx
                                .send(Event::Done(Done {
                                    lane,
                                    extent,
                                    completion,
                                }))
                                .is_err()
                            {
                                break;
                            }
                        }
                    });
                if result.is_err() {
                    drop(rx);
                    drop(complete_tx);
                    notify(false);
                    return;
                }
                senders.push(job_tx);
            }
            drop(coord_tx);
            let mut free: Vec<usize> = (0..lanes).rev().collect();
            let mut busy = BTreeSet::new();
            let mut pending: VecDeque<Request> = VecDeque::new();
            let complete = |mut c: Completion| -> bool {
                if let Some(t) = &mut c.read_trace {
                    t.mark(7);
                }
                let read = matches!(&c.outcome, Outcome::Read { .. } | Outcome::Selected { .. });
                if complete_tx.send(c).is_err() {
                    return false;
                }
                notify(read);
                true
            };
            'worker: loop {
                match rx.recv() {
                    Ok(Event::Request(mut r)) => {
                        if let Some(t) = &mut r.read_trace {
                            t.mark(1);
                        }
                        pending.push_back(r);
                    }
                    Ok(Event::Promote(id)) => {
                        if read_first && let Some(r) = pending.iter_mut().find(|r| r.id == id) {
                            r.urgent = true;
                        }
                    }
                    Ok(Event::Done(Done {
                        lane,
                        extent,
                        completion,
                    })) => {
                        assert!(busy.remove(&extent));
                        finish(&mut store, extent, &completion.outcome);
                        free.push(lane);
                        if !complete(completion) {
                            break;
                        }
                    }
                    Ok(Event::Shutdown) | Err(_) => break,
                }
                // FIFO submission is deliberate: release cannot be overtaken
                // by a newly allocated spill, and same-extent reads/releases
                // cannot race an earlier write or physical range reuse.
                while let Some(index) =
                    select_ready(&store, &pending, &busy, !free.is_empty(), read_first)
                {
                    if index > 0 {
                        bypass_coord.fetch_add(1, Ordering::Relaxed);
                    }
                    match prepare(&mut store, pending.remove(index).unwrap()) {
                        Ok(mut job) => {
                            if let Some(t) = &mut job.request.read_trace {
                                t.mark(2);
                            }
                            let lane = free.pop().expect("eligible lane");
                            assert!(busy.insert(job.extent));
                            if senders[lane].send(job).is_err() {
                                break 'worker;
                            }
                        }
                        Err(c) => {
                            if !complete(c) {
                                break 'worker;
                            }
                        }
                    }
                }
            }
            // Disconnecting the reactor discards its pending requests. Lanes
            // close their private cloned descriptors after current I/O returns.
            // This store is transient; no later connection can reuse the file.
            drop(rx);
            drop(complete_tx);
            notify(false);
        })?;
    Ok(Worker {
        requests: RequestChannel::Parallel(tx),
        completions: complete_rx,
        max,
        pending: Pending { ops: 0, bytes: 0 },
        next: 0,
        execution_peak: peak,
        priority_bypasses: bypasses,
        trace_reads,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Barrier;
    fn path() -> std::path::PathBuf {
        static N: AtomicUsize = AtomicUsize::new(0);
        std::env::temp_dir().join(format!(
            "qtcp-parallel-test-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ))
    }
    fn recv(w: &mut Worker) -> Completion {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        loop {
            match w.try_complete() {
                Ok(c) => return c,
                Err(mpsc::TryRecvError::Empty) => {
                    assert!(std::time::Instant::now() < deadline, "worker timed out");
                    std::thread::yield_now()
                }
                Err(e) => panic!("worker failed: {e}"),
            }
        }
    }
    fn spill(w: &mut Worker, data: &[u8]) -> super::super::RequestId {
        w.try_submit(Operation::Spill {
            data: Arc::from(data),
        })
        .unwrap()
    }
    #[test]
    fn demanded_read_bypasses_only_unrelated_work() {
        let mut store = Store::new(FileBackend::create(&path(), 32).unwrap());
        let a = store.reserve(8).unwrap();
        store.write(a, b"abcdefgh").unwrap();
        let b = store.reserve(8).unwrap();
        let mk = |id, op, urgent| Request {
            id: RequestId(id),
            op,
            charge: 8,
            urgent,
            read_trace: None,
        };
        let mut pending = VecDeque::from([
            mk(
                1,
                Operation::Spill {
                    data: Arc::from(&b"newbytes"[..]),
                },
                false,
            ),
            mk(
                2,
                Operation::Read {
                    extent: a,
                    offset: 0,
                    len: 8,
                },
                true,
            ),
        ]);
        let mut busy = BTreeSet::new();
        assert_eq!(select_ready(&store, &pending, &busy, true, false), Some(0));
        assert_eq!(select_ready(&store, &pending, &busy, true, true), Some(1));
        busy.insert(a);
        assert_eq!(select_ready(&store, &pending, &busy, true, true), Some(0));
        busy.clear();
        pending.push_front(mk(3, Operation::Release { extent: a }, false));
        assert_eq!(select_ready(&store, &pending, &busy, true, true), Some(0));
        pending.pop_front();
        pending.pop_back();
        pending.push_back(mk(
            4,
            Operation::Read {
                extent: b,
                offset: 0,
                len: 8,
            },
            true,
        ));
        assert_eq!(select_ready(&store, &pending, &busy, true, true), Some(0));
    }
    #[test]
    fn read_notification_is_queued_after_completion() {
        let file_path = path();
        let (tx, rx) = mpsc::channel();
        let mut w = spawn_read_notifying(
            move || FileBackend::create(&file_path, 16).map(Store::new),
            Pending { ops: 4, bytes: 32 },
            2,
            false,
            move |read| {
                let _ = tx.send(read);
            },
        )
        .unwrap();
        spill(&mut w, b"abcdefgh");
        assert!(!rx.recv_timeout(std::time::Duration::from_secs(2)).unwrap());
        let Outcome::Spilled {
            result: Ok(extent), ..
        } = w.try_complete().unwrap().outcome
        else {
            panic!("spill");
        };
        w.try_submit(Operation::Read {
            extent,
            offset: 0,
            len: 8,
        })
        .unwrap();
        assert!(rx.recv_timeout(std::time::Duration::from_secs(2)).unwrap());
        assert!(
            matches!(w.try_complete().unwrap().outcome, Outcome::Read { result: Ok(data), .. } if data == b"abcdefgh")
        );
    }
    #[test]
    fn traced_file_read_stamps_are_ordered() {
        let file_path = path();
        let mut w = spawn(
            move || FileBackend::create(&file_path, 16).map(Store::new),
            Pending { ops: 4, bytes: 32 },
            2,
            false,
            || {},
        )
        .unwrap();
        w.trace_reads = true;
        spill(&mut w, b"abcdefgh");
        let Outcome::Spilled {
            result: Ok(extent), ..
        } = recv(&mut w).outcome
        else {
            panic!("spill");
        };
        w.try_submit(Operation::Read {
            extent,
            offset: 0,
            len: 8,
        })
        .unwrap();
        let c = recv(&mut w);
        assert!(matches!(c.outcome, Outcome::Read { result: Ok(data), .. } if data == b"abcdefgh"));
        let t = c.read_trace.unwrap();
        assert!(t.stamps.windows(2).all(|x| x[0] <= x[1]));
        let io = t.io_sample.expect("positioned read observed");
        assert!(t.stamps[4] <= io.start && io.start <= io.end && io.end <= t.stamps[5]);
        #[cfg(all(target_os = "linux", feature = "libc"))]
        {
            assert!(io.tid != 0);
            assert!(io.mono_start_ns <= io.mono_end_ns);
            assert!(io.cpu_start_ns <= io.cpu_end_ns);
        }
    }
    #[test]
    fn two_file_lanes_really_overlap_without_shared_cursor() {
        let path = path();
        let gate = Arc::new(Barrier::new(2));
        let entered = Arc::new(AtomicUsize::new(0));
        let hook: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
            if entered.fetch_add(1, Ordering::Relaxed) < 2 {
                gate.wait();
            }
        });
        let mut w = spawn_inner(
            move || FileBackend::create(&path, 16).map(Store::new),
            Pending { ops: 4, bytes: 32 },
            2,
            false,
            |_| {},
            Some(hook),
        )
        .unwrap();
        let a = spill(&mut w, b"abcdefgh");
        let b = spill(&mut w, b"12345678");
        let mut ids = std::collections::BTreeMap::new();
        for _ in 0..2 {
            let c = recv(&mut w);
            let Outcome::Spilled {
                result: Ok(id),
                data,
                ..
            } = c.outcome
            else {
                panic!("spill")
            };
            assert!(c.id == a || c.id == b);
            ids.insert(id, data.to_vec());
        }
        assert_eq!(w.execution_peak(), 2);
        for (&id, _) in &ids {
            w.try_submit(Operation::Read {
                extent: id,
                offset: 0,
                len: 8,
            })
            .unwrap();
        }
        for _ in 0..2 {
            let Outcome::Read {
                extent,
                result: Ok(data),
            } = recv(&mut w).outcome
            else {
                panic!("read")
            };
            assert_eq!(&data, &ids[&extent]);
        }
        assert_eq!(w.pending(), Pending { ops: 0, bytes: 0 });
    }
    #[test]
    fn ordered_release_never_recycles_busy_extent() {
        let path = path();
        let mut w = spawn(
            move || FileBackend::create(&path, 8).map(Store::new),
            Pending { ops: 4, bytes: 32 },
            2,
            false,
            || {},
        )
        .unwrap();
        spill(&mut w, b"oldbytes");
        let Outcome::Spilled {
            result: Ok(old), ..
        } = recv(&mut w).outcome
        else {
            panic!("spill")
        };
        let read = w
            .try_submit(Operation::Read {
                extent: old,
                offset: 0,
                len: 8,
            })
            .unwrap();
        let release = w.try_submit(Operation::Release { extent: old }).unwrap();
        let new = spill(&mut w, b"newbytes");
        let c = recv(&mut w);
        assert_eq!(c.id, read);
        assert!(matches!(c.outcome,Outcome::Read{result:Ok(data),..} if data==b"oldbytes"));
        let c = recv(&mut w);
        assert_eq!(c.id, release);
        assert!(matches!(
            c.outcome,
            Outcome::Released { result: Ok(()), .. }
        ));
        let c = recv(&mut w);
        assert_eq!(c.id, new);
        let Outcome::Spilled {
            result: Ok(fresh), ..
        } = c.outcome
        else {
            panic!("fresh")
        };
        assert_ne!(old, fresh);
        w.try_submit(Operation::Read {
            extent: old,
            offset: 0,
            len: 8,
        })
        .unwrap();
        assert!(matches!(
            recv(&mut w).outcome,
            Outcome::Read { result: Err(_), .. }
        ));
        w.try_submit(Operation::ReadSelected {
            extent: fresh,
            len: 8,
            ranges: vec![(0, 3), (4, 8)],
        })
        .unwrap();
        assert!(
            matches!(recv(&mut w).outcome,Outcome::Selected{result:Ok(data),..} if data==vec![(0,b"new".to_vec()),(4,b"ytes".to_vec())])
        );
    }
    #[test]
    fn failed_parallel_spill_rolls_back_and_preserves_original() {
        let path = path();
        // Explicit alignment checking on all Unix in this test only; Linux
        // direct I/O itself is exercised by the actual device benchmark.
        let mut w = spawn(
            move || FileBackend::open(&path, 4096, 0, true).map(Store::new),
            Pending {
                ops: 4,
                bytes: 8192,
            },
            2,
            false,
            || {},
        )
        .unwrap();
        spill(&mut w, b"bad");
        assert!(
            matches!(recv(&mut w).outcome,Outcome::Spilled{result:Err(_),data} if &*data==b"bad")
        );
        let data = vec![0x5a; 4096];
        spill(&mut w, &data);
        let Outcome::Spilled { result: Ok(id), .. } = recv(&mut w).outcome else {
            panic!("failed reservation not reclaimed")
        };
        w.try_submit(Operation::Read {
            extent: id,
            offset: 0,
            len: 4096,
        })
        .unwrap();
        assert!(matches!(recv(&mut w).outcome,Outcome::Read{result:Ok(out),..} if out==data));
    }
}
