//! In-process AsyncRead/AsyncWrite adapter over qtcp sockets.
//! The qtcp device thread drives the protocol; applications read/write the
//! socket buffers directly. No loopback TCP relay or additional byte queue.
use smoltcp::{
    iface::{Config, Interface, PollResult, SocketHandle, SocketSet},
    phy::{LinuxTcpDevice, LinuxTcpPorts},
    socket::tcp::{Socket, State, StreamReadAction, StreamWriteAction, StreamShutdownAction, DialAction},
    time::{Instant},
    wire::{HardwareAddress, IpAddress, IpCidr},
};
use super::{
    config::{Mode, Settings, SendCache},
    firewall::Firewall,
    network_namespace,
    tuning::Tuning,
};
use std::{
    collections::BTreeMap,
    io::{self, Read},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    pin::Pin,
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
        mpsc,
    },
    task::{Context, Poll, Waker},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::{mpsc as async_mpsc, oneshot, Semaphore, OwnedSemaphorePermit},
};

#[path="../../src/verified/connection_admission.rs"]
pub(super) mod connection_admission;

// Opt-in cumulative application I/O measurements (one endpoint process).
// Keep the ordinary data path free of timestamping and per-call logging.
static STREAM_IO:[AtomicU64;8]=[const {AtomicU64::new(0)};8];
fn record_stream_io(on:bool,slot:usize,n:usize){
    if on && n!=0 {
        STREAM_IO[slot].fetch_add(1,Ordering::Relaxed);
        STREAM_IO[slot+1].fetch_add(n as u64,Ordering::Relaxed);
    }
}
const MTU: usize = 1400;
pub const FIRST: u16 = 24000;
pub const LAST: u16 = 24999;

#[derive(Default)]
struct Record {
    // Record lifetime identity, independent of the recyclable SocketHandle.
    owner: Arc<()>,
    accept_slot: Option<OwnedSemaphorePermit>,
    h2_delivery: Option<(Arc<super::http2::PeerActivity>, u64)>,
    dial_reply: Option<Reply>,
    read: Option<Waker>,
    write: Option<Waker>,
    shutdown: Option<Waker>,
    // Waiting on a *local* kernel socket, rather than qtcp send room.
    // A reset must wake the upload even if the local peer stays silent;
    // ordinary writable events must not spin that task.
    upload_stop: Option<Waker>,
    egress_failure: Option<Waker>,
    dropped: bool,
}
impl Record {
    fn notify_socket(&mut self, s: &Socket<'_>) {
        if let Some((activity, previous)) = &mut self.h2_delivery {
            activity.observe_delivery(previous, s.lab_delivered_bytes());
        }
        if self.read.is_some() && s.stream_read_action()!=StreamReadAction::Wait
            && let Some(w)=self.read.take() {w.wake();}
        if self.write.is_some() || self.upload_stop.is_some() {
            let action=s.stream_write_action();
            if action!=StreamWriteAction::Wait && let Some(w)=self.write.take() {w.wake();}
            if action==StreamWriteAction::Reset && let Some(w)=self.upload_stop.take() {w.wake();}
        }
        if self.shutdown.is_some() && s.stream_shutdown_action()!=StreamShutdownAction::Wait
            && let Some(w)=self.shutdown.take() {w.wake();}
    }

    fn notify_failure(&mut self) {
        for waiter in [&mut self.read,&mut self.write,&mut self.shutdown,&mut self.upload_stop,&mut self.egress_failure] {
            if let Some(w)=waiter.take() {w.wake();}
        }
    }

    fn reclaimable(&self,s:&Socket<'_>)->bool {
        self.dropped && s.transport_reclaimable()
    }

    fn poll_dial(&mut self,s:&mut Socket<'_>,handle:SocketHandle,
        shared:&Arc<Mutex<Shared>>,notify:&Arc<Notify>)->Option<DialDelivery> {
        let canceled=self.dial_reply.as_ref()?.is_closed();
        match s.stream_dial_action(canceled) {
            DialAction::Wait=>None,
            DialAction::Connected=>Some((self.dial_reply.take().unwrap(),Ok(QStream::new(shared,notify,handle,&self.owner)))),
            DialAction::Cancel=>{
                self.dial_reply.take();
                self.dropped=true;
                self.cancel_waiters();
                if s.state()!=State::Closed {s.abort();}
                None
            }
            DialAction::Failed=>{
                self.dropped=true;
                self.cancel_waiters();
                if s.state()!=State::Closed {s.abort();}
                Some((self.dial_reply.take().unwrap(),Err(reset())))
            }
        }
    }

    fn cancel_waiters(&mut self) {
        self.read=None;
        self.write=None;
        self.shutdown=None;
        self.upload_stop=None;
        self.egress_failure=None;
    }
}
struct Shared {
    sockets: SocketSet<'static>,
    active: BTreeMap<SocketHandle, Record>,
    failed: bool,
}

/// One-shot signal from the core's existing reader-ready waker. The hosted
/// reactor publishes the real application waker only after checking the
/// stream action, so spurious core hints do not repoll a blocked app.
#[derive(Default)]
struct SocketReadReady(AtomicBool);
impl std::task::Wake for SocketReadReady {
    fn wake(self: Arc<Self>) { self.wake_by_ref(); }
    fn wake_by_ref(self: &Arc<Self>) { self.0.store(true, Ordering::Release); }
}
struct Notify {
    fd: OwnedFd,
    pending: AtomicBool,
    app_waiters: AtomicUsize,
    storage_read_ready: AtomicBool,
    yield_on_storage_read: bool,
    yield_on_rx_head: bool,
    socket_read_ready: Option<Arc<SocketReadReady>>,
}
impl Notify {
    #[cfg(test)]
    fn new() -> io::Result<Self> { Self::with_fec_profile(false) }
    fn with_fec_profile(configured_fec: bool) -> io::Result<Self> {
        // SAFETY: successful eventfd returns an exclusively owned descriptor.
        let fd = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            fd: unsafe { OwnedFd::from_raw_fd(fd) },
            pending: AtomicBool::new(false),
            app_waiters: AtomicUsize::new(0),
            storage_read_ready: AtomicBool::new(false),
            yield_on_storage_read: configured_fec || std::env::var("QTCP_LAB_STORAGE_YIELD_ON_READ").as_deref() == Ok("1")
                || std::env::var("QTCP_LAB_TIERED_RX_HEAD_WAKE").as_deref()==Ok("1"),
            yield_on_rx_head: configured_fec || std::env::var("QTCP_LAB_TIERED_RX_HEAD_WAKE").as_deref()==Ok("1"),
            socket_read_ready: (cfg!(feature = "async")
                && (configured_fec || std::env::var("QTCP_LAB_SOCKET_READ_WAKE").as_deref() == Ok("1")))
                .then(|| Arc::new(SocketReadReady::default())),
        })
    }
    fn wake(&self) {
        if !self.pending.swap(true, Ordering::AcqRel) {
            let one = 1u64;
            // SAFETY: eventfd consumes an eight-byte value from valid storage.
            unsafe {
                libc::write(self.fd.as_raw_fd(), (&one as *const u64).cast(), 8);
            }
        }
    }
    // Completion is published before the callback. Read-ready is
    // independent of eventfd coalescing and application waiters.
    fn wake_storage(&self, read: bool) {
        if self.yield_on_storage_read && read {
            self.storage_read_ready.store(true, Ordering::Release);
        }
        self.wake();
    }
    fn wake_rx_head(&self) {
        if self.yield_on_rx_head {self.wake_storage(true);} else {self.wake();}
    }
    fn storage_read_ready(&self) -> bool {
        self.yield_on_storage_read && self.storage_read_ready.load(Ordering::Acquire)
    }
    fn take_storage_read_ready(&self) -> bool {
        self.yield_on_storage_read && self.storage_read_ready.swap(false, Ordering::AcqRel)
    }
    fn arm_socket_read(&self, socket: &mut Socket<'_>) {
        #[cfg(feature = "async")]
        if let Some(ready) = &self.socket_read_ready {
            socket.register_recv_waker(&Waker::from(ready.clone()));
        }
        #[cfg(not(feature = "async"))]
        let _ = socket;
    }
    fn socket_read_ready(&self) -> bool {
        self.socket_read_ready.as_ref().is_some_and(|ready| ready.0.load(Ordering::Acquire))
    }
    fn clear_socket_read_ready(&self) {
        if let Some(ready) = &self.socket_read_ready { ready.0.store(false, Ordering::Release); }
    }
    fn clear(&self) {
        let mut val = 0u64;
        // Clear before the next protocol poll, which observes any concurrent
        // socket work even when its notification was coalesced with this one.
        unsafe {
            libc::read(self.fd.as_raw_fd(), (&mut val as *mut u64).cast(), 8);
        }
        self.pending.store(false, Ordering::Release);
    }
}

// Opt-in experiment only. File creation and all payload I/O happen on
// the worker; existing tunnels do not acquire a worker without this env.
fn install_tiered_tx(s:&mut Socket<'_>,notify:&Arc<Notify>,configured:Option<&SendCache>)->io::Result<()>{
    use smoltcp::storage::experimental_payload::{FileBackend,Store,
        tx::{Config as TxConfig,TxQueue},worker::{Worker,Pending}};
    let dir = match configured {
        Some(cache) => cache.directory.clone(),
        None => { let Some(dir)=std::env::var_os("QTCP_LAB_TIERED_TX_DIR") else{return Ok(())}; dir.into() }
    };
    let number=|name:&str,default:usize|->io::Result<usize>{
        match std::env::var(name){
            Ok(v)=>v.parse().map_err(io::Error::other),
            Err(std::env::VarError::NotPresent)=>Ok(default),
            Err(e)=>Err(io::Error::other(e)),
        }
    };
    let (block,hot,delay)=if let Some(cache)=configured {
        (cache.block_bytes,cache.hot_bytes,cache.delay_ms)
    }else{
        (number("QTCP_LAB_TIERED_TX_BLOCK_KIB",256)?.checked_mul(1024).ok_or(io::ErrorKind::InvalidInput)?,
         number("QTCP_LAB_TIERED_TX_HOT_MIB",16)?.checked_mul(1024*1024).ok_or(io::ErrorKind::InvalidInput)?,
         number("QTCP_LAB_TIERED_TX_DELAY_MS",10)? as u64)
    };
    let logical=s.send_capacity();
    static ID:AtomicUsize=AtomicUsize::new(0);
    let id=ID.fetch_add(1,Ordering::Relaxed);
    let path=dir.join(format!("qtcp-payload-{}-{}",std::process::id(),id));
    let capacity=logical.checked_add(block).ok_or(io::ErrorKind::InvalidInput)?;
    let notify=notify.clone();
    let default_kib=block.checked_mul(4).ok_or(io::ErrorKind::InvalidInput)?/1024;
    let pending_bytes=if configured.is_some() { block.checked_mul(32).ok_or(io::ErrorKind::InvalidInput)? } else { number("QTCP_LAB_TIERED_TX_IO_KIB",default_kib)?.checked_mul(1024).ok_or(io::ErrorKind::InvalidInput)? };
    let pending_ops=if configured.is_some(){16}else{number("QTCP_LAB_TIERED_TX_IO_OPS",4)?};
    let direct=configured.is_some() || std::env::var("QTCP_LAB_TIERED_TX_DIRECT").as_deref()==Ok("1");
    if direct && (block%4096!=0 || capacity%4096!=0){return Err(io::Error::other("direct storage requires 4 KiB alignment"))}
    let factory=move || {
        let backend=if direct {FileBackend::create_direct(&path,capacity as u64)}else{FileBackend::create(&path,capacity as u64)};
        backend.map(Store::new)
    };
    let max=Pending{ops:pending_ops,bytes:pending_bytes};
    let worker=if configured.is_some(){
        Worker::spawn_parallel_file_factory_read_notifying(factory,max,4,true,move|read|notify.wake_storage(read))?
    }else if std::env::var_os("QTCP_LAB_TIERED_TX_IO_CONCURRENCY").is_some(){
        Worker::spawn_parallel_file_factory_read_notifying(factory,max,number("QTCP_LAB_TIERED_TX_IO_CONCURRENCY",1)?,std::env::var("QTCP_LAB_TIERED_TX_IO_READ_FIRST").as_deref()==Ok("1"),move|read|notify.wake_storage(read))?
    }else{Worker::spawn_factory_read_notifying(factory,max,move|read|notify.wake_storage(read))?};
    let mut q=TxQueue::new(TxConfig{logical_bytes:logical,hot_bytes:hot,block_bytes:block,delay_threshold_ms:delay},worker)?;
    if configured.is_some(){
        q.set_spill_ahead(3)?; q.set_prefetch(true); q.set_nonblocking_repair(true);
        q.set_pressure_only(true); q.configure_repair_cache(hot,false)?; q.set_cache_unconfirmed(true);
        if !s.enable_experimental_tiered_tx(q){return Err(io::Error::other("tiered TX requires an empty traditional SACK socket"))}
        return Ok(())
    }
    q.set_spill_ahead(number("QTCP_LAB_TIERED_TX_SPILL_AHEAD",1)?)?;
    q.set_prefetch(std::env::var("QTCP_LAB_TIERED_TX_PREFETCH").as_deref()!=Ok("0"));
    q.set_prime(std::env::var("QTCP_LAB_TIERED_TX_PRIME").as_deref()==Ok("1"));
    q.set_gap_prefetch(number("QTCP_LAB_TIERED_TX_GAP_PREFETCH_MS",0)? as u64);
    q.set_nonblocking_repair(std::env::var("QTCP_LAB_TIERED_TX_NONBLOCKING_REPAIR").as_deref()!=Ok("0"));
    q.set_pressure_only(std::env::var("QTCP_LAB_TIERED_TX_PRESSURE").as_deref()==Ok("1"));
    let repair=number("QTCP_LAB_TIERED_TX_REPAIR_KIB",hot/1024)?.checked_mul(1024).ok_or(io::ErrorKind::InvalidInput)?;
    q.configure_repair_cache(repair,std::env::var("QTCP_LAB_TIERED_TX_CACHE_WHOLE").as_deref()==Ok("1"))?;
    q.set_cache_unconfirmed(std::env::var("QTCP_LAB_TIERED_TX_CACHE_UNCONFIRMED").as_deref()==Ok("1"));
    q.set_trim_resolved(std::env::var("QTCP_LAB_TIERED_TX_TRIM_RESOLVED").as_deref()==Ok("1"));
    if !s.enable_experimental_tiered_tx(q){return Err(io::Error::other("tiered TX requires an empty traditional SACK socket"))}
    Ok(())
}

// Separate RX backing store. It must be installed immediately after the
// listen/connect reset, before the first ingress packet is processed.
fn install_tiered_rx(s:&mut Socket<'_>,notify:&Arc<Notify>)->io::Result<()>{
    use smoltcp::storage::experimental_payload::{FileBackend,Store,
        rx::{Config as RxConfig,RxQueue},worker::{Worker,Pending}};
    let Some(dir)=std::env::var_os("QTCP_LAB_TIERED_RX_DIR") else{return Ok(())};
    let number=|name:&str,default:usize|->io::Result<usize>{
        match std::env::var(name){Ok(v)=>v.parse().map_err(io::Error::other),
            Err(std::env::VarError::NotPresent)=>Ok(default),Err(e)=>Err(io::Error::other(e))}
    };
    let block=number("QTCP_LAB_TIERED_RX_BLOCK_KIB",64)?.checked_mul(1024).ok_or(io::ErrorKind::InvalidInput)?;
    let delay=number("QTCP_LAB_TIERED_RX_DELAY_MS",10)? as u64;
    let logical=s.recv_capacity();
    static ID:AtomicUsize=AtomicUsize::new(0);
    let id=ID.fetch_add(1,Ordering::Relaxed);
    let path=std::path::PathBuf::from(dir).join(format!("qtcp-rx-payload-{}-{}",std::process::id(),id));
    let capacity=logical.checked_add(block).ok_or(io::ErrorKind::InvalidInput)?;
    let direct=std::env::var("QTCP_LAB_TIERED_RX_DIRECT").as_deref()==Ok("1");
    if direct && (block%4096!=0||capacity%4096!=0){return Err(io::Error::other("RX direct storage requires 4 KiB alignment"))}
    let notify=notify.clone();
    let pending_ops=number("QTCP_LAB_TIERED_RX_IO_OPS",4)?;
    let default_kib=block.checked_mul(pending_ops).ok_or(io::ErrorKind::InvalidInput)?/1024;
    let pending_bytes=number("QTCP_LAB_TIERED_RX_IO_KIB",default_kib)?.checked_mul(1024).ok_or(io::ErrorKind::InvalidInput)?;
    let factory=move||{
        let b=if direct{FileBackend::create_direct(&path,capacity as u64)}else{FileBackend::create(&path,capacity as u64)};
        b.map(Store::new)
    };
    let max=Pending{ops:pending_ops,bytes:pending_bytes};
    let head_wait=Arc::new(AtomicBool::new(false));
    let worker_head=head_wait.clone();
    let worker_notify=notify.clone();
    let notify_worker=move|read|worker_notify.wake_storage(read || worker_head.load(Ordering::Acquire));
    let worker=if std::env::var_os("QTCP_LAB_TIERED_RX_IO_CONCURRENCY").is_some(){
        Worker::spawn_parallel_file_factory_read_notifying(factory,max,number("QTCP_LAB_TIERED_RX_IO_CONCURRENCY",1)?,std::env::var("QTCP_LAB_TIERED_RX_IO_READ_FIRST").as_deref()==Ok("1"),notify_worker)?
    }else{Worker::spawn_factory_read_notifying(factory,max,notify_worker)?};
    let mut q=RxQueue::new(RxConfig{logical_bytes:logical,block_bytes:block,delay_ms:delay},worker)?;
    if notify.yield_on_rx_head {
        q.set_head_wait_notify(Arc::new(move|waiting|{
            head_wait.store(waiting,Ordering::Release);
            if waiting{notify.wake_storage(true);}
        }))?;
    }
    q.set_read_ahead(number("QTCP_LAB_TIERED_RX_READ_AHEAD_KIB",block/1024)?.checked_mul(1024).ok_or(io::ErrorKind::InvalidInput)?)?;
    q.set_gap_prefetch(number("QTCP_LAB_TIERED_RX_GAP_PREFETCH_MS",0)? as u64)?;
    q.set_spill_ahead(number("QTCP_LAB_TIERED_RX_SPILL_AHEAD",1)?)?;
    if !s.enable_experimental_tiered_rx(q){return Err(io::Error::other("tiered RX requires a fresh traditional SACK socket"))}
    Ok(())
}

type Reply = oneshot::Sender<io::Result<QStream>>;

/// When an application cancels its pending connect, close the reply
/// receiver *before* waking the reactor to abort the unclaimed attempt.
struct DialWait {
    receiver:Option<oneshot::Receiver<io::Result<QStream>>>,
    notify:Arc<Notify>,
}
impl Drop for DialWait {
    fn drop(&mut self) {
        if let Some(rx)=self.receiver.take() {
            drop(rx);
            self.notify.wake();
        }
    }
}

#[derive(Clone)]
pub struct Dialer {
    requests: mpsc::Sender<(Tuning, Reply)>,
    notify: Arc<Notify>,
}
impl Dialer {
    pub async fn connect(&self, tuning: Tuning) -> io::Result<QStream> {
        let (tx, rx) = oneshot::channel();
        self.requests.send((tuning, tx)).map_err(|_| dead())?;
        self.notify.wake();
        let mut waiting=DialWait {receiver:Some(rx),notify:self.notify.clone()};
        let result=waiting.receiver.as_mut().unwrap().await;
        waiting.receiver=None;
        result.map_err(|_| dead())?.map(QStream::claim)
    }
}

type DialDelivery=(Reply,io::Result<QStream>);

fn register_dial(active:&mut BTreeMap<SocketHandle,Record>,handle:SocketHandle,reply:Reply) {
    active.insert(handle,Record {dial_reply:Some(reply),..Record::default()});
}

fn publish_reply(reply:Reply,value:io::Result<QStream>) {
    if let Err(Ok(stream))=reply.send(value) {
        stream.cancel_unclaimed();
    }
}


pub struct QStream {
    shared: Arc<Mutex<Shared>>,
    notify: Arc<Notify>,
    handle: SocketHandle,
    owner: Arc<()>,
    shutdown: bool,
    claimed: bool,
    cooperative_io: bool,
    io_stats:bool,
    admission: connection_admission::PeerAdmission,
}
impl QStream {
    /// Once the receiving application has actually taken the stream,
    /// orderly shutdown becomes eligible (subject to peer admission).
    pub(super) fn claim(mut self)->Self {
        self.claimed=true;
        self
    }

    /// Called by the tunnel only after TLS setup and its authorization check.
    pub(super) fn authorize_peer(&mut self) {
        self.admission=connection_admission::finish_peer_admission(self.admission,true);
    }

    fn require_peer_admission(mut self)->Self {
        self.admission=connection_admission::peer_admission(true);
        self
    }

    /// Bind progress to this socket lifetime, never to a reusable handle.
    /// Snapshot old credit so registering the observer cannot fake activity.
    pub(super) fn h2_activity(&self) -> io::Result<Arc<super::http2::PeerActivity>> {
        let mut shared = self.lock_shared()?;
        let delivered = shared
            .sockets
            .get::<Socket>(self.handle)
            .lab_delivered_bytes();
        let activity = super::http2::PeerActivity::new();
        shared
            .active
            .get_mut(&self.handle)
            .ok_or_else(reset)?
            .h2_delivery = Some((activity.clone(), delivered));
        Ok(activity)
    }

    /// Capture the actual endpoints while this stream still owns its
    /// socket. Embedded transports must not infer the dialer's source port
    /// or a wildcard listener's accepted destination address.
    pub(super) fn addresses(&self) -> io::Result<(std::net::SocketAddr,std::net::SocketAddr)> {
        let shared=self.lock_shared()?;
        let socket=shared.sockets.get::<Socket>(self.handle);
        let local=socket.local_endpoint().ok_or_else(reset)?;
        let remote=socket.remote_endpoint().ok_or_else(reset)?;
        Ok((local.into(),remote.into()))
    }

    pub fn keep_alive(&self, seconds: u64) -> io::Result<()> {
        let mut shared = self.lock_shared()?;
        if !shared.active.contains_key(&self.handle) { return Err(reset()); }
        shared.sockets.get_mut::<Socket>(self.handle)
            .set_keep_alive(Some(smoltcp::time::Duration::from_secs(seconds)));
        drop(shared);
        self.notify.wake();
        Ok(())
    }

    /// A channel rejected delivery before an application owned the stream.
    /// There is no accepted application prefix to preserve with a FIN.
    fn cancel_unclaimed(self) {
        self.cancel_unclaimed_inner();
    }

    fn cancel_unclaimed_inner(&self) {
        if let Ok(mut shared)=self.lock_shared()
            && let Some(rec)=shared.active.get_mut(&self.handle) {
            rec.dropped=true;
            rec.accept_slot.take();
            rec.cancel_waiters();
            shared.sockets.get_mut::<Socket>(self.handle).abort();
        }
        self.notify.wake();
    }

    fn lock_shared(&self) -> io::Result<MutexGuard<'_, Shared>> {
        // A busy device pass should release the lock promptly for a reader or
        // producer; the producer may otherwise starve despite having data.
        self.notify.app_waiters.fetch_add(1, Ordering::AcqRel);
        let result = self.shared.lock().map_err(|_| dead());
        self.notify.app_waiters.fetch_sub(1, Ordering::AcqRel);
        let guard=result?;
        // The owner Arc stays alive with the stream, so even a recycled
        // numeric slot cannot impersonate this connection. Keep the check
        // under the same lock as all socket/record operations.
        let allowed=guard.active.get(&self.handle).is_some_and(|record|
            connection_admission::stream_owner_allows(Arc::ptr_eq(&self.owner,&record.owner),record.dropped));
        if !allowed {return Err(reset());}
        Ok(guard)
    }

    fn new(shared: &Arc<Mutex<Shared>>, notify: &Arc<Notify>, handle: SocketHandle,owner:&Arc<()>) -> Self {
        Self {
            shared: shared.clone(),
            notify: notify.clone(),
            handle,
            owner:owner.clone(),
            shutdown: false,
            claimed:false,
            cooperative_io:std::env::var("QTCP_LAB_QSTREAM_COOP").as_deref()==Ok("1"),
            io_stats:std::env::var("QTCP_LAB_QSTREAM_STATS").as_deref()==Ok("1"),
            admission:connection_admission::peer_admission(false),
        }
    }
}
/// Write the qtcp receive buffer straight to the local TCP socket. The
/// upload keeps a reusable contiguous read buffer so a kernel read never
/// holds the protocol lock. TLS and HTTP/2 still use AsyncRead/AsyncWrite.
pub async fn relay_plain_tcp(local: tokio::net::TcpStream, wire: QStream) -> io::Result<()> {
    use std::future::poll_fn;
    let upload = async {
        let mut buf = vec![0u8; 256 * 1024];
        loop {
            let n = poll_fn(|cx| loop {
                // Do not hold the protocol lock while reading a kernel TCP
                // socket into this reusable application buffer.
                match local.poll_read_ready(cx) {
                    Poll::Ready(Ok(())) => match local.try_read(&mut buf) {
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                        other => return Poll::Ready(other),
                    },
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => {
                        let mut shared = wire.lock_shared()?;
                        let Shared {sockets,active,failed}=&mut *shared;
                        if *failed { return Poll::Ready(Err(dead())); }
                        let rec=active.get_mut(&wire.handle).ok_or_else(reset)?;
                        let socket=sockets.get_mut::<Socket>(wire.handle);
                        if socket.stream_write_action()==StreamWriteAction::Reset {return Poll::Ready(Err(reset()))}
                        socket.lab_delivery_workload(false);
                        rec.upload_stop=Some(cx.waker().clone());
                        return Poll::Pending;
                    }
                }
            }).await?;
            if n == 0 { break; }
            let mut sent = 0;
            while sent < n {
                sent += poll_fn(|cx| wire.poll_stage(cx, &buf[sent..n])).await?;
            }
        }
        poll_fn(|cx| wire.poll_close_tx(cx)).await
    };
    let download = async {
        loop {
            let n = poll_fn(|cx| wire.poll_egress(cx, &local)).await?;
            if n == 0 { break; }
        }
        // SAFETY: the descriptor belongs to this live TcpStream. Only close
        // the write half, so the upload may continue independently.
        if unsafe { libc::shutdown(local.as_raw_fd(), libc::SHUT_WR) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    };
    tokio::try_join!(upload, download)?;
    Ok(())
}

impl QStream {
    fn poll_stage(&self, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        let coop=if self.cooperative_io {Some(std::task::ready!(tokio::task::coop::poll_proceed(cx)))}else{None};
        let mut shared = self.lock_shared()?;
        let Shared { sockets, active, failed } = &mut *shared;
        if *failed { return Poll::Ready(Err(dead())); }
        let rec = active.get_mut(&self.handle).ok_or_else(reset)?;
        rec.upload_stop=None;
        let socket = sockets.get_mut::<Socket>(self.handle);
        let action=socket.stream_write_action();
        if action==StreamWriteAction::Ready {
            let wake = socket.unsent_bytes() == 0;
            let n = socket.send_slice(data).map_err(io::Error::other)?;
            socket.lab_delivery_workload(true);
            drop(shared);
            if wake && n != 0 { self.notify.wake(); }
            record_stream_io(self.io_stats,2,n);
            if n!=0 && let Some(coop)=coop {coop.made_progress();}
            Poll::Ready(Ok(n))
        } else if action==StreamWriteAction::Reset {
            Poll::Ready(Err(reset()))
        } else {
            rec.write = Some(cx.waker().clone());
            Poll::Pending
        }
    }

    fn poll_egress(&self, cx: &mut Context<'_>, local: &tokio::net::TcpStream) -> Poll<io::Result<usize>> {
        loop {
            let mut shared = self.lock_shared()?;
            let Shared { sockets, active, failed } = &mut *shared;
            if *failed { return Poll::Ready(Err(dead())); }
            let rec = active.get_mut(&self.handle).ok_or_else(reset)?;
            let socket = sockets.get_mut::<Socket>(self.handle);
            match socket.stream_read_action() {
                StreamReadAction::Eof=>return Poll::Ready(Ok(0)),
                StreamReadAction::Reset=>return Poll::Ready(Err(reset())),
                StreamReadAction::Wait=>{
                    rec.read=Some(cx.waker().clone());
                    self.notify.arm_socket_read(socket);
                    return Poll::Pending;
                }
                StreamReadAction::Data=>{}
            }
            match local.poll_write_ready(cx) {
                Poll::Pending=>{
                    rec.egress_failure=Some(cx.waker().clone());
                    return Poll::Pending;
                }
                Poll::Ready(result)=>{
                    rec.egress_failure=None;
                    result?;
                }
            }
            let result = socket.recv_readonly(|data| {
                let r = local.try_write(data);
                (r.as_ref().copied().unwrap_or(0), r)
            }).map_err(io::Error::other)?;
            let head_due=socket.experimental_rx_service_due();
            let update_due = socket.receive_window_update_due();
            drop(shared);
            if head_due {self.notify.wake_rx_head();} else if update_due {self.notify.wake();}
            if let Ok(n)=&result {record_stream_io(self.io_stats,6,*n);}
            match result {
                Ok(0) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                other => return Poll::Ready(other),
            }
        }
    }

    fn poll_close_tx(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut shared = self.lock_shared()?;
        if shared.failed { return Poll::Ready(Err(dead())); }
        let Shared {sockets,active,..}=&mut *shared;
        let rec=active.get_mut(&self.handle).ok_or_else(reset)?;
        rec.upload_stop=None;
        let socket=sockets.get_mut::<Socket>(self.handle);
        match socket.stream_shutdown_action() {
            StreamShutdownAction::Wait=>{
                rec.shutdown=Some(cx.waker().clone());
                Poll::Pending
            }
            StreamShutdownAction::Close=>{
                socket.close();
                drop(shared);
                self.notify.wake();
                Poll::Ready(Ok(()))
            }
            StreamShutdownAction::Done=>Poll::Ready(Ok(())),
            StreamShutdownAction::Reset=>Poll::Ready(Err(reset())),
        }
    }
}

fn dead() -> io::Error {
    io::Error::new(io::ErrorKind::ConnectionAborted, "qtcp device stopped")
}
fn reset() -> io::Error {
    io::Error::new(io::ErrorKind::ConnectionReset, "qtcp socket closed")
}
impl AsyncRead for QStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = self.get_mut();
        // Unlike Tokio's native TCP stream, this user-space I/O can be
        // continuously ready. Charge successful operations to the runtime
        // budget so rustls/H2 cannot monopolize one executor task.
        let coop=if this.cooperative_io {Some(std::task::ready!(tokio::task::coop::poll_proceed(cx)))}else{None};
        let mut shared = this.lock_shared()?;
        let Shared {
            sockets,
            active,
            failed,
        } = &mut *shared;
        if *failed {
            return Poll::Ready(Err(dead()));
        }
        let rec = active.get_mut(&this.handle).ok_or_else(reset)?;
        let socket = sockets.get_mut::<Socket>(this.handle);
        match socket.stream_read_action() {
            StreamReadAction::Data=>{
                // Copy only actual received bytes into ReadBuf; avoid initializing
                // the unused capacity (notably rustls's record buffers).
                let before=buf.filled().len();
                socket.recv_readonly(|data| {
                    let n=data.len().min(buf.remaining());
                    buf.put_slice(&data[..n]);
                    (n,())
                }).map_err(io::Error::other)?;
                let head_due=socket.experimental_rx_service_due();
                let update_due=socket.receive_window_update_due();
                drop(shared);
                if head_due {this.notify.wake_rx_head();} else if update_due {this.notify.wake();}
                record_stream_io(this.io_stats,0,buf.filled().len()-before);
                if buf.filled().len()>before && let Some(coop)=coop {coop.made_progress();}
                Poll::Ready(Ok(()))
            }
            StreamReadAction::Eof=>Poll::Ready(Ok(())),
            StreamReadAction::Reset=>Poll::Ready(Err(reset())),
            StreamReadAction::Wait=>{
                rec.read=Some(cx.waker().clone());
                this.notify.arm_socket_read(socket);
                Poll::Pending
            }
        }
    }
}
impl AsyncWrite for QStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let this = self.get_mut();
        if this.shutdown {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        this.poll_stage(cx, data)
    }
    fn is_write_vectored(&self) -> bool { true }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        if bufs.iter().all(|b| b.is_empty()) { return Poll::Ready(Ok(0)); }
        let this = self.get_mut();
        if this.shutdown { return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())); }
        let coop=if this.cooperative_io {Some(std::task::ready!(tokio::task::coop::poll_proceed(cx)))}else{None};
        let mut shared = this.lock_shared()?;
        let Shared { sockets, active, failed } = &mut *shared;
        if *failed { return Poll::Ready(Err(dead())); }
        let rec = active.get_mut(&this.handle).ok_or_else(reset)?;
        let socket = sockets.get_mut::<Socket>(this.handle);
        let action=socket.stream_write_action();
        if action==StreamWriteAction::Ready {
            let wake = socket.unsent_bytes() == 0;
            let n = socket.send_slices(bufs.iter().map(|b| &b[..])).map_err(io::Error::other)?;
            socket.lab_delivery_workload(true);
            drop(shared);
            if wake && n != 0 { this.notify.wake(); }
            record_stream_io(this.io_stats,4,n);
            if n!=0 && let Some(coop)=coop {coop.made_progress();}
            Poll::Ready(Ok(n))
        } else if action==StreamWriteAction::Reset {
            Poll::Ready(Err(reset()))
        } else {
            rec.write = Some(cx.waker().clone());
            Poll::Pending
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let mut shared = this.lock_shared()?;
        if shared.failed {
            return Poll::Ready(Err(dead()));
        }
        if !shared.active.contains_key(&this.handle) {
            return Poll::Ready(Err(reset()));
        }
        shared
            .sockets
            .get_mut::<Socket>(this.handle)
            .lab_delivery_workload(false);
        // All successful writes are already in qtcp's send queue, like a
        // normal socket. Wire delivery is acknowledged asynchronously.
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.shutdown {
            match this.poll_close_tx(cx) {
                Poll::Ready(Ok(())) => this.shutdown = true,
                other => return other,
            }
        }
        Poll::Ready(Ok(()))
    }
}
impl Drop for QStream {
    fn drop(&mut self) {
        if let Ok(mut shared) = self.lock_shared() {
            if let Some(rec) = shared.active.get_mut(&self.handle)
                && !rec.dropped {
                rec.dropped = true;
                rec.accept_slot.take();
                rec.cancel_waiters();
                let socket=shared.sockets.get_mut::<Socket>(self.handle);
                if connection_admission::publication_drop_aborts(self.claimed,self.admission) {
                    // No application claimed the published stream, or its
                    // required TLS/ACL setup never succeeded.
                    socket.abort();
                } else {
                    // Preserve queued bytes, including orderly close_notify.
                    socket.close();
                }
            }
        }
        self.notify.wake();
    }
}

type Error = Box<dyn std::error::Error + Send + Sync>;

pub struct TransportGuard {
    stop: Arc<AtomicBool>,
    notify: std::sync::Weak<Notify>,
    worker: Option<std::thread::JoinHandle<()>>,
}
impl Drop for TransportGuard {
    fn drop(&mut self) {
        if self.worker.is_none() { return; }
        self.stop.store(true, Ordering::Release);
        if let Some(notify) = self.notify.upgrade() { notify.wake(); }
        if let Some(worker) = self.worker.take() { let _ = worker.join(); }
    }
}
type Transport = (TransportGuard, Dialer, async_mpsc::UnboundedReceiver<QStream>);

impl TransportGuard {
    // Ordinary hosted/library consumers retain the established ownership
    // semantics; only config-managed endpoint owners request synchronous stop.
    fn detach(mut self) {
        let _ = self.worker.take();
    }
}
#[cfg(test)]
pub fn start(dial: bool, interface: &str, local: IpAddr, peer: Option<IpAddr>, port: u16, limit: usize,
             tuning: Tuning, require_peer_admission: bool) -> Result<(Dialer, async_mpsc::UnboundedReceiver<QStream>), Error> {
    start_with_storage(dial,interface,local,peer,port,limit,tuning,require_peer_admission,None)
}
pub fn start_with_storage(
    dial: bool, interface: &str, local: IpAddr, peer: Option<IpAddr>, port: u16, limit: usize,
    tuning: Tuning, require_peer_admission: bool, send_cache: Option<SendCache>,
) -> Result<(Dialer, async_mpsc::UnboundedReceiver<QStream>), Error> {
    start_with_shared_listener_limit(dial,interface,local,peer,port,limit,tuning,require_peer_admission,send_cache,None)
}
pub(super) fn start_with_shared_listener_limit(
    dial: bool, interface: &str, local: IpAddr, peer: Option<IpAddr>, port: u16,
    limit: usize, tuning: Tuning, require_peer_admission: bool, send_cache: Option<SendCache>,
    accept_slots: Option<Arc<Semaphore>>,
) -> Result<(Dialer, async_mpsc::UnboundedReceiver<QStream>), Error> {
    let (guard,dialer,rx)=start_inner(dial,interface,local,peer,port,limit,tuning,require_peer_admission,
        send_cache,accept_slots,None,None)?;
    guard.detach();
    Ok((dialer,rx))
}
pub(super) fn start_punch(
    interface:&str,local:std::net::SocketAddr,remote:std::net::SocketAddr,tuning:Tuning,
) -> Result<Dialer,Error> {
    if local.port()==0 || local.ip().is_unspecified() || local.is_ipv4()!=remote.is_ipv4() {
        return Err("invalid simultaneous-open local endpoint".into());
    }
    let (guard,dialer,accepted)=start_inner(true,interface,local.ip(),Some(remote.ip()),remote.port(),
        1,tuning,false,None,None,None,Some(local.port()))?;
    guard.detach();
    drop(accepted);
    Ok(dialer)
}

pub(super) fn start_config(config: &Settings, local: IpAddr, accept_slots: Option<Arc<Semaphore>>)
    -> Result<Transport, Error>
{
    let mut config = config.clone();
    config.local_ip = local;
    config.dual_stack = false; // each worker owns and cleans up only its family's firewall rule
    let require_peer_admission = matches!(&config.tls, super::tls_config::TlsConfig::Accept(_));
    let interface = config.interface.clone();
    start_inner(config.mode == Mode::Dial,&interface,local,config.peer_ip,
        config.wire_port,config.max_connections,config.tuning,require_peer_admission,
        config.send_cache.clone(),accept_slots,Some(config),None)
}

fn start_inner(
    dial: bool, interface: &str, local: IpAddr, peer: Option<IpAddr>, port: u16, limit: usize,
    tuning: Tuning, require_peer_admission: bool, send_cache: Option<SendCache>,
    accept_slots: Option<Arc<Semaphore>>, config: Option<Settings>, fixed_source: Option<u16>,
) -> Result<Transport, Error> {
    let shared = Arc::new(Mutex::new(Shared {
        sockets: SocketSet::new(vec![]), active: BTreeMap::new(), failed: false,
    }));
    let notify = Arc::new(Notify::with_fec_profile(tuning.configured_fec())?);
    let stop = Arc::new(AtomicBool::new(false));
    let (requests, rx) = mpsc::channel();
    let (accepted, accept_rx) = async_mpsc::unbounded_channel();
    let (ready_tx, ready_rx) = mpsc::sync_channel(1);
    let dialer = Dialer { requests, notify: notify.clone() };
    let worker_notify = notify.clone();
    let worker_stop = stop.clone();
    let interface = interface.to_owned();
    let worker = std::thread::Builder::new().name("qtcp-device".into())
        .stack_size(8 * 1024 * 1024)
        .spawn(move || {
            let initialize = || -> Result<_, Error> {
                if let Some(namespace) = config.as_ref().and_then(|config| config.transport_namespace.as_ref()) {
                    network_namespace::enter(namespace, &interface)?;
                }
                let firewall = config.as_ref().map(Firewall::install).transpose()?;
                let routed_transport = config.as_ref().is_some_and(|config| config.transport_namespace.is_some());
                let reactor = build_reactor(dial,&interface,local,peer,port,limit,tuning,
                    require_peer_admission,send_cache,accept_slots,shared.clone(),
                    worker_notify,worker_stop,rx,accepted,routed_transport,fixed_source)?;
                Ok((reactor, firewall))
            };
            match initialize() {
                Ok((reactor, _firewall)) => {
                    if ready_tx.send(Ok(())).is_ok() {
                        if let Err(error) = reactor.run() { eprintln!("qtcp device: {error}"); }
                    }
                }
                Err(error) => { let _ = ready_tx.send(Err(error)); }
            }
            let mut failed_dials = Vec::new();
            if let Ok(mut shared) = shared.lock() {
                shared.failed = true;
                for rec in shared.active.values_mut() {
                    if let Some(reply)=rec.dial_reply.take() { failed_dials.push(reply); }
                    rec.notify_failure();
                }
            }
            for reply in failed_dials { publish_reply(reply, Err(dead())); }
        })?;
    let guard = TransportGuard { stop, notify: Arc::downgrade(&notify), worker: Some(worker) };
    ready_rx.recv()??;
    Ok((guard,dialer,accept_rx))
}

fn build_reactor(
    dial: bool, interface: &str, local: IpAddr, peer: Option<IpAddr>, port: u16, limit: usize,
    tuning: Tuning, require_peer_admission: bool, send_cache: Option<SendCache>,
    accept_slots: Option<Arc<Semaphore>>, shared: Arc<Mutex<Shared>>, notify: Arc<Notify>,
    stop: Arc<AtomicBool>, rx: mpsc::Receiver<(Tuning,Reply)>,
    accepted: async_mpsc::UnboundedSender<QStream>, routed_transport: bool, fixed_source: Option<u16>,
) -> Result<Reactor, Error> {
    if Some(local) == peer || (dial && peer.is_none()) || port == 0 || (fixed_source.is_none() && (FIRST..=LAST).contains(&port)) {
        return Err("use distinct peer IP addresses and valid qtcp ports".into());
    }
    let (local_first,local_last)=fixed_source.map_or((FIRST,LAST),|p|(p,p));
    let ports = if dial {
        LinuxTcpPorts::Dial {
            peer_port: port,
            local_first,
            local_last,
        }
    } else {
        LinuxTcpPorts::Accept { local_port: port }
    };
    if !connection_admission::valid_connection_limit(dial,limit,tokio::sync::Semaphore::MAX_PERMITS) {
        return Err("max_connections must be positive and fit the dial semaphore".into());
    }
    tuning.validate()?;
    let mut dev = match peer {
        Some(peer) => LinuxTcpDevice::<MTU>::new_ip(interface, local, peer, ports)?,
        None => LinuxTcpDevice::<MTU>::listen_ip(interface, local, port)?,
    };
    if tuning.configured_fec() { dev.enable_ingress_sack_union(); }
    // All hosted entry points use the endpoint policy, including EasyTier.
    // An unscoped listener keeps its original all-interface receive socket;
    // try one transmit interface and route-check every concrete peer.
    let mut native_selected = false;
    let native_interface = if interface.is_empty() {
        super::config::native_listener_interface(local)
    } else { Some(interface.to_owned()) };
    if tuning.native_gso && std::env::var("QTCP_NATIVE_LINK_GSO").as_deref() != Ok("0") {
        if let (Some(interface), Ok(mac)) = (native_interface.as_deref(), std::env::var("QTCP_NATIVE_LINK_GSO_NEXT_HOP")) {
            let parse = |text: &str| -> io::Result<[u8; 6]> {
                let mut out = [0; 6];
                let parts: Vec<_> = text.trim().split(':').collect();
                if parts.len() != 6 {
                    return Err(io::Error::other("invalid MAC"));
                }
                for (dst, part) in out.iter_mut().zip(parts) {
                    *dst = u8::from_str_radix(part, 16).map_err(io::Error::other)?;
                }
                Ok(out)
            };
            let local_mac = std::fs::read_to_string(format!("/sys/class/net/{interface}/address"))?;
            dev.enable_native_link_gso(interface, parse(&local_mac)?, parse(&mac)?)?;
            native_selected=true;
            eprintln!("qtcp explicit native link GSO enabled");
        } else if let Some(interface) = native_interface.as_deref() {
            match dev.enable_native_link_gso_auto(interface) {
                Ok(()) => {
                    native_selected = true;
                    eprintln!("qtcp native link GSO route monitor started");
                }
                Err(e) => eprintln!("qtcp native GSO fallback to routed backend: {e}"),
            }
        } else {
            eprintln!("qtcp native GSO fallback: no unambiguous Ethernet egress");
        }
    }
    // When the actual egress supports fq and native IPv4 segmentation,
    // use its existing bounded timed-GSO path. Do not create or replace
    // qdiscs. IPv6 or unsupported queues use the user-space clock.
    let requested=std::env::var("QTCP_KERNEL_TXTIME").ok();
    if requested.as_deref()==Some("1") || (requested.is_none() && native_selected && local.is_ipv4() && !interface.is_empty()) {
        // An unconfigured or incompatible qdisc must not silently accept a
        // future pacing plan and transmit it immediately. Never modify qdisc.
        let fq = std::process::Command::new("tc")
            .args(["qdisc", "show", "dev", interface])
            .output()
            .ok()
            .filter(|o| o.status.success())
            .is_some_and(|o| {
                String::from_utf8_lossy(&o.stdout).lines().any(|line| {
                    let mut words = line.split_whitespace();
                    words.next() == Some("qdisc")
                        && words.next() == Some("fq")
                        && words.any(|word| word == "root")
                })
            });
        if fq {
            match dev.enable_kernel_txtime(qtcp_now()) {
                Ok(()) => eprintln!("qtcp kernel pacing enabled on verified fq"),
                Err(e) => eprintln!("qtcp kernel pacing fallback: {e}"),
            }
        } else {
            eprintln!("qtcp kernel pacing fallback: verified root fq not found");
        }
    }
    let mut seed = [0; 8];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut seed)?;
    let mut config = Config::new(HardwareAddress::Ip);
    config.random_seed = u64::from_ne_bytes(seed);
    let mut iface = Interface::new(config, &mut dev, qtcp_now());
    if local.is_unspecified() {
        // The device independently filters destinations against OS-owned
        // addresses. The stack uses the packet's concrete destination as
        // the accepted socket's local endpoint, not the wildcard address.
        iface.set_any_ip(true);
    } else {
        iface.update_ip_addrs(|a| {
            a.push(IpCidr::new(
                local.into(),
                if local.is_ipv4() { 32 } else { 128 },
            ))
            .unwrap()
        });
    }
    // The kernel performs actual routed transmission.
    match peer.unwrap_or(local) {
        IpAddr::V4(ip) => {
            iface
                .routes_mut()
                .add_default_ipv4_route(if ip.is_unspecified() {
                    Ipv4Addr::LOCALHOST
                } else {
                    ip
                })?;
        }
        IpAddr::V6(ip) => {
            iface
                .routes_mut()
                .add_default_ipv6_route(if ip.is_unspecified() {
                    Ipv6Addr::LOCALHOST
                } else {
                    ip
                })?;
        }
    }
    if !iface.brutal_path_persistence_active() {
        eprintln!("qtcp bandwidth history storage unavailable; keeping in-memory history");
    }
    Ok(Reactor {
        dial, peer, port, tuning, limit, require_peer_admission, accept_slots, send_cache,
        shared, notify, stop, iface, dev, rx, accepted, routed_transport,
        next_port: local_first + u16::from_ne_bytes([seed[0], seed[1]]) % (local_last - local_first + 1),
        local_first,local_last,
    })
}

fn qtcp_now() -> Instant { Instant::from(std::time::Instant::now()) }
struct Reactor {
    dial: bool,
    tuning: Tuning,
    peer: Option<IpAddr>,
    port: u16,
    limit: usize,
    require_peer_admission: bool,
    accept_slots: Option<Arc<Semaphore>>,
    send_cache: Option<SendCache>,
    shared: Arc<Mutex<Shared>>,
    notify: Arc<Notify>,
    stop: Arc<AtomicBool>,
    routed_transport: bool,
    iface: Interface,
    dev: LinuxTcpDevice<MTU>,
    rx: mpsc::Receiver<(Tuning, Reply)>,
    accepted: async_mpsc::UnboundedSender<QStream>,
    next_port: u16,
    local_first:u16,
    local_last:u16,
}

// Diagnostic-only correlation of long reactor phases with the storage
// completion timestamps. CPU-time excludes descheduling and blocked time.
struct ReactorTrace {
    enabled: bool,
    previous: Option<(&'static str, u64, u64)>,
}
impl ReactorTrace {
    fn new() -> Self {
        Self { enabled: std::env::var("QTCP_LAB_REACTOR_TRACE").as_deref() == Ok("1"), previous: None }
    }
    fn cpu_us() -> u64 {
        let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
        if unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut ts) } != 0 { return 0; }
        (ts.tv_sec as u64).saturating_mul(1_000_000).saturating_add(ts.tv_nsec as u64 / 1000)
    }
    fn mark(&mut self, phase: &'static str) {
        if !self.enabled { return; }
        let now = smoltcp::storage::experimental_payload::worker::trace_clock_us(std::time::Instant::now());
        let cpu = Self::cpu_us();
        if let Some((previous, start, start_cpu)) = self.previous.replace((phase, now, cpu)) {
            let elapsed = now.saturating_sub(start);
            if elapsed >= 3_000 {
                eprintln!("SSD-REACTOR-TRACE phase={previous} start_us={start} end_us={now} wall_us={elapsed} cpu_us={} end_unix_ns={}", cpu.saturating_sub(start_cpu),std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_nanos());
            }
        }
    }
}
impl Reactor {
    fn run(mut self) -> io::Result<()> {
        let mut awaiting = Vec::new();
        let mut awaiting_slots:BTreeMap<SocketHandle,OwnedSemaphorePermit>=BTreeMap::new();
        let mut requests_closed=false;
        let mut stat_at = std::time::Instant::now();
        let queue_trace = std::env::var("QTCP_LAB_RX_QUEUE_TRACE").as_deref()==Ok("1");
        let mut queue_at = stat_at;
        // Keep syscall batching within one cooperative poll. The off switch
        // is retained for isolated performance and wire-order comparisons.
        let batch_ingress_acks = std::env::var("QTCP_LAB_INGRESS_ACK_BATCH").as_deref() != Ok("0");
        let ingress_first = self.tuning.configured_fec() || std::env::var("QTCP_LAB_INGRESS_FIRST").as_deref() == Ok("1");
        // Experiment: an otherwise unbounded stream of packets keeps the
        // socket lock held and delays publication of readable bytes and async
        // storage completions. A time quantum yields fairness, not a rate cap;
        // resume immediately after servicing waiters. Zero retains the old loop.
        let poll_quantum_us = if self.tuning.configured_fec() { 2000 } else {
            std::env::var("QTCP_LAB_POLL_QUANTUM_US").ok()
                .map(|v| v.parse::<u64>().expect("invalid cooperative poll quantum")).unwrap_or(0)
        };
        let poll_quantum = (poll_quantum_us != 0).then(|| std::time::Duration::from_micros(poll_quantum_us));
        let egress_probe_us = std::env::var("QTCP_LAB_EGRESS_RX_PROBE_US").ok()
            .map(|v| v.parse::<u64>().expect("invalid egress receive probe interval")).unwrap_or(0);
        let egress_probe = (egress_probe_us != 0).then(|| smoltcp::time::Duration::from_micros(egress_probe_us));
        let storage_stats = std::env::var("QTCP_LAB_STORAGE_STATS").as_deref() == Ok("1");
        let stream_io_stats=std::env::var("QTCP_LAB_QSTREAM_STATS").as_deref()==Ok("1");
        let native_gso_stats = self.routed_transport || std::env::var("QTCP_TX_STATS").as_deref() == Ok("1")
            || std::env::var_os("QTCP_NATIVE_LINK_GSO_NEXT_HOP").is_some()
            || std::env::var("QTCP_NATIVE_LINK_GSO").as_deref() == Ok("1");
        let mut trace = ReactorTrace::new();
        #[cfg(feature="repair-fec-experiment")]
        let fec_egress_fairness=self.tuning.configured_fec() || std::env::var("QTCP_LAB_FEC_EGRESS_FAIRNESS").as_deref()==Ok("1");
        #[cfg(feature="repair-fec-experiment")]
        let mut last_fec_pass=std::time::Instant::now();
        #[cfg(feature="repair-fec-experiment")]
        let mut forced_fec_passes=0u64;
        loop {
            if self.stop.load(Ordering::Acquire) { return Ok(()); }
            trace.mark("notify_clear");
            self.notify.clear();
            trace.mark("lock");
            let mut replies = Vec::new();
            let mut new_inbound = Vec::new();
            let micros = {
                let mut shared = self.shared.lock().map_err(|_| dead())?;
                trace.mark("admission");
                let Shared {
                    sockets, active, ..
                } = &mut *shared;

                // Listening pool includes in-flight handshakes; released
                // connections retain their TCP TIME_WAIT until the stack expires it.
                let live = active.values().filter(|r| !r.dropped).count();
                let owner_open=connection_admission::reactor_owner_open(self.dial,
                    requests_closed,self.accepted.is_closed());
                if !self.dial && !owner_open {
                    // These sockets have not been published to an application.
                    // Abort pending handshakes and leave attached resets to poll.
                    for &h in &awaiting {
                        let s=sockets.get_mut::<Socket>(h);
                        if s.state()!=State::Closed {s.abort();}
                    }
                }
                // Example-level connection bound, not a congestion-control limit.
                while !self.dial && owner_open
                    && connection_admission::has_room(active.len(),live,awaiting.len(),self.limit)
                    // A dual-stack group keeps one idle socket per family
                    // rather than allocating two full idle pools.
                    && self.accept_slots.as_ref().is_none_or(|slots|
                        slots.available_permits()>0 && !awaiting.iter().any(|&h|sockets.get::<Socket>(h).state()==State::Listen))
                {
                    let mut s = self.tuning.socket();
                    s.listen(self.port).map_err(io::Error::other)?;
                    install_tiered_rx(&mut s,&self.notify)?;
                    awaiting.push(sockets.add(s));
                }

                if self.dial && !requests_closed {
                    loop {
                        let (tuning,reply)=match self.rx.try_recv() {
                            Ok(request)=>request,
                            Err(mpsc::TryRecvError::Empty)=>break,
                            Err(mpsc::TryRecvError::Disconnected)=>{
                                requests_closed=true;
                                break;
                            }
                        };
                        if reply.is_closed() {
                            continue;
                        }
                        if !connection_admission::has_room(active.len(),
                            active.values().filter(|r|!r.dropped).count(),0,self.limit)
                        {
                            replies.push((
                                reply,
                                Err(io::Error::other("example connection capacity exhausted")),
                            ));
                            continue;
                        }
                        let port = (self.local_first..=self.local_last).find_map(|_| {
                            let p = self.next_port;
                            self.next_port = connection_admission::next_port(self.local_first,self.local_last,p);
                            (!active.keys().any(|&h| {
                                sockets
                                    .get::<Socket>(h)
                                    .local_endpoint()
                                    .is_some_and(|e| e.port == p)
                            }))
                            .then_some(p)
                        });
                        let Some(port) = port else {
                            replies.push((
                                reply,
                                Err(io::Error::other("qtcp source ports exhausted")),
                            ));
                            continue;
                        };
                        let mut s = tuning.socket();
                        match s.connect(self.iface.context(), (IpAddress::from(self.peer.expect("dial peer validated")), self.port), port) {
                            Ok(()) => {
                                if let Err(e)=install_tiered_rx(&mut s,&self.notify){replies.push((reply,Err(e)));continue}
                                let handle = sockets.add(s);
                                register_dial(active,handle,reply);
                            }
                            Err(e) => replies.push((reply, Err(io::Error::other(e)))),
                        }
                    }
                }

                trace.mark("cooperative_poll");
                self.notify.clear_socket_read_ready();
                if batch_ingress_acks { self.dev.begin_ingress_ack_syscall_batch(); }
                let poll_started = poll_quantum.map(|_| std::time::Instant::now());
                let quantum_elapsed = || poll_started.zip(poll_quantum).is_some_and(|(started, duration)| started.elapsed() >= duration);
                // Keep the existing prompt wake behavior whenever a
                // connection is repairing or holds out-of-order data.
                // Check once per bounded pass, not for each received packet.
                let batch_soft_wake = poll_quantum.is_some()
                    && active.keys().all(|&h| !sockets.get::<Socket>(h).recovery_work_pending());
                let (poll_result, ingress_ready) =
                    self.iface.poll_cooperative_buffered_ingress(qtcp_now(), &mut self.dev, sockets,
                        |buffered| {
                            // Resume a waiting app at a receive-batch boundary instead
                            // of ping-ponging the shared lock after each small packet.
                            // No waiting for another syscall: low-volume readiness is
                            // immediate, and the existing quantum/storage wake remains
                            // a hard deadline even during an already buffered batch.
                            let app_ready = self.notify.app_waiters.load(Ordering::Acquire) != 0
                                || self.notify.socket_read_ready();
                            self.stop.load(Ordering::Acquire) || self.notify.storage_read_ready() || quantum_elapsed()
                                || (app_ready && !(batch_soft_wake && buffered))
                        },
                        ingress_first, egress_probe);
                let progressed = matches!(poll_result, PollResult::SocketStateChanged);
                if batch_ingress_acks { self.dev.end_ingress_ack_syscall_batch(); }
                trace.mark("rx_service");
                for i in (0..awaiting.len()).rev() {
                    let h = awaiting[i];
                    if sockets.get::<Socket>(h).experimental_rx_storage_failed(){return Err(io::Error::other("experimental RX storage worker failed"));}
                    let state=sockets.get::<Socket>(h).state();
                    // One shared capacity across IPv4 and IPv6, including
                    // handshakes; idle listening sockets hold no reservation.
                    if matches!(state,State::SynReceived|State::Established|State::CloseWait)
                        && let Some(slots)=&self.accept_slots
                        && !awaiting_slots.contains_key(&h)
                    {
                        match slots.clone().try_acquire_owned() {
                            Ok(permit)=>{awaiting_slots.insert(h,permit);}
                            Err(_)=>{sockets.get_mut::<Socket>(h).abort();continue;}
                        }
                    }
                    match state {
                        State::Established | State::CloseWait => {
                            if let Err(e)=install_tiered_tx(sockets.get_mut::<Socket>(h),&self.notify,self.send_cache.as_ref()){
                                eprintln!("experimental tiered TX: {e}");
                                sockets.get_mut::<Socket>(h).abort();
                                continue
                            }
                            awaiting.swap_remove(i);
                            let record=Record{accept_slot:awaiting_slots.remove(&h),..Record::default()};
                            let stream=QStream::new(&self.shared,&self.notify,h,&record.owner);
                            active.insert(h,record);
                            new_inbound.push(if self.require_peer_admission {
                                stream.require_peer_admission()
                            } else {stream});
                        }
                        State::Closed if sockets.get::<Socket>(h).transport_reclaimable() => {
                            awaiting.swap_remove(i);
                            awaiting_slots.remove(&h);
                            sockets.remove(h);
                        }
                        _ => (),
                    }
                }
                // Clear before servicing; a concurrent later completion
                // sets the flag again and interrupts the next cooperative pass.
                let storage_read_ready = self.notify.take_storage_read_ready();
                let mut retired = Vec::new();
                for (&h, rec) in active.iter_mut() {
                    let s = sockets.get_mut::<Socket>(h);
                    if storage_read_ready { s.service_experimental_tx(); }
                    s.service_experimental_rx(qtcp_now());
                    if rec.dial_reply.as_ref().is_some_and(|r|!r.is_closed())
                        && matches!(s.state(),State::Established|State::CloseWait)
                        && let Err(e)=install_tiered_tx(s,&self.notify,self.send_cache.as_ref())
                    {eprintln!("experimental tiered TX: {e}");s.abort();}
                    if let Some(delivery)=rec.poll_dial(s,h,&self.shared,&self.notify) {replies.push(delivery);}
                    if rec.dropped {
                        if s.can_recv() {
                            let _ = s.recv(|data| (data.len(), ()));
                        }
                        if rec.reclaimable(s) {retired.push(h);}
                        continue;
                    }
                    rec.notify_socket(s);
                    // Re-arm after a spurious signal, e.g. logical contiguity
                    // arrived but the tiered head is not resident yet.
                    if rec.read.is_some() { self.notify.arm_socket_read(s); }
                }
                trace.mark("egress");
                let app_waiting = self.notify.app_waiters.load(Ordering::Acquire) != 0;
                let readable = self.notify.socket_read_ready();
                let normal_egress = !app_waiting && !readable && !ingress_ready && !quantum_elapsed();
                // Ingress-first can repeatedly skip the whole egress phase
                // even when a repair batch is due. At most one bounded
                // socket pass per existing cooperative quantum before
                // releasing the lock; no optional packet bypasses normal
                // sender priority, pacing, credit or acceptance.
                #[cfg(feature="repair-fec-experiment")]
                let forced = fec_egress_fairness && !normal_egress && !readable
                    && poll_quantum.is_some_and(|q|last_fec_pass.elapsed()>=q)
                    && active.keys().any(|&h|sockets.get::<Socket>(h).lab_fec_dispatch_due(qtcp_now()));
                #[cfg(not(feature="repair-fec-experiment"))]
                let forced=false;
                #[cfg(feature="repair-fec-experiment")]
                if forced {
                    last_fec_pass=std::time::Instant::now();
                    forced_fec_passes=forced_fec_passes.saturating_add(1);
                }
                let flushed = (normal_egress || forced) && matches!(
                    self.iface.poll_egress(qtcp_now(), &mut self.dev, sockets),
                    PollResult::SocketStateChanged
                );
                trace.mark("schedule_unlock");
                for h in retired {
                    sockets.remove(h);
                    active.remove(&h);
                }
                let owner_open=connection_admission::reactor_owner_open(self.dial,
                    requests_closed,self.accepted.is_closed());
                if connection_admission::reactor_can_exit(owner_open,active.len(),awaiting.len(),
                    self.dev.tx_pending()) {
                    return Ok(());
                }
                if app_waiting || readable || ingress_ready || quantum_elapsed() {
                    0
                } else if self.dev.tx_pending() {
                    self.dev
                        .tx_retry_delay()
                        .map_or(10_000, |d| d.as_micros().clamp(1, 10_000) as u64)
                } else {
                    let delay = self
                        .iface
                        .poll_delay(qtcp_now(), sockets)
                        .map_or(10_000, |d| d.total_micros());
                    if delay == 0 && (progressed || flushed) {
                        0
                    } else {
                        delay.clamp(25, 10_000)
                    }
                }
            };
            trace.mark("stats");
            if queue_trace && queue_at.elapsed().as_millis() >= 20 {
                let _ = self.dev.packet_rx_queue_stats();
                queue_at = std::time::Instant::now();
            }
            if native_gso_stats && stat_at.elapsed().as_secs() >= 1 {
                if stream_io_stats{eprintln!("QSTREAM-IO {:?}",STREAM_IO.each_ref().map(|v|v.load(Ordering::Relaxed)));}
                #[cfg(feature="repair-fec-experiment")]
                if fec_egress_fairness {eprintln!("FEC-COOPERATIVE-EGRESS {forced_fec_passes}");}
                let tx = self.dev.tx_stats();
                let history = self.iface.ip_addrs().first().and_then(|addr|
                    self.peer.and_then(|peer| self.iface.brutal_path_bandwidth(addr.address(), IpAddress::from(peer))));
                let rx_queue = self.dev.packet_rx_queue_stats();
                eprintln!("TX-STATS sndbuf={:?} tx={:?} rx={:?} rx_queue={:?} history_bps={:?}",
                    self.dev.tx_socket_buffer_bytes(), tx, self.dev.rx_stats(), rx_queue, history);
                if let Ok(shared) = self.shared.lock() {
                    for &h in shared.active.keys() {
                        let s = shared.sockets.get::<Socket>(h);
                        eprintln!("PACE-STATS state={:?} gates={:?} wire={:?} clock={:?} idle_by_gate={:?} rto_idle_us={} rtos={} brutal={:?}",
                            s.state(), s.lab_tx_gate(qtcp_now()), s.lab_pacing_counts(),
                            s.lab_pacing_clock_ledger(), s.lab_pacing_idle_reasons(), s.lab_pacing_rto_idle_us(), s.lab_preserved_rtos(), s.lab_brutal_snap());
                        if let (Some(model),Some(cost))=(s.lab_brutal_auto_stats(),s.lab_brutal_auto_wire_cost()){
                            eprintln!("SMART-BRUTAL payload_model={model:?} unique_wire={cost:?}");
                        }
                        #[cfg(feature = "repair-fec-experiment")]
                        eprintln!("RX-PEER-MSS {}", s.lab_peer_mss());
                        #[cfg(feature = "repair-fec-experiment")]
                        eprintln!("PACE-IDLE-OTHER {:?}",s.lab_pacing_idle_other_reasons());
                        #[cfg(feature = "repair-fec-experiment")]
                        eprintln!("PACE-IDLE-ELAPSED {:?}",s.lab_pacing_idle_other_elapsed());
                        #[cfg(feature = "repair-fec-experiment")]
                        if let Some(flight)=s.lab_fec_flight_snapshot(qtcp_now()){
                            eprintln!("FEC-FLIGHT {flight:?}");
                        }
                        #[cfg(feature = "repair-fec-experiment")]
                        eprintln!("RX-HOL {:?}", s.lab_rx_hol_stats());
                        #[cfg(feature = "repair-fec-experiment")]
                        eprintln!("REPAIR-ROUNDS {:?}", s.lab_repair_round_stats());
                        #[cfg(feature = "repair-fec-experiment")]
                        if let Some(stats) = s.lab_fec_carrier_stats() {
                            eprintln!("FEC-STATS parity_copy_wire_rx_recovered={stats:?}");
                            eprintln!("FEC-LOSS auto_measured_ppm={:?} originals_feedback={:?}",s.lab_fec_loss_estimate(),s.lab_copy_loss_feedback(qtcp_now()));
                            eprintln!("FEC-STAGING {:?}", s.lab_fec_staging_stats());
                            eprintln!("FEC-SCHED {:?}", s.lab_fec_scheduling_stats());
                            eprintln!("FEC-SOURCES {:?}", s.lab_fec_source_stats());
                            eprintln!("FEC-CONFIRMED-GAPS {:?}", s.lab_fec_confirmed_gap_stats());
                            eprintln!("FEC-GAP-CACHE {:?}", s.lab_fec_recent_gap_stats());
                            eprintln!("FEC-RAM-HISTORY {:?}", s.lab_fec_ram_history_stats());
                            eprintln!("FEC-PENDING {:?}", s.lab_fec_pending_stats());
                            eprintln!("FEC-ROW-WIRE {:?}",s.lab_fec_row_wire_stats());
                            eprintln!("FEC-DECODER {:?}", s.lab_fec_decoder_stats());
                            eprintln!("FEC-RX-DEFER {:?}", s.lab_fec_rx_defer_stats());
                            eprintln!("FEC-ASYNC {:?}", s.lab_fec_async_stats());
                            eprintln!("FEC-EVICTED-PEEL {:?}", s.lab_fec_evicted_peel_stats());
                            eprintln!("FEC-JOINT {:?}", s.lab_fec_joint_stats());
                            if let Some(stats)=s.lab_fec_fragment_stats(){eprintln!("FEC-FRAGMENTS {stats:?}");}
                            eprintln!("FEC-JOINT-SEARCH {:?}", s.lab_fec_joint_search_stats());
                            eprintln!("FEC-FIRST-AUDIT {:?}", s.lab_fec_first_audit());
                            eprintln!("FEC-RETIRED-EXPOSURE {:?}", s.lab_fec_retired_exposure());
                        }
                        if storage_stats {
                            eprintln!("STORAGE-STATS snapshot={:?} recovery={:?} mature={:?} fallback={:?} rto_refusal={:?} rx_assembler_drops={} delivery_guard={:?} repair_reads={:?} tiered_tx={:?} tiered_io={:?} tiered_rx={:?} io_execution_peak={:?} io_priority_bypass={:?} rx_head_wait={:?} gap_prefetch={:?} bypassed_repair={:?}",
                                s.experimental_storage_snapshot(qtcp_now()),s.lab_recovery_counts(),s.lab_mature_counts(),
                                s.lab_mature_first_fallback(),s.lab_mature_first_rto_refusal(),s.lab_rx_assembler_drops(),s.lab_delivery_guard_snap(),s.experimental_repair_reads(),s.experimental_tiered_tx_stats(),s.experimental_tiered_io_stats(),s.experimental_tiered_rx_stats(),s.experimental_storage_execution_peak(),s.experimental_storage_priority_bypasses(),s.experimental_storage_rx_head_wait(),s.experimental_storage_gap_prefetch(),s.experimental_storage_bypassed_repair());
                        }
                    }
                }
                stat_at = std::time::Instant::now();
            }
            trace.mark("publish");
            // Deliver outside the lock: a canceled receiver can drop a stream.
            for (reply, value) in replies {
                publish_reply(reply,value);
            }
            for stream in new_inbound {
                if let Err(e)=self.accepted.send(stream) {e.0.cancel_unclaimed();}
            }

            trace.mark("yield_or_prepare");
            // Do not sleep through an already-due send after a pass
            // that made progress; yield the socket lock to the app instead.
            if micros == 0 {
                std::thread::yield_now();
                continue;
            }
            // Watch ingress and egress independently. Even if sending is
            // temporarily blocked, ACKs must be delivered to the TCP engine.
            let mut watched = [
                libc::pollfd { fd: self.notify.fd.as_raw_fd(), events: libc::POLLIN, revents: 0 },
                libc::pollfd { fd: self.dev.rx_fd(), events: libc::POLLIN, revents: 0 },
                libc::pollfd { fd: -1, events: 0, revents: 0 },
            ];
            if self.dev.tx_pending() && self.dev.tx_retry_delay().is_none() {
                watched[2].fd = self.dev.tx_fd();
                watched[2].events = libc::POLLOUT;
            }
            if self.dev.rx_buffered() { continue; }
            let timeout = libc::timespec {
                tv_sec: 0,
                tv_nsec: (micros * 1000) as _,
            };
            trace.mark("ppoll");
            let rc = unsafe {
                libc::ppoll(
                    watched.as_mut_ptr(),
                    watched.len() as _,
                    &timeout,
                    std::ptr::null(),
                )
            };
            trace.mark("poll_return");
            if rc < 0 {
                let e = io::Error::last_os_error();
                if e.kind() != io::ErrorKind::Interrupted {
                    return Err(e);
                }
            }
        }
    }
}


#[cfg(test)]
mod stream_tests {
    use super::*;
    use smoltcp::{phy::{Loopback, Medium},socket::tcp::SocketBuffer};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    #[ignore = "requires CAP_NET_RAW inside an isolated network namespace"]
    fn idle_real_device_reactor_releases_owner_and_thread() {
        let tuning=Tuning {
            buffers:smoltcp::socket::tcp::HostedBufferConfig::new(1024*1024,1024*1024).unwrap(),
            ..Tuning::default()
        };
        for dial in [true,false] {
            let (dialer,inbound)=start(dial,"lo","127.0.0.1".parse().unwrap(),
                dial.then(||"127.0.0.2".parse().unwrap()),36500,1,tuning,false).unwrap();
            let weak=Arc::downgrade(&dialer.notify);
            std::thread::sleep(std::time::Duration::from_millis(25));
            drop(dialer);
            drop(inbound);
            let deadline=std::time::Instant::now()+std::time::Duration::from_secs(1);
            while weak.strong_count()!=0 && std::time::Instant::now()<deadline {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            assert_eq!(weak.strong_count(),0,"device reactor still owns resources after input closure: dial={dial}");
        }
    }

    #[tokio::test]
    #[ignore = "requires CAP_NET_RAW and kernel INPUT isolation in a private network namespace"]
    async fn claimed_real_streams_outlive_closed_reactor_inputs() {
        let tuning=Tuning {
            buffers:smoltcp::socket::tcp::HostedBufferConfig::new(1024*1024,1024*1024).unwrap(),
            ..Tuning::default()
        };
        let a="127.0.0.1".parse().unwrap();
        let b="127.0.0.2".parse().unwrap();
        let (client,unused)=start(true,"lo",a,Some(b),36500,1,tuning,false).unwrap();
        let (server,mut incoming)=start(false,"lo",b,Some(a),36500,1,tuning,false).unwrap();
        let weak_client=Arc::downgrade(&client.notify);
        let weak_server=Arc::downgrade(&server.notify);
        let limit=std::time::Duration::from_secs(5);
        let mut left=tokio::time::timeout(limit,client.connect(tuning)).await
            .expect("dial timed out").unwrap();
        let mut right=tokio::time::timeout(limit,incoming.recv()).await
            .expect("accept timed out").unwrap().claim();
        drop(client);
        drop(server);
        drop(unused);
        drop(incoming);
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        tokio::time::timeout(limit,async {
            let expected=b"owned stream survives closed inputs";
            left.write_all(expected).await.unwrap();
            let mut received=vec![0;expected.len()];
            right.read_exact(&mut received).await.unwrap();
            assert_eq!(&received,expected);
            right.write_all(expected).await.unwrap();
            left.read_exact(&mut received).await.unwrap();
            assert_eq!(&received,expected);
        }).await.expect("existing streams stopped before owner release");
        // Use the existing abort path to avoid a wall-clock TIME_WAIT
        // delay in this resource-lifetime check.
        left.cancel_unclaimed();
        right.cancel_unclaimed();
        tokio::time::timeout(limit,async {
            while weak_client.strong_count()!=0 || weak_server.strong_count()!=0 {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        }).await.expect("reactors survived their final stream retirement");
    }

    struct Fixture {
        iface: Interface,
        dev: Loopback,
        shared: Arc<Mutex<Shared>>,
        client: SocketHandle,
        peer: SocketHandle,
        now: i64,
    }
    impl Fixture {
        fn new() -> (Self,QStream) {
            let (fixture,wire)=Self::new_unclaimed();
            (fixture,wire.claim())
        }
        fn new_unclaimed() -> (Self,QStream) {
            let mut dev=Loopback::new(Medium::Ip);
            let mut iface=Interface::new(Config::new(HardwareAddress::Ip),&mut dev,Instant::ZERO);
            let addr=IpAddress::v4(192,0,2,1);
            iface.update_ip_addrs(|a| a.push(IpCidr::new(addr,24)).unwrap());
            let mut sockets=SocketSet::new(vec![]);
            let socket=||Socket::new(SocketBuffer::new(vec![0;128]),SocketBuffer::new(vec![0;128]));
            let peer=sockets.add(socket());
            let client=sockets.add(socket());
            sockets.get_mut::<Socket>(peer).listen(4321).unwrap();
            sockets.get_mut::<Socket>(client).connect(iface.context(),(addr,4321),5432).unwrap();
            let record=Record::default();
            let owner=record.owner.clone();
            let shared=Arc::new(Mutex::new(Shared {sockets,active:BTreeMap::from([(client,record)]),failed:false}));
            let notify=Arc::new(Notify::new().unwrap());
            let wire=QStream::new(&shared,&notify,client,&owner);
            let mut f=Self {iface,dev,shared,client,peer,now:0};
            f.pump(false);
            assert_eq!(f.state(),State::Established);
            (f,wire)
        }

        fn pump(&mut self, notify:bool) {
            let mut shared=self.shared.lock().unwrap();
            for _ in 0..10 {
                self.now+=10;
                self.iface.poll(Instant::from_millis(self.now),&mut self.dev,&mut shared.sockets);
            }
            if notify {
                let Shared{sockets,active,..}=&mut *shared;
                active.get_mut(&self.client).unwrap().notify_socket(sockets.get::<Socket>(self.client));
            }
        }
        fn state(&self)->State {
            self.shared.lock().unwrap().sockets.get::<Socket>(self.client).state()
        }
        fn with_socket(&mut self,h:SocketHandle,f:impl FnOnce(&mut Socket<'_>)) {
            f(self.shared.lock().unwrap().sockets.get_mut::<Socket>(h));
        }
    }

    #[cfg(feature = "async")]
    #[test]
    fn pending_reader_requests_cooperative_yield_on_core_admission() {
        let (mut fixture, mut wire) = Fixture::new();
        Arc::get_mut(&mut wire.notify).unwrap().socket_read_ready =
            Some(Arc::new(SocketReadReady::default()));
        let mut cx = Context::from_waker(Waker::noop());
        let mut data = [0; 8];
        let mut buf = ReadBuf::new(&mut data);
        assert!(matches!(Pin::new(&mut wire).poll_read(&mut cx, &mut buf), Poll::Pending));
        assert!(!wire.notify.socket_read_ready());
        fixture.with_socket(fixture.peer, |s| { assert_eq!(s.send_slice(b"hello").unwrap(), 5); });
        // No hosted Record notification; the core wake itself must signal.
        fixture.pump(false);
        assert!(wire.notify.socket_read_ready());
        wire.notify.clear_socket_read_ready();
        assert!(matches!(Pin::new(&mut wire).poll_read(&mut cx, &mut buf), Poll::Ready(Ok(()))));
        assert_eq!(buf.filled(), b"hello");
        assert!(!wire.notify.socket_read_ready());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn cooperative_qstream_yields_without_consuming_ready_bytes() {
        let (mut fixture,mut wire)=Fixture::new();
        wire.cooperative_io=true;
        fixture.with_socket(fixture.peer,|s|{assert_eq!(s.send_slice(b"hello").unwrap(),5);});
        fixture.pump(false);
        let mut yielded=false;
        let mut data=[0u8;5];
        let mut buf=ReadBuf::new(&mut data);
        std::future::poll_fn(|cx|{
            if !yielded {
                while let Poll::Ready(permit)=tokio::task::coop::poll_proceed(cx) {
                    permit.made_progress();
                }
                assert!(!tokio::task::coop::has_budget_remaining());
                assert!(matches!(Pin::new(&mut wire).poll_read(cx,&mut buf),Poll::Pending));
                assert!(buf.filled().is_empty());
                yielded=true;
                Poll::Pending
            }else{
                Pin::new(&mut wire).poll_read(cx,&mut buf)
            }
        }).await.unwrap();
        assert!(yielded);
        assert_eq!(buf.filled(),b"hello");
    }

    #[tokio::test(start_paused = true)]
    async fn h2_uses_acknowledged_payload_without_reverse_application_data() {
        let (mut f, wire) = Fixture::new();
        f.with_socket(f.client, |s| s.set_lab_delivery(true));
        let activity = wire.h2_activity().unwrap();
        tokio::time::advance(std::time::Duration::from_secs(6)).await;
        f.with_socket(f.client, |s| assert_eq!(s.send_slice(b"forward"), Ok(7)));
        assert_eq!(activity.remaining(0, 10_000_000), 4_000_000);
        f.pump(true);
        f.with_socket(f.client, |s| {
            assert_eq!(s.lab_delivered_bytes(), 7);
            assert!(!s.can_recv());
        });
        assert_eq!(activity.remaining(0, 10_000_000), 10_000_000);
        tokio::time::advance(std::time::Duration::from_secs(6)).await;
        f.pump(true);
        assert_eq!(activity.remaining(0, 10_000_000), 4_000_000);
        tokio::time::advance(std::time::Duration::from_secs(4)).await;
        assert_eq!(activity.remaining(0, 10_000_000), 0);
    }

    #[test]
    fn canceled_stream_destructor_cannot_close_reused_handle() {
        let (mut f,old)=Fixture::new();
        // This is the real cancellation operation, with its destructor
        // deliberately delayed across a reactor reclamation pass.
        old.cancel_unclaimed_inner();
        f.pump(false);
        {
            let mut shared=f.shared.lock().unwrap();
            assert!(shared.active.get(&f.client).unwrap().reclaimable(shared.sockets.get::<Socket>(f.client)));
            shared.active.remove(&f.client);
            shared.sockets.remove(f.client);
            shared.sockets.get_mut::<Socket>(f.peer).listen(4321).unwrap();
            let mut next=Socket::new(SocketBuffer::new(vec![0;128]),SocketBuffer::new(vec![0;128]));
            next.connect(f.iface.context(),(IpAddress::v4(192,0,2,1),4321),5433).unwrap();
            let handle=shared.sockets.add(next);
            assert_eq!(handle,f.client);
            shared.active.insert(handle,Record::default());
        }
        f.pump(false);
        assert_eq!(f.state(),State::Established);
        assert_eq!(old.keep_alive(1).unwrap_err().kind(),io::ErrorKind::ConnectionReset);
        drop(old);
        assert_eq!(f.state(),State::Established);
        f.with_socket(f.client,|s|assert_eq!(s.send_slice(b"new"),Ok(3)));
        f.pump(false);
        f.with_socket(f.peer,|s| {let mut b=[0;3];assert_eq!(s.recv_slice(&mut b),Ok(3));assert_eq!(&b,b"new");});
    }

    #[test]
    fn published_but_unclaimed_stream_is_aborted_on_receiver_drop() {
        for outbound in [false,true] {
            let (mut f,wire)=Fixture::new_unclaimed();
            if outbound {
                let (reply,rx)=oneshot::channel();
                publish_reply(reply,Ok(wire));
                assert_eq!(f.state(),State::Established);
                // Publication succeeded, but the canceled dial never read
                // the channel and therefore never owned the application stream.
                drop(rx);
            } else {
                let (tx,rx)=async_mpsc::unbounded_channel();
                assert!(tx.send(wire).is_ok());
                assert_eq!(f.state(),State::Established);
                drop(rx);
            }
            assert_eq!(f.state(),State::Closed);
            f.pump(false);
            let shared=f.shared.lock().unwrap();
            assert!(shared.active.get(&f.client).unwrap().reclaimable(shared.sockets.get::<Socket>(f.client)));
        }
    }

    #[test]
    fn rejected_unauthenticated_stream_releases_transport_without_waiting_for_fin() {
        let (mut f,wire)=Fixture::new();
        // Simulate a TLS setup failure/timeout before any admitted application.
        drop(wire.require_peer_admission());
        assert_eq!(f.state(),State::Closed);
        {
            let shared=f.shared.lock().unwrap();
            assert!(shared.active.get(&f.client).unwrap().dropped);
            assert!(!shared.sockets.get::<Socket>(f.client).transport_reclaimable());
        }
        f.pump(false);
        let shared=f.shared.lock().unwrap();
        assert!(shared.active.get(&f.client).unwrap().reclaimable(shared.sockets.get::<Socket>(f.client)));
    }

    #[test]
    fn authorized_stream_still_uses_graceful_shutdown_and_retains_data() {
        let (mut f,wire)=Fixture::new();
        let mut wire=wire.require_peer_admission();
        wire.authorize_peer();
        f.with_socket(f.client,|s|assert_eq!(s.send_slice(b"accepted"),Ok(8)));
        drop(wire);
        assert_eq!(f.state(),State::FinWait1);
        f.pump(false);
        f.with_socket(f.peer,|s| {
            let mut buf=[0u8;8];
            assert_eq!(s.recv_slice(&mut buf),Ok(8));
            assert_eq!(&buf,b"accepted");
        });
    }

    #[test]
    fn dial_regression_success_must_wait_for_handshake() {
        let mut dev=Loopback::new(Medium::Ip);
        let mut iface=Interface::new(Config::new(HardwareAddress::Ip),&mut dev,Instant::ZERO);
        let addr=IpAddress::v4(192,0,2,1);
        iface.update_ip_addrs(|a|a.push(IpCidr::new(addr,24)).unwrap());
        let mut sockets=SocketSet::new(vec![]);
        let mut socket=Socket::new(SocketBuffer::new(vec![0;128]),SocketBuffer::new(vec![0;128]));
        socket.connect(iface.context(),(addr,4321),5432).unwrap();
        assert_eq!(socket.state(),State::SynSent);
        let handle=sockets.add(socket);
        let shared=Arc::new(Mutex::new(Shared{sockets,active:BTreeMap::new(),failed:false}));
        let notify=Arc::new(Notify::new().unwrap());
        let (reply,mut rx)=oneshot::channel();
        register_dial(&mut shared.lock().unwrap().active,handle,reply);
        assert!(matches!(rx.try_recv(),Err(oneshot::error::TryRecvError::Empty)),"dial exposed a SYN-SENT socket as connected");
        {
            let mut guard=shared.lock().unwrap();
            let Shared{sockets,active,..}=&mut *guard;
            let mut listener=Socket::new(SocketBuffer::new(vec![0;128]),SocketBuffer::new(vec![0;128]));
            listener.listen(4321).unwrap();
            sockets.add(listener);
            for t in 0..10 {iface.poll(Instant::from_millis(t*10),&mut dev,sockets);}
            let socket=sockets.get_mut::<Socket>(handle);
            assert_eq!(socket.state(),State::Established);
            let delivery=active.get_mut(&handle).unwrap().poll_dial(socket,handle,&shared,&notify).unwrap();
            drop(guard);
            publish_reply(delivery.0,delivery.1);
        }
        let connected=rx.try_recv().unwrap().unwrap().claim();
        assert_eq!(connected.handle,handle);
    }

    #[test]
    fn dial_wait_drop_closes_reply_and_wakes_device() {
        let notify=Arc::new(Notify::new().unwrap());
        let (reply,rx)=oneshot::channel();
        let waiting=DialWait {receiver:Some(rx),notify:notify.clone()};
        drop(waiting);
        assert!(reply.is_closed());
        assert!(notify.pending.load(Ordering::Acquire));
    }

    #[test]
    fn pending_dial_cancellation_and_refusal_reclaim_only_after_transport() {
        for canceled in [true,false] {
            let mut dev=Loopback::new(Medium::Ip);
            let mut iface=Interface::new(Config::new(HardwareAddress::Ip),&mut dev,Instant::ZERO);
            let addr=IpAddress::v4(192,0,2,1);
            iface.update_ip_addrs(|a|a.push(IpCidr::new(addr,24)).unwrap());
            let mut sockets=SocketSet::new(vec![]);
            let mut socket=Socket::new(SocketBuffer::new(vec![0;128]),SocketBuffer::new(vec![0;128]));
            socket.connect(iface.context(),(addr,4321),5432).unwrap();
            let handle=sockets.add(socket);
            let shared=Arc::new(Mutex::new(Shared{sockets,active:BTreeMap::new(),failed:false}));
            let notify=Arc::new(Notify::new().unwrap());
            let (reply,rx)=oneshot::channel();
            register_dial(&mut shared.lock().unwrap().active,handle,reply);
            let mut rx=Some(rx);
            if canceled {drop(rx.take());}
            let mut guard=shared.lock().unwrap();
            let Shared{sockets,active,..}=&mut *guard;
            if !canceled {
                // No listener on the target port: the actual loopback TCP
                // stack sends RST in response to the SYN.
                for t in 0..10 {iface.poll(Instant::from_millis(t*10),&mut dev,sockets);}
                assert_eq!(sockets.get::<Socket>(handle).state(),State::Closed);
            }
            let rec=active.get_mut(&handle).unwrap();
            let socket=sockets.get_mut::<Socket>(handle);
            let delivery=rec.poll_dial(socket,handle,&shared,&notify);
            assert!(rec.dropped);
            assert!(rec.dial_reply.is_none());
            assert_eq!(socket.state(),State::Closed);
            if canceled {
                assert!(delivery.is_none());
                assert!(!rec.reclaimable(socket));
                for t in 0..10 {iface.poll(Instant::from_millis(t*10),&mut dev,sockets);}
                assert!(rec.reclaimable(sockets.get::<Socket>(handle)));
            } else {
                assert!(rec.reclaimable(socket));
                let (reply,value)=delivery.unwrap();
                drop(guard);
                publish_reply(reply,value);
                let result=rx.as_mut().unwrap().try_recv().unwrap();
                assert!(matches!(result,Err(e) if e.kind()==io::ErrorKind::ConnectionReset));
            }
        }
    }

    #[test]
    fn dial_regression_dropped_socket_retains_pending_reset() {
        let (mut f,_wire)=Fixture::new();
        f.with_socket(f.client,|s|s.abort());
        {
            let mut shared=f.shared.lock().unwrap();
            let Shared{sockets,active,..}=&mut *shared;
            let rec=active.get_mut(&f.client).unwrap();
            rec.dropped=true;
            let socket=sockets.get::<Socket>(f.client);
            assert_eq!(socket.state(),State::Closed);
            assert!(socket.local_endpoint().is_some());
            assert!(!rec.reclaimable(socket),"reaped the connection before its Reset was emitted");
        }
        f.pump(false);
        let shared=f.shared.lock().unwrap();
        assert!(shared.active.get(&f.client).unwrap().reclaimable(shared.sockets.get::<Socket>(f.client)));
    }

    #[test]
    fn dial_regression_canceled_published_connection_is_aborted() {
        let (f,wire)=Fixture::new();
        let (reply,rx)=oneshot::channel();
        drop(rx);
        publish_reply(reply,Ok(wire));
        let shared=f.shared.lock().unwrap();
        assert!(shared.active.get(&f.client).unwrap().dropped);
        assert_eq!(shared.sockets.get::<Socket>(f.client).state(),State::Closed);
        assert!(shared.sockets.get::<Socket>(f.client).local_endpoint().is_some());
    }

    #[tokio::test]
    async fn lifecycle_regression_fin_persists_without_intermediate_state_observation() {
        let (mut f,mut wire)=Fixture::new();
        f.with_socket(f.peer,|s| {s.send_slice(b"end").unwrap();s.close();});
        f.pump(false);
        assert_eq!(f.state(),State::CloseWait);
        // Complete our transmit half before the adapter sees a CloseWait.
        f.with_socket(f.client,|s|s.close());
        f.pump(false);
        assert_eq!(f.state(),State::Closed);
        let mut buf=[0;8];
        assert_eq!(wire.read(&mut buf).await.unwrap(),3);
        assert_eq!(&buf[..3],b"end");
        assert_eq!(wire.read(&mut buf).await.unwrap(),0);
    }

    #[tokio::test]
    async fn lifecycle_regression_shutdown_after_reset_reports_failure() {
        let (mut f,mut wire)=Fixture::new();
        f.with_socket(f.peer,|s|s.abort());
        f.pump(true);
        assert_eq!(f.state(),State::Closed);
        assert_eq!(wire.shutdown().await.unwrap_err().kind(),io::ErrorKind::ConnectionReset);
    }

    #[tokio::test]
    async fn lifecycle_half_close_keeps_reverse_writes_and_drains_full_queue() {
        let (mut f,mut wire)=Fixture::new();
        f.with_socket(f.peer,|s|s.close());
        f.pump(true);
        assert_eq!(f.state(),State::CloseWait);
        let mut buf=[0;1];
        assert_eq!(wire.read(&mut buf).await.unwrap(),0);
        let data=[0x5a;128];
        wire.write_all(&data).await.unwrap();
        assert_eq!(f.shared.lock().unwrap().sockets.get::<Socket>(f.client).send_room(),0);
        wire.shutdown().await.unwrap();
        f.pump(true);
        assert_eq!(f.state(),State::Closed);
        wire.shutdown().await.unwrap(); // an already completed shutdown is idempotent.
        let mut got=[0;128];
        f.with_socket(f.peer,|s|{
            assert_eq!(s.recv_slice(&mut got).unwrap(),128);
            assert_eq!(s.recv_slice(&mut [0;1]),Err(smoltcp::socket::tcp::RecvError::Finished));
        });
        assert_eq!(got,data);
    }

    #[tokio::test]
    async fn lifecycle_reset_drains_buffered_prefix_then_reports_error() {
        let (mut f,mut wire)=Fixture::new();
        f.with_socket(f.peer,|s|{s.send_slice(b"prefix").unwrap();});
        f.pump(false);
        f.with_socket(f.peer,|s|s.abort());
        f.pump(true);
        let mut buf=[0;8];
        assert_eq!(wire.read(&mut buf).await.unwrap(),6);
        assert_eq!(&buf[..6],b"prefix");
        assert_eq!(wire.read(&mut buf).await.unwrap_err().kind(),io::ErrorKind::ConnectionReset);
    }

    #[test]
    fn lifecycle_terminal_waiter_is_not_woken_by_ordinary_send_room() {
        struct Count(AtomicUsize);
        impl std::task::Wake for Count {
            fn wake(self:Arc<Self>) {self.0.fetch_add(1,Ordering::Relaxed);}
        }
        let (mut f,_wire)=Fixture::new();
        let count=Arc::new(Count(AtomicUsize::new(0)));
        {
            let mut shared=f.shared.lock().unwrap();
            let rec=shared.active.get_mut(&f.client).unwrap();
            rec.upload_stop=Some(Waker::from(count.clone()));
        }
        f.pump(true);
        assert_eq!(count.0.load(Ordering::Relaxed),0);
        {
            let mut shared=f.shared.lock().unwrap();
            let rec=shared.active.get_mut(&f.client).unwrap();
            rec.egress_failure=Some(Waker::from(count.clone()));
            rec.notify_failure();
        }
        assert_eq!(count.0.load(Ordering::Relaxed),2);
    }

    #[tokio::test]
    async fn lifecycle_regression_plain_upload_wakes_on_reset_after_peer_fin() {
        let (mut f,wire)=Fixture::new();
        let listener=tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut local_peer=tokio::net::TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
        let (local,_)=listener.accept().await.unwrap();
        f.with_socket(f.peer,|s|s.close());
        f.pump(true);
        assert_eq!(f.state(),State::CloseWait);
        let mut task=tokio::spawn(relay_plain_tcp(local,wire));
        let mut buf=[0;1];
        // The local egress sees EOF; keep the local upload half open and idle.
        assert_eq!(tokio::time::timeout(std::time::Duration::from_secs(1),local_peer.read(&mut buf)).await.unwrap().unwrap(),0);
        f.with_socket(f.peer,|s|s.abort());
        f.pump(true);
        assert_eq!(f.state(),State::Closed);
        let result=tokio::time::timeout(std::time::Duration::from_millis(300),&mut task).await;
        if result.is_err() {task.abort();}
        let err=result.expect("relay upload did not wake on reset").unwrap().unwrap_err();
        assert_eq!(err.kind(),io::ErrorKind::ConnectionReset);
    }
}
