//! In-process AsyncRead/AsyncWrite adapter over qtcp sockets.
//! The qtcp device thread drives the protocol; applications read/write the
//! socket buffers directly. No loopback TCP relay or additional byte queue.
use smoltcp::{
    iface::{Config, Interface, PollResult, SocketHandle, SocketSet},
    phy::{LinuxTcpDevice, LinuxTcpPorts},
    socket::tcp::{Socket, State},
    time::{Instant},
    wire::{HardwareAddress, IpAddress, IpCidr},
};
use super::tuning::Tuning;
use std::{
    collections::BTreeMap,
    io::{self, Read},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    pin::Pin,
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicBool, AtomicUsize, Ordering},
        mpsc,
    },
    task::{Context, Poll, Waker},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::{mpsc as async_mpsc, oneshot},
};

const MTU: usize = 1400;
pub const FIRST: u16 = 24000;
pub const LAST: u16 = 24999;

#[derive(Default)]
struct Record {
    read: Option<Waker>,
    write: Option<Waker>,
    peer_fin: bool,
    dropped: bool,
}
struct Shared {
    sockets: SocketSet<'static>,
    active: BTreeMap<SocketHandle, Record>,
    failed: bool,
}

struct Notify {
    fd: OwnedFd,
    pending: AtomicBool,
    app_waiters: AtomicUsize,
}
impl Notify {
    fn new() -> io::Result<Self> {
        // SAFETY: successful eventfd returns an exclusively owned descriptor.
        let fd = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            fd: unsafe { OwnedFd::from_raw_fd(fd) },
            pending: AtomicBool::new(false),
            app_waiters: AtomicUsize::new(0),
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

type Reply = oneshot::Sender<io::Result<QStream>>;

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
        rx.await.map_err(|_| dead())?
    }
}

pub struct QStream {
    shared: Arc<Mutex<Shared>>,
    notify: Arc<Notify>,
    handle: SocketHandle,
    shutdown: bool,
}
impl QStream {
    pub fn keep_alive(&self, seconds: u64) -> io::Result<()> {
        let mut shared = self.lock_shared()?;
        if !shared.active.contains_key(&self.handle) { return Err(reset()); }
        shared.sockets.get_mut::<Socket>(self.handle)
            .set_keep_alive(Some(smoltcp::time::Duration::from_secs(seconds)));
        drop(shared);
        self.notify.wake();
        Ok(())
    }

    fn lock_shared(&self) -> io::Result<MutexGuard<'_, Shared>> {
        // A busy device pass should release the lock promptly for a reader or
        // producer; the producer may otherwise starve despite having data.
        self.notify.app_waiters.fetch_add(1, Ordering::AcqRel);
        let result = self.shared.lock().map_err(|_| dead());
        self.notify.app_waiters.fetch_sub(1, Ordering::AcqRel);
        result
    }

    fn new(shared: &Arc<Mutex<Shared>>, notify: &Arc<Notify>, handle: SocketHandle) -> Self {
        Self {
            shared: shared.clone(),
            notify: notify.clone(),
            handle,
            shutdown: false,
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
                        if shared.failed { return Poll::Ready(Err(dead())); }
                        if !shared.active.contains_key(&wire.handle) { return Poll::Ready(Err(reset())); }
                        shared.sockets.get_mut::<Socket>(wire.handle).lab_delivery_workload(false);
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
        let mut shared = self.lock_shared()?;
        let Shared { sockets, active, failed } = &mut *shared;
        if *failed { return Poll::Ready(Err(dead())); }
        let rec = active.get_mut(&self.handle).ok_or_else(reset)?;
        let socket = sockets.get_mut::<Socket>(self.handle);
        if socket.can_send() && socket.send_room() != 0 {
            let wake = socket.unsent_bytes() == 0;
            let n = socket.send_slice(data).map_err(io::Error::other)?;
            socket.lab_delivery_workload(true);
            drop(shared);
            if wake && n != 0 { self.notify.wake(); }
            Poll::Ready(Ok(n))
        } else if !connecting(socket.state()) && !socket.may_send() {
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
            if !socket.can_recv() {
                if rec.peer_fin || remote_fin(socket.state()) { return Poll::Ready(Ok(0)); }
                if socket.state() == State::Closed { return Poll::Ready(Err(reset())); }
                rec.read = Some(cx.waker().clone());
                return Poll::Pending;
            }
            match local.poll_write_ready(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(result) => result?,
            }
            let result = socket.recv(|data| {
                let r = local.try_write(data);
                (r.as_ref().copied().unwrap_or(0), r)
            }).map_err(io::Error::other)?;
            let update_due = socket.receive_window_update_due();
            drop(shared);
            if update_due { self.notify.wake(); }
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
        if !shared.active.contains_key(&self.handle) { return Poll::Ready(Err(reset())); }
        if connecting(shared.sockets.get::<Socket>(self.handle).state()) {
            shared.active.get_mut(&self.handle).unwrap().write = Some(cx.waker().clone());
            return Poll::Pending;
        }
        shared.sockets.get_mut::<Socket>(self.handle).close();
        drop(shared);
        self.notify.wake();
        Poll::Ready(Ok(()))
    }
}

fn dead() -> io::Error {
    io::Error::new(io::ErrorKind::ConnectionAborted, "qtcp device stopped")
}
fn reset() -> io::Error {
    io::Error::new(io::ErrorKind::ConnectionReset, "qtcp socket closed")
}
fn remote_fin(state: State) -> bool {
    matches!(
        state,
        State::CloseWait | State::Closing | State::LastAck | State::TimeWait
    )
}
fn connecting(state: State) -> bool {
    matches!(state, State::SynSent | State::SynReceived)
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
        if socket.can_recv() {
            // Copy only actual received bytes into ReadBuf; avoid initializing
            // the entire unused capacity (notably rustls's record buffers).
            socket.recv(|data| {
                let n = data.len().min(buf.remaining());
                buf.put_slice(&data[..n]);
                (n, ())
            }).map_err(io::Error::other)?;
            let update_due = socket.receive_window_update_due();
            drop(shared);
            if update_due { this.notify.wake(); }
            Poll::Ready(Ok(()))
        } else if rec.peer_fin || remote_fin(socket.state()) {
            Poll::Ready(Ok(()))
        } else if socket.state() == State::Closed {
            Poll::Ready(Err(reset()))
        } else {
            rec.read = Some(cx.waker().clone());
            Poll::Pending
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
        let mut shared = this.lock_shared()?;
        let Shared { sockets, active, failed } = &mut *shared;
        if *failed { return Poll::Ready(Err(dead())); }
        let rec = active.get_mut(&this.handle).ok_or_else(reset)?;
        let socket = sockets.get_mut::<Socket>(this.handle);
        if socket.can_send() && socket.send_room() != 0 {
            let wake = socket.unsent_bytes() == 0;
            let n = socket.send_slices(bufs.iter().map(|b| &b[..])).map_err(io::Error::other)?;
            socket.lab_delivery_workload(true);
            drop(shared);
            if wake && n != 0 { this.notify.wake(); }
            Poll::Ready(Ok(n))
        } else if !connecting(socket.state()) && !socket.may_send() {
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
            if let Some(rec) = shared.active.get_mut(&self.handle) {
                rec.dropped = true;
                rec.read = None;
                rec.write = None;
                // Preserve any queued bytes, including TLS alerts/close_notify.
                shared.sockets.get_mut::<Socket>(self.handle).close();
            }
        }
        self.notify.wake();
    }
}

pub fn start(
    dial: bool,
    interface: &str,
    local: IpAddr,
    peer: Option<IpAddr>,
    port: u16,
    limit: usize,
    tuning: Tuning,
) -> Result<
    (Dialer, async_mpsc::UnboundedReceiver<QStream>),
    Box<dyn std::error::Error + Send + Sync>,
> {
    if Some(local) == peer || (dial && peer.is_none()) || port == 0 || (FIRST..=LAST).contains(&port) {
        return Err("use distinct peer IP addresses and qtcp port outside 24000–24999".into());
    }
    let ports = if dial {
        LinuxTcpPorts::Dial {
            peer_port: port,
            local_first: FIRST,
            local_last: LAST,
        }
    } else {
        LinuxTcpPorts::Accept { local_port: port }
    };
    tuning.validate()?;
    let mut dev = match peer {
        Some(peer) => LinuxTcpDevice::<MTU>::new_ip(interface, local, peer, ports)?,
        None => LinuxTcpDevice::<MTU>::listen_ip(interface, local, port)?,
    };
    // Explicit lab-only link selection. Default stays on IP-routed TX.
    if std::env::var("QTCP_NATIVE_LINK_GSO").as_deref() == Ok("1") {
        match dev.enable_native_link_gso_auto(interface) {
            Ok(()) => eprintln!("qtcp auto-resolved native link GSO enabled"),
            Err(e) => eprintln!("qtcp native GSO fallback to routed backend: {e}"),
        }
    } else if let Ok(mac) = std::env::var("QTCP_NATIVE_LINK_GSO_NEXT_HOP") {
        let parse = |text: &str| -> io::Result<[u8;6]> {
            let mut out = [0;6];
            let parts: Vec<_> = text.trim().split(':').collect();
            if parts.len() != 6 { return Err(io::Error::other("invalid MAC")); }
            for (dst, part) in out.iter_mut().zip(parts) {
                *dst = u8::from_str_radix(part,16).map_err(io::Error::other)?;
            }
            Ok(out)
        };
        let local_mac = std::fs::read_to_string(format!("/sys/class/net/{interface}/address"))?;
        dev.enable_native_link_gso(interface, parse(&local_mac)?, parse(&mac)?)?;
        eprintln!("qtcp explicit native link GSO enabled");
    }
    if std::env::var("QTCP_KERNEL_TXTIME").as_deref() == Ok("1") {
        // An unconfigured or incompatible qdisc must not silently accept a
        // future pacing plan and transmit it immediately. Never modify qdisc.
        let fq = std::process::Command::new("tc")
            .args(["qdisc", "show", "dev", interface]).output().ok()
            .filter(|o| o.status.success())
            .is_some_and(|o| String::from_utf8_lossy(&o.stdout).lines()
                .any(|line| {
                    let mut words = line.split_whitespace();
                    words.next() == Some("qdisc") && words.next() == Some("fq")
                        && words.any(|word| word == "root")
                }));
        if fq {
            match dev.enable_kernel_txtime(qtcp_now()) {
                Ok(()) => eprintln!("qtcp experimental kernel pacing enabled"),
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
        iface.update_ip_addrs(|a| a.push(IpCidr::new(local.into(), if local.is_ipv4() { 32 } else { 128 })).unwrap());
    }
    // The kernel performs actual routed transmission.
    match peer.unwrap_or(local) {
        IpAddr::V4(ip) => { iface.routes_mut().add_default_ipv4_route(if ip.is_unspecified() { Ipv4Addr::LOCALHOST } else { ip })?; }
        IpAddr::V6(ip) => { iface.routes_mut().add_default_ipv6_route(if ip.is_unspecified() { Ipv6Addr::LOCALHOST } else { ip })?; }
    }
    if !iface.brutal_path_persistence_active() {
        eprintln!("qtcp bandwidth history storage unavailable; keeping in-memory history");
    }
    let shared = Arc::new(Mutex::new(Shared {
        sockets: SocketSet::new(vec![]),
        active: BTreeMap::new(),
        failed: false,
    }));
    let notify = Arc::new(Notify::new()?);
    let (requests, rx) = mpsc::channel();
    let (accepted, accept_rx) = async_mpsc::unbounded_channel();
    let dialer = Dialer {
        requests,
        notify: notify.clone(),
    };
    std::thread::Builder::new()
        .name("qtcp-device".into())
        .spawn(move || {
            let result = Reactor {
                dial,
                peer,
                port,
                tuning,
                limit,
                shared: shared.clone(),
                notify,
                iface,
                dev,
                rx,
                accepted,
                next_port: FIRST + u16::from_ne_bytes([seed[0], seed[1]]) % (LAST - FIRST + 1),
            }
            .run();
            if let Err(e) = result {
                eprintln!("qtcp device: {e}");
            }
            if let Ok(mut shared) = shared.lock() {
                shared.failed = true;
                for rec in shared.active.values_mut() {
                    if let Some(w) = rec.read.take() {
                        w.wake();
                    }
                    if let Some(w) = rec.write.take() {
                        w.wake();
                    }
                }
            }
        })?;
    Ok((dialer, accept_rx))
}

fn qtcp_now() -> Instant { Instant::from(std::time::Instant::now()) }
struct Reactor {
    dial: bool,
    tuning: Tuning,
    peer: Option<IpAddr>,
    port: u16,
    limit: usize,
    shared: Arc<Mutex<Shared>>,
    notify: Arc<Notify>,
    iface: Interface,
    dev: LinuxTcpDevice<MTU>,
    rx: mpsc::Receiver<(Tuning, Reply)>,
    accepted: async_mpsc::UnboundedSender<QStream>,
    next_port: u16,
}

impl Reactor {
    fn run(mut self) -> io::Result<()> {
        let mut awaiting = Vec::new();
        let mut stat_at = std::time::Instant::now();
        let native_gso_stats = std::env::var("QTCP_TX_STATS").as_deref() == Ok("1")
            || std::env::var_os("QTCP_NATIVE_LINK_GSO_NEXT_HOP").is_some()
            || std::env::var("QTCP_NATIVE_LINK_GSO").as_deref() == Ok("1");
        loop {
            self.notify.clear();
            let mut replies = Vec::new();
            let mut new_inbound = Vec::new();
            let micros = {
                let mut shared = self.shared.lock().map_err(|_| dead())?;
                let Shared {
                    sockets, active, ..
                } = &mut *shared;

                // Listening pool includes in-flight handshakes; released
                // connections retain their TCP TIME_WAIT until the stack expires it.
                let live = active.values().filter(|r| !r.dropped).count();
                // Example-level connection bound, not a congestion-control limit.
                let total_limit = self.limit * 4;
                while !self.dial
                    && live + awaiting.len() < self.limit
                    && active.len() + awaiting.len() < total_limit
                {
                    let mut s = self.tuning.socket();
                    s.listen(self.port).map_err(io::Error::other)?;
                    awaiting.push(sockets.add(s));
                }

                if self.dial {
                    while let Ok((tuning, reply)) = self.rx.try_recv() {
                        if reply.is_closed() {
                            continue;
                        }
                        if active.len() >= total_limit
                            || active.values().filter(|r| !r.dropped).count() >= self.limit
                        {
                            replies.push((
                                reply,
                                Err(io::Error::other("example connection capacity exhausted")),
                            ));
                            continue;
                        }
                        let port = (FIRST..=LAST).find_map(|_| {
                            let p = self.next_port;
                            self.next_port = if p == LAST { FIRST } else { p + 1 };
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
                                let handle = sockets.add(s);
                                active.insert(handle, Record::default());
                                replies.push((
                                    reply,
                                    Ok(QStream::new(&self.shared, &self.notify, handle)),
                                ));
                            }
                            Err(e) => replies.push((reply, Err(io::Error::other(e)))),
                        }
                    }
                }

                let progressed = matches!(
                    self.iface.poll_cooperative(qtcp_now(), &mut self.dev, sockets,
                        || self.notify.app_waiters.load(Ordering::Acquire) != 0),
                    PollResult::SocketStateChanged
                );
                for i in (0..awaiting.len()).rev() {
                    let h = awaiting[i];
                    match sockets.get::<Socket>(h).state() {
                        State::Established | State::CloseWait => {
                            awaiting.swap_remove(i);
                            active.insert(h, Record::default());
                            new_inbound.push(QStream::new(&self.shared, &self.notify, h));
                        }
                        State::Closed => {
                            awaiting.swap_remove(i);
                            sockets.remove(h);
                        }
                        _ => (),
                    }
                }
                let mut retired = Vec::new();
                for (&h, rec) in active.iter_mut() {
                    let s = sockets.get_mut::<Socket>(h);
                    let state = s.state();
                    rec.peer_fin |= remote_fin(state);
                    if rec.dropped {
                        if s.can_recv() {
                            let _ = s.recv(|data| (data.len(), ()));
                        }
                        if state == State::Closed {
                            retired.push(h);
                        }
                        continue;
                    }
                    if (s.can_recv() || rec.peer_fin || state == State::Closed)
                        && let Some(w) = rec.read.take()
                    {
                        w.wake();
                    }
                    if ((s.can_send() && s.send_room() != 0)
                        || (!connecting(state) && !s.may_send()))
                        && let Some(w) = rec.write.take()
                    {
                        w.wake();
                    }
                }
                let app_waiting = self.notify.app_waiters.load(Ordering::Acquire) != 0;
                let flushed = !app_waiting && matches!(
                    self.iface
                        .poll_egress(qtcp_now(), &mut self.dev, sockets),
                    PollResult::SocketStateChanged
                );
                for h in retired {
                    sockets.remove(h);
                    active.remove(&h);
                }
                if app_waiting {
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
            if native_gso_stats && stat_at.elapsed().as_secs() >= 1 {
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
                    }
                }
                stat_at = std::time::Instant::now();
            }
            // Deliver outside the lock: a canceled receiver can drop a stream.
            for (reply, value) in replies {
                let _ = reply.send(value);
            }
            for stream in new_inbound {
                let _ = self.accepted.send(stream);
            }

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
            let rc = unsafe {
                libc::ppoll(
                    watched.as_mut_ptr(),
                    watched.len() as _,
                    &timeout,
                    std::ptr::null(),
                )
            };
            if rc < 0 {
                let e = io::Error::last_os_error();
                if e.kind() != io::ErrorKind::Interrupted {
                    return Err(e);
                }
            }
        }
    }
}
