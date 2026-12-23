use smoltcp::socket::brutal_history;
use serde_json::{Value, json};
mod batch;
mod ring;
use smoltcp::phy::linux_rx_offload as rx_offload;
mod reuse;
use smoltcp::iface::{Config, Interface, SocketSet};
use smoltcp::phy::{Device, Medium, RawSocket};
use smoltcp::socket::tcp::{self, Socket, SocketBuffer, State};
use smoltcp::time::{Duration as SmolDuration, Instant as SmolInstant};
use smoltcp::wire::{EthernetAddress, IpAddress, IpCidr, Ipv4Address};
use std::os::fd::AsRawFd;
use std::time::{Duration, Instant};

fn field(contents: &str, name: &str) -> u64 {
    contents
        .lines()
        .find_map(|line| {
            line.strip_prefix(name)?
                .split_whitespace()
                .next()?
                .parse()
                .ok()
        })
        .unwrap_or(0)
}
fn packet_socket_statistics(fd: libc::c_int) -> [u32; 2] {
    let mut pk = [0u32; 2];
    let mut plen = std::mem::size_of_val(&pk) as libc::socklen_t;
    // SAFETY: PACKET_STATISTICS returns up to the supplied buffer length.
    let ps = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_PACKET,
            libc::PACKET_STATISTICS,
            pk.as_mut_ptr().cast(),
            &mut plen,
        )
    };
    assert_eq!(ps, 0);
    pk
}

fn packet_receive_buffer(fd: libc::c_int) -> std::io::Result<usize> {
    let mut bytes: libc::c_int = 0;
    let mut len = std::mem::size_of_val(&bytes) as libc::socklen_t;
    // SAFETY: getsockopt writes one c_int to this process's stack.
    if unsafe { libc::getsockopt(fd, libc::SOL_SOCKET, libc::SO_RCVBUF,
                                (&mut bytes as *mut libc::c_int).cast(), &mut len) } < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(bytes as usize)
}

fn configure_packet_receive_buffer(fd: libc::c_int, wanted: usize) -> std::io::Result<usize> {
    let initial = packet_receive_buffer(fd)?;
    if wanted <= initial {
        return Ok(initial);
    }
    // Linux doubles the supplied SO_RCVBUF value to account for overhead.
    let bytes: libc::c_int = (wanted / 2).try_into().expect("bounded receive queue");
    // SAFETY: setsockopt reads one initialized c_int on this socket only.
    if unsafe { libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_RCVBUF,
                                (&bytes as *const libc::c_int).cast(),
                                std::mem::size_of_val(&bytes) as libc::socklen_t) } < 0 {
        return Err(std::io::Error::last_os_error());
    }
    packet_receive_buffer(fd)
}

fn socket_now() -> SmolInstant {
    let mut tv = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: valid initialized output, Linux monotonic clock, shared with receiver.
    assert_eq!(unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut tv) },0);
    SmolInstant::from_micros((tv.tv_sec as i64)*1_000_000+(tv.tv_nsec as i64)/1000)
}

fn thread_cpu_ns() -> u64 {
    let mut tv = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    assert_eq!(unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut tv) }, 0);
    tv.tv_sec as u64 * 1_000_000_000 + tv.tv_nsec as u64
}

fn trace_clock_anchor() -> [i64; 3] {
    let before = socket_now().total_micros();
    let wall = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap();
    [before, wall.as_micros().try_into().unwrap(), socket_now().total_micros()]
}

fn observe(start: Instant, pss: bool) -> Value {
    let mut u: libc::rusage = unsafe { std::mem::zeroed() };
    // SAFETY: getrusage writes to an initialized, valid rusage pointer.
    assert_eq!(unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut u) }, 0);
    let cpu = (u.ru_utime.tv_sec + u.ru_stime.tv_sec) as f64
        + (u.ru_utime.tv_usec + u.ru_stime.tv_usec) as f64 / 1e6;
    let proc_stat = std::fs::read_to_string("/proc/stat").unwrap();
    let mut total = 0u64;
    let mut idle = 0u64;
    for (i, n) in proc_stat
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .skip(1)
        .take(8)
        .enumerate()
    {
        let n = n.parse::<u64>().unwrap();
        total += n;
        if i == 3 || i == 4 {
            idle += n;
        }
    }
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let pss = if pss {
        field(
            &std::fs::read_to_string("/proc/self/smaps_rollup").unwrap(),
            "Pss:",
        )
    } else {
        0
    };
    json!({"T": start.elapsed().as_secs_f64(), "CPU":cpu,"User":u.ru_utime.tv_sec as f64 + u.ru_utime.tv_usec as f64/1e6,"Sys":u.ru_stime.tv_sec as f64 + u.ru_stime.tv_usec as f64/1e6, "Busy":total-idle,"Total":total,"RSS":field(&status,"VmRSS:"),"PSS":pss})
}
fn ms(d: Duration) -> SmolDuration {
    SmolDuration::from_micros(d.as_micros().max(1).min(u64::MAX as u128) as u64)
}
fn do_wait(fd: i32, iface: &mut Interface, sockets: &SocketSet<'_>, cap: Duration) {
    // Guard against float/rounding churn on a deadline which is already due.
    let limit = ms(cap);
    let delta = iface
        .poll_delay(socket_now(), sockets)
        .map_or(limit, |d| d.min(limit));
    let us = delta.total_micros().max(25);
    let ts = libc::timespec {
        tv_sec: (us / 1_000_000) as _,
        tv_nsec: ((us % 1_000_000) * 1000) as _,
    };
    let mut pfd = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: pfd contains one initialized Linux pollfd; timeout is valid.
    let rc = unsafe { libc::ppoll(&mut pfd, 1, &ts, std::ptr::null()) };
    if rc < 0 {
        assert_eq!(
            std::io::Error::last_os_error().kind(),
            std::io::ErrorKind::Interrupted
        );
    }
}

trait LabDevice: Device + AsRawFd {
    fn lab_register_slab(&mut self,_bytes:&std::sync::Arc<[u8]>) {}
    fn flush(&mut self) -> bool {
        true
    }
    fn repeat(&self) -> bool {
        false
    }
    fn stats(&self) -> Value {
        Value::Null
    }
}
impl LabDevice for RawSocket {}
impl LabDevice for reuse::Reuse {}

#[derive(Clone, Copy)]
enum PollStyle {
    Drain,
    Bounded,
    BoundedFresh { ingress: usize },
}

fn service<D: LabDevice>(dev: &mut D, iface: &mut Interface, sockets: &mut SocketSet<'_>, style: PollStyle) -> bool {
    if !dev.flush() { return false; }
    let now = socket_now();
    if matches!(style, PollStyle::Drain) {
        iface.poll(now, dev, sockets);
    } else {
        use smoltcp::iface::{PollIngressSingleResult, PollResult};
        let clock = || if matches!(style, PollStyle::BoundedFresh { .. }) { socket_now() } else { now };
        let ingress = match style { PollStyle::BoundedFresh { ingress } => ingress, _ => 64 };
        iface.poll_maintenance(clock());
        for _ in 0..ingress {
            if iface.poll_ingress_single(clock(), dev, sockets) == PollIngressSingleResult::None { break; }
        }
        for _ in 0..64 {
            if iface.poll_egress(clock(), dev, sockets) == PollResult::None { break; }
        }
    }
    dev.flush()
}

const IRREVOCABLE_V1: &[u8] = b"SMOLTCP-LAB-IRREVOCABLE-SACK/1\n";

fn routed_test_endpoint() -> Option<(Ipv4Address, Ipv4Address, Ipv4Address, u16)> {
    let local = std::env::var("SMOL_TEST_LOCAL_IP").ok()?;
    let get = |k| std::env::var(k).expect("incomplete routed test endpoint");
    Some((local.parse().expect("test local IPv4"), get("SMOL_TEST_GATEWAY").parse().expect("test gateway IPv4"),
        get("SMOL_TEST_PEER").parse().expect("test peer IPv4"), get("SMOL_TEST_PORT").parse().expect("test port")))
}


fn pc_pattern(offset: usize) -> u8 {
    let x = offset & 0xffff;
    ((x ^ (x >> 7) ^ (x >> 13)).wrapping_mul(53)) as u8
}

// Budget for short ingress bursts on the data receiver only; this is not
// the smoltcp TCP receive window or the sender's ACK socket policy.
const DATA_PACKET_RX_QUEUE_KIB: usize = 2048;

fn receive_pc<D: LabDevice>(mut dev: D, mac: [u8; 6], request: bool, production: bool) {
    let fd = dev.as_raw_fd();
    let packet_rx_kib = std::env::var("SMOL_LAB_PACKET_RX_KIB").ok()
        .map_or(DATA_PACKET_RX_QUEUE_KIB, |s| s.parse::<usize>().expect("packet receive queue KiB"));
    assert!(packet_rx_kib <= 4096, "packet receive queue must be at most 4096 KiB");
    let desired_packet_rx_bytes = packet_rx_kib << 10;
    let packet_rx_bytes = configure_packet_receive_buffer(fd, desired_packet_rx_bytes)
        .expect("set per-socket packet receive queue");
    if packet_rx_bytes < desired_packet_rx_bytes {
        eprintln!("packet receive queue limited by kernel to {packet_rx_bytes} bytes");
    }
    let mut iface = Interface::new(Config::new(EthernetAddress(mac).into()), &mut dev, socket_now());
    let routed = routed_test_endpoint();
    let (local, gateway) = routed.map_or((Ipv4Address::new(198, 18, 136, 2), Ipv4Address::new(198, 18, 136, 1)),
        |(local, gateway, _, _)| (local, gateway));
    iface.update_ip_addrs(|a| a.push(IpCidr::new(IpAddress::Ipv4(local), 30)).unwrap());
    iface.routes_mut().add_default_ipv4_route(gateway).unwrap();
    let mut sockets = SocketSet::new(vec![]);
    // The controlled PC fixture can absorb larger out-of-order bursts.
    // Keep the standard receiver unchanged and honor explicit A/B sizes.
    let rx_mib = std::env::var("SMOL_PC_RX_MIB")
        .ok()
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(if production { 128 } else if request { 64 } else { 10 })
        .clamp(1, if production { 1024 } else if request { 64 } else { 32 });
    let mut sock = Socket::new(SocketBuffer::new(vec![0; rx_mib << 20]), SocketBuffer::new(vec![0; 1024]));
    if production {
        let mut config = tcp::SmartBrutalConfig::default();
        if let Ok(gain) = std::env::var("SMOL_BRUTAL_GAIN") {
            config.window_gain_tenths = gain.parse().expect("gain in tenths");
        }
        if let Ok(rate) = std::env::var("SMOL_BRUTAL_MBPS") {
            let bps = rate.parse::<u64>().expect("fixed Mbps").checked_mul(1_000_000).unwrap();
            assert!(sock.set_fixed_brutal(bps, config));
        } else {
            assert!(sock.set_smart_brutal(config));
        }
    }
    sock.set_nagle_enabled(false);
    if let Some((_, _, peer, port)) = routed {
        let source = std::env::var("SMOL_TEST_SOURCE_PORT").ok()
            .map_or(49152, |p| p.parse().expect("test source port"));
        sock.connect(iface.context(), (IpAddress::Ipv4(peer), port), source).unwrap();
    } else {
        sock.listen(39325).unwrap();
    }
    let h = sockets.add(sock);
    let start = Instant::now();
    let mut offered = false;
    let mut established_at = None;
    let mut began = None;
    let mut last = None;
    let configured_measure = std::env::var("BBR_TEST_MEASURE_SECS").ok()
        .map(|x| x.parse::<usize>().expect("measurement duration"));
    let measure = configured_measure.unwrap_or(8);
    assert!((4..=48).contains(&measure));
    let receive_until = configured_measure.map_or(13, |n| n + 3);
    let mut bins = vec![0usize; measure];
    let mut steady_cpu_start = None;
    let mut steady_cpu_end = None;
    let mut max_gap = 0f64;
    let mut long_gaps = 0u64;
    let mut gaps_300=0u64;
    let mut gaps_600=0u64;
    let mut negotiated=false;
    let mut offset = 0usize;
    let patterned = std::env::var_os("SMOL_PC_CHECK_PATTERN").is_some();
    let exact = std::env::var("BBR_TEST_EXACT_BYTES").ok()
        .map(|n| n.parse::<usize>().expect("BBR_TEST_EXACT_BYTES must be nonnegative"))
        .unwrap_or(0);
    while start.elapsed() < Duration::from_secs(configured_measure.map_or(20, |n| (n as u64 + 11).max(20))) {
        service(&mut dev, &mut iface, &mut sockets, if production { PollStyle::BoundedFresh { ingress:64 } } else { PollStyle::Drain });
        let sock = sockets.get_mut::<Socket>(h);
        if sock.state() == State::Established && established_at.is_none() {
            established_at = Some(Instant::now());
            if production {
                negotiated=sock.controlled_peer_sack_active();
                assert!(negotiated,"production receiver must negotiate irrevocable SACK");
            }
        }
        // On a routed test the network can deliver the application preface
        // before the pure ACK of the SYN/ACK. Keep this fixture preface apart
        // from the handshake; the normal isolated benchmark is unchanged.
        let offer_ready = routed.is_none() || established_at.is_some_and(|t| t.elapsed() >= Duration::from_millis(500));
        if request && !offered && offer_ready && sock.irrevocable_sack_receive_version() == Some(tcp::IRREVOCABLE_SACK_V1) {
            assert_eq!(sock.send_slice(IRREVOCABLE_V1).unwrap(), IRREVOCABLE_V1.len());
            offered = true;
        }
        if sock.can_recv() {
            let now = Instant::now();
            let first = *began.get_or_insert(now);
            let dt = now.duration_since(first);
            let bin = dt.as_secs() as usize;
            if bin < bins.len() {
                let n = sock.recv(|data| {
                    assert!(data.iter().enumerate().all(|(i, &b)| b == if patterned { pc_pattern(offset + i) } else { 0x39 }), "bad synthetic payload at {offset}");
                    offset += data.len();
                    (data.len(), data.len())
                }).unwrap();
                if n != 0 {
                    if let Some(earlier) = last {
                        if earlier >= first + Duration::from_secs(2) {
                            let gap = now.duration_since(earlier);
                            max_gap = max_gap.max(gap.as_secs_f64() * 1000.0);
                            long_gaps += u64::from(gap >= Duration::from_millis(500));
                            gaps_300 += u64::from(gap >= Duration::from_millis(300));
                            gaps_600 += u64::from(gap >= Duration::from_millis(600));
                        }
                    }
                    last = Some(now);
                    bins[bin] += n;
                }
            } else {
                let _ = sock.recv(|data| {
                    assert!(data.iter().enumerate().all(|(i, &b)| b == if patterned { pc_pattern(offset + i) } else { 0x39 }), "bad synthetic payload at {offset}");
                    offset += data.len();
                    (data.len(), ())
                });
            }
        }
        if let Some(first) = began {
            let elapsed = first.elapsed();
            if elapsed >= Duration::from_secs(2) && steady_cpu_start.is_none() {
                steady_cpu_start = Some((elapsed, thread_cpu_ns()));
            }
            if elapsed >= Duration::from_secs(measure as u64) && steady_cpu_end.is_none() {
                steady_cpu_end = Some((elapsed, thread_cpu_ns()));
            }
        }
        if exact == 0 && began.is_some_and(|t| t.elapsed() >= Duration::from_secs(receive_until as u64)) { break; }
        if began.is_some() && !sock.may_recv() { break; }
        do_wait(fd, &mut iface, &sockets, Duration::from_millis(10));
    }
    if exact != 0 { assert_eq!(offset, exact, "incomplete finite receive"); }
    let measured = began.is_some_and(|t| t.elapsed() >= Duration::from_secs(measure as u64));
    if production {
        assert!(negotiated);
        if measured {
            if let (Some(first),Some(last))=(began,last) {
                let gap=(first+Duration::from_secs(measure as u64)).saturating_duration_since(last.max(first+Duration::from_secs(2)));
                max_gap=max_gap.max(gap.as_secs_f64()*1000.);
                gaps_300+=u64::from(gap>=Duration::from_millis(300));
                gaps_600+=u64::from(gap>=Duration::from_millis(600));
            }
        }
    }
    let [packet_socket_rx, packet_socket_drops] = packet_socket_statistics(fd);
    let receiver_cpu_pct = steady_cpu_start.zip(steady_cpu_end).and_then(|((a, x), (b, y))| {
        (b > a).then(|| 100e-9 * (y - x) as f64 / (b - a).as_secs_f64())
    });
    println!("{}", json!({"offered_irrevocable":offered, "negotiated_irrevocable":negotiated, "rx_socket_buffer_bytes":rx_mib << 20, "rx_window_clamp_bytes":rx_mib << 20, "packet_rcvbuf_bytes":packet_rx_bytes,"receiver_cpu_pct":receiver_cpu_pct,"packet_socket_rx":packet_socket_rx,"packet_socket_drops":packet_socket_drops, "receiver_buffer_mib":rx_mib,"io":dev.stats(),"complete_sample":measured,
        "assembler_max_segment_count": smoltcp::config::ASSEMBLER_MAX_SEGMENT_COUNT,
        "checked_bytes":bins.iter().sum::<usize>(), "verified_total_bytes":offset, "steady_mbps": bins[2..].iter().sum::<usize>() as f64 * 8.0 / ((measure - 2) as f64 * 1e6),
        "bins_mbps":bins.iter().map(|n| *n as f64 * 8.0 / 1e6).collect::<Vec<_>>(), "delivery_gaps":{"max_ms":max_gap, "ge_500ms":long_gaps, "ge_300ms":gaps_300, "ge_600ms":gaps_600}}));
    assert!(exact != 0 || measured, "connection ended before measurement completed");
}

fn main() {
    if std::env::var("SMOL_PRECISE_WAKE").as_deref() == Ok("1") {
        // Per-thread Linux timer slack only. Never alters the host or qdisc.
        assert_eq!(unsafe { libc::prctl(libc::PR_SET_TIMERSLACK, 1u64, 0u64, 0u64, 0u64) }, 0);
    }
    let args: Vec<_> = std::env::args().collect();
    if args.len() == 2 && args[1] == "--build-config" {
        println!("{}", json!({
            "assembler_max_segment_count": smoltcp::config::ASSEMBLER_MAX_SEGMENT_COUNT,
        }));
        return;
    }
    assert_eq!(args.len(), 5, "usage: smoltcp-cost IFACE MAC TAG APP_MBPS (or --build-config)");
    let iface_name = &args[1];
    let mac: Vec<u8> = args[2]
        .split(':')
        .map(|x| u8::from_str_radix(x, 16).unwrap())
        .collect();
    let tag = &args[3];
    let app_rate: u64 = args[4].parse().unwrap();
    let dev = RawSocket::new(iface_name, Medium::Ethernet).unwrap();
    let fd = dev.as_raw_fd();
    let production_dual = std::env::var_os("SMOL_QTCP_DUAL").is_some();
    if production_dual || std::env::var_os("SMOL_ACK_RCVBUF").is_some() {
        // Match the hosted LinuxTcpDevice receive queue for the dual-end
        // raw benchmark; this is separate from TCP payload windows.
        let bytes: libc::c_int = if production_dual {32} else {4} * 1024 * 1024;
        let rc = unsafe { libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_RCVBUFFORCE, (&bytes as *const libc::c_int).cast(), std::mem::size_of_val(&bytes) as _) };
        assert_eq!(rc, 0, "setting per-socket ACK receive buffer: {}", std::io::Error::last_os_error());
    }
    let on: libc::c_int = 1;
    // SAFETY: valid packet socket fd and pointer to one initialized c_int.
    assert_eq!(
        unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_PACKET,
                23,
                (&on as *const libc::c_int).cast(),
                std::mem::size_of_val(&on) as _,
            )
        },
        0
    );
    let mac: [u8; 6] = mac.try_into().unwrap();
    if let Ok(mode) = std::env::var("SMOL_PC_RECEIVER") {
        assert!(matches!(mode.as_str(), "standard" | "irrevocable" | "qtcp"));
        receive_pc(ring::Ring::new(dev, iface_name), mac, mode == "irrevocable", mode == "qtcp");
    } else if std::env::var_os("SMOL_RING").is_some() {
        run(ring::Ring::new(dev, iface_name), mac, tag, app_rate);
    } else if let Ok(size) = std::env::var("SMOL_BATCH") {
        run(
            batch::Batch::new(dev, size.parse().expect("batch count")),
            mac,
            tag,
            app_rate,
        );
    } else if std::env::var_os("SMOL_REUSE").is_some() {
        run(reuse::Reuse::new(dev), mac, tag, app_rate);
    } else {
        run(dev, mac, tag, app_rate);
    }
}
fn run<D: LabDevice>(mut dev: D, mac: [u8; 6], tag: &str, app_rate: u64) {
    let fd = dev.as_raw_fd();
    let mut config = Config::new(EthernetAddress(mac).into());
    config.random_seed = tag.bytes().fold(0x6254_7170_b8d4_a731u64, |h, b| {
        (h ^ u64::from(b)).wrapping_mul(1099511628211)
    });
    if let Ok(seed) = std::env::var("SMOL_LAB_FLOW_SEED") {
        config.random_seed = seed.parse::<u64>().expect("SMOL_LAB_FLOW_SEED must be a u64");
    }
    let source_port = 49152 + (config.random_seed % 15000) as u16;
    let mut iface = Interface::new(config, &mut dev, socket_now());
    let routed = routed_test_endpoint();
    let (local, gateway) = routed.map_or((Ipv4Address::new(198, 18, 135, 1), Ipv4Address::new(198, 18, 135, 2)),
        |(local, gateway, _, _)| (local, gateway));
    iface.update_ip_addrs(|a| a.push(IpCidr::new(IpAddress::Ipv4(local), 30)).unwrap());
    iface.routes_mut().add_default_ipv4_route(gateway).unwrap();
    let mut sockets = SocketSet::new(vec![]);
    let tx_mib = std::env::var("SMOL_LAB_TX_MIB")
        .ok()
        .map(|value| value.parse::<usize>().unwrap().clamp(1, 256))
        .unwrap_or(16);
    let mut sock = Socket::new(
        SocketBuffer::new(vec![0; 1 << 20]),
        SocketBuffer::new(vec![0; tx_mib << 20]),
    );
    sock.set_lab_tlp(std::env::var("SMOL_TLP").as_deref() == Ok("1"));
    sock.set_lab_sack_followup(std::env::var("SMOL_SACK_FOLLOWUP").as_deref() == Ok("1"));
    sock.set_lab_mature(std::env::var("SMOL_MATURE").as_deref() == Ok("1"));
    match std::env::var("SMOL_PACING").as_deref() {
        Ok("model") => sock.set_lab_pacing(tcp::LabPacing::Model),
        Ok(value) => {
            let mbps = value.parse::<u64>().expect("SMOL_PACING is model or integer Mbps");
            assert!(mbps > 0, "SMOL_PACING requires a positive Mbps rate");
            sock.set_lab_pacing(tcp::LabPacing::Fixed(mbps.saturating_mul(1_000_000)));
        }
        Err(_) => (),
    }
    sock.set_lab_sack_start(std::env::var("SMOL_SACK_START").as_deref() == Ok("1"));
    sock.set_lab_board(std::env::var("SMOL_SACK_BOARD").as_deref() == Ok("1"));
    sock.set_lab_rack(std::env::var("SMOL_RACK").as_deref() == Ok("1"));
    let shadow=std::env::var("SMOL_SHADOW_RATE").as_deref()==Ok("1");
    sock.set_lab_delivery(shadow);
    sock.set_congestion_control(tcp::CongestionControl::Cubic);
    let bbr_v1 = std::env::var("SMOL_BBR_V1").as_deref() == Ok("1");
    let bbr_next = std::env::var("SMOL_BBR_NEXT").as_deref() == Ok("1");
    assert!(!(bbr_v1 && bbr_next), "select one BBR profile");
    let bbr = bbr_v1 || bbr_next;
    if bbr {
        assert!(std::env::var_os("SMOL_PACING").is_none(), "BBR owns the pacer");
        if bbr_next {
            sock.set_lab_bbr_next();
        } else {
            let multi = std::env::var("SMOL_BBR_MULTI").as_deref() == Ok("1");
            sock.set_lab_mature(multi);
            if multi { sock.set_lab_board(true); }
            sock.set_lab_bbr(true);
        }
        if std::env::var("SMOL_BBR_ACK_RETIME").as_deref() == Ok("0") {
            sock.set_lab_bbr_ack_retime(false);
        }
        if std::env::var_os("SMOL_BBR_RACK_RTO_TEST").is_some() {
            sock.set_lab_brutal_rack_rto(false);
        }
        if std::env::var("SMOL_BBR_HEAD_CREDIT").as_deref() == Ok("1") {
            sock.set_lab_bbr_head_credit();
        }
        if std::env::var("SMOL_BBR_STARTUP_DELIVERY_WATERMARK").as_deref() == Ok("1") {
            sock.set_lab_bbr_startup_delivery_watermark(true);
        }
        if let Ok(rounds) = std::env::var("SMOL_BBR_STARTUP_RECHECK_BUDGET") {
            sock.set_lab_bbr_startup_deferral_budget(Some(rounds.parse().expect("startup recheck budget")));
        }
        if std::env::var("SMOL_BBR_REPAIR_FEEDBACK").as_deref() == Ok("1") {
            sock.set_lab_bbr_repair_feedback(10, 40, 280);
            sock.set_lab_bbr_copy_spare_only(std::env::var("SMOL_BBR_REPAIR_SPARE_ONLY").as_deref() == Ok("1"));
        }
    }
    let manual_brutal = std::env::var("SMOL_BRUTAL_MBPS").ok();
    let auto_brutal = manual_brutal.is_none() && std::env::var("SMOL_BRUTAL_AUTO").as_deref()==Ok("1");
    let fixed_dual = manual_brutal.is_some() && std::env::var_os("SMOL_QTCP_DUAL").is_some();
    let production_brutal = auto_brutal || fixed_dual;
    let smart_defaults = tcp::SmartBrutalConfig::default();
    let explicit_copy_plan = [
        "SMOL_BRUTAL_SECOND_COPY_LOSS_PPM", "SMOL_BRUTAL_HEAD_COPY",
        "SMOL_BRUTAL_STALLED_HEAD_COPY", "SMOL_BRUTAL_STAGED_HEAD_COPY_MS",
    ].iter().any(|key| std::env::var_os(key).is_some());
    let mut brutal_history=None;
    let mut history_prior=None;
    if manual_brutal.is_some() || auto_brutal {
        assert!(!bbr && std::env::var_os("SMOL_PACING").is_none(), "Brutal owns the pacer");
        let default_gain = if production_brutal { smart_defaults.window_gain_tenths } else { 15 };
        let gain = std::env::var("SMOL_BRUTAL_GAIN").ok().map_or(default_gain, |v| v.parse().expect("gain in tenths"));
        if let Some(value)=&manual_brutal {
            let mbps: u64 = value.parse().expect("SMOL_BRUTAL_MBPS expects integer Mbps");
            let bps = mbps.checked_mul(1_000_000).expect("Brutal rate overflow");
            if fixed_dual {
                assert!(!explicit_copy_plan, "fixed dual benchmark uses production recovery defaults");
                let config = tcp::SmartBrutalConfig {window_gain_tenths:gain,..smart_defaults};
                assert!(sock.set_fixed_brutal(bps, config), "invalid fixed qtcp configuration");
            } else {
                sock.set_lab_brutal(bps, gain);
            }
        } else {
            let key=std::env::var("SMOL_BRUTAL_PATH").ok();
            let dir=std::env::var_os("SMOL_BRUTAL_HISTORY_DIR");
            assert_eq!(key.is_some(),dir.is_some(),"configure both a path key and a history directory");
            if let (Some(key),Some(dir))=(key,dir) {
                let offset=std::env::var("SMOL_BRUTAL_TZ_OFFSET_MIN").ok()
                    .map_or(480,|v|v.parse().expect("timezone offset in minutes"));
                let h=brutal_history::History::open(std::path::Path::new(&dir),&key,offset)
                    .expect("cannot open/lock this path's Brutal history");
                history_prior=h.prior();
                brutal_history=Some(h);
            }
            let mut config = tcp::SmartBrutalConfig {
                historical_bps: history_prior,
                window_gain_tenths: gain,
                rack_packet_shortcuts: std::env::var("SMOL_RACK_SACK_THRESHOLD").as_deref() == Ok("1")
                    && std::env::var("SMOL_RACK_KEEP_REO").as_deref() != Ok("1"),
                ..smart_defaults
            };
            if let Ok(start) = std::env::var("SMOL_BRUTAL_AUTO_START_MBPS") {
                config.fallback_bps = start.parse::<u64>().expect("cold-start rate in Mbps")
                    .checked_mul(1_000_000).expect("cold-start rate overflow");
            }
            if explicit_copy_plan || std::env::var("SMOL_BRUTAL_REPAIR_COPIES").as_deref() == Ok("0") {
                config.repair_copies = false;
            }
            // The legacy marker-based benchmark is still a separate test arm.
            if std::env::var_os("SMOL_PC_ALLOW_IRREVOCABLE").is_some()
                || std::env::var("SMOL_BRUTAL_CONTROLLED_SACK").as_deref() == Ok("0")
            {
                config.controlled_sack = false;
            }
            assert!(sock.set_smart_brutal(config), "invalid Smart Brutal configuration");
        }
        if std::env::var_os("SMOL_BRUTAL_RTO_HEAD_ONLY").is_some() {
            assert!(std::env::var_os("SMOL_BRUTAL_HEAD_COPY").is_none(), "use only one head policy per arm");
            sock.set_lab_brutal_rto_head_only();
        }
        if std::env::var_os("SMOL_BRUTAL_RTO_HEAD_BOUNDED").is_some() {
            assert!(std::env::var_os("SMOL_BRUTAL_HEAD_COPY").is_none(), "use only one head policy per arm");
            sock.set_lab_brutal_rto_head_bounded();
        }
        if std::env::var_os("SMOL_BRUTAL_RACK_RTO").is_some() {
            for key in ["SMOL_BRUTAL_RTO_HEAD_ONLY", "SMOL_BRUTAL_RTO_HEAD_BOUNDED"] {
                assert!(std::env::var_os(key).is_none(), "RACK RTO can pair with a paced copy, not a head hold");
            }
            sock.set_lab_brutal_rack_rto(std::env::var_os("SMOL_BRUTAL_RACK_RTO_ZERO_REO").is_some());
        }
        if let Ok(loss) = std::env::var("SMOL_BRUTAL_SECOND_COPY_LOSS_PPM") {
            for key in ["SMOL_BRUTAL_HEAD_COPY", "SMOL_BRUTAL_STALLED_HEAD_COPY", "SMOL_BRUTAL_STAGED_HEAD_COPY_MS"] {
                assert!(std::env::var_os(key).is_none(), "use only one head-copy policy");
            }
            let spacing = std::env::var("SMOL_BRUTAL_SECOND_COPY_SPACING_MS").ok()
                .map_or(5, |s| s.parse().expect("copy spacing in ms"));
            let lifetime = std::env::var("SMOL_BRUTAL_SECOND_COPY_LIFETIME_MS").ok()
                .map(|s| s.parse().expect("copy lifetime in ms"));
            let target = std::env::var("SMOL_BRUTAL_SECOND_COPY_TARGET_PPM").ok()
                .map_or(1, |s| s.parse().expect("residual whole-train target in ppm"));
            assert!(sock.set_lab_second_copy_target(loss.parse().expect("loss in ppm"), target, spacing, lifetime),
                    "loss input must be 0..=100000 ppm, target 1..=1000000 ppm, and lifetime must fit the budget");
            if let Ok(cap) = std::env::var("SMOL_BRUTAL_SECOND_COPY_CAP") {
                sock.set_lab_second_copy_cap(cap.parse().expect("copy cap (1 through 5)"));
            }
            if std::env::var("SMOL_BRUTAL_EVERY_REPAIR_COPY").as_deref() == Ok("1") {
                assert_ne!(std::env::var("SMOL_BRUTAL_SECOND_COPY_LATE_HEAD").as_deref(), Ok("1"));
                if std::env::var("SMOL_BRUTAL_REPAIR_LOSS_FEEDBACK").as_deref() == Ok("1") {
                    sock.set_lab_every_repair_feedback();
                } else {
                    sock.set_lab_every_repair_copy();
                }
            } else if std::env::var("SMOL_BRUTAL_SECOND_COPY_LATE_HEAD").as_deref() == Ok("1") {
                sock.set_lab_second_copy_late_head();
            }
        } else if let Ok(spacing) = std::env::var("SMOL_BRUTAL_STAGED_HEAD_COPY_MS") {
            assert!(std::env::var_os("SMOL_BRUTAL_STALLED_HEAD_COPY").is_none());
            assert!(std::env::var_os("SMOL_BRUTAL_HEAD_COPY").is_none());
            sock.set_lab_staged_head_copy(spacing.parse().expect("copy spacing in ms"));
        } else if std::env::var_os("SMOL_BRUTAL_STALLED_HEAD_COPY").is_some() {
            assert!(std::env::var_os("SMOL_BRUTAL_RACK_RTO_ZERO_REO").is_some());
            assert!(std::env::var_os("SMOL_BRUTAL_HEAD_COPY").is_none());
            sock.set_lab_brutal_stalled_head_copy(std::env::var_os("SMOL_BRUTAL_COPY_FIRST_SEND").is_some());
        } else if std::env::var_os("SMOL_BRUTAL_HEAD_COPY").is_some() {
            sock.set_lab_brutal_head_copy();
        }
    }
    if !production_brutal || ["SMOL_PACE_PHASE", "SMOL_PACE_TRACE", "SMOL_PACE_AFTER_STARTUP"]
        .iter().any(|key| std::env::var_os(key).is_some())
    {
        sock.set_lab_pacing_clock(
            std::env::var("SMOL_PACE_PHASE").ok()
                .map_or(production_brutal && smart_defaults.phase_pacing, |value| value == "1"),
            std::env::var("SMOL_PACE_TRACE").as_deref() == Ok("1"),
            std::env::var("SMOL_PACE_AFTER_STARTUP").as_deref() == Ok("1"),
        );
    }
    if let Ok(value) = std::env::var("SMOL_PACE_QUANTUM_US") {
        let micros = value.parse::<u16>().expect("SMOL_PACE_QUANTUM_US expects microseconds");
        assert!(micros <= 2500, "SMOL_PACE_QUANTUM_US must be <= 2500");
        sock.set_lab_pacing_quantum(micros);
    }
    if let Ok(us) = std::env::var("SMOL_PACE_DEBT_CAP_US") {
        sock.set_lab_pacing_debt_cap(us.parse::<u16>().expect("pacer debt cap in microseconds"));
    }
    sock.set_lab_delivery_sack_policy(
        std::env::var("SMOL_BBR_LARGE_SACK").as_deref() == Ok("1"),
        std::env::var("SMOL_BBR_SACK_KEEPALIVE").as_deref() == Ok("1"),
    );
    sock.set_lab_delivery_journal(std::env::var("SMOL_BBR_SACK_JOURNAL").as_deref() == Ok("1"));
    if std::env::var_os("SMOL_BBR_DEFER_LOSS_PLATEAU").is_some() { sock.set_lab_defer_loss_plateau(); }
    if !production_brutal || ["SMOL_RACK_SACK_THRESHOLD", "SMOL_RACK_KEEP_REO", "SMOL_RACK_RETRANS_EVIDENCE"]
        .iter().any(|key| std::env::var_os(key).is_some())
    {
        sock.set_lab_rack_loss_options(
            (bbr_next || std::env::var("SMOL_RACK_SACK_THRESHOLD").as_deref() == Ok("1"))
                && std::env::var("SMOL_RACK_KEEP_REO").as_deref() != Ok("1"),
            std::env::var_os("SMOL_RACK_RETRANS_EVIDENCE").is_some(),
        );
    }
    match std::env::var("SMOL_BBR_RACK_ONLY_FAST_HEAD").as_deref() {
        Ok("1") => sock.set_lab_bbr_rack_only_fast_head(),
        Ok("after-startup") => sock.set_lab_bbr_fast_head_startup_only(),
        _ => {}
    }
    if std::env::var_os("SMOL_BBR_HEAD_RESCUE").is_some() { sock.set_lab_head_rescue(); }
    if std::env::var_os("SMOL_BBR_ACK_AGGREGATION").is_some() { sock.set_lab_ack_aggregation(); }
    if std::env::var_os("SMOL_BBR_CONSERVE").is_some() { sock.set_lab_conserve_recovery_window(); }
    if std::env::var_os("SMOL_BBR_PRESERVE_RTO").is_some()
        || std::env::var_os("SMOL_BRUTAL_PRESERVE_RTO").is_some() { sock.set_lab_preserve_on_rto(); }
    if std::env::var_os("SMOL_BBR_STARTUP_WINDOW").is_some() { sock.set_lab_bbr_startup_window_gain(); }
    if std::env::var_os("SMOL_BBR_WIRE_RATE").is_some() { sock.set_lab_bbr_wire_rate(); }
    if let Ok(value) = std::env::var("SMOL_BBR_PROBE_MULTIPLIER") { sock.set_lab_bbr_probe_multiplier(value.parse().expect("probe multiplier")); }
    if let Ok(value) = std::env::var("SMOL_BBR_PROBE_DOWN") { sock.set_lab_bbr_probe_down_gain(value.parse().expect("probe down gain")); }
    if std::env::var_os("SMOL_DELIVERY_FIFO").is_some() { sock.set_lab_delivery_fifo(); }
    if let Ok(us) = std::env::var("SMOL_LAB_BDP_FLOOR_US") { sock.lab_set_bdp_floor(us.parse().unwrap()); }
    if std::env::var_os("SMOL_LAB_DELIVERY_TRAIN").is_some() { sock.set_lab_delivery_train(); }
    if std::env::var_os("SMOL_RACK_CACHE_PIPE").is_some() {
        assert!(sock.lab_enable_cached_rack_pipe());
    }
    if std::env::var_os("SMOL_LAB_INDEXED_RACK").is_some() {
        assert!(sock.lab_enable_indexed_rack());
    }
    if std::env::var_os("SMOL_LAB_BITMAP_RACK").is_some() {
        assert!(sock.lab_enable_bitmap_rack());
    }
    if std::env::var_os("SMOL_LAB_SACK_CURSOR").is_some() {
        assert!(sock.lab_enable_sack_cursor());
    }
    if std::env::var_os("SMOL_LAB_SACK_DELTA").is_some() {
        assert!(sock.lab_enable_sack_delta());
    }
    sock.set_nagle_enabled(false);
    if let Some((_, _, _, port)) = routed {
        sock.listen(port).unwrap();
    } else {
        sock.connect(iface.context(), (IpAddress::v4(198, 18, 136, 2), 39325), source_port).unwrap();
    }
    let h = sockets.add(sock);
    let handshake = Instant::now() + Duration::from_secs(if routed.is_some() { 18 } else { 6 });
    loop {
        service(&mut dev, &mut iface, &mut sockets, PollStyle::Drain);
        if sockets.get::<Socket>(h).state() == State::Established {
            break;
        }
        assert!(Instant::now() < handshake, "TCP handshake timed out");
        do_wait(fd, &mut iface, &sockets, Duration::from_millis(50));
    }
    let idle_end = Instant::now() + Duration::from_millis(1200);
    while Instant::now() < idle_end {
        service(&mut dev, &mut iface, &mut sockets, PollStyle::Drain);
        do_wait(
            fd,
            &mut iface,
            &sockets,
            idle_end.saturating_duration_since(Instant::now()),
        );
    }
    if std::env::var_os("SMOL_PC_ALLOW_IRREVOCABLE").is_some() {
        let sock = sockets.get_mut::<Socket>(h);
        if sock.recv_queue() == IRREVOCABLE_V1.len() {
            let mut candidate = [0; IRREVOCABLE_V1.len()];
            if sock.peek_slice(&mut candidate) == Ok(candidate.len()) && candidate == IRREVOCABLE_V1 {
                assert_eq!(sock.recv_slice(&mut candidate).unwrap(), IRREVOCABLE_V1.len());
                let span_mib = std::env::var("SMOL_PC_TX_SPAN_MIB").ok()
                    .and_then(|x| x.parse::<usize>().ok()).unwrap_or(10).clamp(tx_mib, 32);
                // The legacy marker is decoded only in this isolated fixture.
                let enabled = if std::env::var_os("SMOL_PC_RETAIN_SACKED").is_some() {
                    sock.lab_confirm_irrevocable_sack(tx_mib << 20, span_mib << 20, false)
                } else {
                    sock.negotiate_irrevocable_sack(Some(tcp::IRREVOCABLE_SACK_V1), span_mib << 20)
                };
                assert!(enabled);
                if let Some(records) = std::env::var_os("SMOL_PC_RACK_RECORDS") {
                    let records: usize = records.to_str().unwrap().parse().unwrap();
                    assert!(sock.lab_set_sparse_rack_record_budget(records));
                }
            }
        }
    }
    if std::env::var_os("SMOL_LAB_BYPASS_PACING").is_some() {
        sockets.get_mut::<Socket>(h).lab_bypass_pacing_after_startup();
    }
    if std::env::var_os("SMOL_LAB_CREDIT_TRAIN").is_some() {
        sockets.get_mut::<Socket>(h).lab_set_credit_train();
    }
    if std::env::var_os("SMOL_LAB_SPARSE_GSO_TRAIN").is_some() {
        assert!(sockets.get_mut::<Socket>(h).set_lab_sparse_gso_train(true));
    }
    if std::env::var_os("SMOL_LAB_DEFER_ACK_MARKS").is_some() {
        assert!(sockets.get_mut::<Socket>(h).set_lab_brutal_defer_ack_marks(true));
    }
    if std::env::var_os("SMOL_LAB_ACK_PROFILE").is_some() {
        assert!(sockets.get_mut::<Socket>(h).lab_enable_ack_profile(thread_cpu_ns));
    }
    let trace_anchor = if std::env::var_os("SMOL_LAB_LOSS_TRACE").is_some() {
        assert!(sockets.get_mut::<Socket>(h).lab_enable_loss_trace());
        Some(trace_clock_anchor())
    } else {
        None
    };
    let mut wait_us = [0u64; 6];
    let mut wait_calls = [0u64; 6];
    let mut sparse_wait_us = [0u64; 4];
    if let Ok(expect) = std::env::var("SMOL_PC_EXPECT_IRREVOCABLE") {
        let active = sockets.get::<Socket>(h).lab_sparse_summary().is_some_and(|(enabled, _, _)| enabled);
        assert!(matches!(expect.as_str(), "0" | "1"), "invalid expected negotiation state");
        assert_eq!(active, expect == "1", "wrong irrevocable SACK mode before application data");
    }
    let start = Instant::now();
    let idle = observe(start, true);
    let two_packet_probe = std::env::var("SMOL_TWO_PACKET_PROBE").as_deref() == Ok("1");
    let limit = if two_packet_probe { 2000 } else { usize::MAX };
    let run_secs = std::env::var("BBR_TEST_MEASURE_SECS").ok()
        .map_or(12, |x| {
            let measure = x.parse::<u64>().expect("measurement duration");
            assert!((4..=48).contains(&measure));
            measure + 2
        });
    let end = start + Duration::from_secs(if two_packet_probe { 4 } else { run_secs });
    let mut next = start;
    let mut tick = start + Duration::from_millis(100);
    let pulse=std::env::var("SMOL_SHADOW_PULSE").as_deref()==Ok("1");
    let chunk_kib = std::env::var("SMOL_LAB_CHUNK_KIB").ok().map(|v| v.parse::<usize>().unwrap());
    if let Some(kib) = chunk_kib { assert!(app_rate == 0 && matches!(kib, 64 | 256 | 1024 | 4096)); }
    let patterned = std::env::var_os("SMOL_PC_CHECK_PATTERN").is_some();
    let mut data = vec![0x39u8; chunk_kib.map_or(if app_rate == 0 { 65536 } else { 16384 }, |kib| kib * 1024)];
    if patterned {
        assert_eq!(data.len(), 65536);
        for (i, b) in data.iter_mut().enumerate() { *b = pc_pattern(i); }
    }
    // Both paths replay the same immutable payload; owned mode passes the lease rather than copying.
    let data: std::sync::Arc<[u8]> = data.into();
    std::hint::black_box(&data);
    let owned_tx = std::env::var_os("SMOL_LAB_OWNED_TX").is_some();
    if std::env::var_os("SMOL_LAB_TX_IOV_BATCH").is_some() { assert!(owned_tx); }
    dev.lab_register_slab(&data);
    if owned_tx { assert!(sockets.get_mut::<Socket>(h).lab_enable_owned_tx()); }
    let poll_style = if std::env::var_os("SMOL_LAB_FRESH_CLOCK").is_some() {
        let ingress = std::env::var("SMOL_LAB_FRESH_INGRESS_QUOTA").ok()
            .map(|x| x.parse::<usize>().expect("positive ingress quota")).unwrap_or(64);
        assert!((1..=64).contains(&ingress));
        PollStyle::BoundedFresh { ingress }
    } else if std::env::var_os("SMOL_LAB_BOUNDED_POLL").is_some() {
        PollStyle::Bounded
    } else {
        PollStyle::Drain
    };
    let mut samples = vec![];
    let mut checkpoint_at = Instant::now()+Duration::from_secs(5);
    let max_unsent = std::env::var("SMOL_LAB_UNSENT_KIB").ok()
        .and_then(|n| n.parse::<usize>().ok()).map(|n| n.clamp(64,8192) << 10)
        .unwrap_or(usize::MAX);
    let mut accepted = 0usize;
    let stream_cursor = std::env::var_os("SMOL_LAB_OWNED_CURSOR").is_some();
    assert!(!stream_cursor || owned_tx);
    let mut cursor = 0;
    while Instant::now() < end {
        let sock = sockets.get_mut::<Socket>(h);
        if !sock.may_send() {
            break;
        }
        let now = Instant::now();
        if app_rate > 0 && now.saturating_duration_since(next) > Duration::from_millis(3) {
            next = now;
        }
        let workload_on = !pulse || now.saturating_duration_since(start).as_millis()%1000<350;
        if workload_on && (app_rate == 0 || now >= next) {
            for _ in 0..64 {
                if !sock.can_send() || accepted >= limit {
                    break;
                }
                let room = max_unsent.saturating_sub(sock.lab_tx_unsent());
                if room == 0 { break; }
                let count = (data.len() - cursor).min(limit - accepted).min(room);
                let n = if owned_tx { sock.lab_send_owned(&data,cursor,count) }
                    else { sock.send_slice(&data[cursor..cursor+count]) }.unwrap();
                accepted += n;
                if stream_cursor || patterned { cursor = (cursor + n) % data.len(); }
                if app_rate > 0 {
                    next += Duration::from_nanos(n as u64 * 8000 / app_rate);
                    break;
                }
            }
        }
        sock.lab_delivery_workload(workload_on && (app_rate == 0 || now>=next) && accepted<limit);
        let flushed = service(&mut dev, &mut iface, &mut sockets, poll_style);
        let now = Instant::now();
        if now >= tick {
            let mut time=observe(start,samples.len()%10==0);
            time["mono_us"]=json!(socket_now().total_micros());
            if let Some(r)=sockets.get_mut::<Socket>(h).lab_delivery_report() {
                time["delivery"]=json!(r);
            }
            if let Some(b)=sockets.get::<Socket>(h).lab_bbr_snap() { time["bbr"]=json!(b); }
            if let Some(s) = sockets.get::<Socket>(h).lab_bbr_startup_snapshot() { time["bbr_startup"] = json!(s); }
            if let Some(bps) = sockets.get::<Socket>(h).lab_bbr_startup_delivery_bps() { time["bbr_startup_delivery_bps"] = json!(bps); }
            if let Some(b) = sockets.get::<Socket>(h).lab_brutal_snap() {
                time["brutal"] = json!(b);
                time["head"] = json!(sockets.get::<Socket>(h).lab_recovery_head_snapshot(socket_now()));
            }
            let gate = sockets.get::<Socket>(h).lab_tx_gate(socket_now());
            if let Some(profile) = sockets.get::<Socket>(h).lab_ack_profile() {
                time["ack_profile"] = json!(profile);
            }
            time["tx_credit"]=json!(gate.0);
            time["repair_loss_feedback"]=json!(sockets.get::<Socket>(h).lab_copy_loss_feedback(socket_now()));
            let auto_stats=sockets.get::<Socket>(h).lab_brutal_auto_stats();
            time["brutal_auto"]=json!(auto_stats);
            if auto_brutal {time["mono_us"]=json!(socket_now().total_micros());}
            if now>=checkpoint_at {
                if let (Some(history),Some(stats))=(brutal_history.as_mut(),auto_stats) {
                    if let Err(err)=history.record(stats[1]) { eprintln!("Brutal history checkpoint: {err}"); }
                }
                checkpoint_at=now+Duration::from_secs(5);
            }
            time["pacing"]=json!(sockets.get::<Socket>(h).lab_pacing_counts());
            time["pacing_clock"]=json!(sockets.get::<Socket>(h).lab_pacing_clock_ledger());
            time["wait_us"]=json!(wait_us);
            time["sparse_wait_us"]=json!(sparse_wait_us);
            time["sparse_gate"]=json!(sockets.get::<Socket>(h).lab_sparse_gate());
            time["wait_calls"]=json!(wait_calls);
            samples.push(time);
            tick = now + Duration::from_millis(100);
        }
        let sock = sockets.get::<Socket>(h);
        if !flushed {
            std::thread::sleep(Duration::from_micros(50));
            continue;
        }
        if dev.repeat() || (app_rate == 0 && sock.can_send() && accepted < limit && sock.lab_tx_unsent() < max_unsent) {
            continue;
        }
        let wake = if workload_on && sock.can_send() && accepted < limit && sock.lab_tx_unsent() < max_unsent {
            tick.min(next)
        } else {
            tick
        };
        let bin = sock.lab_tx_gate(socket_now()).1;
        let sparse_gate = sock.lab_sparse_gate();
        let wait_start = Instant::now();
        do_wait(
            fd,
            &mut iface,
            &sockets,
            wake.min(end).saturating_duration_since(now),
        );
        let elapsed = wait_start.elapsed().as_micros() as u64;
        wait_us[bin] += elapsed;
        // These counters can overlap; the last singles out queued repairs
        // when both window and cache admission still have room.
        if let Some(([resident, span], repair)) = sparse_gate {
            if resident == 0 { sparse_wait_us[0] += elapsed; }
            if span == 0 { sparse_wait_us[1] += elapsed; }
            if repair { sparse_wait_us[2] += elapsed; }
            if repair && resident != 0 && span != 0 && bin != 1 && bin != 3 { sparse_wait_us[3] += elapsed; }
        }
        wait_calls[bin] += 1;
    }
    let last = observe(start, true);
    let pk = packet_socket_statistics(fd);
    let mut ack_receive_bytes: libc::c_int = 0;
    let mut ack_buf_len = std::mem::size_of_val(&ack_receive_bytes) as libc::socklen_t;
    assert_eq!(unsafe { libc::getsockopt(fd, libc::SOL_SOCKET, libc::SO_RCVBUF, (&mut ack_receive_bytes as *mut libc::c_int).cast(), &mut ack_buf_len) }, 0);

    let mut summary = json!({"tag":tag,"tx_mib":tx_mib,"max_unsent":max_unsent,"owned_tx":owned_tx,"train_count":sockets.get::<Socket>(h).lab_delivery_train_count(),"engine":"smoltcp","copy_clock":sockets.get::<Socket>(h).lab_copy_clock_counts(),"copy_stall":sockets.get::<Socket>(h).lab_copy_stall_counts(),"head_copies":sockets.get::<Socket>(h).lab_brutal_head_copies(),"brutal":sockets.get::<Socket>(h).lab_brutal_snap(),"loss_options":sockets.get::<Socket>(h).lab_loss_options(),"rack_loss_options":sockets.get::<Socket>(h).lab_rack_loss_options(),"startup_deferrals":sockets.get::<Socket>(h).lab_startup_deferrals(),"head_rescues":sockets.get::<Socket>(h).lab_head_rescues(),"preserved_rtos":sockets.get::<Socket>(h).lab_preserved_rtos(),"rack_rto_reo":sockets.get::<Socket>(h).lab_rack_rto_reo(),"rack_rto":sockets.get::<Socket>(h).lab_rack_rto_counts(),"rto_head_escalations":sockets.get::<Socket>(h).lab_rto_head_escalations(),"rto_head_probes":sockets.get::<Socket>(h).lab_rto_head_probes(),"app_rate":app_rate,"accepted":accepted,"idle":idle,"trace":samples,"last":last,"ack_receive_bytes":ack_receive_bytes,"packet_socket_rx":pk[0],"packet_socket_drops":pk[1],"batch":dev.stats(),"pacing":sockets.get::<Socket>(h).lab_pacing_counts(),"delivery_fifo_active":sockets.get::<Socket>(h).lab_delivery_fifo_active(),"delivery_guard":sockets.get::<Socket>(h).lab_delivery_guard_snap(),"pace_late_hist":sockets.get::<Socket>(h).lab_pacing_lateness(),"timer_slack_ns":unsafe { libc::prctl(libc::PR_GET_TIMERSLACK, 0u64, 0u64, 0u64, 0u64) },"tlp":sockets.get::<Socket>(h).lab_tlp_counts(),"mature":sockets.get::<Socket>(h).lab_mature_counts(), "rack":sockets.get::<Socket>(h).lab_rack_counts(), "board_changed":sockets.get::<Socket>(h).lab_board_changed(), "board_extra":sockets.get::<Socket>(h).lab_board_extra(), "recovery":sockets.get::<Socket>(h).lab_recovery_counts(),"sack_start":sockets.get::<Socket>(h).lab_sack_start_counts()});
    summary["assembler_max_segment_count"] = json!(smoltcp::config::ASSEMBLER_MAX_SEGMENT_COUNT);
    summary["bbr_profile"] = json!(sockets.get::<Socket>(h).lab_bbr_profile().map(|p| format!("{p:?}")));
    summary["ack_retimes"] = json!(sockets.get::<Socket>(h).lab_bbr_ack_retimes());
    summary["ack_profile"] = json!(sockets.get::<Socket>(h).lab_ack_profile());
    summary["ack_mark_counts"] = json!(sockets.get::<Socket>(h).lab_ack_mark_counts());
    summary["bbr_head_credit_sends"] = json!(sockets.get::<Socket>(h).lab_bbr_head_credit_sends());
    summary["second_copy_probability_ppm"] = json!(sockets.get::<Socket>(h).lab_second_copy_probability_inputs());
    summary["second_head_copy"] = json!(sockets.get::<Socket>(h).lab_second_head_copy_stats());
    summary["adaptive_copy_budgets"] = json!(sockets.get::<Socket>(h).lab_feedback_copy_budgets());
    summary["every_repair_copy"] = json!(sockets.get::<Socket>(h).lab_every_repair_copy_stats());
    summary["second_copy_late_head"] = json!(sockets.get::<Socket>(h).lab_second_copy_late_head_counts());
    summary["staged_head_copies"] = json!(sockets.get::<Socket>(h).lab_staged_head_copies());
    summary["rack_first_fallback"] = json!(sockets.get::<Socket>(h).lab_mature_first_fallback());
    summary["rack_first_rto_refusal"] = json!(sockets.get::<Socket>(h).lab_mature_first_rto_refusal());
    summary["rack_late_retries"] = json!(sockets.get::<Socket>(h).lab_rack_late_retries());
    summary["sparse_tx"] = json!(sockets.get::<Socket>(h).lab_sparse_summary());
    if fixed_dual {
        summary["qtcp_fixed_mbps"] = json!(manual_brutal.as_ref().unwrap().parse::<u64>().unwrap());
    }
    if let Some(anchor) = trace_anchor {
        let (events, dropped) = sockets.get::<Socket>(h).lab_loss_trace().expect("loss trace");
        summary["loss_trace"] = json!({
            "clock_anchors": [anchor, trace_clock_anchor()], "events": events, "dropped": dropped,
        });
    }
    let auto_stats=sockets.get::<Socket>(h).lab_brutal_auto_stats();
    summary["brutal_auto"]=json!(auto_stats);
    summary["brutal_history_prior_bps"]=json!(history_prior);
    if let (Some(history),Some(stats))=(brutal_history.as_mut(),auto_stats) {
        if let Err(err)=history.record(stats[1]) { eprintln!("Brutal history checkpoint: {err}"); }
    }
    println!("{summary}");
    // Receiver ends the fixed-duration sample; do not alter its probe.
}
