#[cfg(feature = "proto-ipv4")]
mod ipv4;
#[cfg(feature = "proto-ipv6")]
mod ipv6;
#[cfg(feature = "proto-sixlowpan")]
mod sixlowpan;

#[allow(unused)]
use std::vec::Vec;

use crate::tests::setup;

use rstest::*;

use super::*;

use crate::iface::Interface;
use crate::phy::ChecksumCapabilities;
#[cfg(feature = "alloc")]
use crate::phy::Loopback;
use crate::time::Instant;

#[allow(unused)]
fn fill_slice(s: &mut [u8], val: u8) {
    for x in s.iter_mut() {
        *x = val
    }
}

#[allow(unused)]
fn recv_all(device: &mut crate::tests::TestingDevice, timestamp: Instant) -> Vec<Vec<u8>> {
    let mut pkts = Vec::new();
    while let Some(pkt) = device.tx_queue.pop_front() {
        pkts.push(pkt)
    }
    pkts
}

#[derive(Debug, PartialEq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
struct MockTxToken;

impl TxToken for MockTxToken {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut junk = [0; 1536];
        f(&mut junk[..len])
    }
}

#[test]
#[should_panic(expected = "The hardware address does not match the medium of the interface.")]
#[cfg(all(feature = "medium-ip", feature = "medium-ethernet", feature = "alloc"))]
fn test_new_panic() {
    let mut device = Loopback::new(Medium::Ethernet);
    let config = Config::new(HardwareAddress::Ip);
    Interface::new(config, &mut device, Instant::ZERO);
}

#[cfg(feature = "socket-udp")]
#[rstest]
#[case::ip(Medium::Ip)]
#[cfg(feature = "medium-ip")]
#[case::ethernet(Medium::Ethernet)]
#[cfg(feature = "medium-ethernet")]
#[case::ieee802154(Medium::Ieee802154)]
#[cfg(feature = "medium-ieee802154")]
fn test_handle_udp_broadcast(#[case] medium: Medium) {
    use crate::socket::udp;
    use crate::wire::IpEndpoint;

    static UDP_PAYLOAD: [u8; 5] = [0x48, 0x65, 0x6c, 0x6c, 0x6f];

    let (mut iface, mut sockets, _device) = setup(medium);

    let rx_buffer = udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY], vec![0; 15]);
    let tx_buffer = udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY], vec![0; 15]);

    let udp_socket = udp::Socket::new(rx_buffer, tx_buffer);

    let mut udp_bytes = vec![0u8; 13];
    let mut packet = UdpPacket::new_unchecked(&mut udp_bytes);

    let socket_handle = sockets.add(udp_socket);

    #[cfg(feature = "proto-ipv6")]
    let src_ip = Ipv6Address::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);
    #[cfg(all(not(feature = "proto-ipv6"), feature = "proto-ipv4"))]
    let src_ip = Ipv4Address::new(0x7f, 0x00, 0x00, 0x02);

    let udp_repr = UdpRepr {
        src_port: 67,
        dst_port: 68,
    };

    #[cfg(feature = "proto-ipv6")]
    let ip_repr = IpRepr::Ipv6(Ipv6Repr {
        src_addr: src_ip,
        dst_addr: IPV6_LINK_LOCAL_ALL_NODES,
        next_header: IpProtocol::Udp,
        payload_len: udp_repr.header_len() + UDP_PAYLOAD.len(),
        hop_limit: 0x40,
    });
    #[cfg(all(not(feature = "proto-ipv6"), feature = "proto-ipv4"))]
    let ip_repr = IpRepr::Ipv4(Ipv4Repr {
        src_addr: src_ip,
        dst_addr: Ipv4Address::BROADCAST,
        next_header: IpProtocol::Udp,
        payload_len: udp_repr.header_len() + UDP_PAYLOAD.len(),
        hop_limit: 0x40,
    });
    let dst_addr = ip_repr.dst_addr();

    // Bind the socket to port 68
    let socket = sockets.get_mut::<udp::Socket>(socket_handle);
    assert_eq!(socket.bind(68), Ok(()));
    assert!(!socket.can_recv());
    assert!(socket.can_send());

    udp_repr.emit(
        &mut packet,
        &ip_repr.src_addr(),
        &ip_repr.dst_addr(),
        UDP_PAYLOAD.len(),
        |buf| buf.copy_from_slice(&UDP_PAYLOAD),
        &ChecksumCapabilities::default(),
    );

    // Packet should be handled by bound UDP socket
    assert_eq!(
        iface.inner.process_udp(
            &mut sockets,
            PacketMeta::default(),
            false,
            ip_repr,
            packet.into_inner(),
        ),
        None
    );

    // Make sure the payload to the UDP packet processed by process_udp is
    // appended to the bound sockets rx_buffer
    let socket = sockets.get_mut::<udp::Socket>(socket_handle);
    assert!(socket.can_recv());
    assert_eq!(
        socket.recv(),
        Ok((
            &UDP_PAYLOAD[..],
            udp::UdpMetadata {
                local_address: Some(dst_addr),
                ..IpEndpoint::new(src_ip.into(), 67).into()
            }
        ))
    );
}

#[test]
#[cfg(all(feature = "medium-ip", feature = "socket-tcp", feature = "proto-ipv6"))]
pub fn tcp_not_accepted() {
    let (mut iface, mut sockets, _) = setup(Medium::Ip);
    let tcp = TcpRepr {
        src_port: 4242,
        dst_port: 4243,
        control: TcpControl::Syn,
        seq_number: TcpSeqNumber(-10001),
        ack_number: None,
        window_len: 256,
        window_scale: None,
        max_seg_size: None,
        sack_permitted: false,
        sack_ranges: [None, None, None],
        timestamp: None,
        payload: &[],
    };

    let mut tcp_bytes = vec![0u8; tcp.buffer_len()];

    tcp.emit(
        &mut TcpPacket::new_unchecked(&mut tcp_bytes),
        &Ipv6Address::new(0xfe80, 0, 0, 0, 0, 0, 0, 2).into(),
        &Ipv6Address::new(0xfe80, 0, 0, 0, 0, 0, 0, 1).into(),
        &ChecksumCapabilities::default(),
    );

    assert_eq!(
        iface.inner.process_tcp(
            &mut sockets,
            false,
            IpRepr::Ipv6(Ipv6Repr {
                src_addr: Ipv6Address::new(0xfe80, 0, 0, 0, 0, 0, 0, 2),
                dst_addr: Ipv6Address::new(0xfe80, 0, 0, 0, 0, 0, 0, 1),
                next_header: IpProtocol::Tcp,
                payload_len: tcp.buffer_len(),
                hop_limit: 64,
            }),
            &tcp_bytes,
        ),
        Some(Packet::new_ipv6(
            Ipv6Repr {
                src_addr: Ipv6Address::new(0xfe80, 0, 0, 0, 0, 0, 0, 1),
                dst_addr: Ipv6Address::new(0xfe80, 0, 0, 0, 0, 0, 0, 2),
                next_header: IpProtocol::Tcp,
                payload_len: tcp.buffer_len(),
                hop_limit: 64,
            },
            IpPayload::Tcp(TcpRepr {
                src_port: 4243,
                dst_port: 4242,
                control: TcpControl::Rst,
                seq_number: TcpSeqNumber(0),
                ack_number: Some(TcpSeqNumber(-10000)),
                window_len: 0,
                window_scale: None,
                max_seg_size: None,
                sack_permitted: false,
                sack_ranges: [None, None, None],
                timestamp: None,
                payload: &[],
            })
        ))
    );
    // Unspecified destination address.
    tcp.emit(
        &mut TcpPacket::new_unchecked(&mut tcp_bytes),
        &Ipv6Address::new(0xfe80, 0, 0, 0, 0, 0, 0, 2).into(),
        &Ipv6Address::UNSPECIFIED.into(),
        &ChecksumCapabilities::default(),
    );

    assert_eq!(
        iface.inner.process_tcp(
            &mut sockets,
            false,
            IpRepr::Ipv6(Ipv6Repr {
                src_addr: Ipv6Address::new(0xfe80, 0, 0, 0, 0, 0, 0, 2),
                dst_addr: Ipv6Address::UNSPECIFIED,
                next_header: IpProtocol::Tcp,
                payload_len: tcp.buffer_len(),
                hop_limit: 64,
            }),
            &tcp_bytes,
        ),
        None,
    );
}

#[test]
#[cfg(all(feature = "medium-ip", feature = "socket-tcp", feature = "proto-ipv4"))]
pub fn tcp_listen_drops_unspecified_src() {
    use crate::socket::tcp;

    let (mut iface, mut sockets, _) = setup(Medium::Ip);

    let tcp_socket = tcp::Socket::new(
        tcp::SocketBuffer::new(vec![0; 64]),
        tcp::SocketBuffer::new(vec![0; 64]),
    );
    let handle = sockets.add(tcp_socket);
    sockets.get_mut::<tcp::Socket>(handle).listen(1234).unwrap();

    let tcp = TcpRepr {
        src_port: 65000,
        dst_port: 1234,
        control: TcpControl::Syn,
        seq_number: TcpSeqNumber(0),
        ack_number: None,
        window_len: 1024,
        window_scale: None,
        max_seg_size: Some(1460),
        sack_permitted: false,
        sack_ranges: [None, None, None],
        timestamp: None,
        payload: &[],
    };

    let mut tcp_bytes = vec![0u8; tcp.buffer_len()];
    tcp.emit(
        &mut TcpPacket::new_unchecked(&mut tcp_bytes),
        &Ipv4Address::UNSPECIFIED.into(),
        &Ipv4Address::new(127, 0, 0, 1).into(),
        &ChecksumCapabilities::default(),
    );

    let reply = iface.inner.process_tcp(
        &mut sockets,
        false,
        IpRepr::Ipv4(Ipv4Repr {
            src_addr: Ipv4Address::UNSPECIFIED,
            dst_addr: Ipv4Address::new(127, 0, 0, 1),
            next_header: IpProtocol::Tcp,
            payload_len: tcp.buffer_len(),
            hop_limit: 64,
        }),
        &tcp_bytes,
    );

    assert_eq!(reply, None);
    assert!(sockets.get_mut::<tcp::Socket>(handle).is_listening());
}


// A busy real-time device may supply another ACK long after the time passed
// to poll(). Keep the application clock domain, not the old poll entry time.
#[test]
#[cfg(feature = "medium-ip")]
fn live_poll_refreshes_time_after_each_receive() {
    use core::sync::atomic::{AtomicI64, Ordering};
    static CLOCK: AtomicI64 = AtomicI64::new(0);
    struct Delayed(crate::tests::TestingDevice);
    impl Device for Delayed {
        type RxToken<'a> = <crate::tests::TestingDevice as Device>::RxToken<'a>;
        type TxToken<'a> = <crate::tests::TestingDevice as Device>::TxToken<'a>;

        fn receive(&mut self, time: Instant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
            let result = self.0.receive(time);
            if result.is_some() { CLOCK.fetch_add(120_000, Ordering::Relaxed); }
            result
        }
        fn transmit(&mut self, time: Instant) -> Option<Self::TxToken<'_>> {
            self.0.transmit(time)
        }
        fn capabilities(&self) -> DeviceCapabilities { self.0.capabilities() }
        fn poll_clock(&self) -> Option<fn() -> Instant> {
            Some(|| Instant::from_micros(CLOCK.load(Ordering::Relaxed)))
        }
    }

    CLOCK.store(90_000_000, Ordering::Relaxed); // unrelated clock epoch
    let (mut iface, mut sockets, mut device) = setup(Medium::Ip);
    device.rx_queue.push_back(vec![]);
    device.rx_queue.push_back(vec![]);
    let mut device = Delayed(device);
    iface.poll(Instant::from_millis(15), &mut device, &mut sockets);
    assert_eq!(iface.inner.now(), Instant::from_millis(255));

    // Synthetic callers still own the clock, regardless of RX queue length.
    let (mut iface, mut sockets, mut device) = setup(Medium::Ip);
    device.rx_queue.push_back(vec![]);
    device.rx_queue.push_back(vec![]);
    iface.poll(Instant::from_millis(15), &mut device, &mut sockets);
    assert_eq!(iface.inner.now(), Instant::from_millis(15));
}

#[test]
#[cfg(feature = "medium-ip")]
fn cooperative_poll_yields_without_dropping_buffered_ingress() {
    let (mut iface, mut sockets, mut device) = setup(Medium::Ip);
    for _ in 0..3 { device.rx_queue.push_back(vec![]); }
    iface.poll_cooperative(Instant::ZERO, &mut device, &mut sockets, || true);
    assert_eq!(device.rx_queue.len(), 2);
    iface.poll_cooperative(Instant::ZERO, &mut device, &mut sockets, || false);
    assert!(device.rx_queue.is_empty());
}

#[test]
#[cfg(feature = "medium-ip")]
fn cooperative_buffered_ingress_finishes_ready_batch_but_respects_hard_yield() {
    struct Buffered(crate::tests::TestingDevice, usize, usize);
    impl Device for Buffered {
        type RxToken<'a>=<crate::tests::TestingDevice as Device>::RxToken<'a>;
        type TxToken<'a>=<crate::tests::TestingDevice as Device>::TxToken<'a>;
        fn receive(&mut self,t:Instant)->Option<(Self::RxToken<'_>,Self::TxToken<'_>)> {
            self.1+=1;
            self.0.receive(t)
        }
        fn transmit(&mut self,t:Instant)->Option<Self::TxToken<'_>>{self.0.transmit(t)}
        fn capabilities(&self)->DeviceCapabilities{self.0.capabilities()}
        fn poll_rx_buffered(&self)->bool {self.1 < self.2}
    }
    let (mut iface, mut sockets, mut device)=setup(Medium::Ip);
    for _ in 0..5 {device.rx_queue.push_back(vec![]);}
    let mut device=Buffered(device,0,3);
    // Soft app wake: only finish the already-buffered three records.
    iface.poll_cooperative_buffered_ingress(Instant::ZERO,&mut device,&mut sockets,
        |buffered|!buffered,true,None);
    assert_eq!(device.1,3);
    assert_eq!(device.0.rx_queue.len(),2);
    // A hard deadline always wins, even when more records are buffered.
    device.2=5;
    iface.poll_cooperative_buffered_ingress(Instant::ZERO,&mut device,&mut sockets,
        |_|true,true,None);
    assert_eq!(device.1,4);
    assert_eq!(device.0.rx_queue.len(),1);
    // The retained suffix is admitted exactly once on the next poll.
    iface.poll_cooperative_buffered_ingress(Instant::ZERO,&mut device,&mut sockets,
        |buffered|!buffered,true,None);
    assert_eq!(device.1,5);
    assert!(device.0.rx_queue.is_empty());
}

#[test]
#[cfg(feature = "medium-ip")]
fn ingress_first_policy_does_not_start_egress_when_receive_yields() {
    struct Counting(crate::tests::TestingDevice,usize);
    impl Device for Counting {
        type RxToken<'a>=<crate::tests::TestingDevice as Device>::RxToken<'a>;
        type TxToken<'a>=<crate::tests::TestingDevice as Device>::TxToken<'a>;
        fn receive(&mut self,t:Instant)->Option<(Self::RxToken<'_>,Self::TxToken<'_>)>{self.0.receive(t)}
        fn transmit(&mut self,t:Instant)->Option<Self::TxToken<'_>>{self.0.transmit(t)}
        fn capabilities(&self)->DeviceCapabilities{self.0.capabilities()}
        fn poll_tx(&mut self)->bool{self.1+=1;self.0.poll_tx()}
    }
    let (mut iface,mut sockets,mut device)=setup(Medium::Ip);
    device.rx_queue.push_back(vec![]);device.rx_queue.push_back(vec![]);
    let mut device=Counting(device,0);
    iface.poll_cooperative_ingress_policy(Instant::ZERO,&mut device,&mut sockets,||true,true);
    assert_eq!(device.0.rx_queue.len(),1);assert_eq!(device.1,0);
    iface.poll_cooperative_ingress_policy(Instant::ZERO,&mut device,&mut sockets,||false,true);
    assert!(device.0.rx_queue.is_empty());assert!(device.1>0);
}

#[cfg(all(feature = "medium-ip", feature = "proto-ipv4", feature = "socket-udp"))]
#[test]
fn egress_probe_yields_only_when_device_reports_ingress() {
    use crate::socket::udp;
    struct ProbeDevice(crate::tests::TestingDevice, bool);
    impl Device for ProbeDevice {
        type RxToken<'a> = <crate::tests::TestingDevice as Device>::RxToken<'a>;
        type TxToken<'a> = <crate::tests::TestingDevice as Device>::TxToken<'a>;
        fn receive(&mut self, t: Instant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> { self.0.receive(t) }
        fn transmit(&mut self, t: Instant) -> Option<Self::TxToken<'_>> { self.0.transmit(t) }
        fn capabilities(&self) -> DeviceCapabilities { self.0.capabilities() }
        fn poll_rx_ready(&self) -> bool { self.1 && !self.0.tx_queue.is_empty() }
    }
    let (mut iface, mut sockets, device) = setup(Medium::Ip);
    let mut device = ProbeDevice(device, true);
    let mut udp = udp::Socket::new(
        udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 2], vec![0; 32]),
        udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 3], vec![0; 32]),
    );
    udp.bind(4321).unwrap();
    for _ in 0..3 { udp.send_slice(b"x", (IpAddress::v4(192,168,1,2), 5432)).unwrap(); }
    sockets.add(udp);
    let (result, ready) = iface.poll_cooperative_egress_probe(
        Instant::ZERO, &mut device, &mut sockets, || false, false, Some(Duration::ZERO));
    assert_eq!(result, PollResult::SocketStateChanged);
    assert!(ready);
    assert_eq!(device.0.tx_queue.len(), 1);
    device.1 = false;
    let (_, ready) = iface.poll_cooperative_egress_probe(
        Instant::ZERO, &mut device, &mut sockets, || false, false, Some(Duration::ZERO));
    assert!(!ready);
    assert_eq!(device.0.tx_queue.len(), 3);
}

#[cfg(all(feature="std", feature="socket-tcp", feature="proto-ipv4", feature="medium-ip"))]
#[test]
fn brutal_wildcard_history_is_not_hidden_by_a_lower_exact_path_observation() {
    use crate::socket::brutal_history::PersistentMultiPeaks;
    struct Cleanup(std::path::PathBuf);
    impl Drop for Cleanup {fn drop(&mut self){let _=std::fs::remove_dir_all(&self.0);}}
    let temp=Cleanup(std::env::temp_dir().join(format!("qtcp-wildcard-test-{}-{}",std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos())));
    let (mut iface,_,_)=setup(Medium::Ip);
    let wildcard=IpAddress::v4(0,0,0,0);
    let local=IpAddress::v4(192,168,1,1);
    let remote=IpAddress::v4(192,0,2,7);
    let other=IpAddress::v4(192,0,2,8);
    {
        let mut store=PersistentMultiPeaks::open(temp.0.clone(),"test-").unwrap();
        for slot in 0..6 {store.record(remote.into(),slot,200_000_000);}
        // Drop flushes the real backing files before a new interface loads.
    }
    let store=PersistentMultiPeaks::open(temp.0.clone(),"test-").unwrap();
    let restored=store.peaks()[&std::net::IpAddr::from(remote)];
    let ctx=iface.context();
    ctx.brutal_path_history.insert((wildcard,remote),restored);
    // An ordinary directed path cannot use an unspecified source's history.
    assert_eq!(ctx.brutal_path_starting_bandwidth(local,remote),None);
    ctx.brutal_multi_persistence=Some((wildcard,store));
    assert_eq!(ctx.brutal_path_starting_bandwidth(local,remote),Some(200_000_000));
    ctx.remember_brutal_path_bandwidth(local,remote,20_000_000);
    assert_eq!(ctx.brutal_path_starting_bandwidth(local,remote),Some(200_000_000));
    assert_eq!(ctx.brutal_path_bandwidth(local,remote),Some(200_000_000));
    assert_eq!(ctx.brutal_path_starting_bandwidth(local,other),None);
    assert_eq!(ctx.brutal_path_bandwidth(remote,local),None);
    // A higher exact measurement raises the corresponding wildcard slot.
    ctx.remember_brutal_path_bandwidth(local,remote,300_000_000);
    assert_eq!(ctx.brutal_path_starting_bandwidth(local,remote),Some(300_000_000));
    assert_eq!(ctx.brutal_path_bandwidth(wildcard,remote),Some(300_000_000));
    drop(iface);
    let reopened=PersistentMultiPeaks::open(temp.0.clone(),"test-").unwrap();
    let rates=reopened.peaks()[&std::net::IpAddr::from(remote)];
    assert_eq!(rates.iter().copied().max(),Some(300_000_000));
    assert!(rates.iter().all(|&r|r>=200_000_000));
    assert!(!reopened.peaks().contains_key(&std::net::IpAddr::from(other)));
}
