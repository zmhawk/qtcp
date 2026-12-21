#![cfg(all(
    feature = "alloc",
    feature = "medium-ip",
    feature = "proto-ipv4",
    feature = "socket-tcp"
))]

use smoltcp::iface::{Config, Interface, SocketSet};
use smoltcp::phy::{Loopback, Medium};
use smoltcp::socket::tcp::{IRREVOCABLE_SACK_V1, Socket, SocketBuffer, State};
use smoltcp::time::Instant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr};

fn socket() -> Socket<'static> {
    Socket::new(
        SocketBuffer::new(vec![0; 4096]),
        SocketBuffer::new(vec![0; 4096]),
    )
}

#[test]
fn controlled_handshake_enables_only_supported_direction_and_legacy_transfer_is_intact() {
    for peer_version in [Some(IRREVOCABLE_SACK_V1), None, Some(2)] {
        let mut device = Loopback::new(Medium::Ip);
        let mut iface =
            Interface::new(Config::new(HardwareAddress::Ip), &mut device, Instant::ZERO);
        let ip = IpAddress::v4(127, 0, 0, 1);
        iface.update_ip_addrs(|addrs| addrs.push(IpCidr::new(ip, 8)).unwrap());

        let mut sender = socket();
        sender.set_lab_brutal(100_000_000, 15);
        sender.set_lab_brutal_rack_rto(false);
        assert_eq!(sender.irrevocable_sack_receive_version(), None);
        assert!(!sender.negotiate_irrevocable_sack(peer_version, 8192));
        sender.connect(iface.context(), (ip, 9000), 49152).unwrap();

        let mut receiver = socket();
        receiver.listen(9000).unwrap();
        let mut sockets = SocketSet::new(vec![]);
        let tx = sockets.add(sender);
        let rx = sockets.add(receiver);

        for ms in 0..20 {
            iface.poll(Instant::from_millis(ms), &mut device, &mut sockets);
        }
        assert_eq!(sockets.get::<Socket>(tx).state(), State::Established);
        assert_eq!(sockets.get::<Socket>(rx).state(), State::Established);
        assert_eq!(
            sockets.get::<Socket>(rx).irrevocable_sack_receive_version(),
            Some(IRREVOCABLE_SACK_V1)
        );

        // Model the existing application handshake conveying a receiver offer,
        // omitting it on legacy peers, or sending a newer incompatible version.
        // Do not replace the send buffer while handshake bytes are in flight.
        let handshake = b"app hello";
        let sender = sockets.get_mut::<Socket>(tx);
        assert_eq!(sender.send_slice(handshake).unwrap(), handshake.len());
        assert!(!sender.negotiate_irrevocable_sack(peer_version, 8192));
        for ms in 20..80 {
            iface.poll(Instant::from_millis(ms), &mut device, &mut sockets);
        }
        let mut hello = [0; 16];
        let n = sockets
            .get_mut::<Socket>(rx)
            .recv_slice(&mut hello)
            .unwrap();
        assert_eq!(&hello[..n], handshake);
        assert_eq!(sockets.get::<Socket>(tx).send_queue(), 0);

        let expected = peer_version == Some(IRREVOCABLE_SACK_V1);
        let sender = sockets.get_mut::<Socket>(tx);
        assert!(!sender.negotiate_irrevocable_sack(peer_version, 1024));
        assert_eq!(
            sender.negotiate_irrevocable_sack(peer_version, 8192),
            expected
        );
        assert_eq!(sender.negotiate_irrevocable_sack(None, 8192), expected);
        assert_eq!(sender.lab_sparse_summary().is_some(), expected);
        assert!(sockets.get::<Socket>(rx).lab_sparse_summary().is_none());

        let payload = b"ordinary application bytes and nothing else";
        assert_eq!(
            sockets.get_mut::<Socket>(tx).send_slice(payload).unwrap(),
            payload.len()
        );
        for ms in 80..140 {
            iface.poll(Instant::from_millis(ms), &mut device, &mut sockets);
        }
        let receiver = sockets.get_mut::<Socket>(rx);
        assert_eq!(receiver.recv_queue(), payload.len());
        let mut bytes = [0; 128];
        let n = receiver.recv_slice(&mut bytes).unwrap();
        assert_eq!(&bytes[..n], payload);
        assert_eq!(sockets.get::<Socket>(tx).send_queue(), 0);
    }
}

#[test]
fn private_syn_offer_enables_both_directions_and_legacy_falls_back_without_stream_bytes() {
    let app = b"native application bytes";
    for (client_enabled, server_enabled) in [(true, true), (false, true), (true, false), (false, false)] {
        let mut dev = Loopback::new(Medium::Ip);
        let mut iface = Interface::new(Config::new(HardwareAddress::Ip), &mut dev, Instant::ZERO);
        let ip = IpAddress::v4(127, 0, 0, 1);
        iface.update_ip_addrs(|a| a.push(IpCidr::new(ip, 8)).unwrap());
        let socket = |enabled: bool| {
            let mut sock = socket();
            assert!(sock.set_smart_brutal(smoltcp::socket::tcp::SmartBrutalConfig {
                controlled_sack: enabled,
                ..Default::default()
            }));
            sock
        };
        let mut client = socket(client_enabled);
        client.connect(iface.context(), (ip, 9000), 49152).unwrap();
        let mut server = socket(server_enabled);
        server.listen(9000).unwrap();
        let mut sockets = SocketSet::new(vec![]);
        let c = sockets.add(client);
        let r = sockets.add(server);
        for ms in 0..10 {
            iface.poll(Instant::from_millis(ms), &mut dev, &mut sockets);
        }
        for h in [c, r] {
            let s = sockets.get_mut::<Socket>(h);
            assert_eq!(s.state(), State::Established);
            assert_eq!(s.controlled_peer_sack_active(), client_enabled && server_enabled);
            assert_eq!(s.recv_queue(), 0);
            assert_eq!(s.send_room(), 4096);
        }
        assert!(sockets.get_mut::<Socket>(r).prime_brutal_path_history(50_000_000));
        assert_eq!(sockets.get::<Socket>(r).lab_brutal_snap().unwrap()[0], 45_000_000);
        assert_eq!(sockets.get_mut::<Socket>(r).send_slice(app).unwrap(), app.len());
        assert!(!sockets.get_mut::<Socket>(r).prime_brutal_path_history(100_000_000));
        for ms in 10..60 {
            iface.poll(Instant::from_millis(ms), &mut dev, &mut sockets);
        }
        let mut out = [0; 64];
        assert_eq!(sockets.get_mut::<Socket>(c).recv_slice(&mut out).unwrap(), app.len());
        assert_eq!(&out[..app.len()], app);
    }
}
