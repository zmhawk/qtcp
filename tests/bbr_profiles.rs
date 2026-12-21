#![cfg(all(
    feature = "alloc",
    feature = "medium-ip",
    feature = "proto-ipv4",
    feature = "socket-tcp"
))]

use smoltcp::iface::{Config, Interface, SocketSet};
use smoltcp::phy::{Loopback, Medium};
use smoltcp::socket::tcp::{LAB_BBR_NEXT_V1, LabBbrProfile, Socket, SocketBuffer, State};
use smoltcp::time::Instant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr};

fn socket() -> Socket<'static> {
    Socket::new(
        SocketBuffer::new(vec![0; 4096]),
        SocketBuffer::new(vec![0; 4096]),
    )
}

#[test]
fn receiver_offer_promotes_only_before_data_on_this_flow() {
    for (peer, expected) in [
        (None, LabBbrProfile::V1),
        (Some(99), LabBbrProfile::V1),
        (Some(LAB_BBR_NEXT_V1), LabBbrProfile::Next),
    ] {
        let mut device = Loopback::new(Medium::Ip);
        let mut iface =
            Interface::new(Config::new(HardwareAddress::Ip), &mut device, Instant::ZERO);
        let ip = IpAddress::v4(127, 0, 0, 1);
        iface.update_ip_addrs(|addrs| addrs.push(IpCidr::new(ip, 8)).unwrap());
        let mut sender = socket();
        sender.set_lab_bbr(true);
        assert_eq!(sender.negotiate_lab_bbr_next(peer), Some(LabBbrProfile::V1));
        sender.connect(iface.context(), (ip, 9000), 49152).unwrap();
        let mut receiver = socket();
        receiver.listen(9000).unwrap();
        let mut sockets = SocketSet::new(vec![]);
        let tx = sockets.add(sender);
        let rx = sockets.add(receiver);
        let poll = |range: core::ops::Range<i64>,
                    sockets: &mut SocketSet,
                    iface: &mut Interface,
                    device: &mut Loopback| {
            for ms in range {
                iface.poll(Instant::from_millis(ms), device, sockets);
            }
        };
        poll(0..50, &mut sockets, &mut iface, &mut device);
        assert_eq!(sockets.get::<Socket>(tx).state(), State::Established);
        // A small, receiver-only offer in the application's handshake.
        if let Some(ver) = peer {
            assert_eq!(sockets.get_mut::<Socket>(rx).send_slice(&[ver]).unwrap(), 1);
        }
        poll(50..100, &mut sockets, &mut iface, &mut device);
        let sender = sockets.get_mut::<Socket>(tx);
        let mut offer = [0];
        let verified = (sender.recv_slice(&mut offer).unwrap() == 1).then_some(offer[0]);
        assert_eq!(verified, peer);
        assert_eq!(sender.negotiate_lab_bbr_next(verified), Some(expected));
        assert!(sender.lab_sparse_summary().is_none());
        let payload = b"unchanged application payload";
        assert_eq!(sender.send_slice(payload).unwrap(), payload.len());
        poll(100..250, &mut sockets, &mut iface, &mut device);
        let mut bytes = [0; 64];
        let n = sockets
            .get_mut::<Socket>(rx)
            .recv_slice(&mut bytes)
            .unwrap();
        assert_eq!(&bytes[..n], payload);
        let sender = sockets.get_mut::<Socket>(tx);
        assert_eq!(sender.send_queue(), 0);
        assert_eq!(
            sender.negotiate_lab_bbr_next(Some(LAB_BBR_NEXT_V1)),
            Some(expected)
        );
    }
}
