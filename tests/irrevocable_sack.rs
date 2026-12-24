#![cfg(all(feature="alloc",feature="medium-ip",feature="proto-ipv4",feature="socket-tcp"))]
use std::collections::VecDeque;
use smoltcp::{
    iface::{Config,Interface,SocketSet},
    phy::{ChecksumCapabilities,Device,DeviceCapabilities,Medium,RxToken,TxToken},
    socket::tcp::{Socket,SocketBuffer,SmartBrutalConfig,State},
    time::Instant,
    wire::{HardwareAddress,IpAddress,IpCidr,IpProtocol,Ipv4Packet,TcpPacket,TcpOption},
};

fn controlled(fixed:bool)->Socket<'static> {
    let mut s=Socket::new(SocketBuffer::new(vec![0;4096]),SocketBuffer::new(vec![0;4096]));
    assert!(if fixed {s.set_fixed_brutal(80_000_000,SmartBrutalConfig::default())}
        else {s.set_smart_brutal(SmartBrutalConfig::default())});
    s
}

// An isolated IP fixture: inspect the actual emitted SYN options. Optionally
// discard the ordinary SACK-permitted option on delivery, or one initial
// payload segment. No real interface or external network is used.
#[derive(Default)]
struct Link {
    packets:VecDeque<Vec<u8>>,
    strip_sack:bool,
    drop_first_data:bool,
    stripped:usize,
    syns:usize,
    dropped:bool,
}
struct Rx(Vec<u8>);
impl RxToken for Rx {
    fn consume<R,F>(self,f:F)->R where F:FnOnce(&[u8])->R {f(&self.0)}
}
struct Tx<'a>(&'a mut Link);
impl TxToken for Tx<'_> {
    fn consume<R,F>(self,len:usize,f:F)->R where F:FnOnce(&mut [u8])->R {
        let mut packet=vec![0;len];
        let result=f(&mut packet);
        let mut ip=Ipv4Packet::new_checked(&mut packet).unwrap();
        if ip.next_header()==IpProtocol::Tcp {
            let mut tcp=TcpPacket::new_checked(ip.payload_mut()).unwrap();
            if tcp.syn() {
                self.0.syns+=1;
                let mut options=tcp.options_mut();
                while !options.is_empty() {
                    let before=options.len();
                    let (next,option)=TcpOption::parse(options).unwrap();
                    let used=before-next.len();
                    match option {
                        TcpOption::EndOfList=>break,
                        TcpOption::Unknown{..}=>panic!("qtcp emitted a private capability option"),
                        TcpOption::SackPermitted if self.0.strip_sack=>{
                            options[..used].fill(1); // replace by NOP in this synthetic fixture
                            self.0.stripped+=1;
                        }
                        _=>{}
                    }
                    options=&mut options[used..];
                }
            } else if self.0.drop_first_data && !self.0.dropped && tcp.src_port()==49152 && !tcp.payload_mut().is_empty() {
                self.0.dropped=true;
                return result;
            }
        }
        self.0.packets.push_back(packet);
        result
    }
}
impl Device for Link {
    type RxToken<'a>=Rx;
    type TxToken<'a>=Tx<'a>;
    fn receive(&mut self,_:Instant)->Option<(Rx,Tx<'_>)> {self.packets.pop_front().map(|p|(Rx(p),Tx(self)))}
    fn transmit(&mut self,_:Instant)->Option<Tx<'_>> {Some(Tx(self))}
    fn capabilities(&self)->DeviceCapabilities {
        let mut caps=DeviceCapabilities::default();
        caps.medium=Medium::Ip;
        caps.max_transmission_unit=1400;
        caps.checksum=ChecksumCapabilities::ignored();
        caps
    }
}

// Hosted sockets inline 8192 assembler slots. In debug builds several
// by-value moves of both endpoints coexist on the fixture's stack.
fn on_hosted_stack(run: fn()) {
    std::thread::Builder::new()
        .stack_size(8 * 1024 * 1024)
        .spawn(run)
        .unwrap()
        .join()
        .unwrap();
}

#[test]
fn both_profiles_force_local_receipt_contract_without_wire_offer_or_stream_preface() {
    on_hosted_stack(
        run_both_profiles_force_local_receipt_contract_without_wire_offer_or_stream_preface,
    );
}

fn run_both_profiles_force_local_receipt_contract_without_wire_offer_or_stream_preface() {
    for strip in [false,true] {
        for fixed in [false,true] {
            let mut device=Link {strip_sack:strip,..Default::default()};
            let mut iface=Interface::new(Config::new(HardwareAddress::Ip),&mut device,Instant::ZERO);
            let ip=IpAddress::v4(127,0,0,1);
            iface.update_ip_addrs(|a|a.push(IpCidr::new(ip,8)).unwrap());
            let mut client=controlled(fixed);
            let mut server=controlled(!fixed);
            server.listen(9000).unwrap();
            client.connect(iface.context(),(ip,9000),49152).unwrap();
            let mut sockets=SocketSet::new(vec![]);
            let c=sockets.add(client);
            let s=sockets.add(server);
            for ms in 0..20 {iface.poll(Instant::from_millis(ms),&mut device,&mut sockets);}
            assert!(device.syns>=2);
            if strip {assert!(device.stripped>=2);}
            for h in [c,s] {
                let socket=sockets.get::<Socket>(h);
                assert_eq!(socket.state(),State::Established);
                assert!(socket.controlled_peer_sack_active());
                assert_eq!(socket.recv_queue(),0);
                assert_eq!(socket.send_room(),4096);
            }
            let a=b"client application bytes";
            let b=b"server application bytes";
            assert_eq!(sockets.get_mut::<Socket>(c).send_slice(a).unwrap(),a.len());
            assert_eq!(sockets.get_mut::<Socket>(s).send_slice(b).unwrap(),b.len());
            for ms in 20..100 {iface.poll(Instant::from_millis(ms),&mut device,&mut sockets);}
            for (h,expected) in [(c,b.as_slice()),(s,a.as_slice())] {
                let socket=sockets.get_mut::<Socket>(h);
                let mut out=[0;64];
                let n=socket.recv_slice(&mut out).unwrap();
                assert_eq!(&out[..n],expected);
                assert_eq!(socket.send_queue(),0);
            }
        }
    }
}

#[test]
fn stripped_sack_permitted_does_not_disable_early_receipt_reclamation() {
    on_hosted_stack(run_stripped_sack_permitted_does_not_disable_early_receipt_reclamation);
}

fn run_stripped_sack_permitted_does_not_disable_early_receipt_reclamation() {
    let mut device=Link {strip_sack:true,drop_first_data:true,..Default::default()};
    let mut iface=Interface::new(Config::new(HardwareAddress::Ip),&mut device,Instant::ZERO);
    let ip=IpAddress::v4(127,0,0,1);
    iface.update_ip_addrs(|a|a.push(IpCidr::new(ip,8)).unwrap());
    let mut client=controlled(true);
    let mut server=controlled(true);
    server.listen(9000).unwrap();
    client.connect(iface.context(),(ip,9000),49152).unwrap();
    let mut sockets=SocketSet::new(vec![]);
    let c=sockets.add(client);
    let s=sockets.add(server);
    for ms in 0..20 {iface.poll(Instant::from_millis(ms),&mut device,&mut sockets);}
    let data:Vec<u8>=(0..4096).map(|i|(i%251)as u8).collect();
    assert_eq!(sockets.get_mut::<Socket>(c).send_slice(&data).unwrap(),data.len());
    for ms in 20..2000 {iface.poll(Instant::from_millis(ms),&mut device,&mut sockets);}
    assert!(device.dropped);
    assert!(sockets.get::<Socket>(c).lab_sparse_summary().unwrap().2>0);
    let mut out=vec![0;4096];
    assert_eq!(sockets.get_mut::<Socket>(s).recv_slice(&mut out).unwrap(),data.len());
    assert_eq!(out,data);
    assert_eq!(sockets.get::<Socket>(c).send_queue(),0);
}

#[test]
fn traditional_sack_experiment_delivers_after_initial_data_loss() {
    on_hosted_stack(run_traditional_sack_experiment_delivers_after_initial_data_loss);
}

fn run_traditional_sack_experiment_delivers_after_initial_data_loss() {
    for fixed in [false, true] {
        let mut device=Link {drop_first_data:true,..Default::default()};
        let mut iface=Interface::new(Config::new(HardwareAddress::Ip),&mut device,Instant::ZERO);
        let ip=IpAddress::v4(127,0,0,1);
        iface.update_ip_addrs(|a|a.push(IpCidr::new(ip,8)).unwrap());
        let mut client=controlled(fixed);
        let mut server=controlled(fixed);
        assert!(client.set_experimental_traditional_sack());
        assert!(server.set_experimental_traditional_sack());
        server.listen(9000).unwrap();
        client.connect(iface.context(),(ip,9000),49152).unwrap();
        let mut sockets=SocketSet::new(vec![]);
        let c=sockets.add(client);
        let s=sockets.add(server);
        for ms in 0..20 {iface.poll(Instant::from_millis(ms),&mut device,&mut sockets);}
        for h in [c,s] {
            let socket=sockets.get::<Socket>(h);
            assert_eq!(socket.state(),State::Established);
            assert!(!socket.controlled_peer_sack_active());
        }
        let data:Vec<u8>=(0..4096).map(|i|(i%251) as u8).collect();
        assert_eq!(sockets.get_mut::<Socket>(c).send_slice(&data).unwrap(),data.len());
        for ms in 20..3000 {iface.poll(Instant::from_millis(ms),&mut device,&mut sockets);}
        assert!(device.dropped);
        let sender=sockets.get::<Socket>(c);
        assert!(sender.lab_sparse_summary().is_none());
        assert_eq!(sender.send_queue(),0);
        let mut out=vec![0;4096];
        assert_eq!(sockets.get_mut::<Socket>(s).recv_slice(&mut out).unwrap(),data.len());
        assert_eq!(out,data);
    }
}
