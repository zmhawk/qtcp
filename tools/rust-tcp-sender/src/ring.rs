use crate::LabDevice;
use crate::rx_offload::{self, Split, Virtio};
use serde_json::{json, Value};
use smoltcp::phy::{Device, DeviceCapabilities, RawSocket, RxToken, TxToken, PacketMeta};
use smoltcp::time::Instant;
use std::ffi::CString;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::ptr::NonNull;
use std::sync::atomic::{AtomicU32, Ordering};

const SLOT: usize = 2048;
const SLOTS: usize = 128;
const BURST: usize = 32;
const RX_BATCH: usize = 32;
const GSO_SLOT: usize = 16_384;
const WIDE_GSO_SLOT: usize = 65_536;
const VNET: usize = 10;
const GSO_MAX: usize = 8;
const TPACKET_V2: libc::c_int = 1;
const AVAILABLE: u32 = 0;
const SEND_REQUEST: u32 = 1;
const WRONG_FORMAT: u32 = 4;
const HEADER: usize = 32; // TPACKET_ALIGN(sizeof(tpacket2_hdr)) on Linux.

#[repr(C)]
struct Request {
    block_bytes: u32,
    blocks: u32,
    frame_bytes: u32,
    frames: u32,
}

fn receive_partial(msg: &libc::msghdr) -> bool {
    // The ancillary region belongs to this recvmsg/recvmmsg call.
    unsafe {
        let mut c = libc::CMSG_FIRSTHDR(msg);
        while !c.is_null() {
            if (*c).cmsg_level == libc::SOL_PACKET && (*c).cmsg_type == libc::PACKET_AUXDATA
                && (*c).cmsg_len >= libc::CMSG_LEN(4) as _ {
                let status = libc::CMSG_DATA(c).cast::<u32>().read_unaligned();
                return status & (1 << 3) != 0;
            }
            c = libc::CMSG_NXTHDR(msg, c);
        }
    }
    false
}

pub struct Ring {
    trace_copy_mark: bool,
    lab_iov: bool,
    lab_iov_batch: bool,
    app_data: Option<std::sync::Arc<[u8]>>,
    split_slots: [Option<(usize,usize)>; SLOTS],
    split_accepted: u64,
    iov_records: u64,
    iov_contiguous: u64,
    lab_mmsg_tx: bool,
    tx_index: libc::c_int,
    lab_bound_submit: bool,
    slot_count: usize,
    rx_vnet: bool,
    rx_stride: usize,
    rx_partial: [bool; RX_BATCH],
    rx_split: Option<(usize, usize, Split)>,
    rx_segment: Box<[u8]>,
    rx_gro_records: u64,
    rx_gro_segments: u64,
    rx_rejected: u64,
    aux_partial: u64,
    aux_filled: u64,
    raw: RawSocket,
    tx: OwnedFd,
    mapping: NonNull<u8>,
    head: usize,
    rx: Box<[u8]>,
    rx_batch: bool,
    rx_index: usize,
    rx_count: usize,
    rx_lens: [usize; RX_BATCH],
    rx_calls: u64,
    rx_frames: u64,
    burst: usize,
    bypass: bool,
    mtu: usize,
    queued: usize,
    kicks: u64,
    frames: u64,
    bytes_sent: u64,
    busy: u64,
    full: bool,
    slot_bytes: usize,
    stage: Option<Stage>,
    records: u64,
    gso_frames: u64,
    direct: bool,
}

struct Stage {
    bytes: Box<[u8]>,
    lens: [usize; SLOTS],
    n: usize,
}

fn word(data: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([data[at], data[at + 1]])
}
fn sequence(data: &[u8]) -> u32 {
    u32::from_be_bytes(data[38..42].try_into().unwrap())
}
fn fold(mut sum: u32) -> u16 {
    while sum > 0xffff { sum = (sum & 0xffff) + (sum >> 16); }
    sum as u16
}
// Only coalesce identical, full-width IPv4/TCP data segments. Retransmits and
// unusual headers remain standalone unless they are identical contiguous data.
fn eligible(f: &[u8]) -> Option<(usize, usize)> {
    if f.len() < 55 || word(f, 12) != 0x0800 || f[14] != 0x45 || f[23] != 6
        || word(f, 16) as usize + 14 != f.len() || word(f, 20) != 0x4000
        || f[47] != 0x10 || f[46]&15 != 0 {
        return None;
    }
    let header = (f[46] >> 4) as usize * 4 + 34;
    if header < 54 || f.len() <= header {
        return None;
    }
    Some((header, f.len() - header))
}
fn headers_match(first: &[u8], next: &[u8], header: usize) -> bool {
    first[..16] == next[..16] && first[18..24] == next[18..24]
        && first[26..38] == next[26..38] && first[42..50] == next[42..50]
        && first[52..header] == next[52..header]
}
fn vnet(f: &mut [u8], header: usize, mss: usize) {
    vnet_len(f, header, mss, f.len() - VNET);
}
fn vnet_len(f: &mut [u8], header: usize, mss: usize, len: usize) {
    let (vh, eth) = f.split_at_mut(VNET);
    vh[0] = 1; // VIRTIO_NET_HDR_F_NEEDS_CSUM
    vh[1] = 1; // VIRTIO_NET_HDR_GSO_TCPV4
    for (i, v) in [(2, header), (4, mss), (6, 34), (8, 16)] {
        vh[i..i + 2].copy_from_slice(&(v as u16).to_le_bytes());
    }
    let ip_length = (len - 14) as u16;
    eth[16..18].copy_from_slice(&ip_length.to_be_bytes());
    eth[24..26].fill(0);
    let ip_ck = !fold((14..34).step_by(2).map(|i| word(eth, i) as u32).sum());
    eth[24..26].copy_from_slice(&ip_ck.to_be_bytes());
    let pseudo = fold(6 + (len - 34) as u32 + (26..34).step_by(2).map(|i| word(eth, i) as u32).sum::<u32>());
    eth[50..52].copy_from_slice(&pseudo.to_be_bytes());
}

fn setopt<T>(fd: RawFd, key: libc::c_int, value: &T) {
    try_setopt(fd, key, value).unwrap_or_else(|err| panic!("packet setsockopt {key}: {err}"));
}

fn try_setopt<T>(fd: RawFd, key: libc::c_int, value: &T) -> io::Result<()> {
    // SAFETY: value remains valid for the documented kernel copy.
    let n = unsafe {
        libc::setsockopt(fd, libc::SOL_PACKET, key, (value as *const T).cast(),
                         std::mem::size_of::<T>() as _)
    };
    if n == 0 { Ok(()) } else { Err(io::Error::last_os_error()) }
}

impl Ring {
    pub fn new(raw: RawSocket, iface: &str) -> Self {
        let mtu = raw.capabilities().max_transmission_unit;
        assert!(mtu <= SLOT - HEADER);
        let ifname = CString::new(iface).unwrap();
        // SAFETY: ifname is NUL terminated; socket uses the normal Linux ABI.
        let index = unsafe { libc::if_nametoindex(ifname.as_ptr()) };
        assert_ne!(index, 0);
        let fd = unsafe {
            libc::socket(
                libc::AF_PACKET,
                libc::SOCK_RAW | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                0,
            )
        };
        assert!(fd >= 0, "raw TX socket: {}", io::Error::last_os_error());
        // SAFETY: successful socket gives this constructor exclusive ownership.
        let tx = unsafe { OwnedFd::from_raw_fd(fd) };
        let addr = libc::sockaddr_ll {
            sll_family: libc::AF_PACKET as _,
            sll_protocol: 0,
            sll_ifindex: index as _,
            sll_hatype: 0,
            sll_pkttype: 0,
            sll_halen: 0,
            sll_addr: [0; 8],
        };
        let rc = unsafe {
            libc::bind(
                fd,
                (&addr as *const libc::sockaddr_ll).cast(),
                std::mem::size_of_val(&addr) as _,
            )
        };
        assert_eq!(rc, 0, "bind TX socket: {}", io::Error::last_os_error());
        setopt(fd, libc::PACKET_VERSION, &TPACKET_V2);
        let bypass = std::env::var_os("SMOL_TX_BYPASS").is_some();
        if bypass {
            setopt(fd, libc::PACKET_QDISC_BYPASS, &1i32);
        }
        let direct = std::env::var_os("SMOL_DIRECT_GSO").is_some();
        let gso = direct || std::env::var_os("SMOL_GSO").is_some();
        let lab_iov = std::env::var_os("SMOL_LAB_TX_IOV").is_some();
        let lab_iov_batch = std::env::var_os("SMOL_LAB_TX_IOV_BATCH").is_some();
        assert!(!(lab_iov_batch && lab_iov));
        let lab_mmsg_tx = lab_iov_batch || lab_iov || std::env::var_os("SMOL_LAB_MMSG_TX").is_some();
        assert!(!lab_mmsg_tx || direct);

        assert!(!gso || !bypass || std::env::var_os("SMOL_LAB_GSO_BYPASS").is_some());
        let slot_bytes = if direct && std::env::var_os("SMOL_WIDE_GSO").is_some() { WIDE_GSO_SLOT }
            else if gso { GSO_SLOT } else { SLOT };
        let slot_count = std::env::var("SMOL_LAB_TX_SLOTS").ok().map(|v|v.parse::<usize>().unwrap()).unwrap_or(SLOTS);
        assert!(matches!(slot_count, 16 | 32 | 64 | SLOTS));
        if !direct { assert_eq!(slot_count,SLOTS); }
        let bytes = slot_bytes * slot_count;
        if gso { setopt(fd, libc::PACKET_VNET_HDR, &1i32); }
        // This RX socket serves ingress only. Skip the local TX packet tap
        // in the kernel, before cloning and queueing outgoing frames.
        if std::env::var_os("SMOL_LAB_RX_INGRESS_ONLY").is_some() {
            setopt(raw.as_raw_fd(), libc::PACKET_IGNORE_OUTGOING, &1i32);
        }
        let rx_batch = std::env::var_os("SMOL_RX_BATCH").is_some();
        let rx_vnet = match try_setopt(raw.as_raw_fd(), libc::PACKET_VNET_HDR, &1i32) {
            Ok(()) => true,
            Err(err) if matches!(err.raw_os_error(), Some(libc::EINVAL | libc::ENOPROTOOPT | libc::EOPNOTSUPP)) => {
                eprintln!("packet RX: virtio metadata unavailable ({err}); using ordinary frames only");
                setopt(raw.as_raw_fd(), libc::PACKET_AUXDATA, &1i32);
                false
            }
            Err(err) => panic!("enable packet RX virtio metadata: {err}"),
        };
        let rx_stride = if rx_vnet { rx_offload::RECORD_LEN } else { mtu };
        let burst = std::env::var("SMOL_TX_BURST").map_or(BURST, |n| n.parse::<usize>().unwrap()).min(slot_count);
        assert!((1..=SLOTS).contains(&burst));
        let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        assert!(page > 0);
        let block = (page as usize).max(slot_bytes).max(4096);
        assert_eq!(bytes % block, 0);
        if !lab_mmsg_tx { setopt(
            fd,
            libc::PACKET_TX_RING,
            &Request {
                block_bytes: block as u32,
                blocks: (bytes / block) as u32,
                frame_bytes: slot_bytes as u32,
                frames: slot_count as u32,
            },
        ); }
        let ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                bytes,
                libc::PROT_READ | libc::PROT_WRITE,
                if lab_mmsg_tx { libc::MAP_PRIVATE | libc::MAP_ANONYMOUS } else { libc::MAP_SHARED },
                if lab_mmsg_tx { -1 } else { fd },
                0,
            )
        };
        assert_ne!(
            ptr,
            libc::MAP_FAILED,
            "mmap: {}",
            io::Error::last_os_error()
        );
        let trace_copy_mark = std::env::var_os("SMOL_LAB_COPY_WIRE_MARK").is_some();
        assert!(!trace_copy_mark || !gso, "wire marking is only for the unsegmented IPv4 fixture");
        Self {
            trace_copy_mark,
            lab_iov, lab_iov_batch, app_data:None, split_slots:[None;SLOTS], split_accepted:0, iov_records: 0, iov_contiguous: 0, lab_mmsg_tx, tx_index: index as libc::c_int, slot_count,
            lab_bound_submit: std::env::var_os("SMOL_LAB_BOUND_SUBMIT").is_some(),
            rx_vnet, rx_stride, rx_partial: [false; RX_BATCH],
            rx_split: None, rx_segment: vec![0; mtu].into(),
            rx_gro_records: 0, rx_gro_segments: 0, rx_rejected: 0,
            aux_partial: 0, aux_filled: 0,
            raw,
            tx,
            mapping: NonNull::new(ptr.cast()).unwrap(),
            head: 0,
            rx: vec![0; rx_stride * if rx_batch { RX_BATCH } else { 1 }].into(),
            rx_batch,
            rx_index: 0,
            rx_count: 0,
            rx_lens: [0; RX_BATCH],
            rx_calls: 0,
            rx_frames: 0,
            burst,
            bypass,
            mtu,
            queued: 0,
            kicks: 0,
            frames: 0,
            bytes_sent: 0,
            busy: 0,
            full: false,
            slot_bytes,
            stage: (gso && !direct).then(|| Stage { bytes: vec![0; SLOT * SLOTS].into(), lens: [0; SLOTS], n: 0 }),
            records: 0,
            gso_frames: 0,
            direct,
        }
    }
    fn rx_reject(&mut self, reason: &str) {
        if self.rx_rejected == 0 {
            eprintln!("packet RX discarded an unsupported record: {reason}");
        }
        self.rx_rejected += 1;
    }

    fn refill_rx(&mut self) -> bool {
        // SAFETY: zero initializes Linux mmsghdr/iovec before pointers are set.
        let mut msgs: [libc::mmsghdr; RX_BATCH] = unsafe { std::mem::zeroed() };
        let mut iovs: [libc::iovec; RX_BATCH] = unsafe { std::mem::zeroed() };
        let mut ancillary = [[0usize; 8]; RX_BATCH];
        let slots = if self.rx_batch { RX_BATCH } else { 1 };
        for (i, ((msg, iov), buf)) in msgs.iter_mut().zip(iovs.iter_mut())
            .zip(self.rx.chunks_exact_mut(self.rx_stride)).enumerate()
        {
            iov.iov_base = buf.as_mut_ptr().cast();
            iov.iov_len = buf.len();
            msg.msg_hdr.msg_iov = iov;
            msg.msg_hdr.msg_iovlen = 1;
            if !self.rx_vnet {
                msg.msg_hdr.msg_control = ancillary[i].as_mut_ptr().cast();
                msg.msg_hdr.msg_controllen = std::mem::size_of_val(&ancillary[i]) as _;
            }
        }
        self.rx_calls += 1;
        // SAFETY: all pointers reference the buffers above for the syscall.
        let n = unsafe {
            if self.rx_batch {
                libc::recvmmsg(self.raw.as_raw_fd(), msgs.as_mut_ptr(), slots as _,
                               libc::MSG_DONTWAIT as _, std::ptr::null_mut()) as isize
            } else {
                let bytes = libc::recvmsg(self.raw.as_raw_fd(), &mut msgs[0].msg_hdr, libc::MSG_DONTWAIT);
                if bytes >= 0 { msgs[0].msg_len = bytes as _; 1 } else { bytes }
            }
        };
        if n < 0 {
            let err = io::Error::last_os_error();
            if matches!(err.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted) {
                return false;
            }
            // AF_PACKET can reject an skb whose offload type cannot be exposed
            // in a legacy virtio header, even on a healthy socket.
            if self.rx_vnet && err.raw_os_error() == Some(libc::EINVAL) {
                self.rx_reject("kernel could not represent this offload record");
                return false;
            }
            panic!("packet RX: {err}");
        }
        self.rx_index = 0;
        self.rx_count = n as usize;
        for (i, msg) in msgs[..self.rx_count].iter().enumerate() {
            self.rx_lens[i] = if msg.msg_hdr.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) == 0 {
                msg.msg_len as usize
            } else {
                self.rx_reject("frame or metadata truncated");
                0
            };
            self.rx_partial[i] = !self.rx_vnet && receive_partial(&msg.msg_hdr);
        }
        n > 0
    }

    // Return a view location rather than borrowing the device: the paired TX
    // token must still borrow the disjoint TX state.
    fn next_rx(&mut self) -> Option<(bool, usize, usize)> {
        for _ in 0..RX_BATCH {
            if let Some((start, end, split)) = &mut self.rx_split {
                if let Some(n) = split.next(&self.rx[*start..*end], &mut self.rx_segment) {
                    self.rx_gro_segments += 1;
                    return Some((true, 0, n));
                }
                self.rx_split = None;
            }
            if self.rx_index == self.rx_count && !self.refill_rx() {
                return None;
            }
            let i = self.rx_index;
            self.rx_index += 1;
            if self.rx_lens[i] == 0 {
                continue;
            }
            let start = i * self.rx_stride;
            let end = start + self.rx_lens[i];
            let (start, meta) = if self.rx_vnet {
                let Some(meta) = Virtio::parse(&self.rx[start..end]) else {
                    self.rx_reject("missing virtio header");
                    continue;
                };
                (start + rx_offload::VNET_LEN, Some(meta))
            } else { (start, None) };
            if let Some(meta) = meta.filter(|m| m.is_gso()) {
                // Not a TCP flow (e.g. coalesced UDP on a shared link).
                if !meta.is_tcp_gso() { continue; }
                let Some(split) = Split::new(meta, &self.rx[start..end], self.mtu) else {
                    self.rx_reject("invalid or unsupported TCP segmentation metadata");
                    continue;
                };
                self.rx_gro_records += 1;
                self.rx_split = Some((start, end, split));
                continue;
            }
            if end - start > self.mtu {
                self.rx_reject("oversized frame with no TCP segmentation metadata");
                continue;
            }
            if meta.is_some_and(|m| m.partial) || self.rx_partial[i] {
                self.aux_partial += 1;
                let frame = &mut self.rx[start..end];
                let filled = if let Some(meta) = meta { meta.complete_tcp(frame) }
                             else { rx_offload::complete_tcp_partial(frame) };
                self.aux_filled += u64::from(filled);
            }
            return Some((false, start, end));
        }
        None
    }
    fn send_message_batch(&mut self) -> bool {
        if self.lab_bound_submit { return self.send_bound_batch(); }

        let mut messages: [libc::mmsghdr; SLOTS] = unsafe { std::mem::zeroed() };
        let mut vectors: [[libc::iovec; 2]; SLOTS] = unsafe { std::mem::zeroed() };
        let mut addrs: [libc::sockaddr_ll; SLOTS] = unsafe { std::mem::zeroed() };
        let start = (self.head + self.slot_count - self.queued) % self.slot_count;
        for i in 0..self.queued {
            let slot = unsafe { self.mapping.as_ptr().add(((start + i) % self.slot_count) * self.slot_bytes) };
            let data = unsafe { slot.add(HEADER) };
            let len = unsafe { slot.add(4).cast::<u32>().read() as usize };
            let pos = (start+i)%self.slot_count;
            let mut pieces=1;
            let mut head_len = len;
            if let Some((offset,count))=self.split_slots[pos] {
                head_len -= count;
                // The Arc is owned by this device throughout this synchronous
                // send and stays alive for any unsent descriptors.
                let bytes=&self.app_data.as_ref().unwrap()[offset..offset+count];
                vectors[i][1]=libc::iovec { iov_base:bytes.as_ptr().cast_mut().cast(), iov_len:count };
                pieces=2;
            }
            vectors[i][0]=libc::iovec { iov_base:data.cast(), iov_len:head_len };
            addrs[i].sll_family = libc::AF_PACKET as _;
            addrs[i].sll_ifindex = self.tx_index;
            addrs[i].sll_protocol = unsafe { u16::from_ne_bytes([*data.add(VNET+12),*data.add(VNET+13)]) };
            messages[i].msg_hdr.msg_name = (&mut addrs[i] as *mut libc::sockaddr_ll).cast();
            messages[i].msg_hdr.msg_namelen = std::mem::size_of::<libc::sockaddr_ll>() as _;
            messages[i].msg_hdr.msg_iov = vectors[i].as_mut_ptr();
            messages[i].msg_hdr.msg_iovlen = pieces;
        }
        // PACKET_TX_RING is not configured on this fd. The kernel has copied every
        // accepted sender buffer by syscall return; only those slots can be released.
        let n = unsafe { libc::sendmmsg(self.tx.as_raw_fd(), messages.as_mut_ptr(), self.queued as _, libc::MSG_DONTWAIT as _) };
        if n < 0 {
            let err = io::Error::last_os_error();
            if matches!(err.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted) ||
               err.raw_os_error() == Some(libc::ENOBUFS) {
                self.busy += 1;
                return false;
            }
            panic!("AF_PACKET sendmmsg: {err}");
        }
        for (i, msg) in messages[..n as usize].iter().enumerate() {
            let pos=(start+i)%self.slot_count;
            let slot = unsafe { self.mapping.as_ptr().add(pos * self.slot_bytes) };
            if self.split_slots[pos].take().is_some() { self.split_accepted+=1; }
            unsafe { (&*slot.cast::<AtomicU32>()).store(AVAILABLE, Ordering::Release); }
            self.bytes_sent += u64::from(msg.msg_len);
        }
        self.queued -= n as usize;
        self.records += n as u64;
        self.queued == 0
    }
    fn send_bound_batch(&mut self) -> bool {
        use std::mem::MaybeUninit;
        // The raw TX socket is already bound to the interface. Without an
        // address per message, packet_snd can use its cached device; the
        // EtherType is carried in the Ethernet header for SOCK_RAW.
        let mut messages = [const { MaybeUninit::<libc::mmsghdr>::uninit() }; SLOTS];
        let mut vectors = [const { MaybeUninit::<[libc::iovec; 2]>::uninit() }; SLOTS];
        let start = (self.head + self.slot_count - self.queued) % self.slot_count;
        for i in 0..self.queued {
            let pos = (start + i) % self.slot_count;
            let slot = unsafe { self.mapping.as_ptr().add(pos * self.slot_bytes) };
            let data = unsafe { slot.add(HEADER) };
            let len = unsafe { slot.add(4).cast::<u32>().read() as usize };
            let mut pair = [libc::iovec { iov_base: data.cast(), iov_len: len },
                            libc::iovec { iov_base: std::ptr::null_mut(), iov_len: 0 }];
            let mut pieces = 1;
            if let Some((offset, count)) = self.split_slots[pos] {
                let bytes = &self.app_data.as_ref().unwrap()[offset..offset + count];
                pair[0].iov_len -= count;
                pair[1] = libc::iovec { iov_base: bytes.as_ptr().cast_mut().cast(), iov_len: count };
                pieces = 2;
            }
            let iov = vectors[i].write(pair).as_mut_ptr();
            // Zero only the active libc structure, including its ABI padding.
            let mut msg: libc::mmsghdr = unsafe { std::mem::zeroed() };
            msg.msg_hdr.msg_iov = iov;
            msg.msg_hdr.msg_iovlen = pieces;
            messages[i].write(msg);
        }
        // Only the initialized prefix is handed to the synchronous syscall.
        // Its vectors and referenced immutable payload remain alive through
        // return. Do not release slots not accepted by the kernel.
        let n = unsafe { libc::sendmmsg(self.tx.as_raw_fd(), messages.as_mut_ptr().cast(),
                                      self.queued as _, libc::MSG_DONTWAIT as _) };
        if n < 0 {
            let err = io::Error::last_os_error();
            if matches!(err.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted)
                || err.raw_os_error() == Some(libc::ENOBUFS) {
                self.busy += 1;
                return false;
            }
            panic!("bound AF_PACKET sendmmsg: {err}");
        }
        let accepted = n as usize;
        assert!(accepted <= self.queued);
        for (i, msg) in messages[..accepted].iter().enumerate() {
            let pos = (start + i) % self.slot_count;
            let slot = unsafe { self.mapping.as_ptr().add(pos * self.slot_bytes) };
            if self.split_slots[pos].take().is_some() { self.split_accepted += 1; }
            unsafe { (&*slot.cast::<AtomicU32>()).store(AVAILABLE, Ordering::Release); }
            self.bytes_sent += u64::from(unsafe { msg.assume_init_ref() }.msg_len);
        }
        self.queued -= accepted;
        self.records += accepted as u64;
        self.queued == 0
    }
    fn frame(&self) -> *mut u8 {
        // SAFETY: head stays within SLOTS; each frame is SLOT bytes.
        unsafe { self.mapping.as_ptr().add(self.head * self.slot_bytes) }
    }
    fn ready(&self) -> bool {
        if let Some(stage) = &self.stage {
            return stage.n < self.burst;
        }
        if self.queued >= self.burst {
            return false;
        }
        // SAFETY: the page-aligned status word is shared with the kernel.
        let status = unsafe { &*self.frame().cast::<AtomicU32>() }.load(Ordering::Acquire);
        assert_eq!(status & WRONG_FORMAT, 0, "kernel rejected a TX ring frame");
        status == AVAILABLE
    }
}
impl AsRawFd for Ring {
    fn as_raw_fd(&self) -> RawFd {
        self.raw.as_raw_fd()
    }
}
impl Drop for Ring {
    fn drop(&mut self) {
        // SAFETY: this object exclusively owns its mapping; fd closes next.
        assert_eq!(
            unsafe { libc::munmap(self.mapping.as_ptr().cast(), self.slot_bytes * self.slot_count) },
            0
        );
    }
}
pub struct Rx<'a>(&'a [u8]);
impl RxToken for Rx<'_> {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(self.0)
    }
}
pub struct Tx<'a> {
    mark_copy: bool,
    frame: *mut u8,
    iov_fd: Option<(RawFd, i32)>,
    app_data: Option<&'a [u8]>,
    split_slot: &'a mut Option<(usize,usize)>,
    iov_records: &'a mut u64,
    iov_contiguous: &'a mut u64,
    bytes_sent: &'a mut u64,
    len_limit: usize,
    head: &'a mut usize,
    queued: &'a mut usize,
    frames: &'a mut u64,
    stage: Option<&'a mut Stage>,
    direct: bool,
    mss: usize,
    slot_bytes: usize,
    slot_count: usize,
    gso_frames: &'a mut u64,
}
// Synchronous borrow: the AF_PACKET socket copies all accepted bytes.
fn send_vectors(fd: RawFd, index: i32, protocol: u16, iov: &mut [libc::iovec], len: usize) -> bool {
    let addr = libc::sockaddr_ll { sll_family: libc::AF_PACKET as _,
        sll_protocol: protocol.to_be(), sll_ifindex: index, sll_hatype:0, sll_pkttype:0, sll_halen:0, sll_addr:[0;8] };
    let n = unsafe {
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_name = (&addr as *const libc::sockaddr_ll).cast_mut().cast();
        msg.msg_namelen = std::mem::size_of_val(&addr) as _;
        msg.msg_iov = iov.as_mut_ptr();
        msg.msg_iovlen = iov.len() as _;
        libc::sendmsg(fd, &msg, libc::MSG_DONTWAIT)
    };
    if n >= 0 { assert_eq!(n as usize, len); return true; }
    let err = io::Error::last_os_error();
    assert!(matches!(err.raw_os_error(), Some(libc::ENOBUFS | libc::EAGAIN | libc::EINTR)), "scatter sendmsg: {err}");
    false
}

fn mark_trace_copy(frame: &mut [u8]) {
    if frame.len() < 54 || word(frame, 12) != 0x0800 || frame[23] != 6 {
        return;
    }
    let mut ip = smoltcp::wire::Ipv4Packet::new_checked(&mut frame[14..]).expect("trace IPv4");
    assert!(ip.dont_frag() && !ip.more_frags() && ip.frag_offset() == 0 && ip.ident() == 0);
    ip.set_ident(0x5843);
    ip.fill_checksum();
}

impl TxToken for Tx<'_> {
    fn set_meta(&mut self, meta: PacketMeta) {
        self.mss = meta.segmentation_offload_size.map_or(0, |m| m.get() as usize);
        self.mark_copy &= meta.id == 0x5843;
    }
    fn lab_consume_split(self, hlen: usize, data: &[u8], f: impl FnOnce(&mut [u8])) {
        assert!(self.mss != 0 && hlen <= 128 && !data.is_empty());
        let mut h = [0u8; VNET + 128];
        f(&mut h[VNET..VNET+hlen]);
        if let Some(pool) = self.app_data {
            // Validate addresses, then retain an index, not a borrowed raw
            // pointer. The later syscall reconstructs its slice from the Arc.
            let from = data.as_ptr().addr().checked_sub(pool.as_ptr().addr());
            if let Some(from) = from.filter(|&o| o <= pool.len() && data.len() <= pool.len()-o) {
                let full = hlen + data.len();
                assert!(HEADER+VNET+full <= self.slot_bytes && self.split_slot.is_none());
                vnet_len(&mut h[..VNET+hlen],hlen,self.mss,full);
                // SAFETY: this slot is owned by the synchronous userspace
                // sender until the sendmmsg call accepts it.
                unsafe {
                    std::ptr::copy_nonoverlapping(h.as_ptr(),self.frame.add(HEADER),VNET+hlen);
                    self.frame.add(4).cast::<u32>().write((VNET+full) as u32);
                    self.frame.add(8).cast::<u32>().write((VNET+full) as u32);
                }
                *self.split_slot = Some((from,data.len()));
                unsafe { (&*self.frame.cast::<AtomicU32>()).store(SEND_REQUEST,Ordering::Release); }
                let count=data.len().div_ceil(self.mss) as u64;
                *self.frames += count;
                *self.gso_frames += count;
                *self.iov_records += 1;
                *self.head = (*self.head+1)%self.slot_count;
                *self.queued += 1;
                return;
            }
        }
        if let Some((fd, index)) = self.iov_fd.filter(|_| *self.queued == 0) {
            vnet_len(&mut h[..VNET+hlen], hlen, self.mss, hlen + data.len());
            let mut iov = [
                libc::iovec { iov_base: h.as_mut_ptr().cast(), iov_len: VNET+hlen },
                libc::iovec { iov_base: data.as_ptr().cast_mut().cast(), iov_len: data.len() },
            ];
            let len = VNET + hlen + data.len();
            if send_vectors(fd, index, 0x0800, &mut iov, len) {
                let count = data.len().div_ceil(self.mss) as u64;
                *self.frames += count;
                *self.gso_frames += count;
                *self.iov_records += 1;
                *self.bytes_sent += len as u64;
                return;
            }
        }
        self.consume(hlen + data.len(), |buf| {
            let (header, body) = buf.split_at_mut(hlen);
            header.copy_from_slice(&h[VNET..VNET+hlen]);
            body.copy_from_slice(data);
        });
    }
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        assert!(self.split_slot.is_none());
        if self.direct {
            assert!(HEADER + VNET + len <= self.slot_bytes);
            let raw = unsafe { std::slice::from_raw_parts_mut(self.frame.add(HEADER), VNET + len) };
            if self.mss != 0 { let header_space = raw.len().min(VNET+128); raw[..header_space].fill(0); }
            else { raw.fill(0); }
            let r = f(&mut raw[VNET..]);
            let eth = &raw[VNET..];
            if eth.len() >= 54 && word(eth, 12) == 0x0800 && eth[23] == 6 {
                let hdr = (eth[46] >> 4) as usize * 4 + 34;
                if self.mss != 0 {
                    let count = (len - hdr).div_ceil(self.mss);
                    vnet(raw, hdr, self.mss);
                    *self.gso_frames += count as u64;
                    *self.frames += count as u64;
                } else {
                    // The stack advertised TX checksum offload. Complete only
                    // standalone TCP checksums here, before handing to Linux.
                    let pseudo: u32 = 6 + (eth.len() - 34) as u32 + (26..34).step_by(2).map(|i| word(eth,i) as u32).sum::<u32>();
                    let tcp = &eth[34..];
                    let words: u32 = tcp.chunks_exact(2).map(|w| u16::from_be_bytes([w[0],w[1]]) as u32).sum();
                    let odd = if tcp.len()%2 == 1 { (*tcp.last().unwrap() as u32)<<8 } else { 0 };
                    raw[VNET + 50..VNET + 52].copy_from_slice(&(!fold(pseudo + words + odd)).to_be_bytes());
                    *self.frames += 1;
                }
            } else {
                *self.frames += 1;
            }
            if let Some((fd,index)) = self.iov_fd.filter(|_| *self.queued == 0) {
                let protocol = word(raw, VNET+12);
                let mut iov = [libc::iovec { iov_base: raw.as_mut_ptr().cast(), iov_len: raw.len() }];
                if send_vectors(fd,index,protocol,&mut iov,raw.len()) {
                    *self.bytes_sent += raw.len() as u64;
                    *self.iov_contiguous += 1;
                    return r;
                }
            }
            unsafe {
                self.frame.add(4).cast::<u32>().write((len + VNET) as u32);
                self.frame.add(8).cast::<u32>().write((len + VNET) as u32);
                (&*self.frame.cast::<AtomicU32>()).store(SEND_REQUEST, Ordering::Release);
            }
            *self.head = (*self.head + 1) % self.slot_count;
            *self.queued += 1;
            return r;
        }
        assert!(len <= self.len_limit && HEADER + len <= SLOT);
        if let Some(stage) = self.stage {
            let i = stage.n;
            let data = &mut stage.bytes[i * SLOT..i * SLOT + len];
            data.fill(0);
            let r = f(data);
            if self.mark_copy { mark_trace_copy(data); }
            stage.lens[i] = len;
            stage.n += 1;
            *self.frames += 1;
            return r;
        }
        // SAFETY: only a kernel-released slot is handed to this token. No
        // kernel payload reads can begin until the release-store below.
        let data = unsafe { std::slice::from_raw_parts_mut(self.frame.add(HEADER), len) };
        data.fill(0);
        let r = f(data);
        if self.mark_copy { mark_trace_copy(data); }
        unsafe {
            // tpacket2_hdr: tp_status at 0, tp_len at 4, tp_snaplen at 8.
            self.frame.add(4).cast::<u32>().write(len as u32);
            self.frame.add(8).cast::<u32>().write(len as u32);
            (&*self.frame.cast::<AtomicU32>()).store(SEND_REQUEST, Ordering::Release);
        }
        *self.head = (*self.head + 1) % self.slot_count;
        *self.queued += 1;
        *self.frames += 1;
        r
    }
}
impl Device for Ring {
    type RxToken<'a>
        = Rx<'a>
    where
        Self: 'a;
    type TxToken<'a>
        = Tx<'a>
    where
        Self: 'a;
    fn receive(&mut self, _: Instant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        if !self.ready() {
            return None;
        }
        let (split, start, end) = self.next_rx()?;
        self.rx_frames += 1;
        let frame = self.frame();
        Some((
            Rx(if split { &self.rx_segment[..end] } else { &self.rx[start..end] }),
            Tx {
                mark_copy: self.trace_copy_mark,
                frame,
                iov_fd: self.lab_iov.then(|| (self.tx.as_raw_fd(), self.tx_index)),
            app_data: self.app_data.as_deref(),
            split_slot: &mut self.split_slots[self.head],
                iov_records: &mut self.iov_records,
            iov_contiguous: &mut self.iov_contiguous,
                bytes_sent: &mut self.bytes_sent,
                len_limit: self.mtu,
                head: &mut self.head,
                queued: &mut self.queued,
                frames: &mut self.frames,
            stage: self.stage.as_mut(),
            direct: self.direct,
            mss: 0,
            slot_bytes: self.slot_bytes,
            slot_count: self.slot_count,
            gso_frames: &mut self.gso_frames,
            },
        ))
    }
    fn transmit(&mut self, _: Instant) -> Option<Self::TxToken<'_>> {
        if !self.ready() {
            return None;
        }
        let frame = self.frame();
        Some(Tx {
            mark_copy: self.trace_copy_mark,
            frame,
            iov_fd: self.lab_iov.then(|| (self.tx.as_raw_fd(), self.tx_index)),
            app_data: self.app_data.as_deref(),
            split_slot: &mut self.split_slots[self.head],
            iov_records: &mut self.iov_records,
            iov_contiguous: &mut self.iov_contiguous,
            bytes_sent: &mut self.bytes_sent,
            len_limit: self.mtu,
            head: &mut self.head,
            queued: &mut self.queued,
            frames: &mut self.frames,
            stage: self.stage.as_mut(),
            direct: self.direct,
            mss: 0,
            slot_bytes: self.slot_bytes,
            slot_count: self.slot_count,
            gso_frames: &mut self.gso_frames,
        })
    }
    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = self.raw.capabilities();
        if self.direct {
            caps.checksum.tcp = smoltcp::phy::Checksum::Rx;
            caps.segmentation.tcpv4 = std::num::NonZeroUsize::new(self.slot_bytes-HEADER-VNET);
        }
        caps
    }
}
impl LabDevice for Ring {
    fn lab_register_slab(&mut self, bytes:&std::sync::Arc<[u8]>) {
        if self.lab_iov_batch { self.app_data=Some(bytes.clone()); }
    }
    fn flush(&mut self) -> bool {
        self.full = self.stage.as_ref().map_or(self.queued, |s| s.n) >= self.burst;
        if let Some(stage) = self.stage.as_mut().filter(|s| s.n != 0) {
            assert_eq!(self.queued, 0);
            let mut i = 0;
            while i < stage.n {
                let first = &stage.bytes[i * SLOT..i * SLOT + stage.lens[i]];
                let mut count = 1;
                let (mut header, mut mss) = (0, 0);
                if let Some((h, m)) = eligible(first) {
                    (header, mss) = (h, m);
                    let seq = sequence(first);
                    while count < GSO_MAX && i + count < stage.n {
                        let j = i + count;
                        let f = &stage.bytes[j * SLOT..j * SLOT + stage.lens[j]];
                        if eligible(f) != Some((h, m)) || sequence(f) != seq.wrapping_add((m * count) as u32)
                            || !headers_match(first, f, h) { break; }
                        count += 1;
                    }
                }
                let len = VNET + first.len() + (count - 1) * mss;
                assert!(HEADER + len <= self.slot_bytes);
                let slot = unsafe { self.mapping.as_ptr().add(self.head * self.slot_bytes) };
                let status = unsafe { &*slot.cast::<AtomicU32>() };
                assert_eq!(status.load(Ordering::Acquire), AVAILABLE, "GSO ring exhausted");
                let data = unsafe { std::slice::from_raw_parts_mut(slot.add(HEADER), len) };
                data[..VNET].fill(0);
                data[VNET..VNET + first.len()].copy_from_slice(first);
                for n in 1..count {
                    let j = i + n;
                    data[VNET + header + n * mss..VNET + header + (n + 1) * mss]
                        .copy_from_slice(&stage.bytes[j * SLOT + header..j * SLOT + header + mss]);
                }
                if count > 1 {
                    vnet(data, header, mss);
                    self.gso_frames += count as u64;
                }
                unsafe {
                    slot.add(4).cast::<u32>().write(len as u32);
                    slot.add(8).cast::<u32>().write(len as u32);
                }
                status.store(SEND_REQUEST, Ordering::Release);
                self.head = (self.head + 1) % self.slot_count;
                self.queued += 1;
                self.records += 1;
                i += count;
            }
            stage.n = 0;
        }
        if self.queued == 0 {
            return true;
        }
        self.kicks += 1;
        if self.lab_mmsg_tx { return self.send_message_batch(); }
        // SAFETY: a zero-length send is the documented TX_RING doorbell.
        let n = unsafe { libc::send(self.tx.as_raw_fd(), std::ptr::null(), 0, libc::MSG_DONTWAIT) };
        if n < 0 {
            let err = io::Error::last_os_error();
            if matches!(
                err.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
            ) || err.raw_os_error() == Some(libc::ENOBUFS)
            {
                self.busy += 1;
                return false;
            }
            panic!("TX ring kick: {err}");
        }
        self.bytes_sent += n as u64;
        let start = (self.head + self.slot_count - self.queued) % self.slot_count;
        let mut consumed = 0;
        for i in 0..self.queued {
            let pos = (start + i) % self.slot_count;
            // SAFETY: read only the aligned status word of a published slot.
            let status = unsafe { &*self.mapping.as_ptr().add(pos * self.slot_bytes).cast::<AtomicU32>() }
                .load(Ordering::Acquire);
            assert_eq!(status & WRONG_FORMAT, 0, "kernel rejected a TX ring frame");
            if status & SEND_REQUEST != 0 {
                break;
            }
            consumed += 1;
        }
        self.queued -= consumed;
        if self.direct { self.records += consumed as u64; }
        self.queued == 0
    }
    fn repeat(&self) -> bool {
        self.full
    }

    fn stats(&self) -> Value {
        json!({"ring":!self.lab_mmsg_tx,"iov_records":self.iov_records,"iov_batch":self.lab_iov_batch,"split_accepted":self.split_accepted,"iov_contiguous":self.iov_contiguous,"mmsg_tx":self.lab_mmsg_tx,"queue_slots":self.slot_count,"batch_limit":self.burst,"calls":self.kicks,
          "messages":self.frames,"bytes_accepted_by_kick":self.bytes_sent,
          "rx_vnet":self.rx_vnet,"rx_gro_records":self.rx_gro_records,"rx_gro_segments":self.rx_gro_segments,"rx_rejected":self.rx_rejected,"aux_partial":self.aux_partial,"aux_filled":self.aux_filled,"retryable_errors":self.busy,"pending":self.queued,"rx_calls":self.rx_calls,"rx_frames":self.rx_frames,"bypass":self.bypass,"rx_batch":self.rx_batch,"gso":self.stage.is_some(),"gso_frames":self.gso_frames,"ring_records":self.records,"direct":self.direct})
    }
}
