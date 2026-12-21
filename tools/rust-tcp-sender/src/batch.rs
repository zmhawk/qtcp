use crate::LabDevice;
use serde_json::{json, Value};
use smoltcp::phy::{Device, DeviceCapabilities, RawSocket, RxToken, TxToken};
use smoltcp::time::Instant;
use std::io;
use std::os::fd::{AsRawFd, RawFd};

const MAX_BATCH: usize = 64;
const MAX_FRAME: usize = 2048;

struct Frame {
    len: usize,
    data: [u8; MAX_FRAME],
}

pub struct Batch {
    raw: RawSocket,
    rx: Box<[u8]>,
    queue: Vec<Frame>,
    head: usize,
    count: usize,
    mtu: usize,
    calls: u64,
    packets: u64,
    grows: u64,
    partial: u64,
    stalls: u64,
    max_sent: usize,
    full: bool,
}

impl Batch {
    pub fn new(raw: RawSocket, size: usize) -> Self {
        assert!((1..=MAX_BATCH).contains(&size));
        let mtu = raw.capabilities().max_transmission_unit;
        assert!(mtu <= MAX_FRAME);
        Self {
            raw,
            rx: vec![0; mtu].into(),
            queue: (0..size)
                .map(|_| Frame {
                    len: 0,
                    data: [0; MAX_FRAME],
                })
                .collect(),
            head: 0,
            count: 0,
            mtu,
            calls: 0,
            packets: 0,
            grows: 0,
            partial: 0,
            stalls: 0,
            max_sent: 0,
            full: false,
        }
    }

    fn slot(&mut self) -> Option<Tx<'_>> {
        if self.count == self.queue.len() {
            return None;
        }
        let pos = (self.head + self.count) % self.queue.len();
        Some(Tx {
            frame: &mut self.queue[pos],
            count: &mut self.count,
            mtu: self.mtu,
        })
    }
}

impl AsRawFd for Batch {
    fn as_raw_fd(&self) -> RawFd {
        self.raw.as_raw_fd()
    }
}

pub struct Rx<'a>(&'a [u8]);
impl RxToken for Rx<'_> {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(self.0)
    }
}

pub struct Tx<'a> {
    frame: &'a mut Frame,
    count: &'a mut usize,
    mtu: usize,
}
impl TxToken for Tx<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        assert!(len <= self.mtu);
        let bytes = &mut self.frame.data[..len];
        bytes.fill(0);
        let out = f(bytes);
        self.frame.len = len;
        *self.count += 1;
        out
    }
}

impl Device for Batch {
    type RxToken<'a>
        = Rx<'a>
    where
        Self: 'a;
    type TxToken<'a>
        = Tx<'a>
    where
        Self: 'a;
    fn receive(&mut self, _: Instant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        if self.count == self.queue.len() {
            return None;
        }
        let fd = self.raw.as_raw_fd();
        // SAFETY: rx contains rx.len() writable bytes and raw owns fd.
        let len = unsafe { libc::recv(fd, self.rx.as_mut_ptr().cast(), self.rx.len(), 0) };
        if len < 0 {
            let err = io::Error::last_os_error();
            if matches!(
                err.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
            ) {
                return None;
            }
            panic!("raw recv: {err}");
        }
        let pos = (self.head + self.count) % self.queue.len();
        Some((
            Rx(&self.rx[..len as usize]),
            Tx {
                frame: &mut self.queue[pos],
                count: &mut self.count,
                mtu: self.mtu,
            },
        ))
    }
    fn transmit(&mut self, _: Instant) -> Option<Self::TxToken<'_>> {
        self.slot()
    }
    fn capabilities(&self) -> DeviceCapabilities {
        self.raw.capabilities()
    }
}

impl LabDevice for Batch {
    fn flush(&mut self) -> bool {
        self.full = self.count == self.queue.len();
        if self.count == 0 {
            return true;
        }
        // SAFETY: zero initializes unused socket message fields. Each active
        // entry's iovec points to one queue frame, all live through sendmmsg.
        let mut iov: [libc::iovec; MAX_BATCH] = unsafe { std::mem::zeroed() };
        let mut msgs: [libc::mmsghdr; MAX_BATCH] = unsafe { std::mem::zeroed() };
        let count = self.count;
        for i in 0..count {
            let pos = (self.head + i) % self.queue.len();
            let frame = &mut self.queue[pos];
            iov[i].iov_base = frame.data.as_mut_ptr().cast();
            iov[i].iov_len = frame.len;
            msgs[i].msg_hdr.msg_iov = &mut iov[i];
            msgs[i].msg_hdr.msg_iovlen = 1;
        }
        self.calls += 1;
        let n = unsafe {
            libc::sendmmsg(
                self.raw.as_raw_fd(),
                msgs.as_mut_ptr(),
                count as _,
                libc::MSG_DONTWAIT as _,
            )
        };
        if n < 0 {
            let err = io::Error::last_os_error();
            if matches!(
                err.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
            ) || err.raw_os_error() == Some(libc::ENOBUFS)
            {
                self.stalls += 1;
                return false;
            }
            panic!("sendmmsg: {err}");
        }
        let sent = n as usize;
        assert!(sent <= count);
        for i in 0..sent {
            assert_eq!(msgs[i].msg_len as usize, iov[i].iov_len);
        }
        if sent != count {
            self.partial += 1;
        }
        self.max_sent = self.max_sent.max(sent);
        self.packets += sent as u64;
        self.grows += u64::from(count == self.queue.len());
        self.head = (self.head + sent) % self.queue.len();
        self.count -= sent;
        self.count == 0
    }

    fn repeat(&self) -> bool {
        self.full
    }

    fn stats(&self) -> Value {
        json!({"batch_limit":self.queue.len(),"calls":self.calls,"messages":self.packets,
            "full_batches_attempted":self.grows,"partial_calls":self.partial,"retryable_errors":self.stalls,
            "max_sent":self.max_sent,"pending":self.count})
    }
}
