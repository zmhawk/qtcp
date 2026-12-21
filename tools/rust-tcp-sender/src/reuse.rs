use smoltcp::phy::{Device, DeviceCapabilities, RawSocket, RxToken, TxToken};
use smoltcp::time::Instant;
use std::io;
use std::os::fd::{AsRawFd, RawFd};

pub struct Reuse {
    raw: RawSocket,
    rx: Box<[u8]>,
    tx: Box<[u8]>,
}
impl Reuse {
    pub fn new(raw: RawSocket) -> Self {
        let mtu = raw.capabilities().max_transmission_unit;
        Self {
            raw,
            rx: vec![0; mtu].into(),
            tx: vec![0; mtu].into(),
        }
    }
}
impl AsRawFd for Reuse {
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
    fd: RawFd,
    data: &'a mut [u8],
}
impl TxToken for Tx<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let b = &mut self.data[..len];
        b.fill(0);
        let out = f(b);
        // SAFETY: fd remains owned by the device, b is a valid contiguous slice.
        let n = unsafe { libc::send(self.fd, b.as_ptr().cast(), b.len(), 0) };
        if n < 0 {
            let e = io::Error::last_os_error();
            if e.kind() != io::ErrorKind::WouldBlock {
                panic!("raw send: {e}");
            }
        } else {
            assert_eq!(n as usize, b.len());
        }
        out
    }
}
impl Device for Reuse {
    type RxToken<'a>
        = Rx<'a>
    where
        Self: 'a;
    type TxToken<'a>
        = Tx<'a>
    where
        Self: 'a;
    fn receive(&mut self, _: Instant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let fd = self.raw.as_raw_fd();
        // SAFETY: the socket cannot outlive self; rx has rx.len() writable bytes.
        let n = unsafe { libc::recv(fd, self.rx.as_mut_ptr().cast(), self.rx.len(), 0) };
        if n < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::WouldBlock {
                return None;
            }
            panic!("raw recv: {e}");
        }
        Some((
            Rx(&self.rx[..n as usize]),
            Tx {
                fd,
                data: &mut self.tx,
            },
        ))
    }
    fn transmit(&mut self, _: Instant) -> Option<Self::TxToken<'_>> {
        Some(Tx {
            fd: self.raw.as_raw_fd(),
            data: &mut self.tx,
        })
    }
    fn capabilities(&self) -> DeviceCapabilities {
        self.raw.capabilities()
    }
}
