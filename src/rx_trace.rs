//! Opt-in lab timestamps, in the same realtime domain as PACKET_RX_RING.
//! Only sequence metadata is logged. A killed reactor may lose the last buffer.
use std::io::{BufWriter, Write};
use std::time::{SystemTime, UNIX_EPOCH};

std::thread_local! {
    static LOG: std::cell::RefCell<Option<BufWriter<std::fs::File>>> =
        std::cell::RefCell::new(std::env::var_os("QTCP_LAB_RX_TRACE").map(|path| {
            BufWriter::new(std::fs::File::create_new(path).expect("create exclusive RX trace"))
        }));
}

pub(crate) fn enabled() -> bool {LOG.with(|log| log.borrow().is_some())}

pub(crate) fn event(kind: char, seq: u32, a: usize, b: usize) {
    LOG.with(|log| {
        if let Some(out) = log.borrow_mut().as_mut() {
            let ns = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            writeln!(out, "{ns} {kind} {seq} {a} {b}").expect("write RX trace");
        }
    });
}
