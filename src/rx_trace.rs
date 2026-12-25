//! Opt-in lab timestamps, in the same realtime domain as PACKET_RX_RING.
//! Only sequence metadata is logged. A killed reactor may lose the last buffer.
use std::io::{BufWriter, Write};
use std::time::{SystemTime, UNIX_EPOCH};

std::thread_local! {
    static LIGHT: bool = std::env::var("QTCP_LAB_RX_TRACE_LIGHT").as_deref() == Ok("1");
    // Single-connection repair/admission correlation, no ACK or packet journal.
    static REPAIR_ONLY: bool = std::env::var("QTCP_LAB_RX_TRACE_REPAIR_ONLY").as_deref() == Ok("1");
    static FIRST_NEW: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };

    static LOG: std::cell::RefCell<Option<BufWriter<std::fs::File>>> =
        std::cell::RefCell::new(std::env::var_os("QTCP_LAB_RX_TRACE").map(|path| {
            BufWriter::new(std::fs::File::create_new(path).expect("create exclusive RX trace"))
        }));
}

pub(crate) fn enabled() -> bool {LOG.with(|log| log.borrow().is_some())}

/// Timeline mode excludes unrelated diagnostics and costly range counting.
pub(crate) fn detail_enabled() -> bool { !LIGHT.with(|value| *value) && !REPAIR_ONLY.with(|value| *value) }

pub(crate) fn event(kind: char, seq: u32, a: usize, b: usize) {
    LOG.with(|log| {
        if let Some(out) = log.borrow_mut().as_mut() {
            if REPAIR_ONLY.with(|mode| *mode) {
                // Keep the first new-data record as sequence origin. All
                // ordinary repair rounds and actual receive admissions stay.
                if !matches!(kind, 'J' | 'I' | 'F') { return; }
                if kind == 'J' && b == 0 && FIRST_NEW.with(|first| first.replace(true)) { return; }
            }
            if !matches!(kind, 'J' | 'I' | 'F' | 'A' | 'L' | 'K' | 'D' | 'X' | 'C' | 'O') && !detail_enabled() {return;}
            let ns = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            writeln!(out, "{ns} {kind} {seq} {a} {b}").expect("write RX trace");
        }
    });
}
