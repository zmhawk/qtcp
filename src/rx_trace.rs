//! Opt-in lab timestamps, in the same realtime domain as PACKET_RX_RING.
//! Only sequence metadata is logged. A killed reactor may lose the last buffer.
use std::io::{BufWriter, Write};
use std::time::{SystemTime, UNIX_EPOCH};

std::thread_local! {
    static LIGHT: bool = std::env::var("QTCP_LAB_RX_TRACE_LIGHT").as_deref() == Ok("1");
    // Single-connection repair/admission correlation, no ACK or packet journal.
    static REPAIR_ONLY: bool = std::env::var("QTCP_LAB_RX_TRACE_REPAIR_ONLY").as_deref() == Ok("1");
    static PHASE_ONLY: bool = std::env::var("QTCP_LAB_RX_TRACE_PHASE_ONLY").as_deref() == Ok("1");
    static FEC_SCHEDULE: bool = std::env::var("QTCP_LAB_FEC_SCHEDULE_TRACE").as_deref() == Ok("1");
    static FEC_ROWS: bool = std::env::var("QTCP_LAB_RX_TRACE_FEC_ROWS").as_deref() == Ok("1");
    static LAST_TX_GROUP: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
    static FIRST_NEW: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };

    static LOG: std::cell::RefCell<Option<BufWriter<std::fs::File>>> =
        std::cell::RefCell::new(std::env::var_os("QTCP_LAB_RX_TRACE").map(|path| {
            BufWriter::new(std::fs::File::create_new(path).expect("create exclusive RX trace"))
        }));
}

pub(crate) fn enabled() -> bool {LOG.with(|log| log.borrow().is_some())}

/// Timeline mode excludes unrelated diagnostics and costly range counting.
// Read/consume can run on a different Tokio worker than ingress. A
// separate process-wide phase journal avoids racing thread-local create_new.
static PHASE_LOG: std::sync::OnceLock<Option<std::sync::Mutex<BufWriter<std::fs::File>>>> = std::sync::OnceLock::new();
fn phase_log() -> Option<&'static std::sync::Mutex<BufWriter<std::fs::File>>> {
    PHASE_LOG.get_or_init(|| {
        if std::env::var("QTCP_LAB_RX_TRACE_PHASES").as_deref()!=Ok("1"){return None;}
        std::env::var_os("QTCP_LAB_RX_TRACE").map(|mut path|{
            path.push(".phases");
            std::sync::Mutex::new(BufWriter::new(std::fs::File::create_new(path).expect("create exclusive phase trace")))
        })
    }).as_ref()
}
pub(crate) fn phases_enabled() -> bool { phase_log().is_some() }
pub(crate) fn phase_event(kind:char,seq:u32,a:usize,b:usize) {
    if let Some(log)=phase_log() {
        let ns=SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        writeln!(log.lock().unwrap(),"{ns} {kind} {seq} {a} {b}").expect("write phase trace");
    }
}

pub(crate) fn detail_enabled() -> bool { !LIGHT.with(|value| *value) && !REPAIR_ONLY.with(|value| *value) && !PHASE_ONLY.with(|value| *value) }

pub(crate) fn event(kind: char, seq: u32, a: usize, b: usize) {
    LOG.with(|log| {
        if let Some(out) = log.borrow_mut().as_mut() {
            if PHASE_ONLY.with(|mode| *mode) {
                if kind!='J' || b!=0 || FIRST_NEW.with(|first| first.replace(true)){return;}
            } else if REPAIR_ONLY.with(|mode| *mode) {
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
            // In phase-only mode the origin is the only line. Preserve it
            // even when the lab terminates the reactor without a Drop.
            if PHASE_ONLY.with(|mode| *mode) {out.flush().expect("flush phase origin");}
        }
    });
}


// Experimental single flow, sequence metadata only. Write source geometry
// once per actually emitted group; subsequent rows only carry identity.
pub(crate) fn fec_rows_enabled() -> bool {
    FEC_ROWS.with(|m| *m) && enabled()
}
pub(crate) fn fec_row_tx(frame: &[u8], origin: u32, age_us: u64) {
    use qtcp_repair_fec_experiment::wire::{parity_row_identity, parity_sources};
    if !fec_rows_enabled() { return; }
    let Some((id, index, r)) = parity_row_identity(frame) else { return; };
    let ns = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    LOG.with(|log| {
        let mut log = log.borrow_mut();
        let Some(out) = log.as_mut() else { return; };
        if LAST_TX_GROUP.with(|p| p.replace(Some(id))) != Some(id) {
            if let Ok(sources) = parity_sources(frame) {
                write!(out, "{ns} G {id} {r} {}", sources.len()).expect("write FEC geometry");
                for s in sources {
                    write!(out, " {} {}", origin.wrapping_add(s.offset as u32), s.len).expect("write FEC source");
                }
                writeln!(out).expect("write FEC geometry");
            }
        }
        writeln!(out, "{ns} T {id} {index} {age_us}").expect("write FEC send");
    });
}
pub(crate) fn fec_row_rx(frame: &[u8], status: usize) {
    use qtcp_repair_fec_experiment::wire::parity_row_identity;
    if !fec_rows_enabled() { return; }
    let Some((id, index, _)) = parity_row_identity(frame) else { return; };
    let ns = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    LOG.with(|log| {
        if let Some(out) = log.borrow_mut().as_mut() {
            writeln!(out, "{ns} P {id} {index} {status}").expect("write FEC receive");
        }
    });
}

// Optional sender staging lifetime, absolute stream coordinate (not wire SEQ).
pub(crate) fn fec_stage(kind: char, batch: u64, offset: u64, len: usize) {
    LOG.with(|log| {
        if let Some(out) = log.borrow_mut().as_mut() {
            let ns = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
            writeln!(out, "{ns} S {kind} {batch} {offset} {len}").expect("write FEC staging trace");
        }
    });
}

/// Optional group-local receive decoder lifecycle (same realtime as row events).
pub(crate) fn fec_decode(kind:char, group:u64, a:usize, b:usize) {
    LOG.with(|log| {
        if let Some(out)=log.borrow_mut().as_mut() {
            let ns=SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
            writeln!(out,"{ns} R {kind} {group} {a} {b}").expect("write FEC decode trace");
        }
    });
}

/// Sparse dispatch-gate sampling, no payload and no change to scheduling.
pub(crate) fn fec_schedule_enabled() -> bool { FEC_SCHEDULE.with(|v| *v) }
pub(crate) fn fec_schedule(gate: usize, staged: usize, pending: usize, cwnd_credit: usize, extra_flight: usize) {
    LOG.with(|log| {
        if let Some(out) = log.borrow_mut().as_mut() {
            let ns=SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
            writeln!(out,"{ns} V {gate} {staged} {pending} {cwnd_credit} {extra_flight}").expect("write FEC gate sample");
        }
    });
}
