//! Persistent, opt-in Smart Brutal bandwidth memory for hosted applications.
//!
//! Key each history by the actual egress path (and optionally peer), not by a
//! socket's ephemeral port. Store only measured and qualified delivery peaks
//! from Smart Brutal; pacing targets and fallback rates are not observations.

use std::{
    fs::{self, File, OpenOptions},
    io::{self, BufRead, BufReader, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

use super::path_history;

#[cfg(test)]
const SLOT_SECONDS: i64 = path_history::SLOT_SECONDS;
const SLOTS: i64 = path_history::SLOTS as i64;
const LIMIT_PER_SLOT: usize = 96;
const MAX_HISTORY_FILE_BYTES: u64 = 64 * 1024;
static NEXT_ID: AtomicU64 = AtomicU64::new(0);

#[derive(Clone)]
struct Row {
    at: i64,
    bps: u64,
    session: String,
}

/// A per-path history observation for one connection.
///
/// Concurrent connections and processes may use the same history directory.
/// A file lock protects only the short read or replace operation, not the
/// lifetime of a TCP connection.
pub struct History {
    lock: PathBuf,
    file: PathBuf,
    offset: i64,
    at: i64,
    session: String,
    recorded: u64,
    prior: Option<u64>,
}

fn clock() -> io::Result<(i64, String)> {
    let since = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(io::Error::other)?;
    Ok((
        since.as_secs() as i64,
        format!(
            "{}-{}-{}",
            since.as_nanos(),
            std::process::id(),
            NEXT_ID.fetch_add(1, Ordering::Relaxed)
        ),
    ))
}

fn bucket(at: i64, offset: i64) -> i64 {
    path_history::local_slot(at,offset) as i64
}

pub(crate) fn ip_key(ip: std::net::IpAddr) -> String {
    match ip {
        std::net::IpAddr::V4(ip) => ip.to_string(),
        std::net::IpAddr::V6(ip) => format!("v6{:032x}", u128::from(ip)),
    }
}
fn parse_ip_key(s: &str) -> Option<std::net::IpAddr> {
    if let Some(hex) = s.strip_prefix("v6") {
        if hex.len() != 32 { return None; }
        return Some(std::net::Ipv6Addr::from(u128::from_str_radix(hex, 16).ok()?).into());
    }
    s.parse::<std::net::Ipv4Addr>().ok().map(Into::into)
}
fn path_key(key: &str) -> bool {
    path_history::valid_key(key.as_bytes())
}

fn options() -> OpenOptions {
    let mut out = OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        out.mode(0o600);
    }
    out
}

fn lock_file(path: &Path) -> io::Result<File> {
    let file = options()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)?;
    file.lock()?;
    Ok(file)
}

fn read_rows(path: &Path, now: i64) -> io::Result<Vec<Row>> {
    let f = match File::open(path) {
        Ok(f) => f,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(err),
    };
    if f.metadata()?.len() > MAX_HISTORY_FILE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "oversized Smart Brutal history",
        ));
    }
    let mut rows = Vec::new();
    for line in BufReader::new(f).lines() {
        let line = line?;
        let mut words = line.split_ascii_whitespace();
        let Some((at, bps)) = words
            .next()
            .and_then(|v| v.parse::<i64>().ok())
            .zip(words.next().and_then(|v| v.parse::<u64>().ok()))
        else {
            continue;
        };
        if at > now || bps == 0 {
            continue;
        }
        rows.push(Row {
            at,
            bps,
            // Also read legacy "<unix seconds> <bps>" benchmark rows.
            session: words
                .next()
                .map_or_else(|| format!("legacy-{at}"), str::to_owned),
        });
    }
    Ok(rows)
}

fn prior(rows: &[Row], at: i64, offset: i64) -> Option<u64> {
    let slot = bucket(at, offset);
    rows.iter()
        .filter(|r| bucket(r.at, offset) == slot)
        .map(|r| r.bps)
        .max()
}

fn prune(rows: &mut Vec<Row>, offset: i64) {
    // Keep the best measured rates, not just the newest. A bounded file
    // must never evict the slot peak merely because it is old.
    rows.sort_by_key(|r| (std::cmp::Reverse(r.bps), std::cmp::Reverse(r.at)));
    let mut n = [0; SLOTS as usize];
    rows.retain(|r| {
        let slot = bucket(r.at, offset) as usize;
        n[slot] += 1;
        n[slot] <= LIMIT_PER_SLOT
    });
}

impl History {
    /// Read the starting prior for a new connection. The directory must be
    /// application-controlled; a path key is a 1–160 byte label containing
    /// ASCII letters, digits, dots, hyphens or underscores, starting with a
    /// letter or digit. The timezone offset is in minutes from UTC.
    pub fn open(dir: &Path, key: &str, offset_minutes: i64) -> io::Result<Self> {
        if !path_key(key) || !(-720..=840).contains(&offset_minutes) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid path key or timezone offset",
            ));
        }
        fs::create_dir_all(dir)?;
        let lock = dir.join(format!("{key}.lock"));
        let file = dir.join(format!("{key}.history"));
        let (at, session) = clock()?;
        let initial = {
            let _guard = lock_file(&lock)?;
            let mut rows = read_rows(&file, at)?;
            prune(&mut rows, offset_minutes);
            prior(&rows, at, offset_minutes)
        };
        Ok(Self {
            lock,
            file,
            offset: offset_minutes,
            at,
            session,
            recorded: 0,
            prior: initial,
        })
    }

    /// Highest verified delivery rate in the current four-hour local-time
    /// slot. Previously verified observations do not expire.
    pub fn prior(&self) -> Option<u64> {
        self.prior
    }

    /// Record a verified peak delivery rate in bits per second (not a pacing
    /// target). Zero and repeat or lower checkpoints are ignored. Multiple
    /// checkpoints on this handle update its one historical observation.
    pub fn record(&mut self, verified_bps: u64) -> io::Result<()> {
        if verified_bps <= self.recorded {
            return Ok(());
        }
        let _guard = lock_file(&self.lock)?;
        let (now, nonce) = clock()?;
        // Assign this one observation to the slot in which its latest
        // (highest) measured peak actually occurred.
        let at = now.max(self.at);
        let mut rows = read_rows(&self.file, at)?;
        rows.retain(|r| r.session != self.session);
        rows.insert(
            0,
            Row {
                at,
                bps: verified_bps,
                session: self.session.clone(),
            },
        );
        prune(&mut rows, self.offset);
        let temp = self.file.with_extension(format!("pending.{nonce}"));
        let mut file = options().write(true).create_new(true).open(&temp)?;
        let result = (|| {
            for row in rows {
                writeln!(file, "{} {} {}", row.at, row.bps, row.session)?;
            }
            file.sync_data()?;
            drop(file);
            fs::rename(&temp, &self.file)
        })();
        if result.is_err() {
            let _ = fs::remove_file(&temp);
        }
        result?;
        self.recorded = verified_bps;
        Ok(())
    }
}

// Default hosted path memory. Six four-hour slots retain the highest
// qualified rate indefinitely. This is intentionally separate from the
// legacy session-sample format above; no TTL or percentile can erase a peak.
pub(crate) const PEAK_SLOTS: usize = path_history::SLOTS;

pub(crate) fn current_slot() -> usize {
    SystemTime::now().duration_since(UNIX_EPOCH)
        .map(|t| path_history::utc_slot(t.as_secs()))
        .unwrap_or(0)
}

fn default_state_dir() -> Option<PathBuf> {
    #[allow(deprecated)]
    let home = std::env::var_os("HOME").filter(|p| !p.is_empty()).map(PathBuf::from)
        .or_else(std::env::home_dir);
    let root = std::env::var_os("XDG_STATE_HOME").filter(|p| !p.is_empty())
        .map(PathBuf::from).filter(|p| p.is_absolute())
        .or_else(|| home.map(|p| p.join(".local/state")))?;
    Some(root.join("qtcp").join("bandwidth"))
}

fn read_peaks(path: &Path) -> io::Result<[u64; PEAK_SLOTS]> {
    let f = match File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok([0;PEAK_SLOTS]),
        Err(e) => return Err(e),
    };
    if f.metadata()?.len() > MAX_HISTORY_FILE_BYTES {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "oversized qtcp peak file"));
    }
    let mut lines = BufReader::new(f).lines();
    if lines.next().transpose()?.as_deref() != Some("qtcp-peaks-v1") {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid qtcp peak file"));
    }
    let mut out = [0;PEAK_SLOTS];
    for v in &mut out {
        *v = lines.next().transpose()?.and_then(|s| s.parse().ok())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid qtcp peak rate"))?;
    }
    Ok(out)
}

fn write_peaks(dir: &Path, key: &str, pending: &[u64; PEAK_SLOTS]) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(dir)?;
    let path = dir.join(format!("{key}.peaks"));
    let lock = dir.join(format!("{key}.peaks.lock"));
    let _guard = lock_file(&lock)?;
    let mut peaks = read_peaks(&path)?;
    if !path_history::merge_peaks(&mut peaks,pending) { return Ok(()); }
    let (_, nonce) = clock()?;
    let temp = path.with_extension(format!("pending.{nonce}"));
    let mut file = options().write(true).create_new(true).open(&temp)?;
    let result = (|| {
        writeln!(file,"qtcp-peaks-v1")?;
        for v in peaks { writeln!(file,"{v}")?; }
        file.sync_data()?;
        drop(file);
        fs::rename(&temp,&path)?;
        // Ensure the atomic rename itself survives a clean filesystem flush.
        #[cfg(unix)]
        File::open(dir)?.sync_all()?;
        Ok(())
    })();
    if result.is_err() { let _ = fs::remove_file(&temp); }
    result
}

struct Writer {
    sender: Option<std::sync::mpsc::Sender<(usize,u64)>>,
    thread: Option<std::thread::JoinHandle<()>>,
}
impl Drop for Writer {
    fn drop(&mut self) {
        self.sender.take();
        if let Some(thread) = self.thread.take() { let _ = thread.join(); }
    }
}

/// Each hosted interface loads its stable directed path once. Only newly
/// qualified slot peaks are sent to a lazily started background writer.
/// The ACK/packet loop never performs file I/O or waits on a file lock.
pub(crate) struct PersistentPeaks {
    dir: PathBuf,
    key: String,
    peaks: [u64; PEAK_SLOTS],
    writer: Option<Writer>,
    healthy: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl PersistentPeaks {
    pub(crate) fn open_default(key: &str) -> io::Result<Option<Self>> {
        let Some(dir) = default_state_dir() else { return Ok(None); };
        Self::open(dir, key).map(Some)
    }

    fn open(dir: PathBuf, key: &str) -> io::Result<Self> {
        if !path_key(key) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid qtcp path key"));
        }
        let peaks = read_peaks(&dir.join(format!("{key}.peaks")))?;
        Ok(Self {
            dir, key: key.to_owned(), peaks, writer: None,
            healthy: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true)),
        })
    }

    pub(crate) fn peaks(&self) -> [u64; PEAK_SLOTS] { self.peaks }
    pub(crate) fn healthy(&self) -> bool {
        self.healthy.load(Ordering::Relaxed)
    }

    pub(crate) fn record(&mut self, slot: usize, bps: u64) {
        if !path_history::would_raise(&self.peaks,slot,bps) { return; }
        if self.writer.is_none() {
            let (sender, receiver) = std::sync::mpsc::channel::<(usize,u64)>();
            let (dir, key, healthy) = (self.dir.clone(), self.key.clone(), self.healthy.clone());
            let thread = std::thread::Builder::new().name("qtcp-history".into()).spawn(move || {
                let mut pending = [0u64;PEAK_SLOTS];
                loop {
                    let disconnected = match receiver.recv_timeout(std::time::Duration::from_secs(1)) {
                        Ok((slot, rate)) => { path_history::record_peak(&mut pending,slot,rate); false }
                        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => false,
                        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => true,
                    };
                    for (slot, rate) in receiver.try_iter() { path_history::record_peak(&mut pending,slot,rate); }
                    if pending.iter().any(|&v| v != 0) {
                        let result = write_peaks(&dir,&key,&pending);
                        healthy.store(result.is_ok(),Ordering::Relaxed);
                        if result.is_ok() { pending = [0;PEAK_SLOTS]; }
                    }
                    if disconnected { break; }
                }
            });
            let Ok(thread) = thread else {
                self.healthy.store(false,Ordering::Relaxed);
                return;
            };
            self.writer = Some(Writer { sender: Some(sender), thread: Some(thread) });
        }
        if self.writer.as_ref().unwrap().sender.as_ref().unwrap().send((slot,bps)).is_ok() {
            path_history::record_peak(&mut self.peaks,slot,bps);
        } else {
            self.healthy.store(false,Ordering::Relaxed);
            self.writer.take();
        }
    }
}


/// One hosted listener can learn many directed IPv4 paths. Restore existing
/// per-peer peaks once at startup, and use a single writer for all peers
/// rather than one worker thread per client. Fixed-peer key format is reused.
#[cfg(feature = "proto-ipv4")]
pub(crate) struct PersistentMultiPeaks {
    dir: PathBuf,
    prefix: String,
    peaks: std::collections::BTreeMap<std::net::IpAddr, [u64; PEAK_SLOTS]>,
    sender: Option<std::sync::mpsc::Sender<(std::net::IpAddr, usize, u64)>>,
    thread: Option<std::thread::JoinHandle<()>>,
    healthy: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

#[cfg(feature = "proto-ipv4")]
impl PersistentMultiPeaks {
    pub(crate) fn open_default(prefix: &str) -> io::Result<Option<Self>> {
        let Some(dir) = default_state_dir() else { return Ok(None); };
        Self::open(dir, prefix).map(Some)
    }

    pub(crate) fn open(dir: PathBuf, prefix: &str) -> io::Result<Self> {
        if !path_key(&format!("{prefix}255.255.255.255")) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid qtcp path namespace"));
        }
        let mut peaks = std::collections::BTreeMap::new();
        match fs::read_dir(&dir) {
            Ok(entries) => {
                for entry in entries.flatten() {
                    let name = entry.file_name();
                    let Some(peer) = name.to_str().and_then(|n| n.strip_prefix(prefix))
                        .and_then(|n| n.strip_suffix(".peaks"))
                        .and_then(parse_ip_key) else { continue; };
                    // A corrupt unrelated or peer-specific file cannot
                    // erase a different peer's history.
                    if let Ok(rates) = read_peaks(&entry.path()) {
                        path_history::merge_peaks(peaks.entry(peer).or_insert([0;PEAK_SLOTS]),&rates);
                    }
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {},
            Err(e) => return Err(e),
        }
        Ok(Self {
            dir, prefix: prefix.to_owned(), peaks, sender: None, thread: None,
            healthy: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true)),
        })
    }

    pub(crate) fn peaks(&self) -> &std::collections::BTreeMap<std::net::IpAddr, [u64; PEAK_SLOTS]> {
        &self.peaks
    }
    pub(crate) fn healthy(&self) -> bool { self.healthy.load(Ordering::Relaxed) }

    pub(crate) fn record(&mut self, peer: std::net::IpAddr, slot: usize, bps: u64) {
        let prior=self.peaks.get(&peer).copied().unwrap_or([0;PEAK_SLOTS]);
        if !path_history::would_raise(&prior,slot,bps) { return; }
        if self.sender.is_none() {
            let (sender, receiver) = std::sync::mpsc::channel::<(std::net::IpAddr, usize, u64)>();
            let (dir, prefix, healthy) = (self.dir.clone(), self.prefix.clone(), self.healthy.clone());
            let thread = std::thread::Builder::new().name("qtcp-listener-history".into()).spawn(move || {
                let mut pending = std::collections::BTreeMap::<std::net::IpAddr, [u64; PEAK_SLOTS]>::new();
                loop {
                    let disconnected = match receiver.recv_timeout(std::time::Duration::from_secs(1)) {
                        Ok((peer, slot, rate)) => {
                            let p = pending.entry(peer).or_default();
                            path_history::record_peak(p,slot,rate);
                            false
                        }
                        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => false,
                        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => true,
                    };
                    for (peer, slot, rate) in receiver.try_iter() {
                        let p = pending.entry(peer).or_default();
                        path_history::record_peak(p,slot,rate);
                    }
                    if !pending.is_empty() {
                        pending.retain(|peer, rates| write_peaks(&dir, &format!("{prefix}{}", ip_key(*peer)), rates).is_err());
                        healthy.store(pending.is_empty(), Ordering::Relaxed);
                    }
                    if disconnected { break; }
                }
            });
            let Ok(thread) = thread else {
                self.healthy.store(false, Ordering::Relaxed);
                return;
            };
            self.sender = Some(sender);
            self.thread = Some(thread);
        }
        if self.sender.as_ref().unwrap().send((peer, slot, bps)).is_ok() {
            path_history::record_peak(self.peaks.entry(peer).or_default(),slot,bps);
        } else {
            self.healthy.store(false, Ordering::Relaxed);
            self.sender.take();
        }
    }
}

#[cfg(feature = "proto-ipv4")]
impl Drop for PersistentMultiPeaks {
    fn drop(&mut self) {
        self.sender.take();
        if let Some(thread) = self.thread.take() { let _ = thread.join(); }
    }
}


#[cfg(test)]
mod tests {
    use super::*;

    struct Directory(PathBuf);

    impl Directory {
        fn unique() -> io::Result<Self> {
            Ok(Self(
                std::env::temp_dir().join(format!("qtcp-bw-{}", clock()?.1)),
            ))
        }
    }

    impl Drop for Directory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[cfg(feature = "proto-ipv4")]
    #[test]
    fn listener_history_restores_existing_paths_and_keeps_peers_separate() -> io::Result<()> {
        let dir = Directory::unique()?;
        let a: std::net::IpAddr = "192.0.2.1".parse().unwrap();
        let b: std::net::IpAddr = "192.0.2.2".parse().unwrap();
        write_peaks(&dir.0, "interface-192.0.2.1", &[250,0,0,0,0,0])?;
        write_peaks(&dir.0, "other-192.0.2.2", &[999,0,0,0,0,0])?;
        {
            let mut listener = PersistentMultiPeaks::open(dir.0.clone(), "interface-")?;
            assert_eq!(listener.peaks().get(&a).unwrap()[0], 250);
            assert!(!listener.peaks().contains_key(&b));
            listener.record(a, 0, 200);
            listener.record(a, 1, 350);
            listener.record(b, 0, 100);
        }
        let listener = PersistentMultiPeaks::open(dir.0.clone(), "interface-")?;
        assert_eq!(listener.peaks()[&a], [250,350,0,0,0,0]);
        assert_eq!(listener.peaks()[&b], [100,0,0,0,0,0]);
        Ok(())
    }

    #[cfg(feature = "proto-ipv4")]
    #[test]
    fn ipv6_peer_history_survives_restart_and_keeps_addresses_distinct() -> io::Result<()> {
        let dir = Directory::unique()?;
        let a = "2001:db8::1".parse().unwrap();
        let b = "2001:db8::2".parse().unwrap();
        {
            let mut listener = PersistentMultiPeaks::open(dir.0.clone(), "ipv6-")?;
            listener.record(a, 0, 300);
            listener.record(b, 0, 600);
        }
        let listener = PersistentMultiPeaks::open(dir.0.clone(), "ipv6-")?;
        assert_eq!(listener.peaks()[&a][0], 300);
        assert_eq!(listener.peaks()[&b][0], 600);
        Ok(())
    }

    #[test]
    fn default_peaks_merge_across_process_handles_and_reopen_without_expiry() -> io::Result<()> {
        let dir = Directory::unique()?;
        {
            let mut a = PersistentPeaks::open(dir.0.clone(), "path")?;
            let mut b = PersistentPeaks::open(dir.0.clone(), "path")?;
            assert_eq!(a.peaks(), [0; PEAK_SLOTS]);
            a.record(0, 1_800_000_000);
            b.record(1, 800_000_000);
            b.record(0, 900_000_000);
            a.record(0, 100_000_000); // never replaces a higher peak
        } // writers flush on drop; independent writers merge under lock
        let reopened = PersistentPeaks::open(dir.0.clone(), "path")?;
        assert_eq!(reopened.peaks(), [1_800_000_000, 800_000_000, 0, 0, 0, 0]);
        assert_eq!(PersistentPeaks::open(dir.0.clone(), "other")?.peaks(), [0; PEAK_SLOTS]);
        // Peak format has no timestamp or age-based pruning.
        assert!(fs::read_to_string(dir.0.join("path.peaks"))?.starts_with("qtcp-peaks-v1\n"));
        Ok(())
    }

    #[cfg(feature="proto-ipv4")]
    #[test]
    fn concurrent_fixed_and_listener_writers_merge_every_slot_on_the_same_directed_key() -> io::Result<()> {
        let dir=Directory::unique()?;
        let peer="192.0.2.10".parse::<std::net::IpAddr>().unwrap();
        let other="192.0.2.11".parse::<std::net::IpAddr>().unwrap();
        {
            let mut fixed=PersistentPeaks::open(dir.0.clone(),"shared-192.0.2.10")?;
            let mut listener=PersistentMultiPeaks::open(dir.0.clone(),"shared-")?;
            std::thread::scope(|scope| {
                let a=scope.spawn(|| {
                    for slot in 0..PEAK_SLOTS {
                        fixed.record(slot,((slot+1)*100) as u64);
                        fixed.record(slot,1);
                    }
                });
                let b=scope.spawn(|| {
                    for slot in (0..PEAK_SLOTS).rev() {
                        listener.record(peer,slot,((PEAK_SLOTS-slot)*100) as u64);
                        listener.record(peer,slot,2);
                        listener.record(other,slot,17);
                    }
                    listener.record(peer,PEAK_SLOTS,9999);
                    listener.record(other,usize::MAX,9999);
                });
                a.join().unwrap();
                b.join().unwrap();
            });
        }
        let fixed=PersistentPeaks::open(dir.0.clone(),"shared-192.0.2.10")?;
        let listener=PersistentMultiPeaks::open(dir.0.clone(),"shared-")?;
        let expected=[600,500,400,400,500,600];
        assert_eq!(fixed.peaks(),expected);
        assert_eq!(listener.peaks()[&peer],expected);
        assert_eq!(listener.peaks()[&other],[17;6]);
        Ok(())
    }

    #[test]
    fn history_extreme_legacy_timestamp_does_not_overflow_local_time() -> io::Result<()> {
        let dir=Directory::unique()?;
        let now=clock()?.0;
        fs::create_dir_all(&dir.0)?;
        // The legacy parser accepts signed seconds, including values very
        // far in the past. The timezone arithmetic must not panic on them.
        fs::write(dir.0.join("extreme.history"),format!("{} 7\n{} 100\n",i64::MIN,now))?;
        assert_eq!(History::open(&dir.0,"extreme",-720)?.prior(),Some(100));
        Ok(())
    }

    #[test]
    fn persistent_invalid_slot_cannot_poison_writer() -> io::Result<()> {
        let dir=Directory::unique()?;
        {
            let mut p=PersistentPeaks::open(dir.0.clone(),"path")?;
            p.record(PEAK_SLOTS,999);
            assert_eq!(p.peaks(),[0;PEAK_SLOTS]);
            p.record(0,100);
        }
        assert_eq!(PersistentPeaks::open(dir.0.clone(),"path")?.peaks()[0],100);
        Ok(())
    }

    #[cfg(feature="proto-ipv4")]
    #[test]
    fn multi_history_merges_alias_files_for_same_parsed_peer() -> io::Result<()> {
        let peer="2001:db8:abcd::1".parse::<std::net::IpAddr>().unwrap();
        let canonical=format!("peer-{}",ip_key(peer));
        let alias=format!("peer-v6{}",ip_key(peer)[2..].to_ascii_uppercase());
        for (a,b) in [(500,200),(200,500)] {
            let dir=Directory::unique()?;
            write_peaks(&dir.0,&canonical,&[a,300,0,0,0,0])?;
            write_peaks(&dir.0,&alias,&[b,0,400,0,0,0])?;
            let store=PersistentMultiPeaks::open(dir.0.clone(),"peer-")?;
            assert_eq!(store.peaks()[&peer],[500,300,400,0,0,0]);
        }
        Ok(())
    }

    #[test]
    fn history_preserves_old_peaks_and_excludes_other_slots_and_future_records() -> io::Result<()> {
        let dir = Directory::unique()?;
        let now = clock()?.0;
        fs::create_dir_all(&dir.0)?;
        fs::write(
            dir.0.join("wan.history"),
            format!(
                "{} 100\n{} 200\n{} 999\n{} 888\n{} 777\n",
                now - 86400,
                now - 2 * 86400,
                now - 8 * 86400,
                now - SLOT_SECONDS,
                now + 86400
            ),
        )?;
        assert_eq!(History::open(&dir.0, "wan", 480)?.prior(), Some(999));
        assert_eq!(History::open(&dir.0, "another", 480)?.prior(), None);
        Ok(())
    }

    #[test]
    fn concurrent_sessions_and_checkpoints_keep_independent_peaks() -> io::Result<()> {
        let dir = Directory::unique()?;
        let mut first = History::open(&dir.0, "wan", 0)?;
        let mut second = History::open(&dir.0, "wan", 0)?;
        assert_eq!(first.prior(), None);
        std::thread::scope(|s| -> io::Result<()> {
            let a = s.spawn(|| first.record(200_000_000_000));
            let b = s.spawn(|| second.record(10));
            a.join().unwrap()?;
            b.join().unwrap()?;
            Ok(())
        })?;
        second.record(20)?;
        second.record(5)?;
        second.record(0)?;
        let mut rates: Vec<_> = read_rows(&dir.0.join("wan.history"), clock()?.0)?
            .into_iter()
            .map(|r| r.bps)
            .collect();
        rates.sort_unstable();
        assert_eq!(rates, [20, 200_000_000_000]);
        Ok(())
    }

    #[test]
    fn history_retains_the_peak_when_more_samples_exist() -> io::Result<()> {
        let dir = Directory::unique()?;
        for rate in [10, 20, 30, 40, 50] {
            History::open(&dir.0, "wan", 480)?.record(rate)?;
        }
        assert_eq!(History::open(&dir.0, "wan", 480)?.prior(), Some(50));
        assert_eq!(
            History::open(&dir.0, "../outside", 480)
                .err()
                .unwrap()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        Ok(())
    }
}
