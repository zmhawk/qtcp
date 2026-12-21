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

const TTL: i64 = 7 * 86400;
const SLOT_SECONDS: i64 = 4 * 3600;
const SLOTS: i64 = 6;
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
    (at + offset * 60)
        .div_euclid(SLOT_SECONDS)
        .rem_euclid(SLOTS)
}

fn path_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= 80
        && key.as_bytes()[0].is_ascii_alphanumeric()
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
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
        if !(now - TTL..=now).contains(&at) || bps == 0 {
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
    let mut rates: Vec<_> = rows
        .iter()
        .filter(|r| bucket(r.at, offset) == slot)
        .map(|r| r.bps)
        .collect();
    rates.sort_unstable();
    match rates.len() {
        0 => None,
        1..=2 => Some(rates[0]),
        n => Some(rates[(4 * n).div_ceil(5) - 1]),
    }
}

fn prune(rows: &mut Vec<Row>, offset: i64) {
    rows.sort_by_key(|r| std::cmp::Reverse(r.at));
    let mut n = [0; SLOTS as usize];
    rows.retain(|r| {
        let slot = bucket(r.at, offset) as usize;
        n[slot] += 1;
        n[slot] <= LIMIT_PER_SLOT
    });
}

impl History {
    /// Read the starting prior for a new connection. The directory must be
    /// application-controlled; a path key is a 1–80 byte label containing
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

    /// Starting history estimate in bits per second, if the current
    /// four-hour local-time slot has an observation in the last seven days.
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

    #[test]
    fn history_excludes_other_slots_stale_and_future_records() -> io::Result<()> {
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
        assert_eq!(History::open(&dir.0, "wan", 480)?.prior(), Some(100));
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
    fn history_uses_p80_when_enough_samples_exist() -> io::Result<()> {
        let dir = Directory::unique()?;
        for rate in [10, 20, 30, 40, 50] {
            History::open(&dir.0, "wan", 480)?.record(rate)?;
        }
        assert_eq!(History::open(&dir.0, "wan", 480)?.prior(), Some(40));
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
