use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::{fd::AsRawFd, unix::fs::OpenOptionsExt},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

const TTL: i64 = 7 * 86400;
const LIMIT: usize = 96;

pub struct History {
    _lock: File,
    file: PathBuf,
    offset: i64,
    session: i64,
    sample: u64,
    rows: Vec<(i64, u64)>,
}

fn epoch() -> io::Result<i64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)
        .map_err(io::Error::other)?.as_secs() as i64)
}
fn bucket(at: i64, offset: i64) -> i64 {
    (at + offset*60).div_euclid(4*3600).rem_euclid(6)
}
fn path_key(s: &str) -> bool {
    !s.is_empty() && s.len()<=80 && s.as_bytes()[0].is_ascii_alphanumeric()
        && s.bytes().all(|x| x.is_ascii_alphanumeric() || x==b'_' || x==b'-' || x==b'.')
}

impl History {
    pub fn open(dir: &Path, key: &str, offset: i64) -> io::Result<Self> {
        if !path_key(key) || !(-720..=840).contains(&offset) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput,"invalid path key or timezone offset"));
        }
        fs::create_dir_all(dir)?;
        let lock = OpenOptions::new().write(true).create(true).truncate(false).mode(0o600)
            .custom_flags(libc::O_NOFOLLOW).open(dir.join(format!("{key}.lock")))?;
        // One controller per explicit path key in this Linux fixture. Two
        // processes may not both assume that they own its full probe budget.
        if unsafe {libc::flock(lock.as_raw_fd(),libc::LOCK_EX|libc::LOCK_NB)}!=0 {
            return Err(io::Error::last_os_error());
        }
        let file=dir.join(format!("{key}.history"));
        let now=epoch()?;
        let mut rows=Vec::new();
        match OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW).open(&file) {
            Ok(f)=>{
                let mut raw=String::new();
                f.take(16*1024).read_to_string(&mut raw)?;
                for l in raw.lines() {
                    let Some((t,b))=l.split_once(' ') else {continue};
                    let (Ok(t),Ok(b))=(t.parse::<i64>(),b.parse::<u64>()) else {continue};
                    if t>=now-TTL && t<=now && (1_000_000..=100_000_000_000).contains(&b) {
                        rows.push((t,b));
                    }
                }
            }
            Err(e) if e.kind()==io::ErrorKind::NotFound=>{},
            Err(e)=>return Err(e),
        }
        rows.sort_by_key(|r|r.0);
        if rows.len()>LIMIT {rows.drain(..rows.len()-LIMIT);}
        Ok(Self{_lock:lock,file,offset,session:now,sample:0,rows})
    }

    pub fn prior(&self) -> Option<u64> {
        let mut good:Vec<u64>=self.rows.iter().filter(|(t,_)| {
            bucket(*t,self.offset)==bucket(self.session,self.offset)
        }).map(|x|x.1).collect();
        good.sort_unstable();
        if good.is_empty() { None }
        else if good.len()<3 {Some(good[0])}
        else {Some(good[(4*good.len()).div_ceil(5)-1])}
    }

    pub fn record(&mut self, verified_bps: u64) -> io::Result<()> {
        if verified_bps<=self.sample || !(1_000_000..=100_000_000_000).contains(&verified_bps) {
            return Ok(());
        }
        let tmp=self.file.with_extension(format!("pending.{}",std::process::id()));
        // At most one historical observation per benchmark connection,
        // even if the caller checkpoints several times during a long run.
        let mut rows=self.rows.clone();
        rows.retain(|r|r.0!=self.session);
        rows.push((self.session,verified_bps));
        if rows.len()>LIMIT {rows.remove(0);}
        let mut f=OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp)?;
        let result=(|| {
            for (t,b) in &rows {writeln!(f,"{t} {b}")?;}
            f.sync_data()?;
            fs::rename(&tmp,&self.file)
        })();
        if result.is_err() {let _=fs::remove_file(tmp);}
        result?;
        self.sample=verified_bps;
        self.rows=rows;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Temp(PathBuf);
    impl Drop for Temp {
        fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); }
    }

    #[test]
    fn history_skips_stale_and_other_bucket_records() -> io::Result<()> {
        let dir=Temp(std::env::temp_dir().join(format!("brutal-history-{}-filter",std::process::id())));
        fs::create_dir_all(&dir.0)?;
        let now=epoch()?;
        fs::write(dir.0.join("test.history"),format!(
            "{} 99000000\n{} 98000000\n{} 80000000\n{} 85000000\n",
            now-8*86400,now-4*3600,now-2*86400,now-86400))?;
        let h=History::open(&dir.0,"test",480)?;
        assert_eq!(h.prior(),Some(80_000_000));
        assert!(History::open(&dir.0,"../other",480).is_err());
        Ok(())
    }

    #[test]
    fn checkpoints_replace_one_session_and_lock_one_path() -> io::Result<()> {
        let dir=Temp(std::env::temp_dir().join(format!("brutal-history-{}-lock",std::process::id())));
        let mut h=History::open(&dir.0,"test",480)?;
        assert!(History::open(&dir.0,"test",480).is_err());
        let _other=History::open(&dir.0,"different",480)?;
        h.record(86_000_000)?;
        h.record(88_000_000)?;
        assert_eq!(fs::read_to_string(dir.0.join("test.history"))?.lines().count(),1);
        drop(h);
        assert_eq!(History::open(&dir.0,"test",480)?.prior(),Some(88_000_000));
        Ok(())
    }
}
