//! A bounded payload-extent store for the isolated storage experiment.
//!
//! The caller owns TCP sequence/ACK state and retains the original bytes
//! until a successful write completion. This API is synchronous on purpose:
//! the store is owned by an I/O worker, not the protocol reactor. A future
//! adapter submits requests and returns their results to that reactor.
//! No transport path calls this prototype yet.

pub mod age;
pub mod repair;
pub mod worker;
pub mod tx;
pub mod rx;

use std::{
    collections::BTreeMap,
    io::{self, Read, Seek, SeekFrom, Write},
};

/// Estimate recent real unique-payload throughput, not the configured
/// wire rate. Only used by the optional speculative prefetch policies.
#[derive(Debug)]
struct LookaheadRate {
    horizon_ms: u64,
    last: Option<(std::time::Instant, u64)>,
    bytes_per_second: u64,
}
impl LookaheadRate {
    fn new(horizon_ms: u64) -> Self {
        Self { horizon_ms, last: None, bytes_per_second: 0 }
    }
    fn observe(&mut self, total: u64, now: std::time::Instant) {
        let Some((start, old)) = self.last else { self.last=Some((now,total)); return; };
        let elapsed = now.saturating_duration_since(start).as_micros();
        // Rate sampling is independent of the loss/retransmission clock.
        if elapsed < 10_000 { return; }
        let rate = ((total.saturating_sub(old) as u128 * 1_000_000) / elapsed).min(u64::MAX as u128) as u64;
        self.bytes_per_second = if self.bytes_per_second == 0 { rate }
            else { self.bytes_per_second / 2 + rate / 2 };
        self.last = Some((now,total));
    }
    fn bytes(&self, block: usize, cap: usize) -> usize {
        let raw = ((self.bytes_per_second as u128 * self.horizon_ms as u128) / 1_000)
            .min(usize::MAX as u128) as usize;
        raw.max(block).min(cap)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SpillPolicy {
    pub delay_threshold_ms: u64,
    pub min_block_bytes: usize,
}
impl SpillPolicy {
    // Transmitted and still retained bytes may be a candidate only if a
    // measured RTT shows there is time before their first likely ACK.
    pub fn tx_eligible(self, measured_rtt_ms: Option<u64>, contiguous_bytes: usize) -> bool {
        self.min_block_bytes != 0
            && contiguous_bytes >= self.min_block_bytes
            && measured_rtt_ms.is_some_and(|rtt| rtt >= self.delay_threshold_ms)
    }
    // On RX, the caller supplies the age of the youngest byte of a
    // contiguous unconsumed extent, not of its oldest byte.
    pub fn rx_eligible(self, unread_ms: u64, contiguous_bytes: usize) -> bool {
        self.min_block_bytes != 0
            && contiguous_bytes >= self.min_block_bytes
            && unread_ms >= self.delay_threshold_ms
    }
}

/// A backend owns byte storage only. Its range is pre-reserved by the store.
/// A failed/partial write must never count as successful publication.
pub trait Backend {
    fn capacity(&self) -> u64;
    fn write_at(&mut self, offset: u64, data: &[u8]) -> io::Result<()>;
    fn read_at(&mut self, offset: u64, out: &mut [u8]) -> io::Result<()>;
}

pub struct RamBackend(Vec<u8>);
impl RamBackend {
    pub fn new(capacity: usize) -> io::Result<Self> {
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(capacity)
            .map_err(io::Error::other)?;
        bytes.resize(capacity, 0);
        Ok(Self(bytes))
    }
    fn bounds(&self, offset: u64, len: usize) -> io::Result<std::ops::Range<usize>> {
        let start = usize::try_from(offset).map_err(io::Error::other)?;
        let end = start
            .checked_add(len)
            .filter(|&end| end <= self.0.len())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "backend range"))?;
        Ok(start..end)
    }
}
impl Backend for RamBackend {
    fn capacity(&self) -> u64 {
        self.0.len() as u64
    }
    fn write_at(&mut self, offset: u64, data: &[u8]) -> io::Result<()> {
        let range = self.bounds(offset, data.len())?;
        self.0[range].copy_from_slice(data);
        Ok(())
    }
    fn read_at(&mut self, offset: u64, out: &mut [u8]) -> io::Result<()> {
        out.copy_from_slice(&self.0[self.bounds(offset, out.len())?]);
        Ok(())
    }
}

/// The same bounded file backend works on SSD and RAM disk. A fresh private
/// file is unlinked before use on Unix; closing the worker releases it even
/// on abnormal process exit. This is transient connection storage, not a
/// durable database. Successful write_all means bytes are available for
/// subsequent reads, not that they survived a power failure.
#[cfg(unix)]
pub struct FileBackend {
    file: std::fs::File,
    capacity: u64,
    direct: bool,
    scratch: Vec<u8>,
}
#[cfg(unix)]
impl FileBackend {
    pub fn create(path: &std::path::Path, capacity: u64) -> io::Result<Self> {
        Self::open(path,capacity,0,false)
    }
    /// Explicit Linux experiment: bypass the guest page cache. Reject
    /// unaligned extents and unsupported filesystems; do not silently fall
    /// back to buffered reads while claiming direct storage.
    #[cfg(target_os = "linux")]
    pub fn create_direct(path:&std::path::Path,capacity:u64)->io::Result<Self>{
        if capacity%4096!=0{return Err(io::ErrorKind::InvalidInput.into())}
        Self::open(path,capacity,libc::O_DIRECT,true)
    }
    fn open(path:&std::path::Path,capacity:u64,flags:i32,direct:bool)->io::Result<Self>{
        use std::os::unix::fs::OpenOptionsExt;
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(flags)
            .open(path)?;
        // Never overwrite a pre-existing file. The caller must supply a
        // path in a private owned directory.
        std::fs::remove_file(path)?;
        file.set_len(capacity)?;
        Ok(Self { file, capacity, direct, scratch:Vec::new() })
    }
    fn aligned_scratch(scratch:&mut Vec<u8>,len:usize)->io::Result<&mut [u8]>{
        let allocation=len.checked_add(4095).ok_or(io::ErrorKind::InvalidInput)?;
        if scratch.len()<allocation{
            scratch.try_reserve_exact(allocation-scratch.len()).map_err(io::Error::other)?;
            scratch.resize(allocation,0);
        }
        let skip=(4096-(scratch.as_ptr() as usize)%4096)%4096;
        Ok(&mut scratch[skip..skip+len])
    }
    /// Each parallel lane owns its own aligned scratch. Positional I/O
    /// never changes the shared open-file cursor of the cloned descriptor.
    fn clone_for_positioned_io(&self) -> io::Result<Self> {
        Ok(Self { file: self.file.try_clone()?, capacity: self.capacity,
            direct: self.direct, scratch: Vec::new() })
    }
    fn write_positioned(&mut self, offset:u64, data:&[u8])->io::Result<()> {
        use std::os::unix::fs::FileExt;
        self.check_range(offset,data.len())?;
        if self.direct {
            let aligned=Self::aligned_scratch(&mut self.scratch,data.len())?;
            aligned.copy_from_slice(data);
            self.file.write_all_at(aligned,offset)
        } else { self.file.write_all_at(data,offset) }
    }
    fn read_positioned(&mut self, offset:u64, out:&mut [u8],mut observe:impl FnMut(bool))->io::Result<()> {
        use std::os::unix::fs::FileExt;
        self.check_range(offset,out.len())?;
        if self.direct {
            let aligned=Self::aligned_scratch(&mut self.scratch,out.len())?;
            observe(true);
            let result=self.file.read_exact_at(aligned,offset);
            observe(false);
            result?;
            out.copy_from_slice(aligned);
            Ok(())
        } else {
            observe(true);
            let result=self.file.read_exact_at(out,offset);
            observe(false);
            result
        }
    }
    fn check_range(&self, offset: u64, len: usize) -> io::Result<()> {
        if self.direct && (offset%4096!=0 || len%4096!=0){
            return Err(io::Error::new(io::ErrorKind::InvalidInput,"unaligned direct extent"));
        }
        offset
            .checked_add(len as u64)
            .filter(|&end| end <= self.capacity)
            .map(|_| ())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "backend range"))
    }
}
#[cfg(unix)]
impl Backend for FileBackend {
    fn capacity(&self) -> u64 {
        self.capacity
    }
    fn write_at(&mut self, offset: u64, data: &[u8]) -> io::Result<()> {
        self.check_range(offset, data.len())?;
        self.file.seek(SeekFrom::Start(offset))?;
        if self.direct {
            let aligned=Self::aligned_scratch(&mut self.scratch,data.len())?;
            aligned.copy_from_slice(data);
            self.file.write_all(aligned)
        }else{self.file.write_all(data)}
    }
    fn read_at(&mut self, offset: u64, out: &mut [u8]) -> io::Result<()> {
        self.check_range(offset, out.len())?;
        self.file.seek(SeekFrom::Start(offset))?;
        if self.direct {
            let aligned=Self::aligned_scratch(&mut self.scratch,out.len())?;
            self.file.read_exact(aligned)?;
            out.copy_from_slice(aligned);
            Ok(())
        }else{self.file.read_exact(out)}
    }
}

/// A monotonic non-reused identity within one store. An old identifier must
/// never read or release a subsequently reallocated physical range.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ExtentId(u64);
#[derive(Clone, Copy, Debug)]
struct Extent {
    offset: u64,
    len: u64,
    published: bool,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Usage {
    pub capacity: u64,
    pub reserved: u64,
    pub published: u64,
}

pub struct Store<B> {
    backend: B,
    free: BTreeMap<u64, u64>,
    extents: BTreeMap<ExtentId, Extent>,
    next_id: u64,
    reserved: u64,
    published: u64,
}
impl<B: Backend> Store<B> {
    pub fn new(backend: B) -> Self {
        let mut free = BTreeMap::new();
        if backend.capacity() != 0 {
            free.insert(0, backend.capacity());
        }
        Self {
            backend,
            free,
            extents: BTreeMap::new(),
            next_id: 0,
            reserved: 0,
            published: 0,
        }
    }
    pub fn usage(&self) -> Usage {
        Usage {
            capacity: self.backend.capacity(),
            reserved: self.reserved,
            published: self.published,
        }
    }
    pub fn reserve(&mut self, len: usize) -> io::Result<ExtentId> {
        let len = len as u64;
        if len == 0 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let Some((&offset, &available)) =
            self.free.iter().find(|(_, available)| **available >= len)
        else {
            return Err(io::ErrorKind::StorageFull.into());
        };
        let next_id = self
            .next_id
            .checked_add(1)
            .ok_or_else(|| io::Error::other("extent ID exhausted"))?;
        let id = ExtentId(self.next_id);
        self.next_id = next_id;
        self.free.remove(&offset);
        if available > len {
            self.free.insert(offset + len, available - len);
        }
        self.extents.insert(
            id,
            Extent {
                offset,
                len,
                published: false,
            },
        );
        self.reserved += len;
        Ok(id)
    }
    /// The original RAM copy remains necessary until this returns Ok.
    /// Immutable once published, to avoid altering accepted payload.
    pub fn write(&mut self, id: ExtentId, data: &[u8]) -> io::Result<()> {
        let e = self.extents.get_mut(&id).ok_or(io::ErrorKind::NotFound)?;
        if e.published || data.len() as u64 != e.len {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        self.backend.write_at(e.offset, data)?;
        e.published = true;
        self.published += e.len;
        Ok(())
    }
    pub fn read(&mut self, id: ExtentId, offset: u64, out: &mut [u8]) -> io::Result<()> {
        let e = self.extents.get(&id).ok_or(io::ErrorKind::NotFound)?;
        if !e.published
            || offset
                .checked_add(out.len() as u64)
                .is_none_or(|end| end > e.len)
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        self.backend.read_at(e.offset + offset, out)
    }
    /// Release even an unpublished reservation after I/O completion/cancel.
    /// A worker processes requests serially, so no in-progress I/O can race
    /// this free-range reuse. The adapter must not bypass this sequencing.
    pub fn release(&mut self, id: ExtentId) -> io::Result<()> {
        let e = self.extents.remove(&id).ok_or(io::ErrorKind::NotFound)?;
        self.reserved -= e.len;
        if e.published {
            self.published -= e.len;
        }
        let mut lo = e.offset;
        let mut hi = e.offset + e.len;
        if let Some((&start, &len)) = self.free.range(..lo).next_back()
            && start + len == lo
        {
            self.free.remove(&start);
            lo = start;
        }
        if let Some(&len) = self.free.get(&hi) {
            self.free.remove(&hi);
            hi += len;
        }
        self.free.insert(lo, hi - lo);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn exercise<B: Backend>(backend: B) {
        let mut store = Store::new(backend);
        let a = store.reserve(4).unwrap();
        let b = store.reserve(4).unwrap();
        assert_eq!(
            store.usage(),
            Usage {
                capacity: 8,
                reserved: 8,
                published: 0
            }
        );
        assert_eq!(
            store.reserve(1).unwrap_err().kind(),
            io::ErrorKind::StorageFull
        );
        let mut out = [0; 2];
        assert!(store.read(a, 0, &mut out).is_err());
        assert!(store.write(a, b"bad").is_err());
        store.write(a, b"abcd").unwrap();
        store.write(b, b"efgh").unwrap();
        assert!(store.write(a, b"xxxx").is_err());
        store.read(a, 1, &mut out).unwrap();
        assert_eq!(&out, b"bc");
        assert!(store.read(a, 3, &mut out).is_err());
        assert!(store.read(a, u64::MAX, &mut out).is_err());
        store.release(a).unwrap();
        let c = store.reserve(4).unwrap();
        assert_ne!(a, c);
        assert!(store.read(a, 0, &mut out).is_err());
        assert!(store.release(a).is_err());
        store.write(c, b"ijkl").unwrap();
        store.read(b, 2, &mut out).unwrap();
        assert_eq!(&out, b"gh");
        store.release(c).unwrap();
        store.release(b).unwrap();
        assert_eq!(store.usage().reserved, 0);
        assert_eq!(store.usage().published, 0);
        let whole = store.reserve(8).unwrap(); // coalesced both neighbors
        store.release(whole).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn direct_scratch_is_aligned_and_reusable() {
        let mut scratch=Vec::new();
        for len in [4096,65536,8192]{
            let s=FileBackend::aligned_scratch(&mut scratch,len).unwrap();
            assert_eq!(s.len(),len);
            assert_eq!(s.as_ptr() as usize%4096,0);
            s.fill(0xa5);
        }
    }

    #[test]
    fn ram_and_file_share_extent_lifetime() {
        exercise(RamBackend::new(8).unwrap());
        #[cfg(unix)]
        {
            let path = std::env::temp_dir().join(format!(
                "qtcp-payload-experiment-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            let backend = FileBackend::create(&path, 8).unwrap();
            assert!(!path.exists());
            exercise(backend);
        }
    }

    struct Faulty {
        ram: RamBackend,
        fail_write: bool,
    }
    impl Backend for Faulty {
        fn capacity(&self) -> u64 {
            self.ram.capacity()
        }
        fn write_at(&mut self, offset: u64, data: &[u8]) -> io::Result<()> {
            if self.fail_write {
                self.fail_write = false;
                self.ram.write_at(offset, &data[..1])?;
                return Err(io::ErrorKind::StorageFull.into());
            }
            self.ram.write_at(offset, data)
        }
        fn read_at(&mut self, _: u64, _: &mut [u8]) -> io::Result<()> {
            Err(io::ErrorKind::UnexpectedEof.into())
        }
    }
    #[test]
    fn incomplete_write_cannot_publish_and_read_failure_is_explicit() {
        let mut store = Store::new(Faulty {
            ram: RamBackend::new(8).unwrap(),
            fail_write: true,
        });
        let a = store.reserve(8).unwrap();
        assert!(store.write(a, b"abcdefgh").is_err());
        assert_eq!(store.usage().published, 0);
        assert_eq!(store.usage().reserved, 8);
        assert!(store.read(a, 0, &mut [0; 8]).is_err());
        store.write(a, b"abcdefgh").unwrap();
        assert_eq!(store.usage().published, 8);
        assert_eq!(
            store.read(a, 0, &mut [0; 8]).unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );
        store.release(a).unwrap();
        assert_eq!(store.usage().reserved, 0);
    }
    #[test]
    fn allocator_matches_byte_oracle_across_fragmentation_and_id_reuse() {
        let capacity = 257;
        let mut store = Store::new(RamBackend::new(capacity).unwrap());
        let mut live: Vec<(ExtentId, Vec<u8>)> = Vec::new();
        let mut seed: u64 = 19;
        for step in 0..5000 {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            if !live.is_empty() && seed >> 63 == 0 {
                let (id, _) = live.swap_remove((seed as usize) % live.len());
                store.release(id).unwrap();
                assert!(store.release(id).is_err());
            } else {
                let len = 1 + (seed as usize % 37);
                if let Ok(id) = store.reserve(len) {
                    let data = (0..len)
                        .map(|i| ((step + i) % 251) as u8)
                        .collect::<Vec<_>>();
                    store.write(id, &data).unwrap();
                    live.push((id, data));
                }
            }
            let mut allocated = vec![false; capacity];
            for (id, expected) in &live {
                let mut actual = vec![0; expected.len()];
                store.read(*id, 0, &mut actual).unwrap();
                assert_eq!(&actual, expected);
                let e = store.extents[id];
                for b in &mut allocated[e.offset as usize..(e.offset + e.len) as usize] {
                    assert!(!*b, "overlapping allocated ranges");
                    *b = true;
                }
            }
            for (&offset, &len) in &store.free {
                for b in &mut allocated[offset as usize..(offset + len) as usize] {
                    assert!(!*b, "overlapping free range");
                    *b = true;
                }
            }
            assert!(allocated.iter().all(|b| *b));
            let expected = live.iter().map(|(_, data)| data.len() as u64).sum::<u64>();
            assert_eq!(store.usage().reserved, expected);
            assert_eq!(store.usage().published, expected);
        }
        for (id, _) in live {
            store.release(id).unwrap();
        }
        assert!(store.reserve(capacity).is_ok());
    }

    #[test]
    fn identifier_exhaustion_does_not_consume_quota() {
        let mut store = Store::new(RamBackend::new(16).unwrap());
        store.next_id = u64::MAX;
        assert!(store.reserve(8).is_err());
        assert_eq!(store.usage().reserved, 0);
        assert_eq!(store.free.get(&0), Some(&16));
    }

    #[test]
    fn shared_threshold_distinguishes_tx_rtt_and_rx_age() {
        let p = SpillPolicy {
            delay_threshold_ms: 10,
            min_block_bytes: 256 * 1024,
        };
        assert!(!p.tx_eligible(None, 256 * 1024));
        assert!(!p.tx_eligible(Some(9), 256 * 1024));
        assert!(!p.tx_eligible(Some(300), 256 * 1024 - 1));
        assert!(p.tx_eligible(Some(300), 256 * 1024));
        assert!(!p.rx_eligible(9, 1024 * 1024));
        assert!(p.rx_eligible(10, 256 * 1024));
    }
}
