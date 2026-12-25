//! Experimental parity payload and bounded, per-connection recovery state.
//! This module does not inject bytes into TCP. The transport must authenticate
//! its control packets and admit returned ranges through normal RX gap logic.
use crate::{Budget, CodecError, Gf8Codec, Goals, InvalidInput, Plan, choose_plan_internal};
use std::collections::BTreeMap;

const VERSION: u8 = 2;
const COMPACT_VERSION: u8 = 3;
const HEADER: usize = 22; // version, K, R, index, width, group ID, absolute base
const DESC: usize = 10; // unsigned delta from base, length, CRC32

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireError {
    Geometry,
    Mtu,
    Malformed,
    Conflict,
    Integrity,
    Codec(CodecError),
}
impl From<CodecError> for WireError {
    fn from(e: CodecError) -> Self {
        Self::Codec(e)
    }
}

/// Caller resolves TCP wrap relative to its connection's stream origin.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Source {
    pub offset: u64,
    pub len: u16,
    pub checksum: u32,
}
impl Source {
    fn end(&self) -> Option<u64> {
        self.offset.checked_add(u64::from(self.len))
    }
    fn matches(&self, bytes: &[u8]) -> bool {
        bytes.len() == usize::from(self.len) && crc32(bytes) == self.checksum
    }
}

/// Error detection, NOT a MAC. The actual transport must authenticate
/// parity metadata and payload before calling `Receiver::accept`.
const fn crc_table() -> [u32; 256] {
    let mut table = [0; 256];
    let mut i = 0;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            crc = (crc >> 1) ^ (0xedb88320 & 0u32.wrapping_sub(crc & 1));
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
}
const CRC_TABLE: [u32; 256] = crc_table();
fn crc32_scalar(bytes: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &byte in bytes {
        crc = (crc >> 8) ^ CRC_TABLE[((crc as u8) ^ byte) as usize];
    }
    !crc
}

fn crc32(bytes: &[u8]) -> u32 {
    // Same IEEE polynomial on every target: use hardware acceleration
    // where available, otherwise crc32fast's portable implementation.
    // Explicit 0 retains the original scalar path for lab A/B only.
    // No wire changes; this checksum is not used for authentication.
    static FAST: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    if *FAST.get_or_init(|| std::env::var("QTCP_LAB_FEC_FAST_CRC").as_deref() != Ok("0")) {
        crc32fast::hash(bytes)
    } else {
        crc32_scalar(bytes)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Geometry {
    group: u64,
    r: u8,
    width: u16,
    sources: Vec<Source>,
}
impl Geometry {
    fn validate(&self) -> Result<(), WireError> {
        let k = self.sources.len();
        if !(2..=255).contains(&k)
            || self.r == 0
            || k + usize::from(self.r) > 256
            || self.width == 0
        {
            return Err(WireError::Geometry);
        }
        let mut ranges: Vec<_> = self
            .sources
            .iter()
            .map(|s| {
                if s.len == 0 || s.len > self.width {
                    return Err(WireError::Geometry);
                }
                Ok((s.offset, s.end().ok_or(WireError::Geometry)?))
            })
            .collect::<Result<_, _>>()?;
        ranges.sort_unstable();
        if ranges.windows(2).any(|w| w[0].1 > w[1].0)
            || self.sources.iter().map(|s| s.len).max() != Some(self.width)
        {
            return Err(WireError::Geometry);
        }
        Ok(())
    }
}

/// Compact descriptors retain the old GF8 column order and absolute base.
/// One group-wide delta width and a bitmap for lengths differing from width.
pub fn compact_delta_bytes(offsets: impl Iterator<Item = u64>) -> Option<usize> {
    let (mut lo, mut hi) = (u64::MAX, 0);
    for x in offsets { lo=lo.min(x); hi=hi.max(x); }
    let span=hi.checked_sub(lo)?;
    Some(if span<=u16::MAX as u64 {2} else if span<=0xff_ffff {3}
         else if span<=u32::MAX as u64 {4} else {return None})
}
pub fn compact_frame_bytes(lengths:&[usize], delta_bytes:usize)->Option<usize>{
    if !(2..=255).contains(&lengths.len()) || !(2..=4).contains(&delta_bytes)
        || lengths.iter().any(|&x| x==0 || x>u16::MAX as usize) {return None;}
    let width=*lengths.iter().max()?;
    Some(HEADER+1+lengths.len().div_ceil(8)
        + (delta_bytes+4)*lengths.len()
        + 2*lengths.iter().filter(|&&n|n!=width).count()+width)
}

/// Maximum source payload that fits with a repeatedly self-describing parity
/// frame. `limit` is the actual remaining MTU AFTER all outer headers/MAC.
/// No fragmentation: a parity erasure must correspond to one packet erasure.
pub fn max_source_payload(k: usize, limit: usize) -> Option<usize> {
    if !(2..=255).contains(&k) {
        return None;
    }
    let overhead = HEADER + DESC * k;
    limit
        .checked_sub(overhead)
        .filter(|&n| n > 0)
        .map(|n| n.min(u16::MAX as usize))
}

/// Exact packet-cost planning, including the parity descriptors and outer
/// header/authentication cost. An oversized parity frame is not a candidate,
/// even when the caller has spare packet budget. Ordinary copies remain valid.
/// `sources` are (payload length, actual ordinary packet wire size).
pub fn plan_wire(
    loss: f64,
    goals: Goals,
    sources: &[(usize, usize)],
    max_wire: usize,
    parity_outer_bytes: usize,
    budget: Budget,
) -> Result<Plan, InvalidInput> {
    if sources
        .iter()
        .any(|&(payload, wire)| payload == 0 || payload > wire || wire > max_wire)
    {
        return Err(InvalidInput);
    }
    let width = sources.iter().map(|s| s.0).max().ok_or(InvalidInput)?;
    let k = sources.len();
    let parity_cost = max_wire
        .checked_sub(parity_outer_bytes)
        .and_then(|limit| max_source_payload(k, limit))
        .filter(|&max| width <= max)
        .and_then(|_| (HEADER + DESC * k + width).checked_add(parity_outer_bytes));
    let costs: Vec<_> = sources.iter().map(|s| s.1).collect();
    choose_plan_internal(loss, goals, &costs, parity_cost, budget)
}

/// Cost-aware planning for the compact logical row, carried by one or
/// multiple authenticated MTU-bounded packets. Source loss is unchanged.
pub fn plan_wire_compact(
    loss:f64,goals:Goals,sources:&[(usize,usize)],delta_bytes:usize,
    max_wire:usize,outer:usize,budget:Budget,
)->Result<Plan,InvalidInput>{
    if sources.iter().any(|&(payload,wire)|payload==0||payload>wire||wire>max_wire){return Err(InvalidInput);}
    let lengths:Vec<_>=sources.iter().map(|s|s.0).collect();
    let row=compact_frame_bytes(&lengths,delta_bytes).and_then(|n|fragments::cost(n,max_wire,outer));
    let costs:Vec<_>=sources.iter().map(|s|s.1).collect();
    crate::choose_plan_with_row_cost(loss,goals,&costs,row,budget)
}

/// Per-connection bounded cache for the optimized classical codec profiles.
/// Matrix inversion and SIMD plans depend on K/R/width, not group contents.
pub struct EncoderCache {
    profiles: BTreeMap<(usize, usize, usize), Gf8Codec>,
    capacity: usize,
}
impl std::fmt::Debug for EncoderCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EncoderCache")
            .field("profiles", &self.profiles.len())
            .finish()
    }
}
impl EncoderCache {
    pub fn new(capacity: usize) -> Self {
        Self {
            profiles: BTreeMap::new(),
            capacity: capacity.max(1),
        }
    }
}

/// The source slices are already successfully dispatched ordinary repairs.
/// This only builds optional parity. If metadata plus payload cannot fit one
/// packet this group is ineligible; ordinary repair is already on the wire.
pub fn encode_group(
    group: u64,
    sources: &[(u64, &[u8])],
    r: u8,
    limit: usize,
) -> Result<Vec<Vec<u8>>, WireError> {
    encode_group_inner(group, sources, r, limit, None, false)
}
pub fn encode_group_cached(
    cache: &mut EncoderCache,
    group: u64,
    sources: &[(u64, &[u8])],
    r: u8,
    limit: usize,
) -> Result<Vec<Vec<u8>>, WireError> {
    encode_group_inner(group, sources, r, limit, Some(cache), false)
}
pub fn encode_group_compact_cached(
    cache:&mut EncoderCache, group:u64,sources:&[(u64,&[u8])],r:u8,limit:usize,
)->Result<Vec<Vec<u8>>,WireError>{
    encode_group_inner(group,sources,r,limit,Some(cache),true)
}
fn encode_group_inner(
    group: u64,
    sources: &[(u64, &[u8])],
    r: u8,
    limit: usize,
    cache: Option<&mut EncoderCache>,
    compact: bool,
) -> Result<Vec<Vec<u8>>, WireError> {
    let k = sources.len();
    let width = sources
        .iter()
        .map(|(_, s)| s.len())
        .max()
        .ok_or(WireError::Geometry)?;
    let delta_bytes=compact_delta_bytes(sources.iter().map(|s|s.0)).ok_or(WireError::Geometry)?;
    let frame_bytes=if compact {
        let lengths:Vec<_>=sources.iter().map(|s|s.1.len()).collect();
        compact_frame_bytes(&lengths,delta_bytes).ok_or(WireError::Geometry)?
    }else{
        if width>max_source_payload(k,limit).ok_or(WireError::Mtu)? {return Err(WireError::Mtu);}
        HEADER+DESC*k+width
    };
    if frame_bytes>limit{return Err(WireError::Mtu);}

    let geometry = Geometry {
        group,
        r,
        width: width as u16,
        sources: sources
            .iter()
            .map(|&(offset, bytes)| Source {
                offset,
                len: bytes.len() as u16,
                checksum: crc32(bytes),
            })
            .collect(),
    };
    geometry.validate()?;
    // Source order defines GF8 columns. Use the minimum as the base without
    // sorting the columns, even when a later repair fills an earlier hole.
    let base = geometry
        .sources
        .iter()
        .map(|s| s.offset)
        .min()
        .ok_or(WireError::Geometry)?;
    let mut descriptors = Vec::with_capacity(DESC * k);
    if compact {
        descriptors.push(delta_bytes as u8);
        let bitmap_len=k.div_ceil(8);
        descriptors.resize(1+bitmap_len,0);
        for (i,s) in geometry.sources.iter().enumerate() {
            let delta=u32::try_from(s.offset-base).map_err(|_|WireError::Geometry)?;
            descriptors.extend_from_slice(&delta.to_be_bytes()[4-delta_bytes..]);
            if s.len!=geometry.width {
                descriptors[1+i/8]|=1<<(i%8);
                descriptors.extend_from_slice(&s.len.to_be_bytes());
            }
            descriptors.extend_from_slice(&s.checksum.to_be_bytes());
        }
    }else{
        for s in &geometry.sources {
            let delta = u32::try_from(s.offset - base).map_err(|_| WireError::Geometry)?;
            descriptors.extend_from_slice(&delta.to_be_bytes());
            descriptors.extend_from_slice(&s.len.to_be_bytes());
            descriptors.extend_from_slice(&s.checksum.to_be_bytes());
        }
    }
    let mut shards: Vec<_> = sources
        .iter()
        .map(|(_, s)| {
            let mut padded = vec![0; width];
            padded[..s.len()].copy_from_slice(s);
            padded
        })
        .collect();
    shards.resize(k + usize::from(r), vec![0; width]);
    if let Some(cache) = cache {
        let key = (k, usize::from(r), width);
        if !cache.profiles.contains_key(&key) {
            if cache.profiles.len() >= cache.capacity {
                cache.profiles.pop_first();
            }
            cache
                .profiles
                .insert(key, Gf8Codec::new(key.0, key.1, key.2)?);
        }
        cache.profiles[&key].encode(&mut shards)?;
    } else {
        Gf8Codec::new(k, usize::from(r), width)?.encode(&mut shards)?;
    }
    Ok(shards[k..]
        .iter()
        .enumerate()
        .map(|(idx, parity)| {
            let mut buf = Vec::with_capacity(frame_bytes);
            buf.extend_from_slice(&[if compact{COMPACT_VERSION}else{VERSION}, k as u8, r, idx as u8]);
            buf.extend_from_slice(&geometry.width.to_be_bytes());
            buf.extend_from_slice(&group.to_be_bytes());
            buf.extend_from_slice(&base.to_be_bytes());
            buf.extend_from_slice(&descriptors);
            buf.extend_from_slice(parity);
            buf
        })
        .collect())
}

struct Frame<'a> {
    geometry: Geometry,
    index: usize,
    payload: &'a [u8],
}
fn parse(buf: &[u8], limit: usize) -> Result<Frame<'_>, WireError> {
    if buf.len() > limit {
        return Err(WireError::Mtu);
    }
    if buf.len() < HEADER || !matches!(buf[0],VERSION|COMPACT_VERSION) {
        return Err(WireError::Malformed);
    }
    let k = usize::from(buf[1]);
    let r = buf[2];
    let index = usize::from(buf[3]);
    let width = u16::from_be_bytes(buf[4..6].try_into().unwrap());
    let group = u64::from_be_bytes(buf[6..14].try_into().unwrap());
    if !(2..=255).contains(&k)
        || r == 0
        || k + usize::from(r) > 256
        || index >= usize::from(r)
    {
        return Err(WireError::Malformed);
    }
    let base = u64::from_be_bytes(buf[14..HEADER].try_into().unwrap());
    let (sources,payload)=if buf[0]==VERSION {
        if buf.len()!=HEADER+DESC*k+usize::from(width){return Err(WireError::Malformed);}
        let sources=buf[HEADER..HEADER+DESC*k].chunks_exact(DESC).map(|s|{
            let delta=u32::from_be_bytes(s[..4].try_into().unwrap());
            Ok(Source{offset:base.checked_add(u64::from(delta)).ok_or(WireError::Geometry)?,
                len:u16::from_be_bytes(s[4..6].try_into().unwrap()),
                checksum:u32::from_be_bytes(s[6..10].try_into().unwrap())})
        }).collect::<Result<Vec<_>,WireError>>()?;
        (sources,&buf[HEADER+DESC*k..])
    }else{
        let bitmap_len=k.div_ceil(8);
        let delta_bytes=usize::from(*buf.get(HEADER).ok_or(WireError::Malformed)?);
        if !(2..=4).contains(&delta_bytes){return Err(WireError::Malformed);}
        let bitmap=buf.get(HEADER+1..HEADER+1+bitmap_len).ok_or(WireError::Malformed)?;
        if k%8!=0 && bitmap[bitmap_len-1]>>(k%8)!=0{return Err(WireError::Malformed);}
        let mut at=HEADER+1+bitmap_len;
        let mut sources=Vec::with_capacity(k);
        for i in 0..k{
            let raw=buf.get(at..at+delta_bytes).ok_or(WireError::Malformed)?;
            let mut delta=[0u8;4];delta[4-delta_bytes..].copy_from_slice(raw);at+=delta_bytes;
            let len=if bitmap[i/8]&(1<<(i%8))!=0{
                let len=u16::from_be_bytes(buf.get(at..at+2).ok_or(WireError::Malformed)?.try_into().unwrap());
                at+=2;if len==width{return Err(WireError::Malformed);}len
            }else{width};
            let checksum=u32::from_be_bytes(buf.get(at..at+4).ok_or(WireError::Malformed)?.try_into().unwrap());at+=4;
            sources.push(Source{offset:base.checked_add(u64::from(u32::from_be_bytes(delta))).ok_or(WireError::Geometry)?,len,checksum});
        }
        let payload=buf.get(at..).ok_or(WireError::Malformed)?;
        if payload.len()!=usize::from(width) || compact_delta_bytes(sources.iter().map(|s|s.offset))!=Some(delta_bytes){return Err(WireError::Malformed);}
        (sources,payload)
    };
    if !sources.iter().any(|s| s.offset == base) {
        return Err(WireError::Geometry);
    }
    let geometry = Geometry {
        group,
        r,
        width,
        sources,
    };
    geometry.validate()?;
    Ok(Frame {
        geometry,
        index,
        payload,
    })
}

/// Lightweight diagnostic identity only. The normal authenticated receive
/// path still validates the entire frame before using it.
pub fn parity_row_identity(buf: &[u8]) -> Option<(u64, u8, u8)> {
    if buf.len() < HEADER || !matches!(buf[0],VERSION|COMPACT_VERSION) { return None; }
    Some((u64::from_be_bytes(buf[6..14].try_into().ok()?), buf[3], buf[2]))
}

/// Diagnostic inspection of an already emitted, unsealed parity frame.
/// The returned descriptors are exposure evidence, not proof of decoding.
pub fn parity_sources(buf: &[u8]) -> Result<Vec<Source>, WireError> {
    parse(buf, buf.len()).map(|frame| frame.geometry.sources)
}

struct Pending {
    g: Geometry,
    created: u64,
    parity: Vec<Option<Vec<u8>>>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Recovered {
    pub offset: u64,
    pub bytes: Vec<u8>,
}
/// Per-connection only. Caller provides admitted source bytes (including recent
/// consumed bytes if available) and checks that ranges are within its current
/// admissible stream/cache bounds. No arbitrary read or overwrite is allowed.
/// `max_groups`, `ttl_ticks`, and `max_frame` are caller-owned resource budgets.
pub struct Receiver {
    pending: BTreeMap<u64, Pending>,
    retired: BTreeMap<u64, u64>,
    max_groups: usize,
    ttl_ticks: u64,
    max_frame: usize,
}
impl Receiver {
    pub fn new(max_groups: usize, ttl_ticks: u64, max_frame: usize) -> Self {
        Self {
            pending: BTreeMap::new(),
            retired: BTreeMap::new(),
            max_groups,
            ttl_ticks,
            max_frame,
        }
    }
    pub fn pending_groups(&self) -> usize {
        self.pending.len()
    }
    pub fn expire(&mut self, now: u64) {
        self.pending
            .retain(|_, p| now.saturating_sub(p.created) < self.ttl_ticks);
        self.retired
            .retain(|_, done| now.saturating_sub(*done) < self.ttl_ticks);
    }
    fn retire(&mut self, group: u64, now: u64) {
        self.pending.remove(&group);
        // Bounded replay suppression for recently completed/failed groups;
        // the authenticated control plane still owns its replay window.
        if self.retired.len() >= self.max_groups {
            if let Some((&oldest, _)) = self.retired.iter().min_by_key(|(_, t)| *t) {
                self.retired.remove(&oldest);
            }
        }
        if self.max_groups > 0 {
            self.retired.insert(group, now);
        }
    }
    /// A valid authenticated, MTU-bounded parity control frame. `admissible`
    /// must allow only legitimate source ranges on this live connection.
    /// Optional groups are dropped under pressure; ordinary RX is unaffected.
    pub fn accept(
        &mut self,
        now: u64,
        buf: &[u8],
        admissible: impl Fn(&Source) -> bool,
    ) -> Result<Option<u64>, WireError> {
        self.expire(now);
        let frame = parse(buf, self.max_frame)?;
        if !frame.geometry.sources.iter().all(admissible) {
            return Err(WireError::Geometry);
        }
        let group = frame.geometry.group;
        if self.max_groups == 0 || self.ttl_ticks == 0 || self.retired.contains_key(&group) {
            return Ok(None);
        }
        if let Some(p) = self.pending.get_mut(&group) {
            if p.g != frame.geometry {
                return Err(WireError::Conflict);
            }
            let slot = &mut p.parity[frame.index];
            if let Some(old) = slot {
                if old != frame.payload {
                    return Err(WireError::Conflict);
                }
            } else {
                *slot = Some(frame.payload.to_vec());
            }
        } else {
            if self.pending.len() >= self.max_groups {
                return Ok(None);
            }
            let mut parity = vec![None; usize::from(frame.geometry.r)];
            parity[frame.index] = Some(frame.payload.to_vec());
            self.pending.insert(
                group,
                Pending {
                    g: frame.geometry,
                    created: now,
                    parity,
                },
            );
        }
        Ok(Some(group))
    }
    /// Called after parity or ordinary data arrives. `lookup` returns an exact
    /// verified, previously admitted source slice, never an untrusted packet.
    /// Return candidates ONLY after all reconstructed CRCs/padding validate.
    /// Caller rechecks receive window and fills only still-missing subranges;
    /// already SACKed or delivered bytes must never be overwritten.
    pub fn recover(
        &mut self,
        now: u64,
        group: u64,
        mut lookup: impl FnMut(&Source) -> Option<Vec<u8>>,
    ) -> Result<Option<Vec<Recovered>>, WireError> {
        self.expire(now);
        let Some(p) = self.pending.get(&group) else {
            return Ok(None);
        };
        let k = p.g.sources.len();
        let r = usize::from(p.g.r);
        let width = usize::from(p.g.width);
        let mut shards: Vec<_> =
            p.g.sources
                .iter()
                .map(|s| {
                    lookup(s).filter(|b| s.matches(b)).map(|mut b| {
                        b.resize(width, 0);
                        b
                    })
                })
                .collect();
        let missing: Vec<_> = shards
            .iter()
            .enumerate()
            .filter_map(|(i, s)| s.is_none().then_some(i))
            .collect();
        if missing.is_empty() {
            self.retire(group, now);
            return Ok(Some(vec![]));
        }
        if p.parity.iter().flatten().count() < missing.len() {
            return Ok(None);
        }
        shards.extend(p.parity.iter().cloned());
        let result = (|| {
            Gf8Codec::new(k, r, width)?.recover_data(&mut shards)?;
            missing
                .into_iter()
                .map(|i| {
                    let s = &p.g.sources[i];
                    let mut bytes = shards[i].take().ok_or(WireError::Integrity)?;
                    if bytes[usize::from(s.len)..].iter().any(|&b| b != 0) {
                        return Err(WireError::Integrity);
                    }
                    bytes.truncate(usize::from(s.len));
                    if !s.matches(&bytes) {
                        return Err(WireError::Integrity);
                    }
                    Ok(Recovered {
                        offset: s.offset,
                        bytes,
                    })
                })
                .collect::<Result<Vec<_>, WireError>>()
        })();
        // One shot, even on integrity failure. Ordinary TCP remains the fallback.
        self.retire(group, now);
        result.map(Some)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const LIMIT: usize = 1460;
    fn bytes() -> Vec<Vec<u8>> {
        (0..4)
            .map(|i| {
                (0..(1100 - i * 113))
                    .map(|j| (j * 71 + i * 13) as u8)
                    .collect()
            })
            .collect()
    }
    fn refs(b: &[Vec<u8>]) -> Vec<(u64, &[u8])> {
        // Includes a stream offset above 32-bit TCP sequence wrap, noncontiguous ranges.
        b.iter()
            .enumerate()
            .map(|(i, d)| (u64::from(u32::MAX) - 500 + i as u64 * 1500, d.as_slice()))
            .collect()
    }
    #[test]
    fn crc_standard_vector() {
        assert_eq!(crc32(b"123456789"), 0xcbf43926);
        assert_eq!(crc32fast::hash(b"123456789"), 0xcbf43926);
    }
    #[test]
    fn accelerated_ieee_crc_matches_original_for_unaligned_and_variable_lengths() {
        let mut state = 0x12345678u32;
        let data: Vec<u8> = (0..8192).map(|_| {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            state as u8
        }).collect();
        for alignment in 0..32 {
            for len in (0..=1500).chain([2048,4096,8000]) {
                let bytes=&data[alignment..alignment+len];
                assert_eq!(crc32fast::hash(bytes),crc32_scalar(bytes),"{alignment}:{len}");
            }
        }
    }
    #[test]
    fn every_recoverable_erasure_pattern_real_frames() {
        let b = bytes();
        let src = refs(&b);
        let frames = encode_group(7, &src, 3, LIMIT).unwrap();
        assert_eq!(frames.len(), 3);
        for mask in 0u32..128 {
            if mask.count_ones() > 3 {
                continue;
            }
            let mut rx = Receiver::new(2, 20, LIMIT);
            // Parity may precede ordinary retransmissions; reverse parity order.
            for j in (0..3).rev() {
                if mask & (1 << (4 + j)) == 0 {
                    rx.accept(1, &frames[j], |_| true).unwrap();
                }
            }
            let missing: Vec<_> = (0..4)
                .filter(|&i| mask & (1 << i) != 0)
                .map(|i| Recovered {
                    offset: src[i].0,
                    bytes: b[i].clone(),
                })
                .collect();
            let mut result = rx
                .recover(2, 7, |desc| {
                    let i = src.iter().position(|s| s.0 == desc.offset).unwrap();
                    (mask & (1 << i) == 0).then(|| b[i].clone())
                })
                .unwrap();
            if !missing.is_empty() {
                assert_eq!(result.take().unwrap(), missing, "mask={mask}");
            } else if let Some(got) = result {
                assert!(got.is_empty());
            }
        }
    }
    #[test]
    fn compact_delta_width_edges_are_lossless(){
        let base=(1u64<<32)+7;let a=[1u8;64];let b=[2u8;63];let mut cache=EncoderCache::new(2);
        for (delta,width) in [(65535,2),(65536,3),(0xff_ffff,3),(0x100_0000,4),(u32::MAX as u64,4)]{
            let rows=encode_group_compact_cached(&mut cache,1,&[(base+delta,&a),(base,&b)],1,4096).unwrap();
            assert_eq!(rows[0][HEADER],width);
            let d=parity_sources(&rows[0]).unwrap();
            assert_eq!((d[0].offset,d[1].offset),(base+delta,base));
            assert_eq!((d[0].len,d[1].len),(64,63));
        }
        assert!(encode_group_compact_cached(&mut cache,1,&[(base,&a),(base+u32::MAX as u64+1,&b)],1,4096).is_err());
    }

    #[test]
    fn compact_metadata_preserves_column_order_lengths_crc_and_offset_epochs(){
        let payloads:Vec<Vec<u8>>=(0..32).map(|i|vec![i as u8;if i==7{1043}else{1360}]).collect();
        // Encoder columns intentionally not stream-sorted, including >32-bit absolute origin.
        let origin=(1u64<<32)+123;
        let refs:Vec<_>=(0..32).map(|i|(origin+(((i*13)%32)*15000)as u64,payloads[i].as_slice())).collect();
        let mut cache=EncoderCache::new(2);
        let compact=encode_group_compact_cached(&mut cache,1,&refs,2,4096).unwrap();
        let legacy=encode_group(1,&refs,2,4096).unwrap();
        assert_eq!(compact[0].len(),compact_frame_bytes(&payloads.iter().map(Vec::len).collect::<Vec<_>>(),3).unwrap());
        assert_eq!(legacy[0].len()-compact[0].len(),89);
        assert_eq!(parity_sources(&compact[0]).unwrap(),parity_sources(&legacy[0]).unwrap());
        assert_eq!(parse(&compact[0],4096).unwrap().payload,parse(&legacy[0],4096).unwrap().payload);
        let mut malformed=compact[0].clone();malformed[HEADER]=1;
        assert!(parity_sources(&malformed).is_err());
        for n in [0,HEADER,compact[0].len()-1]{assert!(parity_sources(&compact[0][..n]).is_err());}
    }

    #[test]
    fn wait_for_ordinary_data_then_recover_exact_missing_only() {
        let b = bytes();
        let src = refs(&b);
        let frames = encode_group(8, &src, 2, LIMIT).unwrap();
        let mut rx = Receiver::new(2, 20, LIMIT);
        rx.accept(1, &frames[1], |_| true).unwrap();
        assert_eq!(rx.recover(1, 8, |_| None).unwrap(), None);
        rx.accept(2, &frames[1], |_| true).unwrap(); // duplicate not counted
        assert_eq!(
            rx.recover(2, 8, |s| (s.offset == src[0].0).then(|| b[0].clone()))
                .unwrap(),
            None
        );
        rx.accept(3, &frames[0], |_| true).unwrap();
        let got = rx
            .recover(4, 8, |s| {
                src.iter()
                    .take(2)
                    .position(|p| p.0 == s.offset)
                    .map(|i| b[i].clone())
            })
            .unwrap()
            .unwrap();
        assert_eq!(
            got,
            vec![
                Recovered {
                    offset: src[2].0,
                    bytes: b[2].clone()
                },
                Recovered {
                    offset: src[3].0,
                    bytes: b[3].clone()
                }
            ]
        );
        assert_eq!(rx.pending_groups(), 0);
        assert_eq!(rx.accept(5, &frames[0], |_| true), Ok(None)); // late duplicate
    }
    #[test]
    fn compact_window_fits_tunnel_mtu_across_serial_wrap() {
        let base = (1u64 << 32) - 100;
        let data = [42; 960];
        let refs: Vec<_> = (0..32)
            .rev()
            .map(|i| (base + i * 960, data.as_slice()))
            .collect();
        for outer in [72, 92] {
            let limit = 1400 - outer;
            assert!(max_source_payload(32, limit).unwrap() >= 960);
            let mut packet = encode_group(9, &refs, 1, limit).unwrap().remove(0);
            assert_eq!(packet.len(), 1302);
            let frame = parse(&packet, limit).unwrap();
            assert!(
                frame
                    .geometry
                    .sources
                    .iter()
                    .map(|s| s.offset)
                    .eq(refs.iter().map(|s| s.0))
            );
            packet[14..HEADER].copy_from_slice(&u64::MAX.to_be_bytes());
            assert!(matches!(parse(&packet, limit), Err(WireError::Geometry)));
            packet[0] = 1;
            assert!(matches!(parse(&packet, limit), Err(WireError::Malformed)));
        }
        assert_eq!(
            encode_group(1, &[(0, &[1]), (1u64 << 32, &[2])], 1, 1400),
            Err(WireError::Geometry)
        );
    }

    #[test]
    fn mtu_bounds_full_mss_fallback_and_overlap_validation() {
        let limit = max_source_payload(4, LIMIT).unwrap();
        assert_eq!(limit, 1398);
        let full = vec![1; limit];
        let short = vec![2; 13];
        let parts = [
            (0, full.as_slice()),
            (2000, short.as_slice()),
            (3000, &[3][..]),
            (4000, &[4][..]),
        ];
        let frames = encode_group(0, &parts, 1, LIMIT).unwrap();
        assert_eq!(frames[0].len(), LIMIT);
        assert_eq!(encode_group(0, &parts, 1, LIMIT - 1), Err(WireError::Mtu));
        assert_eq!(
            encode_group(0, &[(0, &[9; 4]), (3, &[8; 5])], 1, LIMIT),
            Err(WireError::Geometry)
        );
        assert_eq!(
            encode_group(0, &[(u64::MAX, &[9]), (3, &[8])], 1, LIMIT),
            Err(WireError::Geometry)
        );
    }
    #[test]
    fn malformed_conflicting_and_out_of_window_frames() {
        let b = bytes();
        let src = refs(&b);
        let frames = encode_group(9, &src, 2, LIMIT).unwrap();
        let mut rx = Receiver::new(1, 10, LIMIT);
        for len in 0..frames[0].len() {
            assert!(rx.accept(0, &frames[0][..len], |_| true).is_err());
        }
        assert_eq!(rx.pending_groups(), 0);
        assert_eq!(
            rx.accept(0, &frames[0], |s| s.offset < src[2].0),
            Err(WireError::Geometry)
        );
        rx.accept(0, &frames[0], |_| true).unwrap();
        let mut changed = frames[0].clone();
        *changed.last_mut().unwrap() ^= 1;
        assert_eq!(rx.accept(1, &changed, |_| true), Err(WireError::Conflict));
        // Conflicting descriptors for same group are not combined.
        let mut changed = frames[1].clone();
        changed[HEADER + DESC - 1] ^= 1;
        assert_eq!(rx.accept(1, &changed, |_| true), Err(WireError::Conflict));
        let other = encode_group(10, &src, 2, LIMIT).unwrap();
        assert_eq!(rx.accept(1, &other[0], |_| true), Ok(None));
        // Duplicate does not extend lifetime or hold bounded capacity forever.
        rx.accept(9, &frames[0], |_| true).unwrap();
        assert_eq!(rx.accept(10, &other[0], |_| true), Ok(Some(10)));
        assert_eq!(rx.recover(20, 10, |_| None).unwrap(), None);
    }
    #[test]
    fn real_wire_plan_accounts_mtu_and_falls_back_to_copies() {
        use crate::Redundancy;
        let goals = Goals {
            group_failure: 0.01,
            head_failure: 0.001,
        };
        let budget = Budget {
            extra_packets: 20,
            extra_wire_bytes: 30_000,
        };
        let p = plan_wire(0.1, goals, &[(1200, 1240); 10], 1500, 56, budget).unwrap();
        let Redundancy::ClassicGf8 {
            parity,
            head_copies,
        } = p.redundancy
        else {
            panic!("expected feasible parity");
        };
        assert_eq!(
            p.extra_wire_bytes,
            usize::from(parity) * (22 + 100 + 1200 + 56) + usize::from(head_copies) * 1240
        );
        let p = plan_wire(0.1, goals, &[(1460, 1500); 10], 1500, 56, budget).unwrap();
        assert!(matches!(p.redundancy, Redundancy::Copies(_)));
        assert!(p.extra_wire_bytes <= budget.extra_wire_bytes);
    }

    #[test]
    fn corrupt_recovered_bytes_are_not_returned() {
        let b = bytes();
        let src = refs(&b);
        let mut frames = encode_group(11, &src, 2, LIMIT).unwrap();
        frames[0][HEADER + DESC * 4 + 10] ^= 0x7f;
        let mut rx = Receiver::new(2, 10, LIMIT);
        rx.accept(0, &frames[0], |_| true).unwrap();
        let got = rx.recover(1, 11, |s| {
            src.iter()
                .position(|p| p.0 == s.offset)
                .filter(|&i| i != 0)
                .map(|i| b[i].clone())
        });
        assert_eq!(got, Err(WireError::Integrity));
        assert_eq!(rx.pending_groups(), 0);
    }
}

/// Cross-window cumulative full-payload GF8 recovery.
pub mod sliding;

pub mod fragments;
