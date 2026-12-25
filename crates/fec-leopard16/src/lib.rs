//! Leopard GF16 in 64-byte blocks: 32 low bytes, then their 32 high bytes.
//! Use the upstream portable FFT engine, but schedule local fixed-profile
//! transforms and data-only recovery directly on bounded reusable scratch.
#![deny(unsafe_op_in_unsafe_fn)]

#[cfg(target_arch = "x86_64")]
mod avx2;

use reed_solomon_simd::engine::{
    DefaultEngine, Engine, GF_ORDER, ShardsRefMut, tables::get_exp_log, utils::xor_within,
};
use std::{cell::RefCell, fmt};

const BLOCK: usize = 64;
const STRIPE_BUDGET: usize = 256 * 1024;
const MAX_RETAINED: usize = 1 << 20;
const MODULUS: u32 = GF_ORDER as u32 - 1;

thread_local! {
    static SCRATCH: RefCell<Scratch> = const { RefCell::new(Scratch {
        data: Vec::new(),
        locator: Vec::new(),
    }) };
}

struct Scratch {
    data: Vec<u8>,
    locator: Vec<u16>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    InvalidProfile,
    InvalidBuffers,
    InsufficientShards,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidProfile => "invalid Leopard GF16 geometry or shard width",
            Self::InvalidBuffers => "invalid Leopard GF16 shard buffers",
            Self::InsufficientShards => "insufficient Leopard GF16 shards",
        })
    }
}
impl std::error::Error for Error {}

pub struct Codec {
    engine: DefaultEngine,
    k: usize,
    r: usize,
    width: usize,
    m: usize,
    n: usize,
    folded: Box<[u16]>,
    #[cfg(target_arch = "x86_64")]
    avx2: bool,
}

impl Codec {
    pub fn new(k: usize, r: usize, width: usize) -> Result<Self, Error> {
        if k == 0 || r == 0 || width == 0 || width > 1 << 20 || !width.is_multiple_of(BLOCK) {
            return Err(Error::InvalidProfile);
        }
        let m = r.checked_next_power_of_two().ok_or(Error::InvalidProfile)?;
        let logical_end = k
            .checked_add(m)
            .filter(|&n| n <= GF_ORDER)
            .ok_or(Error::InvalidProfile)?;
        let n = logical_end.next_power_of_two();

        // Folding the length-65536 Walsh transform into n buckets is exactly
        // GF_ORDER/n times the transform of the first n input entries: all
        // other inputs cancel when summing over the omitted high bits.
        // No full-sized Walsh table or transform is needed for a small profile.
        let mut folded = get_exp_log().log[..n].to_vec().into_boxed_slice();
        walsh(&mut folded);
        for w in folded.iter_mut() {
            *w = ((u32::from(*w) * (GF_ORDER / n) as u32) % MODULUS) as u16;
        }
        Ok(Self {
            engine: DefaultEngine::new(),
            k,
            r,
            width,
            m,
            n,
            folded,
            #[cfg(target_arch = "x86_64")]
            avx2: std::is_x86_feature_detected!("avx2"),
        })
    }

    pub fn encode(&self, shards: &mut [impl AsRef<[u8]> + AsMut<[u8]>]) -> Result<(), Error> {
        if shards.len() != self.k + self.r || shards.iter().any(|s| s.as_ref().len() != self.width)
        {
            return Err(Error::InvalidBuffers);
        }
        let (data, parity) = shards.split_at_mut(self.k);
        // A second m-row buffer is reused for each coset instead of storing
        // all k padded data rows. This bounds the hot working set when k≫m.
        let rows = self.m * if self.k > self.m { 2 } else { 1 };
        let stripe = stripe(self.width, rows);
        SCRATCH.with_borrow_mut(|scratch| {
            let data_buf = &mut scratch.data;
            let mut spill = Vec::new();
            let buffer = bytes(data_buf, &mut spill, rows * stripe);
            for off in (0..self.width).step_by(stripe) {
                let len = stripe.min(self.width - off);
                let cols = off..off + len;
                let mut lanes = ShardsRefMut::new(rows, len / BLOCK, buffer);
                for (block, inputs) in data.chunks(self.m).enumerate() {
                    let dest = if block == 0 { 0 } else { self.m };
                    for (i, src) in inputs.iter().enumerate() {
                        lanes[dest + i]
                            .as_flattened_mut()
                            .copy_from_slice(&src.as_ref()[cols.clone()]);
                    }
                    lanes.zero(dest + inputs.len()..dest + self.m);
                    self.engine
                        .ifft(&mut lanes, dest, self.m, inputs.len(), (block + 1) * self.m);
                    if block != 0 {
                        xor_within(&mut lanes, 0, self.m, self.m);
                    }
                }
                self.engine.fft(&mut lanes, 0, self.m, self.r, 0);
                for (i, dst) in parity.iter_mut().enumerate() {
                    dst.as_mut()[cols.clone()].copy_from_slice(lanes[i].as_flattened());
                }
            }
        });
        Ok(())
    }

    pub fn recover_data(&self, shards: &mut [Option<Vec<u8>>]) -> Result<(), Error> {
        if shards.len() != self.k + self.r || shards.iter().flatten().any(|s| s.len() != self.width)
        {
            return Err(Error::InvalidBuffers);
        }
        if shards[..self.k].iter().all(Option::is_some) {
            return Ok(());
        }
        if shards.iter().flatten().count() < self.k {
            return Err(Error::InsufficientShards);
        }
        let mut slots: Vec<_> = shards[..self.k]
            .iter()
            .enumerate()
            .filter(|(_, v)| v.is_none())
            .map(|(i, _)| (i, vec![0; self.width]))
            .collect();
        {
            let inputs: Vec<_> = shards.iter().map(|v| v.as_deref()).collect();
            let mut outputs: Vec<_> = slots
                .iter_mut()
                .map(|(i, v)| (*i, v.as_mut_slice()))
                .collect();
            self.recover_into(&inputs, &mut outputs)?;
        }
        for (i, v) in slots {
            shards[i] = Some(v);
        }
        Ok(())
    }

    /// Restore missing systematic rows into caller-owned output buffers.
    pub fn recover_into(
        &self,
        shards: &[Option<&[u8]>],
        outputs: &mut [(usize, &mut [u8])],
    ) -> Result<(), Error> {
        if shards.len() != self.k + self.r
            || shards.iter().flatten().any(|v| v.len() != self.width)
            || outputs.iter().any(|(_, v)| v.len() != self.width)
        {
            return Err(Error::InvalidBuffers);
        }
        let (data, parity) = shards.split_at(self.k);
        if outputs.iter().map(|v| v.0).ne(data
            .iter()
            .enumerate()
            .filter(|(_, v)| v.is_none())
            .map(|(i, _)| i))
        {
            return Err(Error::InvalidBuffers);
        }
        let Some(last) = data.iter().rposition(Option::is_none) else {
            return Ok(());
        };
        if shards.iter().flatten().count() < self.k {
            return Err(Error::InsufficientShards);
        }
        let stripe = stripe(self.width, self.n);
        SCRATCH.with_borrow_mut(|scratch| {
            let Scratch {
                data: work,
                locator: err,
            } = scratch;
            err.resize(self.n, 0);
            err.fill(0);
            for (i, s) in parity.iter().chain(data.iter()).enumerate() {
                let node = if i < self.r { i } else { self.m + i - self.r };
                err[node] = u16::from(s.is_none());
            }
            err[self.r..self.m].fill(1);
            walsh(err);
            for (a, &b) in err.iter_mut().zip(self.folded.iter()) {
                let prod = u32::from(*a) * u32::from(b);
                *a = add_mod(prod as u16, (prod >> 16) as u16);
            }
            walsh(err);

            let data_end = self.m + self.k;
            let mut spill = Vec::new();
            let buffer = bytes(work, &mut spill, self.n * stripe);
            for off in (0..self.width).step_by(stripe) {
                let len = stripe.min(self.width - off);
                let cols = off..off + len;
                let mut lanes = ShardsRefMut::new(self.n, len / BLOCK, buffer);
                for (i, src) in parity.iter().chain(data.iter()).enumerate() {
                    let node = if i < self.r { i } else { self.m + i - self.r };
                    let dst = &mut lanes[node];
                    if let Some(src) = src {
                        self.mul_into(&src[cols.clone()], dst, err[node]);
                    } else {
                        dst.fill([0; BLOCK]);
                    }
                }
                lanes.zero(self.r..self.m);
                lanes.zero(data_end..self.n);
                self.engine.ifft(&mut lanes, 0, self.n, data_end, 0);
                // At a right-half block boundary the additive-basis derivative
                // contributes that dyadic interval to the previous interval.
                // Increasing boundary order ensures unread coefficients stay intact.
                for boundary in 1..self.n {
                    let interval = 1 << boundary.trailing_zeros();
                    xor_within(&mut lanes, boundary - interval, boundary, interval);
                }
                #[cfg(target_arch = "x86_64")]
                if self.avx2 {
                    self.fft_outputs(&mut lanes, 0, self.n, outputs);
                } else {
                    self.engine.fft(&mut lanes, 0, self.n, self.m + last + 1, 0);
                }
                #[cfg(not(target_arch = "x86_64"))]
                self.engine.fft(&mut lanes, 0, self.n, self.m + last + 1, 0);
                for (missing, out) in outputs.iter_mut() {
                    let pos = self.m + *missing;
                    let (dst, []) = out[cols.clone()].as_chunks_mut::<BLOCK>() else {
                        unreachable!("whole blocks")
                    };
                    self.mul_into(lanes[pos].as_flattened(), dst, (MODULUS as u16) - err[pos]);
                }
            }
        });
        Ok(())
    }

    #[cfg(target_arch = "x86_64")]
    fn fft_outputs(
        &self,
        work: &mut ShardsRefMut,
        at: usize,
        size: usize,
        outputs: &[(usize, &mut [u8])],
    ) {
        let Some((last, _)) = outputs.last() else {
            return;
        };
        if size <= 16 {
            let end = *last + self.m + 1;
            self.engine.fft(work, at, size, end - at, at);
            return;
        }
        let half = size / 2;
        let cut = outputs.partition_point(|(i, _)| self.m + i < at + half);
        let (low, high) = outputs.split_at(cut);
        let skew = reed_solomon_simd::engine::tables::get_skew()[at + half - 1];
        if skew == u16::MAX {
            // The first half is unchanged when the coefficient is zero.
            if !high.is_empty() {
                xor_within(work, at + half, at, half);
            }
        } else {
            // SAFETY: this function is used only after AVX2 runtime selection.
            // The recursion visits disjoint, power-of-two subranges of work.
            unsafe {
                match (low.is_empty(), high.is_empty()) {
                    (false, false) => avx2::fft_split::<true, true>(work, at, half, skew),
                    (false, true) => avx2::fft_split::<true, false>(work, at, half, skew),
                    (true, false) => avx2::fft_split::<false, true>(work, at, half, skew),
                    (true, true) => unreachable!(),
                }
            }
        }
        self.fft_outputs(work, at, half, low);
        self.fft_outputs(work, at + half, half, high);
    }

    fn mul_into(&self, source: &[u8], dest: &mut [[u8; BLOCK]], log: u16) {
        if log == 0 || log == u16::MAX {
            dest.as_flattened_mut().copy_from_slice(source);
            return;
        }
        #[cfg(target_arch = "x86_64")]
        if self.avx2 {
            // SAFETY: runtime feature selection and all spans are whole blocks.
            unsafe { avx2::mul_into(source, dest, log) };
            return;
        }
        dest.as_flattened_mut().copy_from_slice(source);
        self.engine.mul(dest, log);
    }
}

fn stripe(width: usize, rows: usize) -> usize {
    width.min((STRIPE_BUDGET / rows).max(BLOCK) / BLOCK * BLOCK)
}

fn bytes<'a>(
    cached: &'a mut Vec<u8>,
    spill: &'a mut Vec<u8>,
    size: usize,
) -> &'a mut [[u8; BLOCK]] {
    let requested = size + BLOCK - 1;
    let buf = if requested <= MAX_RETAINED {
        cached
    } else {
        spill
    };
    if buf.len() < requested {
        buf.reserve_exact(requested - buf.len());
        buf.resize(requested, 0);
    }
    let start = buf.as_ptr().align_offset(BLOCK);
    let (whole, []) = buf[start..start + size].as_chunks_mut::<BLOCK>() else {
        unreachable!("scratch is a multiple of 64")
    };
    whole
}

fn walsh(data: &mut [u16]) {
    let mut d = 1;
    while d < data.len() {
        for window in data.chunks_exact_mut(d * 2) {
            let (a, b) = window.split_at_mut(d);
            for (x, y) in a.iter_mut().zip(b) {
                (*x, *y) = (add_mod(*x, *y), add_mod(*x, !*y));
            }
        }
        d *= 2;
    }
}

fn add_mod(x: u16, y: u16) -> u16 {
    let wide = u32::from(x) + u32::from(y);
    (wide + (wide >> 16)) as u16
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn folded_error_locator_matches_full_transform_and_xor_convolution() {
        let gf = get_exp_log();
        for (k, r) in [(4, 8), (12, 3), (192, 48), (200, 40), (512, 96)] {
            let c = Codec::new(k, r, BLOCK).unwrap();
            let positions: Vec<_> = (r..c.m)
                .chain((c.m..c.m + k).step_by(13))
                .chain((0..r).step_by(7))
                .collect();
            let mut local = vec![0; c.n];
            let mut full = Box::new([0; GF_ORDER]);
            for &p in &positions {
                local[p] = 1;
                full[p] = 1;
            }
            walsh(&mut local);
            for (a, &b) in local.iter_mut().zip(&c.folded) {
                let product = u32::from(*a) * u32::from(b);
                *a = add_mod(product as u16, (product >> 16) as u16);
            }
            walsh(&mut local);
            DefaultEngine::eval_poly(&mut full, c.m + k);
            for (x, &v) in local.iter().enumerate() {
                let expected = positions
                    .iter()
                    .fold(0, |sum, &p| add_mod(sum, gf.log[x ^ p]));
                assert_eq!(u32::from(v) % MODULUS, u32::from(expected) % MODULUS);
                assert_eq!(u32::from(v) % MODULUS, u32::from(full[x]) % MODULUS);
            }
        }
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn avx2_and_portable_paths_restore_same_rows() {
        if !std::is_x86_feature_detected!("avx2") {
            return;
        }
        let (k, r, width) = (200, 50, 1408);
        let fast = Codec::new(k, r, width).unwrap();
        let mut fallback = Codec::new(k, r, width).unwrap();
        fallback.avx2 = false;
        let mut shards: Vec<_> = (0..k + r)
            .map(|i| {
                (0..width)
                    .map(|j| (i * 43 + j * 71 + (i * j) % 113) as u8)
                    .collect()
            })
            .collect();
        fast.encode(&mut shards).unwrap();
        for mask in [
            vec![k - 1],
            (0..48).collect(),
            (0..240).step_by(6).collect(),
        ] {
            let mut a: Vec<_> = shards.iter().cloned().map(Some).collect();
            for i in mask {
                a[i] = None;
            }
            let mut b = a.clone();
            fast.recover_data(&mut a).unwrap();
            fallback.recover_data(&mut b).unwrap();
            assert!(a == b);
            assert!(
                a[..k]
                    .iter()
                    .zip(&shards)
                    .all(|(v, s)| v.as_ref() == Some(s))
            );
        }
    }
}
