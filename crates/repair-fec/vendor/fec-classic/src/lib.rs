//! Dependency-free GF(256) kernels: systematic classic Reed–Solomon and local Leopard GF8.
//! MIT upstream excerpts and provenance: LICENSE-MIT and UPSTREAM.md.
#![deny(unsafe_op_in_unsafe_fn)]
mod field;
#[cfg(target_arch = "x86_64")]
mod leopard;
#[cfg(target_arch = "x86_64")]
mod leopard_fft;
#[cfg(target_arch = "x86_64")]
pub use leopard::LeopardPlan;

use field::{Kernel, inv, mul};
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    InvalidProfile,
    InvalidBuffers,
    InsufficientShards,
    Singular,
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidProfile => "invalid classic FEC profile",
            Self::InvalidBuffers => "invalid classic FEC buffers",
            Self::InsufficientShards => "insufficient shards for classic FEC",
            Self::Singular => "singular classic FEC equations",
        })
    }
}
impl std::error::Error for Error {}

/// Safe access to the existing GF8 SIMD row operations for experimental
/// cross-window elimination. No new multiplication implementation.
#[derive(Debug, Clone, Copy)]
pub struct FieldOps(Kernel);
impl Default for FieldOps {
    fn default() -> Self {
        Self(Kernel::detect())
    }
}
impl FieldOps {
    pub fn multiply(self, a: u8, b: u8) -> u8 {
        mul(a, b)
    }
    pub fn inverse(self, a: u8) -> Option<u8> {
        (a != 0).then(|| inv(a))
    }
    pub fn mul_add(self, c: u8, input: &[u8], output: &mut [u8]) -> Result<(), Error> {
        if input.len() != output.len() {
            return Err(Error::InvalidBuffers);
        }
        self.0.apply::<true>(c, input, output);
        Ok(())
    }
    pub fn scale(self, c: u8, input: &[u8], output: &mut [u8]) -> Result<(), Error> {
        if input.len() != output.len() {
            return Err(Error::InvalidBuffers);
        }
        self.0.apply::<false>(c, input, output);
        Ok(())
    }
}

pub struct Codec {
    k: usize,
    r: usize,
    width: usize,
    parity_rows: Box<[u8]>,
    kernel: Kernel,
    #[cfg(target_arch = "x86_64")]
    encode_plan: Option<field::EncodePlan>,
}

impl Codec {
    pub fn new(k: usize, r: usize, width: usize) -> Result<Self, Error> {
        if k == 0 || r == 0 || width == 0 || k.checked_add(r).is_none_or(|n| n > 256) {
            return Err(Error::InvalidProfile);
        }

        let kernel = Kernel::detect();
        // Parity rows = V(parity) * V(data)^-1. Keep only those rows:
        // systematic data rows are the identity and need no storage.
        let mut augmented = vec![0; k * k * 2];
        for (row, buf) in augmented.chunks_exact_mut(k * 2).enumerate() {
            vandermonde_row(row as u8, &mut buf[..k]);
            buf[k + row] = 1;
        }
        eliminate(kernel, &mut augmented, k, k * 2)?;
        let mut parity_rows = vec![0; k * r];
        let mut power = [0; 256];
        for (p, coefficients) in parity_rows.chunks_exact_mut(k).enumerate() {
            vandermonde_row((k + p) as u8, &mut power[..k]);
            for (&factor, row) in power[..k].iter().zip(augmented.chunks_exact(k * 2)) {
                kernel.apply::<true>(factor, &row[k..], coefficients);
            }
        }
        #[cfg(target_arch = "x86_64")]
        let encode_plan = field::EncodePlan::new(kernel, k, width, &parity_rows);
        Ok(Self {
            k,
            r,
            width,
            parity_rows: parity_rows.into_boxed_slice(),
            kernel,
            #[cfg(target_arch = "x86_64")]
            encode_plan,
        })
    }

    /// The exact systematic RS parity equation in source order.
    pub fn parity_coefficients(&self, index: usize) -> Option<&[u8]> {
        if index >= self.r {
            return None;
        }
        Some(&self.parity_rows[index * self.k..(index + 1) * self.k])
    }

    /// Name of the runtime-selected multiplication backend.
    pub fn kernel(&self) -> &'static str {
        self.kernel.label()
    }

    /// Overwrite the preallocated parity shards. All shards must have equal width.
    pub fn encode(&self, shards: &mut [impl AsRef<[u8]> + AsMut<[u8]>]) -> Result<(), Error> {
        if shards.len() != self.k + self.r || shards.iter().any(|s| s.as_ref().len() != self.width)
        {
            return Err(Error::InvalidBuffers);
        }
        let (data, parity) = shards.split_at_mut(self.k);
        #[cfg(target_arch = "x86_64")]
        if let Some(ref plan) = self.encode_plan {
            plan.encode(data, parity);
            return Ok(());
        }
        for (dst, coefficients) in parity.iter_mut().zip(self.parity_rows.chunks_exact(self.k)) {
            code_row(
                self.kernel,
                coefficients,
                data.iter().map(AsRef::as_ref),
                dst.as_mut(),
            );
        }
        Ok(())
    }

    /// Recover only missing data shards. None is an erasure, not an integrity check.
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

    /// Reconstruct missing data into preallocated, disjoint output buffers.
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
        let mut missing = [0; 256];
        let mut selected = [0; 256];
        let mut m = 0;
        let mut known = 0;
        for (i, s) in shards[..self.k].iter().enumerate() {
            if s.is_some() {
                selected[known] = i;
                known += 1;
            } else {
                missing[m] = i;
                m += 1;
            }
        }
        if outputs.iter().map(|v| v.0).ne(missing[..m].iter().copied()) {
            return Err(Error::InvalidBuffers);
        }
        if m == 0 {
            return Ok(());
        }
        let mut n = known;
        for (p, s) in shards[self.k..].iter().enumerate() {
            if s.is_some() {
                selected[n] = self.k + p;
                n += 1;
                if n == self.k {
                    break;
                }
            }
        }
        if n != self.k {
            return Err(Error::InsufficientShards);
        }

        // Build [C | B | I] from exactly m parity equations, after separating
        // surviving data B from unknown data C. GF(2^8) subtraction is XOR.
        // The reduced right side is [C^-1 B | C^-1], ordered by selected input.
        let stride = m + self.k;
        let mut equations = vec![0; m * stride];
        for (j, (&idx, row)) in selected[known..n]
            .iter()
            .zip(equations.chunks_exact_mut(stride))
            .enumerate()
        {
            let begin = (idx - self.k) * self.k;
            let coefficients = &self.parity_rows[begin..begin + self.k];
            for (a, &b) in row[..m].iter_mut().zip(&missing[..m]) {
                *a = coefficients[b];
            }
            for (a, &b) in row[m..m + known].iter_mut().zip(&selected[..known]) {
                *a = coefficients[b];
            }
            row[m + known + j] = 1;
        }
        eliminate(self.kernel, &mut equations, m, stride)?;

        // Outputs can be installed in place: selected[] never includes an
        // erased data slot, so previous outputs do not affect later equations.
        for ((_, output), row) in outputs.iter_mut().zip(equations.chunks_exact(stride)) {
            code_row(
                self.kernel,
                &row[m..],
                selected[..n]
                    .iter()
                    .map(|&s| shards[s].expect("selected surviving shard")),
                output,
            );
        }
        Ok(())
    }
}

fn vandermonde_row(x: u8, row: &mut [u8]) {
    let mut p = 1;
    for c in row {
        *c = p;
        p = mul(p, x);
    }
}

fn code_row<'a>(
    kernel: Kernel,
    coefficients: &[u8],
    inputs: impl Iterator<Item = &'a [u8]>,
    dst: &mut [u8],
) {
    let mut terms = coefficients
        .iter()
        .copied()
        .zip(inputs)
        .filter(|(c, _)| *c != 0);
    if let Some((c, input)) = terms.next() {
        kernel.apply::<false>(c, input, dst);
        for (c, input) in terms {
            kernel.apply::<true>(c, input, dst);
        }
    } else {
        dst.fill(0);
    }
}

/// Reduce the left square of a row-major augmented matrix.
fn eliminate(kernel: Kernel, matrix: &mut [u8], order: usize, stride: usize) -> Result<(), Error> {
    for pivot in 0..order {
        let start = pivot * stride;
        if matrix[start + pivot] == 0 {
            let replacement = (pivot + 1..order)
                .find(|&r| matrix[r * stride + pivot] != 0)
                .ok_or(Error::Singular)?;
            let (early, late) = matrix.split_at_mut(replacement * stride);
            early[start..start + stride].swap_with_slice(&mut late[..stride]);
        }
        let (before, rest) = matrix.split_at_mut(start);
        let (row, after) = rest.split_at_mut(stride);
        if row[pivot] != 1 {
            let scale = inv(row[pivot]);
            for v in &mut row[pivot..] {
                *v = mul(*v, scale);
            }
        }
        for dst in before
            .chunks_exact_mut(stride)
            .chain(after.chunks_exact_mut(stride))
        {
            if dst[pivot] != 0 {
                kernel.apply::<true>(dst[pivot], &row[pivot..], &mut dst[pivot..]);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn available_simd_kernels_match_scalar_on_unaligned_tails() {
        for kernel in Kernel::supported_vectors() {
            eprintln!("tested classic kernel: {}", kernel.label());
            for n in [0, 1, 15, 16, 31, 32, 63, 64, 65, 1350, 1408] {
                let seed: Vec<u8> = (0..n + 2).map(|x| (x * 37 + 11) as u8).collect();
                let input = &seed[1..n + 1];
                for c in 0..=255 {
                    let mut a = vec![47; n + 2];
                    let mut b = a.clone();
                    Kernel::scalar().apply::<false>(c, input, &mut a[1..n + 1]);
                    kernel.apply::<false>(c, input, &mut b[1..n + 1]);
                    assert_eq!(a, b);
                    a.fill(47);
                    b.fill(47);
                    Kernel::scalar().apply::<true>(c, input, &mut a[1..n + 1]);
                    kernel.apply::<true>(c, input, &mut b[1..n + 1]);
                    assert_eq!(a, b);
                }
            }
        }
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn fused_encode_matches_original_with_odd_outputs_and_partial_vectors() {
        if !Kernel::detect().supports_fused_encode() {
            return;
        }
        // Cover every output specialization, including the last 1 or 2
        // outputs of a second tile, and both sides of each input block edge.
        for (k, r) in (3..=14).map(|r| (49, r)).chain([
            (11, 3),
            (12, 2),
            (12, 3),
            (24, 6),
            (24, 9),
            (47, 9),
            (48, 12),
            (96, 24),
            (97, 25),
            (200, 40),
            (253, 3),
        ]) {
            for width in [
                511, 512, 513, 527, 543, 544, 1023, 1024, 1025, 1200, 1344, 1350, 1408,
            ] {
                let mut baseline = Codec::new(k, r, width).unwrap();
                baseline.encode_plan = None;
                let fast = Codec::new(k, r, width).unwrap();
                assert_eq!(
                    fast.encode_plan.is_some(),
                    k >= 12 && r >= 3 && width >= 512
                );
                let mut input: Vec<Vec<u8>> = (0..k + r)
                    .map(|i| {
                        (0..width)
                            .map(|j| {
                                if i < k {
                                    ((i * 131 + j * 17 + i * j % 251) % 256) as u8
                                } else {
                                    0xa5
                                }
                            })
                            .collect()
                    })
                    .collect();
                let mut other = input.clone();
                fast.encode(&mut input).unwrap();
                baseline.encode(&mut other).unwrap();
                assert_eq!(input, other, "{k}:{r}/{width}");
                // In particular no block may assume zeroed parity on reuse.
                input[k - 1][width - 1] ^= 0x53;
                other[k - 1][width - 1] ^= 0x53;
                fast.encode(&mut input).unwrap();
                baseline.encode(&mut other).unwrap();
                assert_eq!(input, other, "reuse {k}:{r}/{width}");
            }
        }
    }

    #[test]
    fn recovers_all_data_from_parity_only_without_rebuilding_parity() {
        let codec = Codec::new(4, 5, 65).unwrap();
        let mut shards: Vec<_> = (0..9).map(|i| vec![i; 65]).collect();
        codec.encode(&mut shards).unwrap();
        let mut loss: Vec<_> = shards
            .iter()
            .enumerate()
            .map(|(i, s)| (i > 4).then(|| s.clone()))
            .collect();
        codec.recover_data(&mut loss).unwrap();
        for (given, expected) in loss[..4].iter().zip(&shards[..4]) {
            assert_eq!(given.as_deref(), Some(expected.as_slice()));
        }
        assert!(loss[4].is_none());
    }
}
