//! AVX2 encoder. One 32-byte input vector feeds several parity accumulators.
//! Coefficient tables are already in traversal order when encoding begins.
use core::arch::x86_64::*;

use super::load_table_halves;
use crate::field::Kernel;

const VECTOR: usize = 32;
const INPUT_BLOCK: usize = 48;
pub(crate) const MAX_OUTPUTS: usize = 12;

#[repr(C, align(32))]
#[derive(Clone, Copy)]
pub(crate) struct Product(pub(crate) [u8; 16], pub(crate) [u8; 16]);

/// One entry per (input, output) in a tile, allocated once per codec.
pub(crate) struct EncodePlan(Box<[Product]>);

impl EncodePlan {
    pub(crate) fn new(kernel: Kernel, k: usize, width: usize, rows: &[u8]) -> Option<Self> {
        if !kernel.supports_fused_encode() || k < 12 || rows.len() < 3 * k || width < 512 {
            return None;
        }
        let mut tables = Vec::with_capacity(rows.len());
        for tile in rows.chunks(MAX_OUTPUTS * k) {
            for input in 0..k {
                for row in tile.chunks_exact(k) {
                    let (lo, hi) = load_table_halves(row[input]);
                    tables.push(Product(*lo, *hi));
                }
            }
        }
        Some(Self(tables.into_boxed_slice()))
    }

    pub(crate) fn encode(&self, inputs: &[impl AsRef<[u8]>], outputs: &mut [impl AsMut<[u8]>]) {
        let width = outputs[0].as_mut().len();
        assert!(width >= VECTOR);
        assert!(
            inputs.iter().all(|s| s.as_ref().len() == width)
                && outputs.iter_mut().all(|s| s.as_mut().len() == width)
        );
        assert_eq!(self.0.len(), inputs.len() * outputs.len());
        for (out, products) in outputs
            .chunks_mut(MAX_OUTPUTS)
            .zip(self.0.chunks(MAX_OUTPUTS * inputs.len()))
        {
            // SAFETY: validated above and plan checks AVX2 at construction.
            unsafe { encode_product_tile(inputs, out, products) };
        }
    }
}

/// # Safety
/// AVX2 required. Nonempty output tile with at most MAX_OUTPUTS rows of
/// length >= VECTOR, all inputs same length, and one product per input/output.
pub(crate) unsafe fn encode_product_tile<O: AsMut<[u8]>>(
    inputs: &[impl AsRef<[u8]>],
    out: &mut [O],
    products: &[Product],
) {
    debug_assert!(std::is_x86_feature_detected!("avx2"));
    let width = out[0].as_mut().len();
    debug_assert!(width >= VECTOR);
    debug_assert!(inputs.iter().all(|s| s.as_ref().len() == width));
    debug_assert!(out.iter_mut().all(|s| s.as_mut().len() == width));
    debug_assert_eq!(products.len(), inputs.len() * out.len());
    // SAFETY: AVX2 and matching widths were checked by the caller; every
    // vector fits its slice, and output borrows are disjoint.
    unsafe {
        match out.len() {
            1 => encode_tile::<1, _, O>(inputs, products, out),
            2 => encode_tile::<2, _, O>(inputs, products, out),
            3 => encode_tile::<3, _, O>(inputs, products, out),
            4 => encode_tile::<4, _, O>(inputs, products, out),
            5 => encode_tile::<5, _, O>(inputs, products, out),
            6 => encode_tile::<6, _, O>(inputs, products, out),
            7 => encode_tile::<7, _, O>(inputs, products, out),
            8 => encode_tile::<8, _, O>(inputs, products, out),
            9 => encode_tile::<9, _, O>(inputs, products, out),
            10 => encode_tile::<10, _, O>(inputs, products, out),
            11 => encode_tile::<11, _, O>(inputs, products, out),
            12 => encode_tile::<12, _, O>(inputs, products, out),
            _ => unreachable!(),
        }
    }
}

/// # Safety
/// AVX2, all input lengths >= offset + VECTOR, products.len() == inputs.len() * R.
#[inline]
#[target_feature(enable = "avx2")]
unsafe fn accumulate<const R: usize, I: AsRef<[u8]>>(
    inputs: &[I],
    products: &[Product],
    offset: usize,
) -> [__m256i; R] {
    let mask = _mm256_set1_epi8(15);
    let mut sums = [_mm256_setzero_si256(); R];
    for (input, row) in inputs.iter().zip(products.chunks_exact(R)) {
        // SAFETY: offset..offset + VECTOR lies in every input.
        let v = unsafe { _mm256_loadu_si256(input.as_ref().as_ptr().add(offset).cast()) };
        let lo = _mm256_and_si256(v, mask);
        let hi = _mm256_and_si256(_mm256_srli_epi64::<4>(v), mask);
        for r in 0..R {
            // SAFETY: both halves hold exactly 16 bytes.
            let (a, b) = unsafe {
                (
                    _mm256_broadcastsi128_si256(_mm_loadu_si128(row[r].0.as_ptr().cast())),
                    _mm256_broadcastsi128_si256(_mm_loadu_si128(row[r].1.as_ptr().cast())),
                )
            };
            sums[r] = _mm256_xor_si256(
                sums[r],
                _mm256_xor_si256(_mm256_shuffle_epi8(a, lo), _mm256_shuffle_epi8(b, hi)),
            );
        }
    }
    sums
}

/// # Safety
/// AVX2; all shards have equal width >= VECTOR. Each input has R products.
#[target_feature(enable = "avx2")]
unsafe fn encode_tile<const R: usize, I: AsRef<[u8]>, O: AsMut<[u8]>>(
    inputs: &[I],
    products: &[Product],
    outputs: &mut [O],
) {
    let width = outputs[0].as_mut().len();
    let end = width / VECTOR * VECTOR;
    // Limit the working set of shards and coefficient tables in large groups.
    for (i, (block, tables)) in inputs
        .chunks(INPUT_BLOCK)
        .zip(products.chunks(INPUT_BLOCK * R))
        .enumerate()
    {
        for offset in (0..end).step_by(VECTOR) {
            // SAFETY: complete vector, one table row per input in the block.
            let sums = unsafe { accumulate::<R, I>(block, tables, offset) };
            for r in 0..R {
                // SAFETY: the same full-width span exists in each output.
                unsafe {
                    let ptr = outputs[r].as_mut().as_mut_ptr().add(offset).cast();
                    let v = if i == 0 {
                        sums[r]
                    } else {
                        _mm256_xor_si256(_mm256_loadu_si256(ptr), sums[r])
                    };
                    _mm256_storeu_si256(ptr, v);
                }
            }
        }
    }
    if end != width {
        // Recompute the last vector from *all* inputs and overwrite any overlap.
        // Never read or write padding, or XOR twice into the preceding vector.
        let offset = width - VECTOR;
        // SAFETY: width >= VECTOR, and products contains all rows.
        let sums = unsafe { accumulate::<R, I>(inputs, products, offset) };
        for r in 0..R {
            // SAFETY: the store ends exactly at width.
            unsafe {
                _mm256_storeu_si256(outputs[r].as_mut().as_mut_ptr().add(offset).cast(), sums[r])
            };
        }
    }
}
