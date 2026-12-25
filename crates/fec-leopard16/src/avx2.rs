//! Out-of-place scaling and partial butterflies on 64-byte wire blocks.
use core::arch::x86_64::*;
use reed_solomon_simd::engine::{ShardsRefMut, tables::get_mul128};

struct Tables {
    low: [__m256i; 4],
    high: [__m256i; 4],
}

#[inline]
#[target_feature(enable = "avx2")]
fn tables(log: u16) -> Tables {
    let t = &get_mul128()[log as usize];
    // SAFETY: four whole 128-bit entries in each plane.
    unsafe {
        Tables {
            low: std::array::from_fn(|i| {
                _mm256_broadcastsi128_si256(_mm_loadu_si128(t.lo.as_ptr().add(i).cast()))
            }),
            high: std::array::from_fn(|i| {
                _mm256_broadcastsi128_si256(_mm_loadu_si128(t.hi.as_ptr().add(i).cast()))
            }),
        }
    }
}

#[inline]
#[target_feature(enable = "avx2")]
fn product(a: __m256i, b: __m256i, t: &Tables) -> (__m256i, __m256i) {
    let mask = _mm256_set1_epi8(15);
    let idx = [
        _mm256_and_si256(a, mask),
        _mm256_and_si256(_mm256_srli_epi16::<4>(a), mask),
        _mm256_and_si256(b, mask),
        _mm256_and_si256(_mm256_srli_epi16::<4>(b), mask),
    ];
    let eval = |lut: &[__m256i; 4]| {
        let l = _mm256_xor_si256(
            _mm256_shuffle_epi8(lut[0], idx[0]),
            _mm256_shuffle_epi8(lut[1], idx[1]),
        );
        let h = _mm256_xor_si256(
            _mm256_shuffle_epi8(lut[2], idx[2]),
            _mm256_shuffle_epi8(lut[3], idx[3]),
        );
        _mm256_xor_si256(l, h)
    };
    (eval(&t.low), eval(&t.high))
}

/// # Safety
/// AVX2 is available. The caller passes equal width, 64-byte blocks.
#[target_feature(enable = "avx2")]
pub(super) unsafe fn mul_into(source: &[u8], dest: &mut [[u8; 64]], log: u16) {
    let t = tables(log);
    for (src, dst) in source.chunks_exact(64).zip(dest) {
        // SAFETY: exactly 64 bytes available per source/output row.
        unsafe {
            let a = _mm256_loadu_si256(src.as_ptr().cast());
            let b = _mm256_loadu_si256(src.as_ptr().add(32).cast());
            let (a, b) = product(a, b, &t);
            _mm256_storeu_si256(dst.as_mut_ptr().cast(), a);
            _mm256_storeu_si256(dst.as_mut_ptr().add(32).cast(), b);
        }
    }
}

/// # Safety
/// AVX2 available, rows start..start + 2*dist available.
#[target_feature(enable = "avx2")]
pub(super) unsafe fn fft_split<const LEFT: bool, const RIGHT: bool>(
    lanes: &mut ShardsRefMut,
    start: usize,
    dist: usize,
    log: u16,
) {
    let t = tables(log);
    for i in start..start + dist {
        let (x, y) = lanes.dist2_mut(i, dist);
        for (x, y) in x.iter_mut().zip(y) {
            // SAFETY: both arrays contain 64 bytes and mutable borrows are disjoint.
            unsafe {
                let yl = _mm256_loadu_si256(y.as_ptr().cast());
                let yh = _mm256_loadu_si256(y.as_ptr().add(32).cast());
                let xl = _mm256_loadu_si256(x.as_ptr().cast());
                let xh = _mm256_loadu_si256(x.as_ptr().add(32).cast());
                let (u, v) = product(yl, yh, &t);
                let up_l = _mm256_xor_si256(xl, u);
                let up_h = _mm256_xor_si256(xh, v);
                if LEFT {
                    _mm256_storeu_si256(x.as_mut_ptr().cast(), up_l);
                    _mm256_storeu_si256(x.as_mut_ptr().add(32).cast(), up_h);
                }
                if RIGHT {
                    _mm256_storeu_si256(y.as_mut_ptr().cast(), _mm256_xor_si256(yl, up_l));
                    _mm256_storeu_si256(y.as_mut_ptr().add(32).cast(), _mm256_xor_si256(yh, up_h));
                }
            }
        }
    }
}
