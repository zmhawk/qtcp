//! Fixed-width additive FFT plan. Coefficients are normalized subspace
//! polynomials evaluated at each butterfly's starting coordinate.
use crate::field::Product;
use core::arch::x86_64::*;
use std::cell::RefCell;

const STRIPE: usize = 1024;
thread_local! {
    static WORK: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

struct Op {
    row: [usize; 4],
    coefficients: [u8; 3],
    radix4: bool,
}

impl Op {
    fn pair(start: usize, lane: usize, dist: usize, offset: usize, eval: &[[u8; 256]; 8]) -> Self {
        Self {
            row: [lane, lane + dist, 0, 0],
            coefficients: [eval[dist.trailing_zeros() as usize][offset + start], 0, 0],
            radix4: false,
        }
    }

    fn quad(start: usize, lane: usize, dist: usize, offset: usize, eval: &[[u8; 256]; 8]) -> Self {
        let level = dist.trailing_zeros() as usize;
        Self {
            row: [lane, lane + dist, lane + dist * 2, lane + dist * 3],
            coefficients: [
                eval[level][offset + start],
                eval[level][offset + start + 2 * dist],
                eval[level + 1][offset + start],
            ],
            radix4: true,
        }
    }
}

pub(super) struct FftPlan {
    m: usize,
    inverse: Vec<Vec<Op>>,
    forward: Vec<Op>,
}

impl FftPlan {
    pub(super) fn new(
        k: usize,
        r: usize,
        mul: impl Fn(u8, u8) -> u8,
        inv: impl Fn(u8) -> u8,
    ) -> Self {
        let m = r.next_power_of_two();
        let mut eval = [[0; 256]; 8];
        for (i, v) in eval[0].iter_mut().enumerate() {
            *v = i as u8;
        }
        for level in 1..8 {
            let prev = &eval[level - 1];
            let z = prev[1 << level];
            let divisor = inv(mul(z, z ^ 1));
            eval[level] = std::array::from_fn(|x| mul(mul(prev[x], prev[x] ^ 1), divisor));
        }
        let mut inverse = Vec::with_capacity(k.div_ceil(m));
        for start in (0..k).step_by(m) {
            let mut ops = Vec::new();
            let end = (k - start).min(m);
            let mut dist = 1;
            while 4 * dist <= m {
                for block in (0..end).step_by(dist * 4) {
                    for lane in block..block + dist {
                        ops.push(Op::quad(block, lane, dist, m + start, &eval));
                    }
                }
                dist *= 4;
            }
            if dist < m {
                for lane in 0..dist {
                    ops.push(Op::pair(0, lane, dist, m + start, &eval));
                }
            }
            inverse.push(ops);
        }
        let mut forward = Vec::new();
        let mut n = m;
        while n >= 4 {
            let dist = n / 4;
            for block in (0..r).step_by(n) {
                for lane in block..block + dist {
                    forward.push(Op::quad(block, lane, dist, 0, &eval));
                }
            }
            n = dist;
        }
        if n == 2 {
            for block in (0..r).step_by(2) {
                forward.push(Op::pair(block, block, 1, 0, &eval));
            }
        }
        Self {
            m,
            inverse,
            forward,
        }
    }

    /// # Safety
    /// AVX2, matching nonempty widths that are multiples of 64, valid plan geometry.
    pub(super) unsafe fn encode(
        &self,
        data: &[impl AsRef<[u8]>],
        parity: &mut [impl AsMut<[u8]>],
        table: &[Product; 256],
    ) {
        let width = parity[0].as_mut().len();
        WORK.with_borrow_mut(|work| {
            work.resize(2 * self.m * STRIPE.min(width), 0);
            for offset in (0..width).step_by(STRIPE) {
                let len = STRIPE.min(width - offset);
                let block_len = self.m * len;
                let (acc, block) = work[..2 * block_len].split_at_mut(block_len);
                for (i, (ops, shards)) in self.inverse.iter().zip(data.chunks(self.m)).enumerate() {
                    let part = if i == 0 { &mut *acc } else { &mut *block };
                    for (dst, src) in part.chunks_exact_mut(len).zip(shards) {
                        dst.copy_from_slice(&src.as_ref()[offset..offset + len]);
                    }
                    part[shards.len() * len..].fill(0);
                    // SAFETY: plan rows are distinct and in 0..m; widths equal len and AVX2 checked.
                    unsafe { transform::<false>(part, len, ops, table) };
                    if i != 0 {
                        for (a, b) in acc.iter_mut().zip(block.iter()) {
                            *a ^= *b;
                        }
                    }
                }
                // SAFETY: same as inverse, and all accumulator rows are initialized.
                unsafe { transform::<true>(acc, len, &self.forward, table) };
                for (dst, src) in parity.iter_mut().zip(acc.chunks_exact(len)) {
                    dst.as_mut()[offset..offset + len].copy_from_slice(src);
                }
            }
        });
    }
}

#[inline]
#[target_feature(enable = "avx2")]
fn mul_vec(v: __m256i, t: [__m256i; 2]) -> __m256i {
    let mask = _mm256_set1_epi8(15);
    let lo = _mm256_and_si256(v, mask);
    let hi = _mm256_and_si256(_mm256_srli_epi64::<4>(v), mask);
    _mm256_xor_si256(_mm256_shuffle_epi8(t[0], lo), _mm256_shuffle_epi8(t[1], hi))
}

#[inline]
#[target_feature(enable = "avx2")]
fn butterfly<const FWD: bool>(
    a: __m256i,
    b: __m256i,
    table: [__m256i; 2],
    nonzero: bool,
) -> (__m256i, __m256i) {
    if FWD {
        let x = if nonzero {
            _mm256_xor_si256(a, mul_vec(b, table))
        } else {
            a
        };
        (x, _mm256_xor_si256(b, x))
    } else {
        let y = _mm256_xor_si256(a, b);
        let x = if nonzero {
            _mm256_xor_si256(a, mul_vec(y, table))
        } else {
            a
        };
        (x, y)
    }
}

#[target_feature(enable = "avx2")]
unsafe fn transform<const FWD: bool>(
    data: &mut [u8],
    len: usize,
    ops: &[Op],
    tables: &[Product; 256],
) {
    for &Op {
        row,
        coefficients,
        radix4,
    } in ops
    {
        let ts = coefficients.map(|c| {
            let p = &tables[c as usize];
            // SAFETY: two complete 16-byte tables.
            unsafe {
                [
                    _mm256_broadcastsi128_si256(_mm_loadu_si128(p.0.as_ptr().cast())),
                    _mm256_broadcastsi128_si256(_mm_loadu_si128(p.1.as_ptr().cast())),
                ]
            }
        });
        let p = row.map(|i| data.as_mut_ptr().wrapping_add(i * len));
        let nonzero = coefficients.map(|c| c != 0);
        for i in (0..len).step_by(32) {
            // SAFETY: plan rows are within data, and len is a multiple of 64.
            unsafe {
                let a = _mm256_loadu_si256(p[0].add(i).cast());
                let b = _mm256_loadu_si256(p[1].add(i).cast());
                let apply = |a, b, j: usize| butterfly::<FWD>(a, b, ts[j], nonzero[j]);
                if radix4 {
                    let c = _mm256_loadu_si256(p[2].add(i).cast());
                    let d = _mm256_loadu_si256(p[3].add(i).cast());
                    let ((a, b), (c, d)) = if FWD {
                        let (a, c) = apply(a, c, 2);
                        let (b, d) = apply(b, d, 2);
                        (apply(a, b, 0), apply(c, d, 1))
                    } else {
                        let (a, b) = apply(a, b, 0);
                        let (c, d) = apply(c, d, 1);
                        let (a, c) = apply(a, c, 2);
                        let (b, d) = apply(b, d, 2);
                        ((a, b), (c, d))
                    };
                    for (ptr, v) in p.into_iter().zip([a, b, c, d]) {
                        _mm256_storeu_si256(ptr.add(i).cast(), v);
                    }
                } else {
                    let (a, b) = apply(a, b, 0);
                    _mm256_storeu_si256(p[0].add(i).cast(), a);
                    _mm256_storeu_si256(p[1].add(i).cast(), b);
                }
            }
        }
    }
}
