//! Dense evaluation of a fixed Leopard GF8 code, in its on-wire Cantor basis.
//! The FFT and this direct interpolator encode the same systematic code.
use crate::leopard_fft::FftPlan;
use crate::{
    Error,
    field::{Kernel, MAX_OUTPUTS, Product, encode_product_tile},
};

// Compatibility constants: polynomial 0x11D and Cantor coordinates of
// Leopard GF8 (Celestia leopard-codec 0.4.1, build.rs).
const BASIS: [u8; 8] = [1, 214, 152, 146, 86, 200, 88, 230];
const ORDER: usize = 256;

const fn tables() -> ([i32; ORDER], [u8; ORDER * 3 - 1]) {
    let mut from_poly = [0; ORDER];
    let mut i = 1;
    while i < ORDER {
        let mut j = i;
        let mut v = 0;
        while j != 0 {
            let n = j.trailing_zeros() as usize;
            v ^= BASIS[n];
            j &= j - 1;
        }
        from_poly[v as usize] = i as u8;
        i += 1;
    }
    let mut log = [0; ORDER];
    let mut exp = [0; ORDER * 3 - 1];
    let mut p = 1u8;
    i = 0;
    while i < ORDER - 1 {
        let c = from_poly[p as usize];
        log[c as usize] = i as i32;
        exp[i] = c;
        exp[i + 255] = c;
        exp[i + 510] = c;
        p = (p << 1) ^ if p & 128 == 0 { 0 } else { 29 };
        i += 1;
    }
    (log, exp)
}

const TABLES: ([i32; ORDER], [u8; ORDER * 3 - 1]) = tables();
static LOG: [i32; ORDER] = TABLES.0;
static EXP: [u8; ORDER * 3 - 1] = TABLES.1;

const fn product(c: usize) -> Product {
    let mut lo = [0; 16];
    let mut hi = [0; 16];
    let mut i = 1;
    while c != 0 && i < 16 {
        lo[i] = TABLES.1[(TABLES.0[c] + TABLES.0[i]) as usize];
        hi[i] = TABLES.1[(TABLES.0[c] + TABLES.0[i << 4]) as usize];
        i += 1;
    }
    Product(lo, hi)
}

const fn products() -> [Product; ORDER] {
    let mut t = [product(0); ORDER];
    let mut i = 1;
    while i < ORDER {
        t[i] = product(i);
        i += 1;
    }
    t
}

static PRODUCTS: [Product; ORDER] = products();

// log(0) is stored as 0, which omits that one difference when x equals a
// node. In a derivative at a node, the product never includes x - x.
fn log_diff(x: usize, node: usize) -> i32 {
    LOG[x ^ node]
}

fn coefficient_value(num: i32, den: i32, x: usize, node: usize) -> u8 {
    // All callers reduce num/den to 0..254 before subtracting.
    EXP[(510 + num - den - log_diff(x, node)) as usize]
}

fn coefficient(num: i32, den: i32, x: usize, node: usize) -> Product {
    PRODUCTS[coefficient_value(num, den, x, node) as usize]
}

#[doc(hidden)]
pub struct LeopardPlan {
    k: usize,
    r: usize,
    m: usize,
    width: usize,
    // Fixed multipliers for this generalized RS code, in log space.
    weighted_logs: [i32; ORDER],
    encoding: Box<[Product]>,
    fft: Option<FftPlan>,
}

impl LeopardPlan {
    /// Try constructing the AVX2-only fast-path plan; the caller supplies its FFT fallback.
    pub fn new(
        k: usize,
        r: usize,
        width: usize,
        encode_reference: impl FnOnce(&mut [Vec<u8>]) -> Option<()>,
    ) -> Option<Self> {
        // Keep the portable/GFNI path and unmeasured geometries on the upstream implementation.
        if !Kernel::detect().supports_fused_encode()
            || std::is_x86_feature_detected!("gfni")
            || !(8..=192).contains(&k)
            || !(3..=64).contains(&r)
            || !(512..=4096).contains(&width)
            || !width.is_multiple_of(64)
        {
            return None;
        }
        let m = r.next_power_of_two();
        let end = m.checked_add(k)?;
        if end > ORDER {
            return None;
        }

        // The FFT's generator matrix is a scaled Cauchy matrix:
        // c[p,i] = A[p] * B[i] / (x[p] + y[i]). Get the fixed scales
        // from one batch of basis vectors using the existing FFT backend,
        // including its normalization for incomplete power-of-two blocks.
        let mut basis = vec![vec![0; k.next_multiple_of(64)]; k + r];
        for (i, row) in basis[..k].iter_mut().enumerate() {
            row[i] = 1;
        }
        encode_reference(&mut basis)?;
        let first = &basis[k];
        let common = LOG[first[0] as usize] + log_diff(0, m);
        let mut weighted_logs = [0; ORDER];
        for x in (0..r).chain(m..end) {
            weighted_logs[x] = if x < r {
                LOG[basis[k + x][0] as usize] + log_diff(x, m) - common
            } else {
                -LOG[first[x - m] as usize] - log_diff(0, x)
            };
        }
        // Validate the whole generator matrix, not only the row and column
        // used to derive its scales. An unexpected normalization must select
        // the known implementation, not publish incompatible parity.
        for x in 0..r {
            for (i, &actual) in basis[k + x][..k].iter().enumerate() {
                let y = m + i;
                if coefficient_value(
                    weighted_logs[x].rem_euclid(255),
                    weighted_logs[y].rem_euclid(255),
                    x,
                    y,
                ) != actual
                {
                    return None;
                }
            }
        }
        let dense_encoding = k <= 16 && r <= 4;
        let fft_encoding = !dense_encoding && !((5..=8).contains(&r) && k <= 32);
        let fft = fft_encoding.then(|| {
            FftPlan::new(
                k,
                r,
                |a, b| {
                    if a == 0 || b == 0 {
                        0
                    } else {
                        EXP[(LOG[a as usize] + LOG[b as usize]) as usize]
                    }
                },
                |x| EXP[(255 - LOG[x as usize]) as usize],
            )
        });
        let mut encoding = Vec::new();
        if dense_encoding {
            encoding.reserve_exact(k * r);
            for start in (0..r).step_by(MAX_OUTPUTS) {
                for y in m..end {
                    for x in start..r.min(start + MAX_OUTPUTS) {
                        encoding.push(coefficient(
                            weighted_logs[x].rem_euclid(255),
                            weighted_logs[y].rem_euclid(255),
                            x,
                            y,
                        ));
                    }
                }
            }
        }
        Some(Self {
            k,
            r,
            m,
            width,
            weighted_logs,
            encoding: encoding.into_boxed_slice(),
            fft,
        })
    }

    /// Whether the local algorithm is preferred for encoding this profile.
    pub fn has_encoder(&self) -> bool {
        self.fft.is_some() || !self.encoding.is_empty()
    }

    pub fn encode(&self, shards: &mut [impl AsRef<[u8]> + AsMut<[u8]>]) -> Result<(), Error> {
        if !self.has_encoder() {
            return Err(Error::InvalidProfile);
        }
        if shards.len() != self.k + self.r || shards.iter().any(|s| s.as_ref().len() != self.width)
        {
            return Err(Error::InvalidBuffers);
        }
        let (inputs, parity) = shards.split_at_mut(self.k);
        if let Some(ref fft) = self.fft {
            // SAFETY: this plan exists only with AVX2 and exact validated geometry/width.
            unsafe { fft.encode(inputs, parity, &PRODUCTS) };
            return Ok(());
        }

        for (out, products) in parity
            .chunks_mut(MAX_OUTPUTS)
            .zip(self.encoding.chunks(MAX_OUTPUTS * self.k))
        {
            // SAFETY: constructor checked AVX2 and legal geometry. Equal widths checked above.
            unsafe { encode_product_tile(inputs, out, products) };
        }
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

    /// Restore missing systematic rows without copying surviving input shards.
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
        let mut missing = [0; ORDER];
        let mut inputs = [&[][..]; ORDER];
        let mut nodes = [0; ORDER];
        let mut n = 0;
        let mut loss = 0;
        for (i, input) in shards[..self.k].iter().enumerate() {
            if let Some(input) = input {
                inputs[n] = input;
                nodes[n] = self.m + i;
                n += 1;
            } else {
                missing[loss] = self.m + i;
                loss += 1;
            }
        }
        if outputs
            .iter()
            .map(|v| v.0)
            .ne(missing[..loss].iter().map(|x| x - self.m))
        {
            return Err(Error::InvalidBuffers);
        }
        if loss == 0 {
            return Ok(());
        }
        let known = n;
        for (i, input) in shards[self.k..].iter().enumerate() {
            if let Some(input) = input {
                inputs[n] = input;
                nodes[n] = i;
                n += 1;
                if n == self.k {
                    break;
                }
            }
        }
        if n != self.k {
            return Err(Error::InsufficientShards);
        }

        let inputs = &inputs[..n];
        let nodes = &nodes[..n];
        let missing = &missing[..loss];
        // Replace the missing systematic nodes with the same number of
        // surviving parity nodes. Adjust only these factors of the product.
        let adjusted = |x| -> i32 {
            let removed: i32 = missing.iter().map(|&y| log_diff(x, y)).sum();
            let added: i32 = nodes[known..].iter().map(|&y| log_diff(x, y)).sum();
            (self.weighted_logs[x] - removed + added).rem_euclid(255)
        };
        let mut den = [0; ORDER];
        for (d, &node) in den.iter_mut().zip(nodes) {
            *d = adjusted(node);
        }
        let mut products = Vec::with_capacity(n * loss.min(MAX_OUTPUTS));
        for (tile, targets) in outputs
            .chunks_mut(MAX_OUTPUTS)
            .zip(missing.chunks(MAX_OUTPUTS))
        {
            let mut num = [0; MAX_OUTPUTS];
            for (v, &x) in num.iter_mut().zip(targets) {
                *v = adjusted(x);
            }
            products.clear();
            for (&y, &den_y) in nodes.iter().zip(&den) {
                for (&x, &num_x) in targets.iter().zip(&num) {
                    products.push(coefficient(num_x, den_y, x, y));
                }
            }
            // SAFETY: same width, AVX2, and one coefficient per input/output.
            let count = tile.len();
            let mut dest: [&mut [u8]; MAX_OUTPUTS] = std::array::from_fn(|_| &mut [][..]);
            for (v, (_, shard)) in dest.iter_mut().zip(tile.iter_mut()) {
                *v = shard;
            }
            unsafe { encode_product_tile(inputs, &mut dest[..count], &products) };
        }
        Ok(())
    }
}
