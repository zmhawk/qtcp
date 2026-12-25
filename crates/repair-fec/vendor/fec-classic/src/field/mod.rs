//! Classic GF(256), polynomial 0x11d. Of the upstream dispatch, retain
//! AVX2/SSSE3, NEON and scalar; no process-global cache or worker pool.
#[cfg(target_arch = "aarch64")]
mod aarch64;
mod scalar;
#[cfg(target_arch = "x86_64")]
mod x86;
#[cfg(target_arch = "x86_64")]
pub(crate) use x86::fused::{EncodePlan, MAX_OUTPUTS, Product, encode_product_tile};

const fn logs() -> ([u8; 256], [u8; 510]) {
    // Equivalent to the 0x1d reduction in upstream build.rs.
    let mut log = [0; 256];
    let mut exp = [0; 510];
    let mut x = 1usize;
    let mut i = 0;
    while i < 255 {
        log[x] = i as u8;
        exp[i] = x as u8;
        exp[i + 255] = x as u8;
        x <<= 1;
        if x >= 256 {
            x ^= 0x11d;
        }
        i += 1;
    }
    (log, exp)
}
const TABLES: ([u8; 256], [u8; 510]) = logs();

const fn product(a: u8, b: u8) -> u8 {
    if a == 0 || b == 0 {
        0
    } else {
        TABLES.1[TABLES.0[a as usize] as usize + TABLES.0[b as usize] as usize]
    }
}

const fn full_table() -> [[u8; 256]; 256] {
    let mut t = [[0; 256]; 256];
    let mut a = 0;
    while a < 256 {
        let mut b = 0;
        while b < 256 {
            t[a][b] = product(a as u8, b as u8);
            b += 1;
        }
        a += 1;
    }
    t
}

#[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
const fn half_table(high: bool) -> [[u8; 16]; 256] {
    let mut t = [[0; 16]; 256];
    let mut a = 0;
    while a < 256 {
        let mut b = 0;
        while b < 16 {
            t[a][b] = product(a as u8, if high { (b << 4) as u8 } else { b as u8 });
            b += 1;
        }
        a += 1;
    }
    t
}

static MUL_TABLE: [[u8; 256]; 256] = full_table();
#[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
static MUL_TABLE_LOW: [[u8; 16]; 256] = half_table(false);
#[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
static MUL_TABLE_HIGH: [[u8; 16]; 256] = half_table(true);

#[inline]
pub(super) fn mul(a: u8, b: u8) -> u8 {
    MUL_TABLE[a as usize][b as usize]
}
#[inline]
pub(super) fn inv(a: u8) -> u8 {
    assert_ne!(a, 0);
    TABLES.1[255 - TABLES.0[a as usize] as usize]
}

#[derive(Clone, Copy, Debug)]
enum Kind {
    Scalar,
    #[cfg(target_arch = "x86_64")]
    Avx2,
    #[cfg(target_arch = "x86_64")]
    Ssse3,
    #[cfg(target_arch = "aarch64")]
    Neon,
}
// Keep the discriminant private: safe callers cannot manufacture a SIMD
// selection that has not passed the platform feature check.
#[derive(Clone, Copy, Debug)]
pub(super) struct Kernel(Kind);

impl Kernel {
    #[cfg(test)]
    pub(super) fn scalar() -> Self {
        Self(Kind::Scalar)
    }

    #[cfg(test)]
    pub(super) fn supported_vectors() -> Vec<Self> {
        let mut available = Vec::new();
        #[cfg(target_arch = "x86_64")]
        {
            if std::is_x86_feature_detected!("avx2") {
                available.push(Self(Kind::Avx2));
            }
            if std::is_x86_feature_detected!("ssse3") {
                available.push(Self(Kind::Ssse3));
            }
        }
        #[cfg(target_arch = "aarch64")]
        if std::arch::is_aarch64_feature_detected!("neon") {
            available.push(Self(Kind::Neon));
        }
        if available.is_empty() {
            available.push(Self::scalar());
        }
        available
    }

    pub(super) fn detect() -> Self {
        #[cfg(target_arch = "x86_64")]
        {
            if std::is_x86_feature_detected!("avx2") {
                return Self(Kind::Avx2);
            }
            if std::is_x86_feature_detected!("ssse3") {
                return Self(Kind::Ssse3);
            }
        }
        #[cfg(target_arch = "aarch64")]
        {
            if std::arch::is_aarch64_feature_detected!("neon") {
                return Self(Kind::Neon);
            }
        }
        Self(Kind::Scalar)
    }

    pub(super) fn label(self) -> &'static str {
        match self.0 {
            Kind::Scalar => "scalar",
            #[cfg(target_arch = "x86_64")]
            Kind::Avx2 => "avx2",
            #[cfg(target_arch = "x86_64")]
            Kind::Ssse3 => "ssse3",
            #[cfg(target_arch = "aarch64")]
            Kind::Neon => "neon",
        }
    }

    #[cfg(target_arch = "x86_64")]
    pub(super) fn supports_fused_encode(self) -> bool {
        matches!(self.0, Kind::Avx2)
    }

    #[inline]
    pub(super) fn apply<const XOR: bool>(self, c: u8, input: &[u8], output: &mut [u8]) {
        // SIMD variants can only be constructed after detect() verifies OS/CPU
        // support. Each imported leaf checks equal length and handles scalar tails.
        match self.0 {
            Kind::Scalar => {
                if XOR {
                    scalar::mul_slice_xor_pure_rust(c, input, output);
                } else {
                    scalar::mul_slice_pure_rust(c, input, output);
                }
            }
            #[cfg(target_arch = "x86_64")]
            Kind::Avx2 => unsafe {
                if XOR {
                    x86::avx2::rust_avx2_mul_slice_xor(c, input, output);
                } else {
                    x86::avx2::rust_avx2_mul_slice(c, input, output);
                }
            },
            #[cfg(target_arch = "x86_64")]
            Kind::Ssse3 => unsafe {
                if XOR {
                    x86::ssse3::rust_ssse3_mul_slice_xor(c, input, output);
                } else {
                    x86::ssse3::rust_ssse3_mul_slice(c, input, output);
                }
            },
            #[cfg(target_arch = "aarch64")]
            Kind::Neon => unsafe {
                if XOR {
                    aarch64::neon::rust_neon_mul_slice_xor(c, input, output);
                } else {
                    aarch64::neon::rust_neon_mul_slice(c, input, output);
                }
            },
        }
    }
}
