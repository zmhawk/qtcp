//! 固定档位的字节级 FEC。无会话、网络、鉴权或自适应副作用。
//!
//! ```
//! use fec::{Backend, FixedFec};
//!
//! let codec = FixedFec::new(Backend::LocalClassic, 4, 2, 3)?;
//! let mut shards = vec![vec![0; codec.width()]; 6];
//! shards[0].copy_from_slice(&[1, 2, 3]);
//! codec.encode(&mut shards)?;
//! let mut received: Vec<_> = shards.into_iter().map(Some).collect();
//! received[0] = None;
//! codec.recover_data(&mut received)?;
//! assert_eq!(received[0].as_deref(), Some(&[1, 2, 3][..]));
//! # Ok::<(), fec::FecError>(())
//! ```
#![forbid(unsafe_code)]
use leopard_codec::{Gf8, Gf16, Leopard};
#[cfg(feature = "rustfs-backends")]
use rustfs_erasure_codec::{CodecFamily, CodecOptions, galois_8::ReedSolomon as RustfsRs};
use std::fmt;

pub const MAX_DATA_BYTES: usize = 1 << 20;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Backend {
    LocalClassic,
    #[cfg(feature = "rustfs-backends")]
    RustfsClassic,

    #[cfg(feature = "rustfs-backends")]
    RustfsLeopard8,
    CelestiaLeopard8,
    LocalLeopard8,
    LocalLeopard16,
    CelestiaLeopard16,
}

impl Backend {
    pub const ALL: &'static [Self] = &[
        Self::LocalClassic,
        #[cfg(feature = "rustfs-backends")]
        Self::RustfsClassic,
        #[cfg(feature = "rustfs-backends")]
        Self::RustfsLeopard8,
        Self::CelestiaLeopard8,
        Self::LocalLeopard8,
        Self::LocalLeopard16,
        Self::CelestiaLeopard16,
    ];

    pub const fn name(self) -> &'static str {
        match self {
            Self::LocalClassic => "fec-local-classic",
            #[cfg(feature = "rustfs-backends")]
            Self::RustfsClassic => "rustfs-classic",

            #[cfg(feature = "rustfs-backends")]
            Self::RustfsLeopard8 => "rustfs-leopard8",
            Self::CelestiaLeopard8 => "celestia-leopard8",
            Self::LocalLeopard8 => "fec-local-leopard8",
            Self::LocalLeopard16 => "fec-local-leopard16",
            Self::CelestiaLeopard16 => "celestia-leopard16",
        }
    }

    pub const fn leopard(self) -> bool {
        match self {
            #[cfg(feature = "rustfs-backends")]
            Self::RustfsLeopard8 => true,
            Self::CelestiaLeopard8
            | Self::LocalLeopard8
            | Self::LocalLeopard16
            | Self::CelestiaLeopard16 => true,
            _ => false,
        }
    }

    pub const fn leopard16(self) -> bool {
        matches!(self, Self::LocalLeopard16 | Self::CelestiaLeopard16)
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum FecError {
    InvalidProfile,
    InvalidBuffers,
    InsufficientShards { present: usize, required: usize },
    Backend(String),
}
impl fmt::Display for FecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidProfile => f.write_str("invalid fixed FEC profile"),
            Self::InvalidBuffers => f.write_str("invalid FEC shard count or width"),
            Self::InsufficientShards { present, required } => {
                write!(f, "need {required} shards, only {present} available")
            }
            Self::Backend(e) => f.write_str(e),
        }
    }
}
impl std::error::Error for FecError {}

enum Codec {
    Local(fec_classic::Codec),
    #[cfg(feature = "rustfs-backends")]
    Rustfs(Box<RustfsRs>),

    Celestia(Leopard<Gf8>),
    Celestia16(Leopard<Gf16>),
    Local16(Box<fec_leopard16::Codec>),
    #[cfg(target_arch = "x86_64")]
    LocalLeopard {
        local: Box<fec_classic::LeopardPlan>,
        fallback: Leopard<Gf8>,
    },
}

/// 每个实例的 (后端, k, r, 宽度) 不可变。接收者必须事先知道同一 profile。
pub struct FixedFec {
    codec: Codec,
    k: usize,
    r: usize,
    width: usize,
}

fn codec_error(e: impl fmt::Display) -> FecError {
    FecError::Backend(e.to_string())
}

impl FixedFec {
    /// `payload` 为每个数据分片的固定字节数。Leopard 所需填充在 width 中体现。
    pub fn new(backend: Backend, k: usize, r: usize, payload: usize) -> Result<Self, FecError> {
        let max = if backend.leopard16() { 65536 } else { 256 };
        if k == 0
            || r == 0
            || payload == 0
            || payload > MAX_DATA_BYTES
            || k.checked_add(r).is_none_or(|n| n > max)
            || (backend.leopard() && k + r.next_power_of_two() > max)
        {
            return Err(FecError::InvalidProfile);
        }
        let width = if backend.leopard() {
            payload.next_multiple_of(64)
        } else {
            payload
        };
        #[cfg(target_arch = "x86_64")]
        if backend == Backend::LocalLeopard8 {
            let fft = Leopard::<Gf8>::new(k, r).map_err(codec_error)?;
            if let Some(plan) =
                fec_classic::LeopardPlan::new(k, r, width, |shards| fft.encode(shards).ok())
            {
                return Ok(Self {
                    codec: Codec::LocalLeopard {
                        local: Box::new(plan),
                        fallback: fft,
                    },
                    k,
                    r,
                    width,
                });
            }
        }
        let codec = match backend {
            Backend::LocalClassic => {
                Codec::Local(fec_classic::Codec::new(k, r, width).map_err(codec_error)?)
            }
            #[cfg(feature = "rustfs-backends")]
            Backend::RustfsClassic | Backend::RustfsLeopard8 => {
                let family = if backend.leopard() {
                    CodecFamily::LeopardGF8
                } else {
                    CodecFamily::Classic
                };
                let options = CodecOptions::builder()
                    .codec_family(family)
                    .inversion_cache(false)
                    .max_parallel_jobs(1)
                    .build();
                Codec::Rustfs(Box::new(
                    RustfsRs::with_options(k, r, options).map_err(codec_error)?,
                ))
            }

            Backend::LocalLeopard16 => Codec::Local16(Box::new(
                fec_leopard16::Codec::new(k, r, width).map_err(codec_error)?,
            )),
            Backend::CelestiaLeopard16 => {
                Codec::Celestia16(Leopard::new(k, r).map_err(codec_error)?)
            }
            Backend::LocalLeopard8 | Backend::CelestiaLeopard8 => {
                Codec::Celestia(Leopard::new(k, r).map_err(codec_error)?)
            }
        };
        Ok(Self { codec, k, r, width })
    }

    pub const fn width(&self) -> usize {
        self.width
    }

    /// 前 k 片为原数据（末尾补零），后 r 片为已分配的校验输出。
    pub fn encode(&self, shards: &mut [Vec<u8>]) -> Result<(), FecError> {
        if shards.len() != self.k + self.r || shards.iter().any(|s| s.len() != self.width) {
            return Err(FecError::InvalidBuffers);
        }
        match &self.codec {
            Codec::Local(c) => c.encode(shards).map_err(codec_error),
            #[cfg(feature = "rustfs-backends")]
            Codec::Rustfs(c) => c.encode(shards).map_err(codec_error),

            Codec::Celestia(c) => c.encode(shards).map_err(codec_error),
            Codec::Celestia16(c) => c.encode(shards).map_err(codec_error),
            Codec::Local16(c) => c.encode(shards).map_err(codec_error),
            #[cfg(target_arch = "x86_64")]
            Codec::LocalLeopard { local, fallback } => {
                if local.has_encoder() {
                    local.encode(shards).map_err(codec_error)
                } else {
                    fallback.encode(shards).map_err(codec_error)
                }
            }
        }
    }

    /// FEC directly over caller-owned shards. Returns false without writing if
    /// this backend has no borrowed encode entry point.
    pub fn encode_borrowed(&self, shards: &mut [&mut [u8]]) -> Result<bool, FecError> {
        if shards.len() != self.k + self.r || shards.iter().any(|s| s.len() != self.width) {
            return Err(FecError::InvalidBuffers);
        }
        match &self.codec {
            Codec::Local(c) => c.encode(shards).map_err(codec_error)?,
            Codec::Local16(c) => c.encode(shards).map_err(codec_error)?,
            Codec::Celestia(c) => c.encode(shards).map_err(codec_error)?,
            Codec::Celestia16(c) => c.encode(shards).map_err(codec_error)?,
            #[cfg(target_arch = "x86_64")]
            Codec::LocalLeopard { local, fallback } => {
                if local.has_encoder() {
                    local.encode(shards).map_err(codec_error)?;
                } else {
                    fallback.encode(shards).map_err(codec_error)?;
                }
            }
            #[cfg(feature = "rustfs-backends")]
            Codec::Rustfs(_) => return Ok(false),
        }
        Ok(true)
    }

    /// Nonzero mask entries are surviving shards. Only erased data slots are
    /// written. Returns false without writing when the backend needs its owned
    /// fallback. This does not validate content or restore parity.
    pub fn recover_borrowed(
        &self,
        shards: &mut [&mut [u8]],
        present: &[u8],
    ) -> Result<bool, FecError> {
        if shards.len() != self.k + self.r
            || present.len() != shards.len()
            || shards.iter().any(|s| s.len() != self.width)
        {
            return Err(FecError::InvalidBuffers);
        }
        let missing = present[..self.k].iter().filter(|&&s| s == 0).count();
        if missing == 0 {
            return Ok(true);
        }
        let received = present.iter().filter(|&&s| s != 0).count();
        if received < self.k {
            return Err(FecError::InsufficientShards {
                present: received,
                required: self.k,
            });
        }
        let mut inputs = Vec::with_capacity(shards.len());
        let mut outputs = Vec::with_capacity(missing);
        for (i, (slot, &seen)) in shards.iter_mut().zip(present).enumerate() {
            if seen != 0 {
                inputs.push(Some(&slot[..]));
            } else {
                inputs.push(None);
                if i < self.k {
                    outputs.push((i, &mut slot[..]));
                }
            }
        }
        match &self.codec {
            Codec::Local(c) => c.recover_into(&inputs, &mut outputs).map_err(codec_error)?,
            Codec::Local16(c) => c.recover_into(&inputs, &mut outputs).map_err(codec_error)?,
            #[cfg(target_arch = "x86_64")]
            Codec::LocalLeopard { local, .. } if missing <= 20 => {
                local
                    .recover_into(&inputs, &mut outputs)
                    .map_err(codec_error)?;
            }
            _ => return Ok(false),
        }
        Ok(true)
    }

    /// None 表示擦除。保证恢复缺失的数据，不承诺补齐校验。
    /// 输入只能来自已验证来源；FEC 不认证内容，也不检测错误但未标为擦除的片。
    pub fn recover_data(&self, shards: &mut [Option<Vec<u8>>]) -> Result<(), FecError> {
        if shards.len() != self.k + self.r || shards.iter().flatten().any(|s| s.len() != self.width)
        {
            return Err(FecError::InvalidBuffers);
        }
        if shards[..self.k].iter().all(Option::is_some) {
            return Ok(());
        }
        let present = shards.iter().filter(|s| s.is_some()).count();
        if present < self.k {
            return Err(FecError::InsufficientShards {
                present,
                required: self.k,
            });
        }
        match &self.codec {
            Codec::Local(c) => c.recover_data(shards).map_err(codec_error),
            #[cfg(feature = "rustfs-backends")]
            Codec::Rustfs(c) => c.reconstruct_data(shards).map_err(codec_error),

            #[cfg(target_arch = "x86_64")]
            Codec::LocalLeopard { local, fallback } => {
                let missing_data = shards[..self.k].iter().filter(|s| s.is_none()).count();
                // Interpolating many rows loses to the bounded FFT workload.
                if missing_data <= 20 {
                    local.recover_data(shards).map_err(codec_error)
                } else {
                    recover_celestia(shards, |buffers| fallback.reconstruct(buffers))
                }
            }
            Codec::Celestia(c) => recover_celestia(shards, |buffers| c.reconstruct(buffers)),
            Codec::Celestia16(c) => recover_celestia(shards, |buffers| c.reconstruct(buffers)),
            Codec::Local16(c) => c.recover_data(shards).map_err(codec_error),
        }
    }
}

fn recover_celestia(
    shards: &mut [Option<Vec<u8>>],
    recover: impl FnOnce(&mut [Vec<u8>]) -> Result<(), leopard_codec::LeopardError>,
) -> Result<(), FecError> {
    // The upstream API marks erasures with empty vectors and also repairs parity.
    let mut buffers: Vec<_> = shards
        .iter_mut()
        .map(|s| s.take().unwrap_or_default())
        .collect();
    let result = recover(&mut buffers).map_err(codec_error);
    for (slot, buf) in shards.iter_mut().zip(buffers) {
        *slot = (!buf.is_empty()).then_some(buf);
    }
    result
}

#[cfg(all(test, target_arch = "x86_64"))]
mod tests {
    use super::*;

    #[test]
    fn local_leopard_selects_measured_paths_and_preserves_fallbacks() {
        use std::is_x86_feature_detected as feature;
        if !feature!("avx2") || feature!("gfni") {
            return;
        }
        let fast = FixedFec::new(Backend::LocalLeopard8, 48, 12, 1350).unwrap();
        assert!(matches!(fast.codec, Codec::LocalLeopard {local, ..} if local.has_encoder()));
        let small = FixedFec::new(Backend::LocalLeopard8, 24, 6, 1350).unwrap();
        assert!(matches!(small.codec, Codec::LocalLeopard {local, ..} if !local.has_encoder()));
        let too_wide = FixedFec::new(Backend::LocalLeopard8, 48, 12, 4097).unwrap();
        assert!(matches!(too_wide.codec, Codec::Celestia(_)));
    }
}
