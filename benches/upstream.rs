//! Reproducible fixed profiles. Correctness checks and erasure setup stay outside CPU timers.
use fec::{Backend, FecError, FixedFec};
use leopard_codec::{Gf8, Gf16, Leopard};
use rustfs_erasure_codec::{CodecFamily, CodecOptions, galois_8::ReedSolomon as Rustfs};
use std::{hint::black_box, time::Instant};

const PAYLOAD: usize = 1350;
const PROFILES: &[(usize, usize)] = &[
    (12, 3),
    (24, 6),
    (24, 9),
    (48, 9),
    (48, 12),
    (48, 18),
    (96, 18),
    (96, 24),
    (192, 48),
    (200, 40),
];

const GF16_PROFILES: &[(usize, usize)] = &[
    (12, 3),
    (48, 12),
    (96, 24),
    (192, 48),
    (200, 40),
    (200, 50),
    (224, 56),
    (256, 64),
    (288, 48),
    (512, 96),
];

#[derive(Clone, Copy, Debug)]
enum Candidate {
    Library(Backend),
    Direct(Backend),
    Sia,
}

impl Candidate {
    fn name(self) -> &'static str {
        match self {
            Self::Library(b) => b.name(), // retain stable IDs for older CSV readers
            Self::Direct(Backend::LocalClassic) => "upstream-rustfs-classic",
            #[cfg(feature = "rustfs-backends")]
            Self::Direct(Backend::RustfsClassic) => "upstream-rustfs-classic",
            #[cfg(feature = "rustfs-backends")]
            Self::Direct(Backend::RustfsLeopard8) => "upstream-rustfs-leopard8",
            Self::Direct(Backend::CelestiaLeopard8 | Backend::LocalLeopard8) => {
                "upstream-celestia-leopard8"
            }
            Self::Direct(Backend::LocalLeopard16 | Backend::CelestiaLeopard16) => {
                "upstream-celestia-leopard16"
            }
            Self::Sia => "sia-classic",
        }
    }
}

// One codec value per measured case; never stored in arrays or copied.
#[allow(clippy::large_enum_variant)]
enum BenchCodec {
    Library(FixedFec),
    DirectRustfs(Box<Rustfs>, usize),
    DirectCelestia(Leopard<Gf8>),
    DirectCelestia16(Leopard<Gf16>),
    Sia(sia_reed_solomon::ReedSolomon),
}

impl BenchCodec {
    fn new(candidate: Candidate, k: usize, r: usize) -> Result<Self, FecError> {
        let fault = |e: &dyn std::fmt::Display| FecError::Backend(e.to_string());
        match candidate {
            Candidate::Library(b) => FixedFec::new(b, k, r, PAYLOAD).map(Self::Library),
            Candidate::Direct(b) => {
                if b.leopard16() {
                    return Leopard::new(k, r)
                        .map(Self::DirectCelestia16)
                        .map_err(|e| fault(&e));
                }
                if b.leopard() && k + r.next_power_of_two() > 256 {
                    return Err(FecError::InvalidProfile);
                }
                if matches!(b, Backend::CelestiaLeopard8 | Backend::LocalLeopard8) {
                    return Leopard::new(k, r)
                        .map(Self::DirectCelestia)
                        .map_err(|e| fault(&e));
                }
                let (family, width) = if b.leopard() {
                    (CodecFamily::LeopardGF8, PAYLOAD.next_multiple_of(64))
                } else {
                    (CodecFamily::Classic, PAYLOAD)
                };
                let options = CodecOptions::builder()
                    .codec_family(family)
                    .inversion_cache(false)
                    .max_parallel_jobs(1)
                    .build();
                Rustfs::with_options(k, r, options)
                    .map(|c| Self::DirectRustfs(Box::new(c), width))
                    .map_err(|e| fault(&e))
            }
            Candidate::Sia => sia_reed_solomon::ReedSolomon::new(k, r)
                .map(Self::Sia)
                .map_err(|e| fault(&e)),
        }
    }

    fn width(&self) -> usize {
        match self {
            Self::Library(c) => c.width(),
            Self::DirectRustfs(_, width) => *width,
            Self::DirectCelestia(_) | Self::DirectCelestia16(_) => PAYLOAD.next_multiple_of(64),
            _ => PAYLOAD,
        }
    }

    fn encode(&self, shards: &mut [Vec<u8>]) -> Result<(), FecError> {
        let fault = |e: &dyn std::fmt::Display| FecError::Backend(e.to_string());
        match self {
            Self::Library(c) => c.encode(shards),
            Self::DirectRustfs(c, _) => c.encode(shards).map_err(|e| fault(&e)),
            Self::DirectCelestia(c) => c.encode(shards).map_err(|e| fault(&e)),
            Self::DirectCelestia16(c) => c.encode(shards).map_err(|e| fault(&e)),
            Self::Sia(c) => c.encode(shards).map_err(|e| fault(&e)),
        }
    }

    fn recover_data(&self, shards: &mut [Option<Vec<u8>>]) -> Result<(), FecError> {
        let fault = |e: &dyn std::fmt::Display| FecError::Backend(e.to_string());
        match self {
            Self::Library(c) => c.recover_data(shards),
            Self::DirectRustfs(c, _) => c.reconstruct_data(shards).map_err(|e| fault(&e)),
            Self::DirectCelestia(c) => recover_celestia(shards, |b| c.reconstruct(b)),
            Self::DirectCelestia16(c) => recover_celestia(shards, |b| c.reconstruct(b)),
            Self::Sia(c) => c.reconstruct_data(shards).map_err(|e| fault(&e)),
        }
    }
}

fn recover_celestia(
    shards: &mut [Option<Vec<u8>>],
    recover: impl FnOnce(&mut [Vec<u8>]) -> Result<(), leopard_codec::LeopardError>,
) -> Result<(), FecError> {
    let mut buffers: Vec<_> = shards
        .iter_mut()
        .map(|s| s.take().unwrap_or_default())
        .collect();
    let result = recover(&mut buffers).map_err(|e| FecError::Backend(e.to_string()));
    for (slot, buf) in shards.iter_mut().zip(buffers) {
        *slot = (!buf.is_empty()).then_some(buf);
    }
    result
}

fn next(state: &mut u64) -> u64 {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    *state
}

fn sample(
    backend: Candidate,
    k: usize,
    r: usize,
    groups: usize,
    loss_bps: u64,
) -> Result<(), FecError> {
    let fec = BenchCodec::new(backend, k, r)?;
    let mut shards = vec![vec![0; fec.width()]; k + r];
    for (i, s) in shards.iter_mut().take(k).enumerate() {
        for (j, v) in s[..PAYLOAD].iter_mut().enumerate() {
            *v = ((i * 131 + j * 17 + (i * j) % 251) % 256) as u8;
        }
    }
    if let Candidate::Library(b) = backend {
        let direct = BenchCodec::new(Candidate::Direct(b), k, r)?;
        assert_eq!(direct.width(), fec.width());
        let mut reference = shards.clone();
        direct.encode(&mut reference)?;
        fec.encode(&mut shards)?;
        assert!(
            reference[k..] == shards[k..],
            "paired parity mismatch ({b:?} {k}:{r})"
        );
    }
    for _ in 0..32 {
        fec.encode(black_box(&mut shards))?;
    }
    let mut enc_samples = Vec::new();
    for _ in 0..5 {
        let t = Instant::now();
        for _ in 0..groups {
            fec.encode(black_box(&mut shards))?;
        }
        enc_samples.push(t.elapsed().as_nanos() as f64 / groups as f64);
    }
    enc_samples.sort_by(f64::total_cmp);

    let mut state = 0xfec0_d16f_7ce9_48a1_u64 ^ ((k as u64) << 16) ^ r as u64;
    let mut failure = 0;
    let mut residual = 0;
    let mut data_missing_total = 0;
    let mut parity_missing_total = 0;
    let mut recoveries = 0;
    let mut decode_ns = 0u128;
    for _ in 0..groups {
        let lost: Vec<_> = (0..k + r)
            .map(|_| next(&mut state) % 10_000 < loss_bps)
            .collect();
        let data_missing = lost[..k].iter().filter(|&&x| x).count();
        let parity_missing = lost[k..].iter().filter(|&&x| x).count();
        data_missing_total += data_missing;
        parity_missing_total += parity_missing;
        if data_missing == 0 {
            continue;
        }
        let mut received: Vec<_> = lost
            .iter()
            .zip(&shards)
            .map(|(&gone, v)| (!gone).then(|| v.clone()))
            .collect();
        if data_missing + parity_missing > r {
            assert!(
                fec.recover_data(&mut received).is_err(),
                "unrecoverable group was accepted"
            );
            failure += 1;
            residual += data_missing;
            continue;
        }
        let t = Instant::now();
        fec.recover_data(black_box(&mut received))?;
        decode_ns += t.elapsed().as_nanos();
        recoveries += 1;
        for (a, b) in received[..k].iter().zip(&shards) {
            assert_eq!(
                a.as_deref(),
                Some(b.as_slice()),
                "wrong recovered bytes ({backend:?} {k}:{r})"
            );
        }
    }
    let enc_ns = enc_samples[2];
    let dec_ns = if recoveries == 0 {
        f64::NAN
    } else {
        decode_ns as f64 / recoveries as f64
    };
    let mib = |ns: f64| ((k * PAYLOAD) as f64 / 1048576.0) * 1e9 / ns;
    println!(
        "{},{k},{r},{PAYLOAD},{},{groups},{},{data_missing_total},{parity_missing_total},{recoveries},{failure},{residual},{:.5},{enc_ns:.1},{dec_ns:.1},{:.2},{:.2}",
        backend.name(),
        fec.width(),
        loss_bps,
        100.0 * residual as f64 / (groups * k) as f64,
        mib(enc_ns),
        mib(dec_ns)
    );
    Ok(())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Cargo bench appends its own --bench marker.
    let raw: Vec<_> = std::env::args()
        .skip(1)
        .filter(|a| a != "--bench")
        .collect();
    let paired = raw.iter().any(|a| a == "--paired");
    let reverse = raw.iter().any(|a| a == "--reverse");
    let gf16 = raw.iter().any(|a| a == "--leopard16");
    let leopard = raw.iter().any(|a| a == "--leopard");
    let classic_trim = raw.iter().any(|a| a == "--classic-trim");
    let mut args = raw.iter().filter(|a| {
        !matches!(
            a.as_str(),
            "--paired" | "--reverse" | "--classic-trim" | "--leopard" | "--leopard16"
        )
    });
    let groups: usize = args.next().map_or(Ok(2048), |v| v.parse())?;
    let loss_bps: u64 = args.next().map_or(Ok(1000), |v| v.parse())?;
    if !(128..=100_000).contains(&groups) || loss_bps > 10_000 || args.next().is_some() {
        return Err("usage: cargo bench --bench upstream -- [groups 128..100000] [loss basis points 0..10000] [--paired | --classic-trim | --leopard | --leopard16] [--reverse]".into());
    }
    println!(
        "backend,k,r,source_bytes,shard_width,groups,loss_bps,data_missing,parity_missing,recovered_groups,failed_groups,residual_data_shards,residual_pct,encode_ns_per_group,decode_ns_per_recovered_group,encode_mib_s,decode_mib_s"
    );
    let mut candidates = Vec::new();
    for &b in Backend::ALL {
        if gf16 != b.leopard16() {
            continue;
        }
        if (classic_trim && b != Backend::LocalClassic) || (leopard && !b.leopard()) {
            continue;
        }
        #[cfg(feature = "rustfs-backends")]
        if b == Backend::RustfsClassic {
            // LocalClassic is the library's Classic RS benchmark. Its pair is
            // already the direct rustfs Classic call; don't benchmark its wrapper too.
            continue;
        }
        if matches!(b, Backend::LocalLeopard8 | Backend::LocalLeopard16) {
            candidates.push(Candidate::Library(b));
            continue;
        }
        let pair = [Candidate::Library(b), Candidate::Direct(b)];
        if reverse && !leopard && !gf16 {
            candidates.extend(pair.into_iter().rev());
        } else {
            candidates.extend(pair);
        }
    }
    if (leopard || gf16) && reverse {
        candidates.reverse();
    }
    if !paired && !classic_trim && !leopard && !gf16 {
        candidates.push(Candidate::Sia);
    }
    let profiles = if gf16 { GF16_PROFILES } else { PROFILES };
    for &(k, r) in profiles {
        for &backend in &candidates {
            if let Err(e) = sample(backend, k, r, groups, loss_bps) {
                if e == FecError::InvalidProfile {
                    eprintln!("skip unsupported geometry {} {k}:{r}", backend.name());
                } else {
                    return Err(e.into());
                }
            }
        }
    }
    Ok(())
}
