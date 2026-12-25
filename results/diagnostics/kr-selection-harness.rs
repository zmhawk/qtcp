//! Temporary Cargo binary with a path dependency to this repository's `fec`.
use fec::{Backend, FecError, FixedFec};
use std::{hint::black_box, time::Instant};

const PROFILES: &[(usize, usize)] = &[(12, 3), (24, 9), (48, 12), (96, 24), (192, 48)];
const GRID: &[(usize, usize)] = &[
    (8, 1),
    (8, 2),
    (8, 4),
    (12, 2),
    (12, 3),
    (12, 6),
    (24, 3),
    (24, 6),
    (24, 9),
    (48, 6),
    (48, 12),
    (48, 18),
    (96, 12),
    (96, 24),
    (96, 36),
    (192, 24),
    (192, 36),
    (192, 48),
    (200, 40),
    (200, 50),
    (256, 64),
];
const WIDTHS: &[usize] = &[64, 256, 512, 1200, 1350, 1408, 4096];
const BACKENDS: &[Backend] = &[
    Backend::LocalClassic,
    Backend::LocalLeopard8,
    Backend::LocalLeopard16,
];

fn masks(k: usize, r: usize, m: usize, p: usize, count: usize) -> Vec<Vec<usize>> {
    // Fix both counts, vary positions with a single common deterministic trace.
    let mut state =
        0x8f77_b0ae_f623_4dd9 ^ ((k as u64) << 32) ^ ((r as u64) << 16) ^ ((m * 256 + p) as u64);
    fn choose(state: &mut u64, n: usize, how_many: usize, offset: usize, output: &mut Vec<usize>) {
        let mut pool: Vec<_> = (offset..offset + n).collect();
        for i in 0..how_many {
            *state ^= *state << 13;
            *state ^= *state >> 7;
            *state ^= *state << 17;
            pool.swap(i, i + (*state as usize) % (n - i));
            output.push(pool[i]);
        }
    }
    (0..count)
        .map(|_| {
            let mut out = Vec::with_capacity(m + p);
            choose(&mut state, k, m, 0, &mut out);
            choose(&mut state, r, p, k, &mut out);
            out
        })
        .collect()
}

fn main() {
    let grid = std::env::args().nth(1).is_some_and(|s| s == "--grid");
    let profiles = if grid { GRID } else { PROFILES };
    let widths = if grid { &[1350][..] } else { WIDTHS };
    println!(
        "k,r,payload_bytes,shard_bytes,lost_data,lost_repair,round,method,backend,groups,ns_group"
    );
    for &(k, r) in profiles {
        let light = r / 4;
        let medium = r / 2;
        let heavy = r - light;
        let mut patterns = vec![(1, 0), (medium, 0), (heavy, 0), (medium, r - medium)];
        if grid {
            // Every missing-data count for small repair budgets; larger groups
            // keep both the sparse path and the polynomial/FFT regime sampled.
            patterns = if r <= 18 {
                (1..=r.min(k)).map(|m| (m, 0)).collect()
            } else {
                [1, 2, 3, 4, 6, 8, 12, r / 2, 3 * r / 4, r - 1, r]
                    .into_iter()
                    .map(|m| (m, 0))
                    .collect()
            };
            if matches!((k, r), (24, 9) | (48, 12) | (96, 24)) {
                patterns.extend([(1, r - 1), (r / 2, r - r / 2)]);
            }
        }
        patterns.sort_unstable();
        patterns.dedup();
        for &w in widths {
            let enc_n = if k <= 48 { 1536 } else { 384 };
            let rec_n = if grid {
                if k <= 48 { 384 } else { 128 }
            } else if k <= 48 {
                512
            } else {
                128
            };
            let traces: Vec<_> = patterns
                .iter()
                .map(|&(m, p)| masks(k, r, m, p, rec_n))
                .collect();
            for round in 0..3 {
                for i in 0..BACKENDS.len() {
                    let b = BACKENDS[(i + round) % BACKENDS.len()];
                    let c = match FixedFec::new(b, k, r, w) {
                        Ok(x) => x,
                        Err(FecError::InvalidProfile) if grid => {
                            if round == 0 {
                                eprintln!("unsupported {},{k},{r}", b.name());
                            }
                            continue;
                        }
                        Err(e) => panic!("cannot construct {b:?} {k}:{r}: {e}"),
                    };
                    let mut s = vec![vec![0; c.width()]; k + r];
                    for (j, row) in s.iter_mut().take(k).enumerate() {
                        for (x, byte) in row[..w].iter_mut().enumerate() {
                            *byte = ((j * 131 + x * 17 + (j * x) % 251) % 256) as u8;
                        }
                    }
                    for _ in 0..32 {
                        c.encode(&mut s).unwrap();
                    }
                    let t = Instant::now();
                    for _ in 0..enc_n {
                        c.encode(black_box(&mut s)).unwrap();
                    }
                    println!(
                        "{k},{r},{w},{},0,0,{round},encode,{},{enc_n},{:.1}",
                        c.width(),
                        b.name(),
                        t.elapsed().as_nanos() as f64 / enc_n as f64
                    );
                    for (&(m, p), trace) in patterns.iter().zip(&traces) {
                        let mut elapsed = 0u128;
                        for gone in trace {
                            let mut in_buf: Vec<_> = s.iter().cloned().map(Some).collect();
                            for &j in gone {
                                in_buf[j] = None;
                            }
                            let t = Instant::now();
                            c.recover_data(black_box(&mut in_buf)).unwrap();
                            elapsed += t.elapsed().as_nanos();
                            for &j in gone.iter().filter(|&&j| j < k) {
                                assert_eq!(
                                    in_buf[j].as_deref(),
                                    Some(s[j].as_slice()),
                                    "{b:?} {k}:{r}/{w}/{m}/{p}"
                                );
                            }
                        }
                        println!(
                            "{k},{r},{w},{},{m},{p},{round},recover,{},{rec_n},{:.1}",
                            c.width(),
                            b.name(),
                            elapsed as f64 / rec_n as f64
                        );
                    }
                }
            }
        }
    }
}
