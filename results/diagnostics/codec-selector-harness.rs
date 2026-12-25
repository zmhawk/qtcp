use fec::{Backend, FecError, FixedFec};
use std::{hint::black_box, time::Instant};

const BACKENDS: [Backend; 3] = [
    Backend::LocalClassic,
    Backend::LocalLeopard8,
    Backend::LocalLeopard16,
];
const CASES: &[(usize, usize, u32)] = &[
    (8, 2, 100),
    (12, 3, 100),
    (12, 3, 1000),
    (12, 6, 1000),
    (24, 6, 300),
    (24, 9, 1000),
    (48, 6, 100),
    (48, 12, 20),
    (48, 12, 300),
    (48, 12, 1000),
    (48, 18, 1500),
    (96, 24, 300),
    (96, 24, 1000),
    (96, 36, 1500),
    (192, 36, 1000),
    (192, 48, 1500),
    (200, 40, 1000),
    (200, 50, 1500),
    (256, 64, 1000),
];
const W: usize = 1350;
const ROUNDS: usize = 5;

// Independent seeded Bernoulli draws. Same masks for each backend in a round.
fn next(state: &mut u64) -> u32 {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    (*state >> 32) as u32
}
struct Trace {
    lost: Vec<usize>,
    data_holes: usize,
}

fn main() {
    let samples = std::env::args()
        .nth(1)
        .map(|s| s.parse().unwrap())
        .unwrap_or(2048usize);
    assert!(samples > 0);
    println!(
        "k,r,width,loss_bp,round,backend,groups,failed_groups,repaired_groups,residual_data,encode_ns,rx_ns"
    );
    for (case, &(k, r, p)) in CASES.iter().enumerate() {
        for round in 0..ROUNDS {
            let mut state = 0xe382_29dc_9f41_7a6b ^ ((case as u64 + 1) << 24) ^ (round as u64 + 1);
            let trace: Vec<_> = (0..samples)
                .map(|_| {
                    let threshold = (p as u64 * (1u64 << 32)) / 10000;
                    let lost: Vec<_> = (0..k + r)
                        .filter(|_| (next(&mut state) as u64) < threshold)
                        .collect();
                    let data_holes = lost.iter().take_while(|&&i| i < k).count();
                    Trace { lost, data_holes }
                })
                .collect();
            let failed = trace.iter().filter(|t| t.lost.len() > r).count();
            let residual: usize = trace
                .iter()
                .filter(|t| t.lost.len() > r)
                .map(|t| t.data_holes)
                .sum();
            let repaired = trace
                .iter()
                .filter(|t| t.data_holes > 0 && t.lost.len() <= r)
                .count();
            for i in 0..BACKENDS.len() {
                let b = BACKENDS[(i + round + case) % BACKENDS.len()];
                let c = match FixedFec::new(b, k, r, W) {
                    Ok(c) => c,
                    Err(FecError::InvalidProfile) => continue,
                    Err(e) => panic!("{b:?} {k}:{r}: {e}"),
                };
                let mut shards = vec![vec![0; c.width()]; k + r];
                let mut payload_seed = 0x97fa_8466_30aa_edd1;
                for shard in &mut shards[..k] {
                    for byte in &mut shard[..W] {
                        *byte = next(&mut payload_seed) as u8;
                    }
                }
                for _ in 0..48 {
                    c.encode(&mut shards).unwrap();
                }
                let t = Instant::now();
                for _ in 0..samples {
                    c.encode(black_box(&mut shards)).unwrap();
                }
                let encode_ns = t.elapsed().as_nanos() as f64 / samples as f64;
                let mut rx_ns = 0;
                for sample in &trace {
                    if sample.data_holes == 0 || sample.lost.len() > r {
                        continue;
                    }
                    let mut input: Vec<_> = shards.iter().cloned().map(Some).collect();
                    for &idx in &sample.lost {
                        input[idx] = None;
                    }
                    let t = Instant::now();
                    c.recover_data(black_box(&mut input)).unwrap();
                    rx_ns += t.elapsed().as_nanos();
                    for &idx in &sample.lost[..sample.data_holes] {
                        assert_eq!(input[idx].as_deref(), Some(shards[idx].as_slice()));
                    }
                }
                let rx_ns = rx_ns as f64 / samples as f64;
                println!(
                    "{k},{r},{W},{p},{round},{},{samples},{failed},{repaired},{residual},{encode_ns:.1},{rx_ns:.1}",
                    b.name()
                );
            }
        }
    }
}
