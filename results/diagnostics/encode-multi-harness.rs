use sha2::{Digest, Sha256};
use std::{hint::black_box, time::Instant};

fn main() {
    let reverse = std::env::args().any(|s| s == "--reverse");
    for (k, r) in [(12, 3), (24, 6), (48, 12), (96, 24), (192, 48), (200, 40)] {
        let n = (524_288usize / (k * r)).clamp(64, 8192);
        for w in [512, 1024, 1200, 1344, 1350, 1376, 1408] {
            let a = fec_classic_reference::Codec::new(k, r, w).unwrap();
            let b = fec_classic::Codec::new(k, r, w).unwrap();
            let mut x: Vec<Vec<u8>> = (0..k + r)
                .map(|i| {
                    (0..w)
                        .map(|j| ((i * 131 + j * 17 + i * j % 251) % 256) as u8)
                        .collect()
                })
                .collect();
            let mut y = x.clone();
            a.encode(&mut x).unwrap();
            b.encode(&mut y).unwrap();
            assert_eq!(x, y);
            for new in [reverse, !reverse] {
                let mut call = || {
                    if new {
                        b.encode(black_box(&mut y)).unwrap()
                    } else {
                        a.encode(black_box(&mut x)).unwrap()
                    }
                };
                for _ in 0..32 {
                    call()
                }
                let t = Instant::now();
                for _ in 0..n {
                    call()
                }
                let ns = t.elapsed().as_nanos() as f64 / n as f64;
                let mut h = Sha256::new();
                let encoded = if new { &y } else { &x };
                for s in &encoded[k..] {
                    h.update(s);
                }
                println!(
                    "{k},{r},{w},{n},{},{ns:.1},{:x}",
                    if new { "new" } else { "c5b9ced" },
                    h.finalize()
                );
            }
        }
    }
}
