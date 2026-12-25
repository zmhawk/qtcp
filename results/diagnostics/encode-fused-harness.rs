use std::{hint::black_box, time::Instant};
fn main() {
    let n = 1024;
    println!("k,r,width,round,variant,ns_group");
    for (k, r) in [
        (12, 3),
        (24, 6),
        (24, 9),
        (48, 9),
        (48, 12),
        (96, 24),
        (192, 48),
        (200, 40),
    ] {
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
            assert_eq!(x, y, "{k}:{r}/{w}");
            for round in 0..3 {
                for idx in 0..2 {
                    let new = (idx == 0) ^ (round == 1);
                    if new {
                        for _ in 0..32 {
                            b.encode(&mut y).unwrap();
                        }
                    } else {
                        for _ in 0..32 {
                            a.encode(&mut x).unwrap();
                        }
                    }
                    let t = Instant::now();
                    if new {
                        for _ in 0..n {
                            b.encode(black_box(&mut y)).unwrap();
                        }
                    } else {
                        for _ in 0..n {
                            a.encode(black_box(&mut x)).unwrap();
                        }
                    }
                    println!(
                        "{k},{r},{w},{round},{},{:.1}",
                        if new { "fused" } else { "original" },
                        t.elapsed().as_nanos() as f64 / n as f64
                    );
                }
            }
        }
    }
}
