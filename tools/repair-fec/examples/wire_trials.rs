//! Deterministic packet-erasure exercise of actual wire frames, not a network
//! throughput benchmark. All ordinary repairs are sent before optional parity.
use qtcp_repair_fec_experiment::{
    Budget, Goals, Redundancy,
    wire::{Receiver, encode_group, plan_wire},
};

fn erased(state: &mut u64, loss: f64) -> bool {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    ((*state >> 11) as f64 / ((1u64 << 53) as f64)) < loss
}
fn main() {
    const K: usize = 10;
    let mut args = std::env::args().skip(1);
    let target = args
        .next()
        .map(|s| s.parse::<f64>().expect("success probability"));
    let n = args
        .next()
        .map(|s| s.parse::<usize>().expect("trial count"))
        .unwrap_or(20_000);
    assert!(n > 0);
    const PAYLOAD: usize = 1200;
    let loss = 0.1;
    let data: Vec<Vec<u8>> = (0..K)
        .map(|i| (0..PAYLOAD).map(|j| (i * 43 + j * 71) as u8).collect())
        .collect();
    let sources: Vec<_> = data
        .iter()
        .enumerate()
        .map(|(i, x)| ((i * 1500) as u64, x.as_slice()))
        .collect();
    let goals = target
        .map(|p| Goals::from_group_success(p).unwrap())
        .unwrap_or(Goals {
            group_failure: 0.01,
            head_failure: 0.001,
        });
    let plan = plan_wire(
        loss,
        goals,
        &[(PAYLOAD, PAYLOAD + 40); K],
        1500,
        56,
        Budget {
            extra_packets: 20,
            extra_wire_bytes: 30_000,
        },
    )
    .unwrap();
    let Redundancy::ClassicGf8 {
        parity,
        head_copies,
    } = plan.redundancy
    else {
        panic!("expected FEC")
    };
    let frames = encode_group(42, &sources, parity as u8, 1500 - 56).unwrap();
    println!(
        "plan: K={K} R={parity} head copies={head_copies}; extra wire bytes={} (ordinary repair budget={} bytes); model group failure={:.4}% head failure={:.4}%",
        plan.extra_wire_bytes,
        K * (PAYLOAD + 40),
        100. * plan.group_failure,
        100. * plan.head_failure
    );
    for mut seed in [0x319ba51u64, 0x91fedb1] {
        let initial = seed;
        let mut baseline_group = 0;
        let mut baseline_head = 0;
        let mut failed_group = 0;
        let mut failed_head = 0;
        let mut recovered_bytes = 0;
        for _ in 0..n {
            let mut present: Vec<_> = (0..K).map(|_| !erased(&mut seed, loss)).collect();
            baseline_group += usize::from(present.iter().any(|p| !p));
            baseline_head += usize::from(!present[0]);
            for _ in 0..head_copies {
                if !erased(&mut seed, loss) {
                    present[0] = true;
                }
            }
            let mut rx = Receiver::new(1, 10, 1500 - 56);
            for packet in frames.iter().rev() {
                if !erased(&mut seed, loss) {
                    rx.accept(0, packet, |d| d.offset < K as u64 * 1500)
                        .unwrap();
                }
            }
            if let Some(repaired) = rx
                .recover(1, 42, |s| {
                    let i = (s.offset / 1500) as usize;
                    present[i].then(|| data[i].clone())
                })
                .unwrap()
            {
                for got in repaired {
                    let i = (got.offset / 1500) as usize;
                    assert!(!present[i]);
                    assert_eq!(got.bytes, data[i]);
                    recovered_bytes += got.bytes.len();
                    present[i] = true;
                }
            }
            failed_head += usize::from(!present[0]);
            failed_group += usize::from(present.iter().any(|p| !p));
        }
        println!(
            "seed={initial:x} groups={n} normal first-repair group/head failures={:.3}%/{:.3}%, FEC={:.4}%/{:.4}%, recovered={recovered_bytes} bytes verified",
            100. * baseline_group as f64 / n as f64,
            100. * baseline_head as f64 / n as f64,
            100. * failed_group as f64 / n as f64,
            100. * failed_head as f64 / n as f64
        );
    }
}
