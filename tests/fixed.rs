use fec::{Backend, FecError, FixedFec};
use sha2::{Digest, Sha256};

#[test]
fn matches_go_parity_and_recovers_both_data_and_parity_erasures() {
    for line in include_str!("klauspost-v1.12.4-parity.csv").lines().skip(1) {
        let cols: Vec<_> = line.split(',').collect();
        let [k, r, actual, width] = [1, 2, 3, 4].map(|i| cols[i].parse::<usize>().unwrap());
        for b in Backend::ALL
            .iter()
            .copied()
            .filter(|b| !b.leopard16() && b.leopard() == (cols[0] == "leopard8"))
        {
            let c = FixedFec::new(b, k, r, 1350).unwrap();
            assert_eq!(c.width(), width);
            let mut shards = vec![vec![0; width]; k + r];
            for (i, s) in shards.iter_mut().take(actual).enumerate() {
                for (j, v) in s[..1350].iter_mut().enumerate() {
                    *v = ((i * 131 + j * 17 + (i * j) % 251) % 256) as u8;
                }
            }
            c.encode(&mut shards).unwrap();
            let mut digest = Sha256::new();
            for s in &shards[k..] {
                digest.update(s);
            }
            assert_eq!(
                format!("{:x}", digest.finalize()),
                cols[5],
                "{} {k}:{r} actual {actual}",
                b.name()
            );
            // Only a proportional repair prefix is emitted on a short block.
            let emitted = (actual * r).div_ceil(k);
            for dropped in 0..actual {
                let mut damaged: Vec<_> = shards
                    .iter()
                    .enumerate()
                    .map(|(i, v)| (i != dropped && i < k + emitted).then(|| v.clone()))
                    .collect();
                if emitted > 1 {
                    damaged[k] = None;
                }
                c.recover_data(&mut damaged).unwrap_or_else(|e| {
                    panic!(
                        "{} {k}:{r} actual {actual}, erased {dropped}: {e}",
                        b.name()
                    )
                });
                for i in 0..k {
                    assert_eq!(
                        damaged[i].as_deref(),
                        Some(shards[i].as_slice()),
                        "{} {k}:{r} missing {dropped}",
                        b.name()
                    );
                }
            }
        }
    }
}

#[test]
fn refuses_bad_buffers_and_unrecoverable_groups() {
    for &b in Backend::ALL {
        assert!(matches!(
            FixedFec::new(b, usize::MAX, usize::MAX, 1),
            Err(FecError::InvalidProfile)
        ));
        if b.leopard() && !b.leopard16() {
            assert!(matches!(
                FixedFec::new(b, 200, 50, 1350),
                Err(FecError::InvalidProfile)
            ));
        }
        let c = FixedFec::new(b, 12, 3, 1350).unwrap();
        assert_eq!(
            c.encode(&mut vec![vec![0; c.width()]; 14]),
            Err(FecError::InvalidBuffers)
        );
        let mut data = vec![Some(vec![0; c.width()]); 15];
        data[..4].fill(None);
        assert_eq!(
            c.recover_data(&mut data),
            Err(FecError::InsufficientShards {
                present: 11,
                required: 12
            })
        );
    }
}

#[test]
fn leopard_fast_path_matches_fft_at_padding_and_field_boundaries() {
    // Full inputs, short groups, no-op recovery, and erasure sets that leave
    // exactly K survivors. 192:48 is allowed; 193:48 and 200:40 are not.
    for &(k, r) in &[
        (1, 1),
        (1, 7),
        (4, 2),
        (8, 15),
        (12, 3),
        (23, 9),
        (24, 9),
        (32, 32),
        (48, 12),
        (48, 18),
        (96, 24),
        (128, 128),
        (192, 48),
        (255, 1),
    ] {
        for payload in [1, 63, 64, 65, 511, 512, 1023, 1024, 1025, 1350, 2051, 4097] {
            let fast = FixedFec::new(Backend::LocalLeopard8, k, r, payload).unwrap();
            let fft = FixedFec::new(Backend::CelestiaLeopard8, k, r, payload).unwrap();
            let width = fast.width();
            assert_eq!(width, payload.next_multiple_of(64));
            for actual in [k, k.div_ceil(3)] {
                // Missing entries after "actual" are zero data, not smaller geometry.
                let mut encoded = vec![vec![0; width]; k + r];
                for (i, shard) in encoded[..actual].iter_mut().enumerate() {
                    for (j, v) in shard[..payload].iter_mut().enumerate() {
                        *v = (i * 131 + j * 17 + i * j % 251) as u8;
                    }
                }
                let mut other = encoded.clone();
                fast.encode(&mut encoded).unwrap();
                fft.encode(&mut other).unwrap();
                assert!(encoded == other, "{k}:{r}/{payload}, actual {actual}");
                assert!(encoded.iter().all(|s| s[payload..].iter().all(|&v| v == 0)));

                for lost_data in [
                    1,
                    r.div_ceil(3).min(k),
                    20.min(r).min(k),
                    21.min(r).min(k),
                    r.min(k),
                ] {
                    let mut damaged: Vec<_> = encoded.iter().cloned().map(Some).collect();
                    for i in 0..lost_data {
                        damaged[k - 1 - i] = None;
                    }
                    for i in 0..r - lost_data {
                        damaged[k + i] = None;
                    }
                    fast.recover_data(&mut damaged).unwrap();
                    for (a, b) in damaged[..k].iter().zip(&encoded) {
                        assert!(
                            a.as_ref() == Some(b),
                            "{k}:{r}/{payload}, {lost_data} erased"
                        );
                    }
                }
                let mut complete_data: Vec<_> = encoded.iter().cloned().map(Some).collect();
                complete_data[k..].fill(None);
                fast.recover_data(&mut complete_data).unwrap();
                assert!(complete_data[k..].iter().all(Option::is_none));
            }
        }
    }
    for &(k, r) in &[(193, 48), (200, 40), (253, 3), (usize::MAX, 3)] {
        assert!(matches!(
            FixedFec::new(Backend::LocalLeopard8, k, r, 1350),
            Err(FecError::InvalidProfile)
        ));
    }
}

#[test]
fn forced_leopard16_matches_go_and_restores_data_only() {
    let vectors = include_str!("klauspost-v1.12.4-leopard16.csv");
    assert_eq!(vectors.lines().count(), 17);
    for line in vectors.lines().skip(1) {
        let columns: Vec<_> = line.split(',').collect();
        let [k, r, actual, payload, width] =
            [0, 1, 2, 3, 4].map(|i| columns[i].parse::<usize>().unwrap());
        let local = FixedFec::new(Backend::LocalLeopard16, k, r, payload).unwrap();
        let reference = FixedFec::new(Backend::CelestiaLeopard16, k, r, payload).unwrap();
        assert_eq!(local.width(), width);
        let mut text = vec![vec![0; width]; k + r];
        for (i, shard) in text[..actual].iter_mut().enumerate() {
            for (j, v) in shard[..payload].iter_mut().enumerate() {
                *v = (i * 131 + j * 17 + i * j % 251) as u8;
            }
        }
        let mut other = text.clone();
        local.encode(&mut text).unwrap();
        reference.encode(&mut other).unwrap();
        assert!(text == other, "{k}:{r}/{payload} actual {actual}");
        let mut hash = Sha256::new();
        for v in &text[k..] {
            hash.update(v);
        }
        assert_eq!(
            format!("{:x}", hash.finalize()),
            columns[5],
            "{k}:{r} actual {actual}"
        );

        let complete = text.iter().cloned().map(Some).collect::<Vec<_>>();
        // Up to R erased shards leaves exactly K survivors. Includes parity
        // loss, and for redundant geometries can erase all original data.
        for missing in [1, r.div_ceil(3).min(k), r.min(k)] {
            let mut damaged = complete.clone();
            damaged[..missing].fill(None);
            damaged[k..k + (r - missing)].fill(None);
            local.recover_data(&mut damaged).unwrap();
            assert_eq!(&damaged[..k], &complete[..k], "{k}:{r} missing {missing}");
            assert!(damaged[k..k + (r - missing)].iter().all(Option::is_none));
        }
        // Only the actual group is populated; emit just the repair prefix.
        // Restore an arbitrary nonzero shard, not just a padded zero.
        let emitted = (actual * r).div_ceil(k);
        let mut short = complete.clone();
        short[k + emitted..].fill(None);
        short[actual - 1] = None;
        local.recover_data(&mut short).unwrap();
        assert_eq!(short[actual - 1], complete[actual - 1]);

        let mut untouched = complete;
        untouched[k..].fill(None);
        local.recover_data(&mut untouched).unwrap();
        assert!(untouched[k..].iter().all(Option::is_none));
    }
}

#[test]
fn leopard16_boundary_and_wire_identity() {
    for b in [Backend::LocalLeopard16, Backend::CelestiaLeopard16] {
        for (k, r) in [
            (65_535, 1),
            (32_768, 32_768),
            (65_472, 63),
            (200, 50),
            (512, 96),
        ] {
            assert!(FixedFec::new(b, k, r, 1).is_ok(), "{b:?} {k}:{r}");
        }
        for (k, r) in [
            (65_536, 1),
            (32_769, 32_768),
            (65_473, 63),
            (1, 65_536),
            (1, usize::MAX),
        ] {
            assert!(
                matches!(FixedFec::new(b, k, r, 1), Err(FecError::InvalidProfile)),
                "{b:?} {k}:{r}"
            );
        }
        let c = FixedFec::new(b, 48, 12, 65).unwrap();
        let mut malformed = vec![Some(vec![0; c.width()]); 60];
        malformed[2] = None;
        malformed[48].as_mut().unwrap().pop();
        assert_eq!(
            c.recover_data(&mut malformed),
            Err(FecError::InvalidBuffers)
        );
    }
    let c8 = FixedFec::new(Backend::LocalLeopard8, 12, 3, 1350).unwrap();
    let c16 = FixedFec::new(Backend::LocalLeopard16, 12, 3, 1350).unwrap();
    let mut a: Vec<Vec<u8>> = (0..15)
        .map(|i| {
            (0..1408)
                .map(|j| (i * 131 + j * 17 + i * j % 251) as u8)
                .collect()
        })
        .collect();
    let mut b = a.clone();
    c8.encode(&mut a).unwrap();
    c16.encode(&mut b).unwrap();
    assert_eq!(&a[..12], &b[..12]);
    assert!(a[12..] != b[12..]);
}

#[test]
fn leopard16_wide_multistripe_reuses_scratch() {
    let (k, r) = (200, 40);
    // Width alternates between partial and full stripes; stale scratch
    // and padding rows must not leak into later calls.
    for payload in [8193, 513, 5601] {
        let fast = FixedFec::new(Backend::LocalLeopard16, k, r, payload).unwrap();
        let ctl = FixedFec::new(Backend::CelestiaLeopard16, k, r, payload).unwrap();
        let w = fast.width();
        let mut data: Vec<Vec<u8>> = (0..k + r)
            .map(|i| {
                (0..w)
                    .map(|j| {
                        if j < payload {
                            (i * 131 + j * 17 + i * j % 251) as u8
                        } else {
                            0
                        }
                    })
                    .collect()
            })
            .collect();
        let mut check = data.clone();
        fast.encode(&mut data).unwrap();
        ctl.encode(&mut check).unwrap();
        assert!(data == check);
        let mut damaged: Vec<_> = data.iter().cloned().map(Some).collect();
        for i in [2, 23, 48, 94, 121, 171, k - 1, k, k + 8] {
            damaged[i] = None;
        }
        fast.recover_data(&mut damaged).unwrap();
        assert!(
            data[..k]
                .iter()
                .zip(&damaged)
                .all(|(src, dst)| dst.as_ref() == Some(src))
        );
    }
}
