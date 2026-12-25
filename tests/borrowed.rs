use fec::{Backend, FecError, FixedFec};

#[test]
fn borrowed_parity_and_recovery_match_owned_buffers() {
    for (mode, k, r, width) in [
        (Backend::LocalClassic, 17, 4, 1350),
        (Backend::LocalClassic, 48, 12, 1350),
        (Backend::LocalLeopard8, 24, 6, 1350),
        (Backend::LocalLeopard8, 48, 12, 1350),
        (Backend::LocalLeopard16, 48, 12, 1350),
        (Backend::LocalLeopard16, 200, 50, 1350),
    ] {
        let f = FixedFec::new(mode, k, r, width).unwrap();
        let w = f.width();
        let mut owned = vec![vec![0; w]; k + r];
        for (i, shard) in owned[..k].iter_mut().enumerate() {
            for (j, x) in shard.iter_mut().enumerate() {
                *x = (i * 13 + j * 7 + i * j) as u8;
            }
        }
        let mut borrowed = owned.clone();
        f.encode(&mut owned).unwrap();
        {
            let mut v: Vec<_> = borrowed.iter_mut().map(Vec::as_mut_slice).collect();
            assert!(f.encode_borrowed(&mut v).unwrap());
        }
        assert_eq!(borrowed, owned);
        let mut mask = vec![1; k + r];
        for i in [1, 3, k + r - 1] {
            mask[i] = 0;
            borrowed[i].fill(0x5a);
        }
        let before = borrowed.clone();
        let mut v: Vec<_> = borrowed.iter_mut().map(Vec::as_mut_slice).collect();
        let supported = f.recover_borrowed(&mut v, &mask).unwrap();
        if mode == Backend::LocalLeopard8 && !local_leopard() {
            assert!(!supported);
            assert_eq!(borrowed, before);
        } else {
            assert!(supported);
            assert_eq!(&borrowed[..k], &owned[..k]);
            assert_eq!(&borrowed[k..], &before[k..]);
        }
    }
}

fn local_leopard() -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        std::is_x86_feature_detected!("avx2") && !std::is_x86_feature_detected!("gfni")
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        false
    }
}

#[test]
fn borrowed_validation_does_not_write_on_failure() {
    let f = FixedFec::new(Backend::LocalClassic, 3, 1, 64).unwrap();
    let mut data = [[7; 64]; 4];
    let mut v: Vec<_> = data.iter_mut().map(|v| &mut v[..]).collect();
    assert_eq!(
        f.recover_borrowed(&mut v, &[0, 0, 1, 1]),
        Err(FecError::InsufficientShards {
            present: 2,
            required: 3
        })
    );
    assert_eq!(
        f.recover_borrowed(&mut v, &[1]),
        Err(FecError::InvalidBuffers)
    );
    assert_eq!(data, [[7; 64]; 4]);
}

#[test]
fn heavy_leopard8_can_fall_back_without_mutating_caller_memory() {
    let f = FixedFec::new(Backend::LocalLeopard8, 48, 24, 512).unwrap();
    let mut shards = vec![vec![7; 512]; 72];
    let before = shards.clone();
    let mut mask = [1; 72];
    mask[..21].fill(0);
    let mut views: Vec<_> = shards.iter_mut().map(Vec::as_mut_slice).collect();
    assert!(!f.recover_borrowed(&mut views, &mask).unwrap());
    assert_eq!(shards, before);
}
