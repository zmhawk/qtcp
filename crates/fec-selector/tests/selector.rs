use fec::FixedFec;
use fec_selector::{Backend, Calibration, Config, Error, Selector};

const GRID: &str = include_str!("../../../results/diagnostics/dok-kr-grid.csv");
const HEADER: &str =
    "k,r,payload_bytes,shard_bytes,lost_data,lost_repair,round,method,backend,groups,ns_group\n";

#[test]
fn generates_config_specific_tables_and_uses_actual_budget() {
    let data = Calibration::from_grid_csv(GRID).unwrap();
    let s = Selector::build(Config::default(), &data).unwrap();
    assert_eq!(s.entries(), 7650);
    assert!(s.calibrated_entries() > 0);
    assert_eq!(s.k_bucket(17), Some(16));
    assert_eq!(s.k_bucket(18), Some(20));
    assert_eq!(s.select(17, 5, 1000), Err(Error::OutOfBounds));
    assert_eq!(s.select(0, 0, 1000), Err(Error::OutOfBounds));
    assert_eq!(s.select(3, 0, 1000), Ok(None));
    let custom = Selector::build(
        Config {
            max_k: 17,
            max_repair_bp: 3500,
            loss_centers_bp: &[500, 1500],
            ..Config::default()
        },
        &data,
    )
    .unwrap();
    assert_eq!(custom.entries(), 34);
    assert_eq!(custom.k_bucket(17), Some(17));
    assert!(custom.select(17, 5, 1000).unwrap().is_some());
    assert_eq!(custom.select(17, 6, 1000), Err(Error::OutOfBounds));
}

#[test]
fn startup_lookup_chooses_two_families_and_recovers_actual_partial_groups() {
    let s = Selector::build(
        Config::default(),
        &Calibration::from_grid_csv(GRID).unwrap(),
    )
    .unwrap();
    assert_eq!(s.select(48, 12, 1000), Ok(Some(Backend::LocalLeopard8)));
    assert_eq!(s.select(12, 3, 1000), Ok(Some(Backend::LocalClassic)));
    for (k, r) in [(12, 3), (17, 4), (48, 12), (200, 40)] {
        let b = s.select(k, r, 1000).unwrap().unwrap();
        let sender = FixedFec::new(b, k, r, 1350).unwrap();
        let mut shards = vec![vec![0; sender.width()]; k + r];
        for (i, shard) in shards[..k].iter_mut().enumerate() {
            shard[..1350].fill(i as u8);
        }
        sender.encode(&mut shards).unwrap();
        let mut kept: Vec<_> = shards.iter().cloned().map(Some).collect();
        kept[1] = None;
        kept[k + r - 1] = None;
        // Receiver only receives geometry and codec, not config or calibration.
        let receiver = FixedFec::new(b, k, r, 1350).unwrap();
        receiver.recover_data(&mut kept).unwrap();
        assert_eq!(kept[1].as_ref(), Some(&shards[1]));
    }
}

#[test]
fn capability_and_width_fallback_is_conservative() {
    let only_l8 = [Backend::LocalLeopard8];
    let cfg = Config {
        backends: &only_l8,
        ..Config::default()
    };
    let data = Calibration::from_grid_csv(GRID).unwrap();
    let s = Selector::build(cfg, &data).unwrap();
    assert_eq!(s.select(192, 48, 1000), Ok(Some(Backend::LocalLeopard8)));
    assert_eq!(s.select(200, 40, 1000), Err(Error::UnsupportedProfile));
    let s = Selector::build(
        Config {
            payload_bytes: 1200,
            ..Config::default()
        },
        &data,
    )
    .unwrap();
    assert_eq!(s.calibrated_entries(), 0);
    assert_eq!(s.select(48, 12, 1000), Ok(Some(Backend::LocalClassic)));
    assert_eq!(s.select(48, 12, 1600), Ok(Some(Backend::LocalClassic)));
}

#[test]
fn estimates_nearby_without_crossing_paths() {
    let mut data = HEADER.to_string();
    for k in [18, 22] {
        for r in [6, 8] {
            for (b, ns) in [
                (Backend::LocalClassic, 3000),
                (Backend::LocalLeopard8, 1000),
            ] {
                let name = b.name();
                data.push_str(&format!("{k},{r},1350,1350,0,0,0,encode,{name},1,{ns}\n"));
                data.push_str(&format!("{k},{r},1350,1350,1,0,0,recover,{name},1,{ns}\n"));
            }
        }
    }
    let data = Calibration::from_grid_csv(&data).unwrap();
    let s = Selector::build(
        Config {
            max_k: 32,
            max_repair_bp: 4000,
            loss_centers_bp: &[0, 1000],
            backends: &[Backend::LocalClassic, Backend::LocalLeopard8],
            ..Config::default()
        },
        &data,
    )
    .unwrap();
    assert_eq!(s.select(20, 7, 0), Ok(Some(Backend::LocalLeopard8)));
    assert_eq!(s.select(21, 7, 500), Ok(Some(Backend::LocalLeopard8)));
    assert_eq!(s.select(20, 5, 0), Ok(Some(Backend::LocalLeopard8)));
    assert_eq!(s.select(28, 9, 0), Ok(Some(Backend::LocalClassic)));
}

#[test]
fn invalid_and_excessive_settings_are_rejected() {
    let empty = Calibration::default();
    assert!(matches!(
        Calibration::from_grid_csv("not a grid"),
        Err(Error::InvalidCalibration(1))
    ));
    assert!(matches!(
        Selector::build(
            Config {
                max_k: 0,
                ..Config::default()
            },
            &empty
        ),
        Err(Error::InvalidConfig)
    ));
    assert!(matches!(
        Selector::build(
            Config {
                loss_centers_bp: &[100, 100],
                ..Config::default()
            },
            &empty
        ),
        Err(Error::InvalidConfig)
    ));
    assert!(matches!(
        Selector::build(
            Config {
                max_k: 512,
                max_repair_bp: 10_000,
                loss_centers_bp: &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10],
                ..Config::default()
            },
            &empty
        ),
        Err(Error::TooManyEntries)
    ));
}
