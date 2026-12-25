use fec_selector::{Calibration, Config, Selector};
use std::time::Instant;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let t = Instant::now();
    let path = args
        .next()
        .ok_or("usage: startup <calibration.csv> [max_k] [max_repair_bp]")?;
    let calibration = Calibration::from_grid_csv(&std::fs::read_to_string(path)?)?;
    let mut cfg = Config::default();
    if let Some(max_k) = args.next() {
        cfg.max_k = max_k.parse()?;
    }
    if let Some(max_repair_bp) = args.next() {
        cfg.max_repair_bp = max_repair_bp.parse()?;
    }
    if args.next().is_some() {
        return Err("unexpected argument".into());
    }
    let selector = Selector::build(cfg, &calibration)?;
    println!(
        "slots={} calibrated={} elapsed_ms={:.3}",
        selector.entries(),
        selector.calibrated_entries(),
        t.elapsed().as_secs_f64() * 1000.0
    );
    for (k, r) in [(12, 3), (17, 4), (48, 12), (48, 13), (96, 24), (200, 40)] {
        if let Ok(Some(backend)) = selector.select(k, r, 1000) {
            println!(
                "k={k} r={r} bucket={} backend={}",
                selector.k_bucket(k).unwrap(),
                backend.name()
            );
        }
    }
    Ok(())
}
