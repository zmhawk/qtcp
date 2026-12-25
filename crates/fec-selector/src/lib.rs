//! Optional, local cost-based policy. Builds a compact choice table at startup.
//! It neither chooses K:R nor defines a wire format. Pass actual K:R to the codec.
#![forbid(unsafe_code)]

pub use fec::Backend;
use std::{collections::BTreeMap, fmt};

const MAX_K: usize = 512;
const MAX_ENTRIES: usize = 262_144;
const SCALE: usize = 10_000;
const K_STEP: usize = 4;
const DEFAULT_BACKENDS: [Backend; 3] = [
    Backend::LocalClassic,
    Backend::LocalLeopard8,
    Backend::LocalLeopard16,
];
const DEFAULT_LOSS_BP: [u16; 6] = [0, 100, 300, 500, 1000, 1500];

#[derive(Clone, Copy, Debug)]
pub struct Config<'a> {
    pub max_k: usize,
    /// Floor the budget against actual K, not the rounded bucket. 2500 = 25%.
    pub max_repair_bp: u16,
    pub payload_bytes: usize,
    /// Strictly increasing loss bucket centers; 100 = 1%.
    pub loss_centers_bp: &'a [u16],
    /// Allowed local backends in fallback preference order; use the peer intersection.
    pub backends: &'a [Backend],
    /// Relative receiver CPU cost (1.0 = equal).
    pub rx_cost_factor: f64,
    /// Keep the preferred fallback when it is within this fraction of the fastest.
    pub min_gain: f64,
}

impl Default for Config<'_> {
    fn default() -> Self {
        Self {
            max_k: 200,
            max_repair_bp: 2500,
            payload_bytes: 1350,
            loss_centers_bp: &DEFAULT_LOSS_BP,
            backends: &DEFAULT_BACKENDS,
            rx_cost_factor: 1.0,
            min_gain: 0.03,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    InvalidConfig,
    TooManyEntries,
    InvalidCalibration(usize),
    OutOfBounds,
    UnsupportedProfile,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig => write!(f, "invalid codec selector settings"),
            Self::TooManyEntries => write!(f, "codec selector table is too large"),
            Self::InvalidCalibration(line) => write!(f, "invalid calibration at line {line}"),
            Self::OutOfBounds => write!(f, "group is outside codec selector limits"),
            Self::UnsupportedProfile => write!(f, "no allowed backend supports actual K:R"),
        }
    }
}

impl std::error::Error for Error {}

struct Anchor {
    backend: Backend,
    k: usize,
    r: usize,
    payload: usize,
    encode: f64,
    recover: Vec<(usize, f64)>,
}

/// Hardware-specific measured costs. Empty calibration intentionally uses only compatible defaults.
#[derive(Default)]
pub struct Calibration(Vec<Anchor>);

impl Calibration {
    /// Read diagnostic grid CSV. Uses median ns/group; ignores recoveries with lost repair shards.
    /// Unrelated backends are ignored. Repeated measurements may supply multiple rounds.
    pub fn from_grid_csv(input: &str) -> Result<Self, Error> {
        const HEADER: &str = "k,r,payload_bytes,shard_bytes,lost_data,lost_repair,round,method,backend,groups,ns_group";
        type Times = BTreeMap<(usize, usize, usize, usize), BTreeMap<usize, Vec<f64>>>;
        let mut lines = input.lines();
        if lines.next() != Some(HEADER) {
            return Err(Error::InvalidCalibration(1));
        }
        let mut costs = Times::new();
        for (i, line) in lines.enumerate() {
            let err = Error::InvalidCalibration(i + 2);
            let columns: Vec<_> = line.split(',').collect();
            let [
                k,
                r,
                payload,
                _width,
                missing,
                lost_repair,
                _round,
                kind,
                backend,
                _groups,
                ns,
            ] = columns[..]
            else {
                return Err(err);
            };
            let Some(b) = DEFAULT_BACKENDS.iter().position(|b| b.name() == backend) else {
                continue;
            };
            let (k, r, payload, missing, lost_repair): (usize, usize, usize, usize, usize) = (
                k.parse().map_err(|_| err)?,
                r.parse().map_err(|_| err)?,
                payload.parse().map_err(|_| err)?,
                missing.parse().map_err(|_| err)?,
                lost_repair.parse().map_err(|_| err)?,
            );
            let ns: f64 = ns.parse().map_err(|_| err)?;
            if !valid(DEFAULT_BACKENDS[b], k, r)
                || payload == 0
                || payload > fec::MAX_DATA_BYTES
                || !ns.is_finite()
                || ns <= 0.0
            {
                return Err(err);
            }
            if (kind == "encode" && (missing != 0 || lost_repair != 0))
                || (kind == "recover"
                    && (missing == 0 || missing > k || missing.saturating_add(lost_repair) > r))
                || !matches!(kind, "encode" | "recover")
            {
                return Err(err);
            }
            if lost_repair == 0 {
                costs
                    .entry((payload, k, r, b))
                    .or_default()
                    .entry(missing)
                    .or_default()
                    .push(ns);
            }
        }
        fn median(mut values: Vec<f64>) -> f64 {
            values.sort_by(f64::total_cmp);
            let m = values.len() / 2;
            if values.len().is_multiple_of(2) {
                values[m - 1] * 0.5 + values[m] * 0.5
            } else {
                values[m]
            }
        }
        Ok(Self(
            costs
                .into_iter()
                .filter_map(|((payload, k, r, b), mut points)| {
                    let encode = median(points.remove(&0)?);
                    if points.is_empty() {
                        return None;
                    }
                    Some(Anchor {
                        backend: DEFAULT_BACKENDS[b],
                        k,
                        r,
                        payload,
                        encode,
                        recover: points.into_iter().map(|(m, ns)| (m, median(ns))).collect(),
                    })
                })
                .collect(),
        ))
    }
}

#[repr(u8)]
#[derive(Clone, Copy)]
enum Entry {
    Classic = 1,
    Leopard8,
    Leopard16,
}

impl Entry {
    fn from_backend(b: Backend) -> Self {
        match b {
            Backend::LocalClassic => Self::Classic,
            Backend::LocalLeopard8 => Self::Leopard8,
            Backend::LocalLeopard16 => Self::Leopard16,
            _ => unreachable!("filtered config"),
        }
    }

    fn backend(self) -> Backend {
        DEFAULT_BACKENDS[self as usize - 1]
    }
}

struct Row {
    k: usize,
    max_r: usize,
    offset: usize,
}

/// One byte per slot. Missing/uncertain predictions defer to the configured fallback.
pub struct Selector {
    max_k: usize,
    max_repair_bp: usize,
    backends: Vec<Backend>,
    losses: Vec<u16>,
    rows: Vec<Row>,
    entries: Vec<Option<Entry>>,
}

impl Selector {
    pub fn build(config: Config<'_>, calibration: &Calibration) -> Result<Self, Error> {
        let c = config;
        if !(1..=MAX_K).contains(&c.max_k)
            || c.max_repair_bp as usize > SCALE
            || !(1..=fec::MAX_DATA_BYTES).contains(&c.payload_bytes)
            || c.loss_centers_bp.is_empty()
            || c.loss_centers_bp.windows(2).any(|a| a[0] >= a[1])
            || c.loss_centers_bp
                .last()
                .is_some_and(|&p| p as usize > SCALE)
            || c.backends.is_empty()
            || c.backends
                .iter()
                .enumerate()
                .any(|(i, b)| !DEFAULT_BACKENDS.contains(b) || c.backends[..i].contains(b))
            || !c.rx_cost_factor.is_finite()
            || c.rx_cost_factor <= 0.0
            || !c.min_gain.is_finite()
            || !(0.0..1.0).contains(&c.min_gain)
        {
            return Err(Error::InvalidConfig);
        }

        let n = c.loss_centers_bp.len();
        let budget = c.max_repair_bp as usize;
        let mut rows = Vec::new();
        let mut len = 0;
        for start in (K_STEP..c.max_k).step_by(K_STEP).chain([c.max_k]) {
            let max_r = start * budget / SCALE;
            rows.push(Row {
                k: start,
                max_r,
                offset: len,
            });
            len += max_r * n;
            if len > MAX_ENTRIES {
                return Err(Error::TooManyEntries);
            }
        }

        let mut table = Self {
            max_k: c.max_k,
            max_repair_bp: budget,
            backends: c.backends.to_vec(),
            losses: c.loss_centers_bp.to_vec(),
            rows,
            entries: vec![None; len],
        };
        let anchors: Vec<_> = calibration
            .0
            .iter()
            .filter(|a| a.payload == c.payload_bytes)
            .collect();
        if anchors.is_empty() {
            return Ok(table);
        }
        let models: Vec<_> = c
            .loss_centers_bp
            .iter()
            .map(|&loss| {
                let p = f64::from(loss) / SCALE as f64;
                CostModel(
                    anchors
                        .iter()
                        .map(|&a| {
                            let repair = cumulative(binomial(a.r, p));
                            let data = binomial(a.k, p);
                            let rx = (1..=a.k.min(a.r))
                                .map(|m| {
                                    data[m]
                                        * repair[a.r - m]
                                        * interpolate(&a.recover, m).expect("nonempty anchor")
                                })
                                .sum::<f64>();
                            (a, (a.encode, rx))
                        })
                        .collect(),
                )
            })
            .collect();
        for row in &table.rows {
            for r in 1..=row.max_r {
                let k = row.k;
                let allowed: Vec<_> = c
                    .backends
                    .iter()
                    .copied()
                    .filter(|&b| valid(b, k, r))
                    .collect();
                for (idx, model) in models.iter().enumerate() {
                    // Missing comparable estimates: do not rank a partially calibrated choice.
                    let Some(scores) = allowed
                        .iter()
                        .map(|&b| {
                            model
                                .cost(b, k, r)
                                .map(|(tx, rx)| (b, tx.max(rx * c.rx_cost_factor)))
                        })
                        .collect::<Option<Vec<_>>>()
                    else {
                        continue;
                    };
                    let Some(&(best, best_score)) =
                        scores.iter().min_by(|x, y| x.1.total_cmp(&y.1))
                    else {
                        continue;
                    };
                    let winner = scores
                        .iter()
                        .find(|(_, ns)| *ns <= best_score * (1.0 + c.min_gain))
                        .map_or(best, |p| p.0);
                    table.entries[row.offset + (r - 1) * n + idx] =
                        Some(Entry::from_backend(winner));
                }
            }
        }
        Ok(table)
    }

    pub fn entries(&self) -> usize {
        self.entries.len()
    }
    pub fn calibrated_entries(&self) -> usize {
        self.entries.iter().flatten().count()
    }

    /// Nearest K (ties upward); this never changes the caller's true K or R.
    pub fn k_bucket(&self, k: usize) -> Option<usize> {
        if k == 0 || k > self.max_k {
            return None;
        }
        let i = self.rows.partition_point(|row| row.k < k);
        Some(if i > 0 && k - self.rows[i - 1].k < self.rows[i].k - k {
            self.rows[i - 1].k
        } else {
            self.rows[i].k
        })
    }

    /// Lookup only. No extrapolation beyond the configured outer loss centers.
    /// A zero R disables FEC; never substitute a different on-wire geometry.
    pub fn select(&self, k: usize, r: usize, loss_bp: u16) -> Result<Option<Backend>, Error> {
        let bucket = self.k_bucket(k).ok_or(Error::OutOfBounds)?;
        if r > k * self.max_repair_bp / SCALE || loss_bp as usize > SCALE {
            return Err(Error::OutOfBounds);
        }
        if r == 0 {
            return Ok(None);
        }
        let fallback = || {
            self.backends
                .iter()
                .copied()
                .find(|&b| valid(b, k, r))
                .map(Some)
                .ok_or(Error::UnsupportedProfile)
        };
        let row = &self.rows[self
            .rows
            .binary_search_by_key(&bucket, |row| row.k)
            .expect("bucket exists")];
        if r > row.max_r || loss_bp < self.losses[0] || loss_bp > self.losses[self.losses.len() - 1]
        {
            return fallback();
        }
        let i = self.losses.partition_point(|&bp| bp < loss_bp);
        let i = if i > 0 && loss_bp - self.losses[i - 1] < self.losses[i] - loss_bp {
            i - 1
        } else {
            i
        };
        // R is never rounded; if rounding K changes feasibility or a kernel region,
        // the calibrated winner cannot be trusted at the actual K.
        if self.backends.iter().any(|&b| {
            valid(b, k, r) != valid(b, bucket, r) || region(b, k, r) != region(b, bucket, r)
        }) {
            return fallback();
        }
        match self.entries[row.offset + (r - 1) * self.losses.len() + i] {
            Some(entry) if valid(entry.backend(), k, r) => Ok(Some(entry.backend())),
            _ => fallback(),
        }
    }
}

fn valid(b: Backend, k: usize, r: usize) -> bool {
    if k == 0 || r == 0 {
        return false;
    }
    match b {
        Backend::LocalClassic => k.checked_add(r).is_some_and(|n| n <= 256),
        Backend::LocalLeopard8 | Backend::LocalLeopard16 => r
            .checked_next_power_of_two()
            .and_then(|m| k.checked_add(m))
            .is_some_and(|n| {
                n <= if b == Backend::LocalLeopard8 {
                    256
                } else {
                    65536
                }
            }),
        _ => false,
    }
}

// Conservative implementation regions, not wire geometry. Calibration is width and CPU specific.
fn region(b: Backend, k: usize, r: usize) -> (usize, usize, u8) {
    match b {
        Backend::LocalClassic => (k.div_ceil(48), r.div_ceil(12), u8::from(k >= 12 && r >= 3)),
        Backend::LocalLeopard8 | Backend::LocalLeopard16 => {
            let m = r.next_power_of_two();
            let variant = if b == Backend::LocalLeopard16 {
                0
            } else if !(8..=192).contains(&k) || !(3..=64).contains(&r) {
                1
            } else if k <= 16 && r <= 4 {
                2
            } else if (5..=8).contains(&r) && k <= 32 {
                3
            } else {
                4
            };
            (m, (k + m).next_power_of_two(), variant)
        }
        _ => unreachable!(),
    }
}

type Cost = (f64, f64);
struct CostModel<'a>(Vec<(&'a Anchor, Cost)>);

impl CostModel<'_> {
    fn cost(&self, b: Backend, k: usize, r: usize) -> Option<Cost> {
        let region_id = region(b, k, r);
        let exact = self
            .0
            .iter()
            .find(|(a, _)| a.backend == b && a.k == k && a.r == r);
        if let Some((_, cost)) = exact {
            return Some(*cost);
        }
        // Interpolate only between brackets, first along R at a known K, then along K.
        // No interpolation across a change in backend stage.
        let mut by_k: BTreeMap<usize, Vec<(usize, Cost)>> = BTreeMap::new();
        for &(a, cost) in &self.0 {
            if a.backend == b && region(b, a.k, a.r) == region_id {
                by_k.entry(a.k).or_default().push((a.r, cost));
            }
        }
        let bracket: Vec<_> = by_k
            .into_iter()
            .filter_map(|(k, mut values)| {
                values.sort_by_key(|a| a.0);
                bounded(&values, r).map(|v| (k, v))
            })
            .collect();
        if let Some(value) = bounded(&bracket, k) {
            return Some(value);
        }
        // Sparse grids often have no full rectangle. Use an immediately nearby
        // profile as a constant anchor, never extrapolate a fitted slope.
        // All compared backends must still have an estimate in their own region.
        self.0
            .iter()
            .filter(|(a, _)| {
                a.backend == b
                    && region(b, a.k, a.r) == region_id
                    && a.k.abs_diff(k) <= K_STEP
                    && a.r.abs_diff(r) <= 2
            })
            .min_by_key(|(a, _)| a.k.abs_diff(k) + 2 * a.r.abs_diff(r))
            .map(|(_, cost)| *cost)
    }
}

fn bounded(points: &[(usize, Cost)], x: usize) -> Option<Cost> {
    let i = points.partition_point(|v| v.0 < x);
    if points.get(i).is_some_and(|v| v.0 == x) {
        return Some(points[i].1);
    }
    if i == 0 || i == points.len() {
        return None;
    }
    let (lo, a) = points[i - 1];
    let (hi, b) = points[i];
    let w = (x - lo) as f64 / (hi - lo) as f64;
    Some((a.0 + w * (b.0 - a.0), a.1 + w * (b.1 - a.1)))
}

fn interpolate(points: &[(usize, f64)], x: usize) -> Option<f64> {
    let i = points.partition_point(|v| v.0 < x);
    if i == 0 {
        return points.first().map(|v| v.1);
    }
    if i == points.len() {
        return points.last().map(|v| v.1);
    }
    let (lo, a) = points[i - 1];
    let (hi, b) = points[i];
    Some(a + (b - a) * (x - lo) as f64 / (hi - lo) as f64)
}

// Starting at the mode avoids underflow for either extreme of p.
fn binomial(n: usize, p: f64) -> Vec<f64> {
    let mut mass = vec![0.0; n + 1];
    if p == 0.0 || p == 1.0 {
        mass[if p == 0.0 { 0 } else { n }] = 1.0;
        return mass;
    }
    let q = 1.0 - p;
    let mode = (((n + 1) as f64 * p) as usize).min(n);
    mass[mode] = 1.0;
    for i in (1..=mode).rev() {
        mass[i - 1] = mass[i] * i as f64 / (n - i + 1) as f64 * q / p;
    }
    for i in mode..n {
        mass[i + 1] = mass[i] * (n - i) as f64 / (i + 1) as f64 * p / q;
    }
    let sum: f64 = mass.iter().sum();
    for m in &mut mass {
        *m /= sum;
    }
    mass
}

fn cumulative(mut values: Vec<f64>) -> Vec<f64> {
    for i in 1..values.len() {
        values[i] += values[i - 1];
    }
    values
}

const _: () = assert!(std::mem::size_of::<Option<Entry>>() == 1);
