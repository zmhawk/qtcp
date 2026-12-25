//! Offline packet-erasure/serialization model for incremental repair-only GF8.
//! Each original repair is emitted once, independently erased. Each cohort
//! adds parity over its trailing window, targeting ONLY fresh repairs under
//! the assumption older sources are known. Receiver iteratively decodes any
//! individual GF8 group with enough known data + independent parity rows.
//! Online modes also combine exact classical GF8 RS equations across
//! windows and check each recovered byte. This is not a throughput benchmark.
use qtcp_repair_fec_experiment::{
    Budget, Gf8Codec, Goals, Plan, Redundancy, choose_plan,
    wire::{encode_group, max_source_payload},
};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::OnceLock;
const PAYLOAD: usize = 960; // current 1400-MTU-safe payload for windows up to 32
const ORDINARY: usize = PAYLOAD + 40;
const OUTER: usize = 72; // IPv4 + TCP + full HMAC-SHA256
const MTU: usize = 1400;
const RTT_US: u64 = 300_000;
const WAIT: u64 = RTT_US * 3 / 100;
const LOSS: f64 = 0.1;
const TARGET: f64 = 0.9999;
const UNLIMITED: Budget = Budget {
    extra_packets: 40,
    extra_wire_bytes: 60_000,
};
#[derive(Clone, Copy, Debug)]
struct Mode {
    name: &'static str,
    window: usize,
    stride: usize,
    matched: bool,
    online: bool,
    cumulative: bool,
    budget_permille: usize,
}
const MODES: [Mode; 14] = [
    Mode {
        name: "fixed16",
        window: 16,
        stride: 16,
        matched: false,
        online: false,
        cumulative: false,
        budget_permille: 1000,
    },
    Mode {
        name: "fixed8",
        window: 8,
        stride: 8,
        matched: false,
        online: false,
        cumulative: false,
        budget_permille: 1000,
    },
    Mode {
        name: "slide16",
        window: 16,
        stride: 8,
        matched: false,
        online: false,
        cumulative: false,
        budget_permille: 1000,
    },
    Mode {
        name: "slide32",
        window: 32,
        stride: 8,
        matched: false,
        online: false,
        cumulative: false,
        budget_permille: 1000,
    },
    Mode {
        name: "slide16-match",
        window: 16,
        stride: 8,
        matched: true,
        online: false,
        cumulative: false,
        budget_permille: 1000,
    },
    Mode {
        name: "slide32-match",
        window: 32,
        stride: 8,
        matched: true,
        online: false,
        cumulative: false,
        budget_permille: 1000,
    },
    Mode {
        name: "online16-budget",
        window: 16,
        stride: 8,
        matched: true,
        online: true,
        cumulative: false,
        budget_permille: 1000,
    },
    Mode {
        name: "online32-budget",
        window: 32,
        stride: 8,
        matched: true,
        online: true,
        cumulative: false,
        budget_permille: 1000,
    },
    Mode {
        name: "online16-cum",
        window: 16,
        stride: 8,
        matched: false,
        online: true,
        cumulative: true,
        budget_permille: 1000,
    },
    Mode {
        name: "online32-cum",
        window: 32,
        stride: 8,
        matched: false,
        online: true,
        cumulative: true,
        budget_permille: 1000,
    },
    Mode {
        name: "online32-70%",
        window: 32,
        stride: 8,
        matched: true,
        online: true,
        cumulative: false,
        budget_permille: 700,
    },
    Mode {
        name: "online32-80%",
        window: 32,
        stride: 8,
        matched: true,
        online: true,
        cumulative: false,
        budget_permille: 800,
    },
    Mode {
        name: "online32-90%",
        window: 32,
        stride: 8,
        matched: true,
        online: true,
        cumulative: false,
        budget_permille: 900,
    },
    Mode {
        name: "online16-90%",
        window: 16,
        stride: 8,
        matched: true,
        online: true,
        cumulative: false,
        budget_permille: 900,
    },
];
fn rand01(x: u64) -> f64 {
    let mut z = x.wrapping_add(0x9e3779b97f4a7c15);
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d049bb133111eb);
    ((z ^ (z >> 31)) >> 11) as f64 / ((1u64 << 53) as f64)
}
fn source_lost(seed: u64, i: usize) -> bool {
    rand01(seed ^ (i as u64).wrapping_mul(0x2545f4914f6cdd1d)) < LOSS
}
fn extra_lost(seed: u64, group: usize, index: usize) -> bool {
    rand01(
        seed ^ 0x5eaf5eaf398bd3cd
            ^ (group as u64).wrapping_mul(0xe7037ed1a0b428db)
            ^ (index as u64).wrapping_mul(0x8ebc6af09c88c6e3),
    ) < LOSS
}
fn parity_cost(k: usize) -> usize {
    if k == 1 {
        return MTU;
    }
    let max = max_source_payload(k, MTU - OUTER).unwrap();
    assert!(PAYLOAD <= max);
    MTU - max + PAYLOAD
}
fn plan(fresh: usize, full: usize, budget: Budget) -> Plan {
    choose_plan(
        LOSS,
        Goals::from_group_success(TARGET).unwrap(),
        &vec![ORDINARY; fresh],
        parity_cost(full),
        budget,
    )
    .unwrap()
}
// Old sliding-FEC experiment used online GF256 RREF with random dense rows.
// Here rows are the EXACT classical GF8 systematic RS parity coefficients,
// produced by encoding identity source shards using the reused codec.
fn rs_rows(k: usize, r: usize) -> Vec<Vec<u8>> {
    if r == 0 {
        return vec![];
    }
    let mut shards = vec![vec![0; k]; k + r];
    for i in 0..k {
        shards[i][i] = 1;
    }
    Gf8Codec::new(k, r, k).unwrap().encode(&mut shards).unwrap();
    shards.split_off(k)
}
struct Field {
    mul: [[u8; 256]; 256],
    inv: [u8; 256],
}
fn field() -> &'static Field {
    static F: OnceLock<Field> = OnceLock::new();
    F.get_or_init(|| {
        let mut f = Field {
            mul: [[0; 256]; 256],
            inv: [0; 256],
        };
        for a in 1..256 {
            for b in 1..256 {
                let (mut aa, mut bb, mut y) = (a as u16, b as u16, 0u16);
                while bb > 0 {
                    if bb & 1 != 0 {
                        y ^= aa;
                    }
                    aa <<= 1;
                    if aa & 256 != 0 {
                        aa ^= 0x11d;
                    }
                    bb >>= 1;
                }
                f.mul[a][b] = y as u8;
                if y == 1 {
                    f.inv[a] = b as u8;
                }
            }
        }
        f
    })
}
fn symbol(i: usize) -> u8 {
    ((i as u64)
        .wrapping_mul(71)
        .wrapping_add((i / 251) as u64 * 13)
        % 251) as u8
}
#[derive(Default)]
struct Row {
    coeff: BTreeMap<usize, u8>,
    rhs: u8,
}
#[derive(Default)]
struct Online {
    basis: BTreeMap<usize, Row>,
}
impl Online {
    fn prune(&mut self, floor: usize) {
        self.basis = self.basis.split_off(&floor);
    }
    fn subtract(target: &mut Row, other: &Row, scale: u8) {
        let f = field();
        for (&id, &w) in &other.coeff {
            let y = target.coeff.get(&id).copied().unwrap_or(0) ^ f.mul[scale as usize][w as usize];
            if y == 0 {
                target.coeff.remove(&id);
            } else {
                target.coeff.insert(id, y);
            }
        }
        target.rhs ^= f.mul[scale as usize][other.rhs as usize];
    }
    fn push(
        &mut self,
        mut r: Row,
        present: &mut [bool],
        delays: &mut [u64],
        time: u64,
        spacing: u64,
    ) {
        for (id, p) in &self.basis {
            if let Some(&c) = r.coeff.get(id) {
                Self::subtract(&mut r, p, c);
            }
        }
        let Some((&id, &v)) = r.coeff.first_key_value() else {
            assert_eq!(r.rhs, 0);
            return;
        };
        let f = field();
        let scale = f.inv[v as usize];
        for w in r.coeff.values_mut() {
            *w = f.mul[*w as usize][scale as usize];
        }
        r.rhs = f.mul[r.rhs as usize][scale as usize];
        for p in self.basis.values_mut() {
            if let Some(&c) = p.coeff.get(&id) {
                Self::subtract(p, &r, c);
            }
        }
        self.basis.insert(id, r);
        self.basis.retain(|&k, e| {
            if e.coeff.len() != 1 {
                return true;
            }
            assert_eq!(e.rhs, symbol(k));
            mark(present, delays, k, time, spacing);
            false
        });
    }
    fn parity(
        &mut self,
        start: usize,
        coeff: &[u8],
        present: &mut [bool],
        delays: &mut [u64],
        time: u64,
        spacing: u64,
    ) {
        let f = field();
        let mut r = Row::default();
        for (j, &w) in coeff.iter().enumerate() {
            let i = start + j;
            if w != 0 && !present[i] {
                r.coeff.insert(i, w);
                r.rhs ^= f.mul[w as usize][symbol(i) as usize];
            }
        }
        self.push(r, present, delays, time, spacing);
    }
    fn copy(
        &mut self,
        i: usize,
        present: &mut [bool],
        delays: &mut [u64],
        time: u64,
        spacing: u64,
    ) {
        if !present[i] {
            let r = Row {
                coeff: BTreeMap::from([(i, 1)]),
                rhs: symbol(i),
            };
            self.push(r, present, delays, time, spacing);
        }
    }
}
#[derive(Clone, Copy)]
struct Pending {
    start: usize,
    end: usize,
    parity: usize,
    expires: u64,
}
fn mark(present: &mut [bool], delays: &mut [u64], i: usize, time: u64, spacing: u64) -> bool {
    if present[i] {
        return false;
    }
    present[i] = true;
    delays[i] = time.saturating_sub(i as u64 * spacing);
    true
}
/// Repairs propagate to any overlapping group that has enough equations
/// by itself. No independent-parity assumption is made across overlapping
/// groups; each group is solved using its own RS geometry.
fn decode(
    pending: &mut VecDeque<Pending>,
    present: &mut [bool],
    delays: &mut [u64],
    time: u64,
    spacing: u64,
) {
    pending.retain(|p| p.expires >= time);
    loop {
        let mut changed = false;
        pending.retain(|g| {
            let missing = present[g.start..g.end].iter().filter(|&&p| !p).count();
            if missing == 0 {
                return false;
            }
            if missing > g.parity {
                return true;
            }
            for i in g.start..g.end {
                changed |= mark(present, delays, i, time, spacing);
            }
            false
        });
        if !changed {
            break;
        }
    }
}
#[derive(Clone, Copy)]
enum Extra {
    Copy(usize),
    Parity,
}
fn extras(plan: &Plan, fresh_start: usize) -> Vec<Extra> {
    let mut out = vec![];
    match &plan.redundancy {
        Redundancy::Copies(c) => {
            for (i, &n) in c.iter().enumerate() {
                out.extend(std::iter::repeat_n(
                    Extra::Copy(fresh_start + i),
                    n as usize,
                ));
            }
        }
        Redundancy::ClassicGf8 {
            parity,
            head_copies,
        } => {
            out.extend(std::iter::repeat_n(
                Extra::Copy(fresh_start),
                *head_copies as usize,
            ));
            out.extend(std::iter::repeat_n(Extra::Parity, *parity as usize));
        }
    }
    out
}
#[derive(Default)]
struct ResultStats {
    n: usize,
    original_lost: usize,
    groups: usize,
    group_fail: usize,
    source_fail_at_first: usize,
    final_fail: usize,
    final_blocks16_fail: usize,
    final_blocks16: usize,
    extra_bytes: usize,
    unmet: usize,
    delay: Vec<u64>,
    head_delay: Vec<u64>,
}
impl ResultStats {
    fn add(&mut self, other: Self) {
        self.n += other.n;
        self.original_lost += other.original_lost;
        self.groups += other.groups;
        self.group_fail += other.group_fail;
        self.source_fail_at_first += other.source_fail_at_first;
        self.final_fail += other.final_fail;
        self.final_blocks16_fail += other.final_blocks16_fail;
        self.final_blocks16 += other.final_blocks16;
        self.extra_bytes += other.extra_bytes;
        self.unmet += other.unmet;
        self.delay.extend(other.delay);
        self.head_delay.extend(other.head_delay)
    }
    fn show(mut self, mode: Mode, rate: u64, burst: bool) {
        self.delay.sort_unstable();
        self.head_delay.sort_unstable();
        let q = |v: &[u64], p: f64| {
            v.get(((v.len() as f64 * p).ceil() as usize).saturating_sub(1))
                .copied()
                .unwrap_or(0) as f64
                / 1000.
        };
        println!(
            "{} {rate:4} {:14} fresh-groups={} source-1st-unresolved={:.5}% cohort-unresolved={:.5}% final-unresolved={:.5}% final-16-group-unresolved={:.5}% extra/repair={:.3}% extra/original~{:.3}% p95/p99 recovery ms={:.3}/{:.3} head-p99={:.3} conditional-unmet={}",
            if burst { "burst4" } else { "iid" },
            mode.name,
            self.groups,
            100. * self.source_fail_at_first as f64 / self.n as f64,
            100. * self.group_fail as f64 / self.groups as f64,
            100. * self.final_fail as f64 / self.n as f64,
            100. * self.final_blocks16_fail as f64 / self.final_blocks16 as f64,
            100. * self.extra_bytes as f64 / (self.n * ORDINARY) as f64,
            100. * LOSS * self.extra_bytes as f64 / (self.n * ORDINARY) as f64,
            q(&self.delay, 0.95),
            q(&self.delay, 0.99),
            q(&self.head_delay, 0.99),
            self.unmet
        );
    }
}
/// Optional time-slot Gilbert-Elliott stress trace: 1000-byte slots at
/// the modeled line rate, average bad run four slots, mean erasure 10%.
/// Same time-slot trace for every mode; ordinary repair and parity completion
/// times index it. Approximation, not packet-correlated netem performance.
fn burst_trace(seed: u64, slots: usize) -> Vec<bool> {
    let mut bad = rand01(seed ^ 0x55aa) < 0.1;
    (0..slots)
        .map(|i| {
            let lost = bad;
            let p = if bad { 0.25 } else { 0.25 / 9. };
            if rand01(seed ^ 0x77b211 ^ (i as u64).wrapping_mul(0x38a557bbef)) < p {
                bad = !bad;
            }
            lost
        })
        .collect()
}
fn run(mode: Mode, rate: u64, seed: u64, n: usize, burst: bool) -> ResultStats {
    let spacing = ((ORDINARY as f64 * 8.) / (rate as f64 * LOSS)).ceil() as u64;
    // The original repair source trace is identical across modes. Optional
    // parity serialization is charged; no new-traffic contention modeled.
    let slot = |t: u64| (t * rate / (ORDINARY as u64 * 8)) as usize;
    let trace = burst.then(|| burst_trace(seed, slot(n as u64 * spacing + RTT_US) + 100));
    let mut present: Vec<_> = (0..n)
        .map(|i| {
            !trace.as_ref().map_or_else(
                || source_lost(seed, i),
                |trace| trace[slot(i as u64 * spacing)],
            )
        })
        .collect();
    let mut delay = vec![u64::MAX; n];
    let mut stats = ResultStats {
        n,
        original_lost: present.iter().filter(|&&p| !p).count(),
        ..Default::default()
    };
    let mut pending = VecDeque::new();
    let mut online = Online::default();
    let mut rows = HashMap::<(usize, usize), Vec<Vec<u8>>>::new();
    // Budget in units of bytes * fixed_fresh; carry fractional packet credit.
    let mut credit = 0usize;
    let mut all_heads = vec![];
    // Fixed-window baseline cost for the same timing constraint, not a fixed
    // 16-source budget when timeout would actually seal a smaller group.
    let fixed_fresh = 16.min(WAIT.div_ceil(spacing) as usize);
    let fixed_budget = plan(fixed_fresh, fixed_fresh, UNLIMITED).extra_wire_bytes;
    let mut cache = HashMap::<(usize, usize), Plan>::new();
    let mut first = 0;
    let mut group = 0;
    while first < n {
        let fresh = mode
            .stride
            .min(WAIT.div_ceil(spacing) as usize)
            .min(n - first);
        let end = first + fresh;
        let start = if mode.window == mode.stride {
            first
        } else {
            end.saturating_sub(mode.window)
        };
        let full = end - start;
        let trigger = if fresh == mode.stride {
            (end - 1) as u64 * spacing
        } else {
            first as u64 * spacing + WAIT
        };
        let budget = if mode.matched {
            Budget {
                extra_packets: 40,
                extra_wire_bytes: fixed_budget * fresh / fixed_fresh,
            }
        } else {
            UNLIMITED
        };
        let es = if mode.online && mode.matched {
            credit += fixed_budget * fresh * mode.budget_permille;
            let cost = parity_cost(full) * fixed_fresh * 1000;
            let parity = (credit / cost).min(256 - full);
            credit -= parity * cost;
            stats.extra_bytes += parity * parity_cost(full);
            // No per-cohort probability assertion in equal-budget mode.
            vec![Extra::Parity; parity]
        } else {
            let p = cache.entry((fresh, full)).or_insert_with(|| {
                if mode.cumulative {
                    let exposures = mode.window.div_ceil(fresh) as f64;
                    // The user's cumulative target motivates this lower
                    // conditional fresh-cohort target. Correlation is tested
                    // explicitly through the actual online matrix, not assumed.
                    let target = 1. - (1. - TARGET).powf(1. / exposures);
                    choose_plan(
                        LOSS,
                        Goals::from_group_success(target).unwrap(),
                        &vec![ORDINARY; fresh],
                        parity_cost(full),
                        budget,
                    )
                    .unwrap()
                } else {
                    plan(fresh, full, budget)
                }
            });
            let es = extras(p, first);
            assert_eq!(es.len(), p.extra_packets as usize);
            stats.extra_bytes += p.extra_wire_bytes;
            stats.unmet += usize::from(!p.meets_goals);
            es
        };
        let num_parity = es.iter().filter(|e| matches!(e, Extra::Parity)).count();
        if mode.online {
            online.prune(start);
        }
        let coeff = if mode.online && num_parity > 0 {
            Some(
                rows.entry((full, num_parity))
                    .or_insert_with(|| rs_rows(full, num_parity)),
            )
        } else {
            None
        };
        let mut parity_index = 0;
        stats.groups += 1;
        // Earliest ordinary-lost source in the fresh cohort, if any.
        if let Some(i) = (first..end).find(|&i| !present[i]) {
            all_heads.push(i);
        }
        let mut time = trigger;
        let mut parity = 0;
        // Each delivered parity shard has independent erasure; maintain its
        // group at current parity count until the next successful row.
        let mut group_active = false;
        for (i, e) in es.into_iter().enumerate() {
            let cost = match e {
                Extra::Copy(_) => ORDINARY,
                Extra::Parity => parity_cost(full),
            };
            time += (cost as u64 * 8).div_ceil(rate);
            let row_no = parity_index;
            if matches!(e, Extra::Parity) {
                parity_index += 1;
            }
            if trace
                .as_ref()
                .map_or_else(|| extra_lost(seed, group, i), |trace| trace[slot(time)])
            {
                continue;
            }
            if mode.online {
                match e {
                    Extra::Copy(idx) => online.copy(idx, &mut present, &mut delay, time, spacing),
                    Extra::Parity => online.parity(
                        start,
                        &coeff.as_ref().unwrap()[row_no],
                        &mut present,
                        &mut delay,
                        time,
                        spacing,
                    ),
                }
                continue;
            }
            match e {
                Extra::Copy(idx) => {
                    mark(&mut present, &mut delay, idx, time, spacing);
                }
                Extra::Parity => {
                    parity += 1;
                    if !group_active {
                        pending.push_back(Pending {
                            start,
                            end,
                            parity,
                            expires: time + RTT_US,
                        });
                        group_active = true;
                    } else if let Some(g) = pending
                        .iter_mut()
                        .find(|g| g.start == start && g.end == end)
                    {
                        g.parity = parity;
                    }
                    // If the group was already decoded its parity is redundant.
                }
            }
            decode(&mut pending, &mut present, &mut delay, time, spacing);
        }
        let missing = present[first..end].iter().filter(|&&p| !p).count();
        stats.source_fail_at_first += missing;
        stats.group_fail += usize::from(missing > 0);
        first = end;
        group += 1;
    }
    stats.final_fail = present.iter().filter(|&&p| !p).count();
    stats.final_blocks16 = present.chunks(16).count();
    stats.final_blocks16_fail = present
        .chunks(16)
        .filter(|chunk| chunk.iter().any(|&p| !p))
        .count();
    stats.delay = delay.iter().filter(|&&d| d != u64::MAX).copied().collect();
    stats.head_delay = all_heads
        .into_iter()
        .map(|i| delay[i])
        .filter(|&d| d != u64::MAX)
        .collect();
    stats
}
fn main() {
    // Check the actual serializer's MTU cost; receiver decoding property of
    // single GF8 groups is covered by exhaustive wire.rs tests.
    let payload = vec![7; PAYLOAD];
    for k in [8, 16, 32] {
        let src: Vec<_> = (0..k)
            .map(|i| ((i * PAYLOAD) as u64, payload.as_slice()))
            .collect();
        let frame = encode_group(7, &src, 1, MTU - OUTER)
            .unwrap()
            .pop()
            .unwrap();
        assert_eq!(frame.len() + OUTER, parity_cost(k));
    }
    let n = std::env::args()
        .nth(1)
        .map(|x| x.parse().unwrap())
        .unwrap_or(800_000);
    println!(
        "two IID seeds, {n} ordinary repair sources each, RTT=300ms, 9ms flush, payload={PAYLOAD}, original packet={ORDINARY}, parity wire K8/16/32={}/{}/{}",
        parity_cost(8),
        parity_cost(16),
        parity_cost(32)
    );
    let filter=std::env::var("FEC_MODEL_MODES").ok();
    let only_rate=std::env::var("FEC_MODEL_RATE").ok().map(|v|v.parse::<u64>().unwrap());
    let selected=|m:Mode|filter.as_ref().is_none_or(|f|f.split(',').any(|v|v==m.name));
    for rate in [25, 200, 1000] {
        if only_rate.is_some_and(|v|v!=rate){continue;}
        for mode in MODES {
            if !selected(mode){continue;}
            if mode.budget_permille != 1000 && rate != 200 {
                continue;
            }
            let mut total = ResultStats::default();
            for seed in [0x319ba51, 0x91fedb1] {
                total.add(run(mode, rate, seed, n, false));
            }
            total.show(mode, rate, false);
        }
    }
    for mode in MODES.into_iter().filter(|m| {
        (only_rate.is_none()||only_rate==Some(200))&&selected(*m)&&matches!(
            m.name,
            "fixed16" | "online16-budget" | "online32-budget" | "online32-90%" | "online32-cum"
        )
    }) {
        let mut total = ResultStats::default();
        for seed in [0x319ba51, 0x91fedb1] {
            total.add(run(mode, 200, seed, n, true));
        }
        total.show(mode, 200, true);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn classic_rows_equal_real_payload_encoding() {
        let k = 4;
        let r = 3;
        let rows = rs_rows(k, r);
        let mut shards: Vec<Vec<u8>> = (0..k)
            .map(|i| (0..960).map(|j| symbol(i * 960 + j)).collect())
            .collect();
        shards.resize(k + r, vec![0; 960]);
        Gf8Codec::new(k, r, 960)
            .unwrap()
            .encode(&mut shards)
            .unwrap();
        let f = field();
        for (i, row) in rows.iter().enumerate() {
            for j in 0..960 {
                let ours = row
                    .iter()
                    .enumerate()
                    .fold(0, |a, (s, &w)| a ^ f.mul[w as usize][shards[s][j] as usize]);
                assert_eq!(ours, shards[k + i][j]);
            }
        }
    }
    #[test]
    fn overlapping_groups_combined_before_either_group_individually_decodes() {
        let rows = rs_rows(4, 3);
        let f = field();
        let (a, b) = rows
            .iter()
            .flat_map(|a| rows.iter().map(move |b| (a, b)))
            .find(|(a, b)| {
                f.mul[a[1] as usize][b[1] as usize] ^ f.mul[a[2] as usize][b[0] as usize] != 0
            })
            .unwrap();
        let mut present = vec![true, false, false, true, true];
        let mut delay = vec![u64::MAX; 5];
        let mut d = Online::default();
        d.parity(0, a, &mut present, &mut delay, 10, 1);
        assert!(!present[1] && !present[2]);
        d.parity(1, b, &mut present, &mut delay, 20, 1);
        assert!(present.iter().all(|p| *p));
        assert_eq!(delay[1], 19);
        assert_eq!(delay[2], 18);
    }
}
