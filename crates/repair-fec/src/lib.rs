//! Offline repair-redundancy planning model. This is deliberately not a wire
//! protocol: original retransmissions are sent immediately, and any selected
//! extra packets use the caller's remaining optional wire budget.
pub use fec_classic::{Codec as Gf8Codec, Error as CodecError};

#[derive(Debug, Clone, Copy)]
pub struct Goals {
    /// Maximum probability of at least one unresolved source range after
    /// this first repair round, assuming independent packet erasures.
    pub group_failure: f64,
    /// Maximum probability of the first (highest-priority) range missing.
    pub head_failure: f64,
}
impl Goals {
    /// One configurable target: probability that all source repairs in the
    /// batch are restored in this round. Every individual source necessarily
    /// meets the same target if the whole batch meets it.
    pub fn from_group_success(success: f64) -> Result<Self, InvalidInput> {
        if !success.is_finite() || !(0.0 < success && success < 1.0) {
            return Err(InvalidInput);
        }
        let failure = 1.0 - success;
        Ok(Self {
            group_failure: failure,
            head_failure: failure,
        })
    }
}
#[derive(Debug, Clone, Copy)]
pub struct Budget {
    /// Real available additional wire packets from the caller.
    pub extra_packets: u16,
    /// Real available additional wire bytes from the caller.
    pub extra_wire_bytes: usize,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Redundancy {
    /// Extra copies per source, in source/priority order.
    Copies(Vec<u16>),
    /// One fixed classic GF8 group, plus optional first-source copies.
    ClassicGf8 { parity: u16, head_copies: u16 },
}
#[derive(Debug, Clone)]
pub struct Plan {
    pub redundancy: Redundancy,
    pub extra_packets: u16,
    pub extra_wire_bytes: usize,
    pub group_failure: f64,
    pub head_failure: f64,
    pub meets_goals: bool,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidInput;
impl std::fmt::Display for InvalidInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("invalid repair planning geometry, costs or probabilities")
    }
}
impl std::error::Error for InvalidInput {}

#[derive(Clone, Copy, Debug)]
enum Kind {
    Copies { head: u16, others: u16 },
    Fec { parity: u16, head: u16 },
}
#[derive(Clone, Copy, Debug)]
struct Candidate {
    kind: Kind,
    packets: u16,
    bytes: usize,
    group: f64,
    head: f64,
}
fn within(value: f64, goal: f64) -> bool {
    value <= goal * (1. + 8. * f64::EPSILON)
        // A user success target such as 0.9999 loses a little precision when
        // subtracted from 1. Allow a boundary match only if it also rounds
        // to the same success and the relative failure error is negligible.
        || (1. - value >= 1. - goal && value <= goal * (1. + 1e-10))
}
fn goals_met(c: Candidate, g: Goals) -> bool {
    within(c.group, g.group_failure) && within(c.head, g.head_failure)
}
fn prefer(a: Candidate, b: Candidate, g: Goals) -> bool {
    match (goals_met(a, g), goals_met(b, g)) {
        (true, false) => true,
        (false, true) => false,
        (true, true) => {
            // Minimize actual wire bytes, then packet count. If costs
            // tie, keep the simpler ordinary-copy representation.
            (a.bytes, a.packets, matches!(a.kind, Kind::Fec { .. }))
                .cmp(&(b.bytes, b.packets, matches!(b.kind, Kind::Fec { .. })))
                .is_lt()
                || ((a.bytes, a.packets) == (b.bytes, b.packets)
                    && matches!(a.kind, Kind::Fec { .. }) == matches!(b.kind, Kind::Fec { .. })
                    && (a.head, a.group) < (b.head, b.group))
        }
        (false, false) => {
            // No feasible goal: protect the urgent head, then group
            // reliability, rather than pretending a target was reached.
            let a_head = within(a.head, g.head_failure);
            let b_head = within(b.head, g.head_failure);
            if a_head != b_head {
                return a_head;
            }
            if !a_head && a.head != b.head {
                return a.head < b.head;
            }
            if a.group != b.group {
                return a.group < b.group;
            }
            if a.head != b.head {
                return a.head < b.head;
            }
            (a.bytes, a.packets) < (b.bytes, b.packets)
        }
    }
}
fn offer(best: &mut Option<Candidate>, c: Candidate, g: Goals, b: Budget) {
    if c.packets > b.extra_packets || c.bytes > b.extra_wire_bytes {
        return;
    }
    if best.is_none_or(|old| prefer(c, old, g)) {
        *best = Some(c);
    }
}
#[cfg(test)]
fn copy_failure(p: f64, head: u16, others: u16, k: usize) -> (f64, f64) {
    let q = p.powi(i32::from(head) + 1);
    if k == 1 {
        return (q, q);
    }
    let n = k - 1;
    let each = usize::from(others) / n;
    let left = usize::from(others) % n;
    let mut log_success = (-q).ln_1p();
    if n > left {
        log_success += (n - left) as f64 * (-p.powi((each + 1) as i32)).ln_1p();
    }
    if left > 0 {
        log_success += left as f64 * (-p.powi((each + 2) as i32)).ln_1p();
    }
    ((-log_success.exp_m1()).clamp(0., 1.), q)
}
/// Update a probability distribution for one more independent erasure.
/// At most 255 non-head GF8 shards; no unstable subtraction of a near-one CDF.
fn add_trial(d: &mut Vec<f64>, p: f64) {
    d.push(0.);
    for i in (1..d.len()).rev() {
        d[i] = d[i] * (1. - p) + d[i - 1] * p;
    }
    d[0] *= 1. - p;
}
/// Compute the least additional wire cost among tested copy and fixed
/// classic GF8 candidates which satisfy both probability goals.
/// Sources must be the ordinary retransmissions already selected/sent by
/// the transport, sorted with the urgent head first. Nothing here changes
/// their eligibility, timing, sequence numbers or accounting.
///
/// The model assumes independent erasures; arbitrary burst loss is not a
/// guaranteed success probability. Costs include all relevant actual wire
/// bytes, including FEC framing overhead, as supplied by the caller.
pub fn choose_plan(
    loss: f64,
    goals: Goals,
    source_wire_bytes: &[usize],
    parity_wire_bytes: usize,
    budget: Budget,
) -> Result<Plan, InvalidInput> {
    choose_plan_internal(
        loss,
        goals,
        source_wire_bytes,
        Some(parity_wire_bytes),
        budget,
    )
}

fn choose_plan_internal(
    loss: f64,
    goals: Goals,
    source_wire_bytes: &[usize],
    parity_wire_bytes: Option<usize>,
    budget: Budget,
) -> Result<Plan, InvalidInput> {
    choose_plan_with_row_cost(loss,goals,source_wire_bytes,
        parity_wire_bytes.map(|wire_bytes|wire::fragments::RowCost{wire_bytes,packets:1}),budget)
}
fn search_fec_candidates(
    k: usize, loss: f64, goals: Goals, parity: Option<wire::fragments::RowCost>,
    head_cost: usize, budget: Budget, goals_only: bool,
) -> Option<Candidate> {
    let mut best_fec = None;
    // Classical GF8, optionally with an extra copy of the urgent head.
    // With k=1 parity is just a copy; avoid creating a FEC group.
    if k >= 2
        && let Some(row) = parity
    {
        let parity_wire_bytes=row.wire_bytes;
        let parity_loss=row.erasure(loss);
        let mut dist = vec![1.];
        for _ in 0..k - 1 {
            add_trial(&mut dist, loss);
        }
        for r in 1..=(256 - k).min(usize::from(budget.extra_packets)/row.packets) {
            add_trial(&mut dist, parity_loss);
            let physical=r*row.packets;
            let Some(parity_cost) = r.checked_mul(parity_wire_bytes) else {
                break;
            };
            if parity_cost > budget.extra_wire_bytes
                || best_fec.is_some_and(|b| goals_met(b, goals) && parity_cost > b.bytes)
            {
                break;
            }
            let tail = dist[r + 1..].iter().sum::<f64>();
            let at = dist[r];
            // Even infinitely many copies of the head leave the other
            // erasures unchanged. If this floor misses the group goal,
            // no head-copy count can make this row geometry feasible.
            if goals_only && !within(tail.clamp(0.,1.), goals.group_failure) { continue; }
            for h in 0..=usize::from(budget.extra_packets).saturating_sub(physical) {
                let Some(bytes) = h
                    .checked_mul(head_cost)
                    .and_then(|n| n.checked_add(parity_cost))
                else {
                    break;
                };
                if bytes > budget.extra_wire_bytes
                    || best_fec.is_some_and(|b| goals_met(b, goals) && bytes > b.bytes)
                {
                    break;
                }
                let q = loss.powi((h + 1) as i32);
                // If the head is erased (after all its copies), it counts
                // as one of the lost unique source symbols. All other
                // sources and parity shards retain ordinary loss probability.
                let group = (tail + q * at).clamp(0., 1.);
                let head = (q * (tail + at)).clamp(0., 1.);
                let candidate=Candidate {
                        kind: Kind::Fec {
                            parity: r as u16,
                            head: h as u16,
                        },
                        packets: (physical + h) as u16,
                        bytes,
                        group,
                        head,
                    };
                if !goals_only || goals_met(candidate, goals) {
                    offer(&mut best_fec, candidate, goals, budget);
                }
                if within(group, goals.group_failure) && within(head, goals.head_failure) {
                    break;
                }
            }
        }
    }
    best_fec
}

fn choose_plan_with_row_cost(
    loss:f64,goals:Goals,source_wire_bytes:&[usize],
    parity:Option<wire::fragments::RowCost>,budget:Budget,
)->Result<Plan,InvalidInput>{
    let k = source_wire_bytes.len();
    if !loss.is_finite()
        || !(0.0..=1.0).contains(&loss)
        || !goals.group_failure.is_finite()
        || !(0.0 < goals.group_failure && goals.group_failure <= 1.)
        || !goals.head_failure.is_finite()
        || !(0.0 < goals.head_failure && goals.head_failure <= 1.)
        || k == 0
        || k > 255
        || parity.is_some_and(|r|r.wire_bytes==0||r.packets==0)
        || source_wire_bytes.contains(&0)
    {
        return Err(InvalidInput);
    }
    if loss == 0. || loss == 1. {
        return Ok(Plan {
            redundancy: Redundancy::Copies(vec![0; k]),
            extra_packets: 0,
            extra_wire_bytes: 0,
            group_failure: loss,
            head_failure: loss,
            meets_goals: within(loss, goals.group_failure) && within(loss, goals.head_failure),
        });
    }
    // For equal protection, put any remainder on the cheapest ordinary
    // non-head copies; the head can receive a stricter target independently.
    let mut cheapest: Vec<_> = (1..k).collect();
    cheapest.sort_by_key(|&i| (source_wire_bytes[i], i));
    let mut prefix = vec![0usize];
    for &i in &cheapest {
        prefix.push(
            prefix
                .last()
                .unwrap()
                .checked_add(source_wire_bytes[i])
                .ok_or(InvalidInput)?,
        );
    }
    let head_cost = source_wire_bytes[0];
    let min_cost = *source_wire_bytes.iter().min().unwrap();
    let max_copy = usize::from(budget.extra_packets).min(budget.extra_wire_bytes / min_cost);
    // Search only goal-satisfying FEC first. The probability floor of
    // non-head losses makes most early row counts impossible.
    let mut best_fec = search_fec_candidates(k,loss,goals,parity,head_cost,budget,true);
    // Ordinary-only copy candidates. Equalize non-head copy counts; head
    // count is separate to satisfy the stronger head probability goal.
    // A satisfying FEC candidate supplies a strict wire-cost upper bound.
    // Equal-cost copies remain eligible; the original tie-breaking is kept.
    let fec_bound = best_fec.filter(|c| goals_met(*c, goals)).map(|c| c.bytes);
    let mut best_copy = None;
    let mut powers: Vec<f64> = Vec::new();
    let mut log_success: Vec<f64> = Vec::new();
    for total in 0..=max_copy {
        let min_bytes = total.saturating_mul(min_cost);
        if fec_bound.is_some_and(|bound| min_bytes > bound) { break; }
        let power=loss.powi((total+1) as i32);
        powers.push(power);
        log_success.push((-power).ln_1p());
        for h in if k == 1 { total..=total } else { 0..=total } {
            let rest = total - h;
            let cost = if k == 1 {
                head_cost.checked_mul(h)
            } else {
                let n = k - 1;
                head_cost
                    .checked_mul(h)
                    .and_then(|a| {
                        prefix[n]
                            .checked_mul(rest / n)
                            .and_then(|b| a.checked_add(b))
                    })
                    .and_then(|a| a.checked_add(prefix[rest % n]))
            };
            let Some(bytes) = cost else { continue };
            if bytes > budget.extra_wire_bytes || fec_bound.is_some_and(|bound| bytes > bound) {
                continue;
            }
            let head = powers[h];
            let group = if k == 1 { head } else {
                let n=k-1;
                let each=rest/n;
                let left=rest%n;
                let mut log=log_success[h];
                if n>left { log+=(n-left) as f64*log_success[each]; }
                if left>0 { log+=left as f64*log_success[each+1]; }
                (-log.exp_m1()).clamp(0.,1.)
            };
            offer(
                &mut best_copy,
                Candidate {
                    kind: Kind::Copies {
                        head: h as u16,
                        others: rest as u16,
                    },
                    packets: total as u16,
                    bytes,
                    group,
                    head,
                },
                goals,
                budget,
            );
        }
        // Any further copy count has at least this many extra bytes.
        if best_copy
            .is_some_and(|b| goals_met(b, goals) && (total + 1).saturating_mul(min_cost) > b.bytes)
        {
            break;
        }
    }
    let copy = best_copy.expect("zero-redundancy candidate is always available");
    // If no design satisfies the requested goal, retain the original
    // exhaustive prioritization, including its exact fallback tie-breaks.
    if best_fec.is_none() && !goals_met(copy, goals) {
        best_fec=search_fec_candidates(k,loss,goals,parity,head_cost,budget,false);
    }
    // Match the old enumeration order on every tie: copies were offered
    // first, then the best FEC candidate could replace them only if preferred.
    let c = best_fec.filter(|&fec| prefer(fec, copy, goals)).unwrap_or(copy);
    let redundancy = match c.kind {
        Kind::Copies { head, others } => {
            let mut extras = vec![0; k];
            extras[0] = head;
            if k > 1 {
                let n = k - 1;
                let rest = usize::from(others);
                for (rank, &i) in cheapest.iter().enumerate() {
                    extras[i] = (rest / n + usize::from(rank < rest % n)) as u16;
                }
            }
            Redundancy::Copies(extras)
        }
        Kind::Fec { parity, head } => Redundancy::ClassicGf8 {
            parity,
            head_copies: head,
        },
    };
    Ok(Plan {
        redundancy,
        extra_packets: c.packets,
        extra_wire_bytes: c.bytes,
        group_failure: c.group,
        head_failure: c.head,
        meets_goals: goals_met(c, goals),
    })
}

#[cfg(test)]
#[path="planning_reference.rs"]
mod planning_reference;

#[cfg(test)]
mod tests {
    #[test]
    fn fragmented_parity_probability_matches_exhaustive_physical_erasures(){
        // Isolate a two-part parity row. A logical row is absent if either
        // independently erased physical part is absent.
        let p=0.1;let goals=Goals::from_group_success(0.95).unwrap();
        let row=crate::wire::fragments::RowCost{wire_bytes:200,packets:2};
        let plan=super::choose_plan_with_row_cost(p,goals,&[1000;2],Some(row),Budget{extra_wire_bytes:4000,extra_packets:4}).unwrap();
        if let Redundancy::ClassicGf8{parity,head_copies}=plan.redundancy {
            assert_eq!(plan.extra_packets,2*parity+head_copies);
            let n=2+2*usize::from(parity)+usize::from(head_copies);
            let mut group=0.;let mut head=0.;
            for mask in 0u32..(1<<n){
                let misses=mask.count_ones();let prob=p.powi(misses as i32)*(1.-p).powi(n as i32-misses as i32);
                let first=(mask&1)!=0 && (0..head_copies).all(|i|mask&(1<<(2+i))!=0);
                let second=mask&2!=0;
                let present=(0..parity).filter(|&i|mask&(3<<(2+head_copies+2*i))==0).count();
                if usize::from(first)+usize::from(second)>present{group+=prob;if first{head+=prob;}}
            }
            assert!((group-plan.group_failure).abs()<1e-10);
            assert!((head-plan.head_failure).abs()<1e-10);
        }
        else {panic!("fixture should prefer FEC")}
    }
    use super::*;
    fn budget(n: u16) -> Budget {
        Budget {
            extra_packets: n,
            extra_wire_bytes: usize::from(n) * 1400,
        }
    }
    #[test]
    fn bounded_search_preserves_exact_reference_plan() {
        use super::planning_reference::choose_plan_with_row_cost_reference as reference;
        for (i, &loss) in [0.,0.0001,0.01,0.1,0.2,0.5,0.9,0.999,1.].iter().enumerate(){
            for k in [1,2,3,8,16,32]{
                for packets in [0,1,7,24,96]{
                    for variant in 0..3 {
                        let costs:Vec<_>=(0..k).map(|j|match variant {
                            0=>1360, 1=>64+((j*139+i*73)%1296), _=>1380-j*3
                        }).collect();
                        let row=match variant{
                            0=>Some(wire::fragments::RowCost{wire_bytes:1760,packets:2}),
                            1=>Some(wire::fragments::RowCost{wire_bytes:1390,packets:1}),
                            _=>None,
                        };
                        let goals=if variant==1 { Goals{group_failure:0.01,head_failure:0.0001} }
                                  else { Goals::from_group_success(0.9999).unwrap() };
                        let budget=Budget{extra_packets:packets,extra_wire_bytes:usize::from(packets)*1100+40};
                        let a=choose_plan_with_row_cost(loss,goals,&costs,row,budget).unwrap();
                        let b=reference(loss,goals,&costs,row,budget).unwrap();
                        assert_eq!(a.redundancy,b.redundancy,"loss={loss}, k={k}, budget={budget:?}, variant={variant}");
                        assert_eq!((a.extra_packets,a.extra_wire_bytes,a.meets_goals),(b.extra_packets,b.extra_wire_bytes,b.meets_goals));
                        assert_eq!(a.group_failure.to_bits(),b.group_failure.to_bits());
                        assert_eq!(a.head_failure.to_bits(),b.head_failure.to_bits());
                    }
                }
            }
        }
        for loss in [0.05,0.1,0.2,0.35,0.5] {
            let goals=Goals::from_group_success(0.9999).unwrap();
            let row=Some(wire::fragments::RowCost{wire_bytes:1760,packets:2});
            let budget=Budget{extra_packets:1024,extra_wire_bytes:1024*1400};
            let costs=[1360;32];
            let a=choose_plan_with_row_cost(loss,goals,&costs,row,budget).unwrap();
            let b=reference(loss,goals,&costs,row,budget).unwrap();
            assert_eq!((a.redundancy,a.extra_packets,a.extra_wire_bytes,a.meets_goals,
                a.group_failure.to_bits(),a.head_failure.to_bits()),
                (b.redundancy,b.extra_packets,b.extra_wire_bytes,b.meets_goals,
                b.group_failure.to_bits(),b.head_failure.to_bits()));
        }
    }

    #[test]
    #[ignore = "microbenchmark, no wall-time assertion"]
    fn bounded_planning_microbenchmark() {
        use super::planning_reference::choose_plan_with_row_cost_reference as reference;
        use std::time::Instant;
        let goals=Goals::from_group_success(0.9999).unwrap();
        let row=Some(wire::fragments::RowCost{wire_bytes:1760,packets:2});
        let budget=Budget{extra_packets:1024,extra_wire_bytes:1024*1400};
        let costs=[1360;32];
        for implementation in [reference, choose_plan_with_row_cost]{
            let start=Instant::now();
            for i in 0..1000 {
                let loss=0.05+(i as f64%150.)/1000.;
                std::hint::black_box(implementation(loss,goals,&costs,row,budget).unwrap());
            }
            eprintln!("1000 exact planning calls: {:?}",start.elapsed());
        }
    }

    #[test]
    fn one_packet_prefers_copies() {
        let p = choose_plan(
            0.1,
            Goals {
                group_failure: 0.001,
                head_failure: 0.001,
            },
            &[1400],
            1400,
            budget(5),
        )
        .unwrap();
        assert_eq!(p.redundancy, Redundancy::Copies(vec![2]));
        assert!(p.meets_goals);
        assert!((p.head_failure - 0.001).abs() < 1e-12);
    }
    #[test]
    fn ten_retransmissions_three_parity_recovers_with_expected_probability() {
        let p = choose_plan(
            0.1,
            Goals {
                group_failure: 0.035,
                head_failure: 0.02,
            },
            &[1400; 10],
            1400,
            budget(3),
        )
        .unwrap();
        assert_eq!(
            p.redundancy,
            Redundancy::ClassicGf8 {
                parity: 3,
                head_copies: 0
            }
        );
        assert!(p.meets_goals);
        assert!((p.group_failure - 0.03416072092300002).abs() < 1e-10);
    }
    #[test]
    fn stricter_head_target_can_use_hybrid_or_extra_copies() {
        let p = choose_plan(
            0.1,
            Goals {
                group_failure: 0.05,
                head_failure: 0.0001,
            },
            &[1400; 10],
            1400,
            budget(10),
        )
        .unwrap();
        assert!(p.meets_goals);
        assert!(p.head_failure <= 0.0001);
        assert!(p.extra_wire_bytes <= 14000);
    }
    #[test]
    fn real_budget_is_never_exceeded_and_unsatisfied_goals_are_honest() {
        let p = choose_plan(
            0.1,
            Goals {
                group_failure: 1e-9,
                head_failure: 1e-9,
            },
            &[1400; 10],
            1400,
            Budget {
                extra_packets: 100,
                extra_wire_bytes: 1400,
            },
        )
        .unwrap();
        assert!(!p.meets_goals);
        assert!(p.extra_packets <= 1);
        assert!(p.extra_wire_bytes <= 1400);
        let zero = choose_plan(
            0.,
            Goals {
                group_failure: 0.01,
                head_failure: 0.01,
            },
            &[1400; 3],
            1400,
            budget(5),
        )
        .unwrap();
        assert!(zero.meets_goals);
        assert_eq!(zero.extra_packets, 0);
        let total = choose_plan(
            1.,
            Goals {
                group_failure: 0.01,
                head_failure: 0.01,
            },
            &[1400; 3],
            1400,
            budget(5),
        )
        .unwrap();
        assert!(!total.meets_goals);
        assert_eq!(total.extra_packets, 0);
    }
    #[test]
    fn reused_classic_gf8_recovers_every_tolerated_pattern() {
        let (k, r, w) = (4, 3, 137);
        let codec = Gf8Codec::new(k, r, w).unwrap();
        let mut shards: Vec<Vec<u8>> = (0..k + r)
            .map(|i| (0..w).map(|j| ((i * 31 + j * 7) % 251) as u8).collect())
            .collect();
        codec.encode(&mut shards).unwrap();
        let original = shards[..k].to_vec();
        for mask in 0u32..1 << (k + r) {
            if mask.count_ones() as usize > r {
                continue;
            }
            let input: Vec<Option<&[u8]>> = shards
                .iter()
                .enumerate()
                .map(|(i, s)| ((mask & (1 << i)) == 0).then_some(s.as_slice()))
                .collect();
            let mut recovered: Vec<(usize, Vec<u8>)> = (0..k)
                .filter(|&i| input[i].is_none())
                .map(|i| (i, vec![0; w]))
                .collect();
            let mut output: Vec<_> = recovered
                .iter_mut()
                .map(|(i, b)| (*i, b.as_mut_slice()))
                .collect();
            codec.recover_into(&input, &mut output).unwrap();
            for (i, bytes) in recovered {
                assert_eq!(bytes, original[i]);
            }
        }
    }
}

/// Experimental MTU-bounded parity wire payload and receive recovery.
pub mod wire;

/// Bounded batches of actual successfully dispatched ordinary repairs.
pub mod sender;
