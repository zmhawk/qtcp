// Exact pre-optimization exhaustive search, retained solely as a test oracle.
use super::*;
pub(super) fn choose_plan_with_row_cost_reference(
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
    let mut best = None;
    // Ordinary-only copy candidates. Equalize non-head copy counts; head
    // count is separate to satisfy the stronger head probability goal.
    for total in 0..=max_copy {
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
            if bytes > budget.extra_wire_bytes {
                continue;
            }
            let (group, head) = copy_failure(loss, h as u16, rest as u16, k);
            offer(
                &mut best,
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
        if best
            .is_some_and(|b| goals_met(b, goals) && (total + 1).saturating_mul(min_cost) > b.bytes)
        {
            break;
        }
    }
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
                || best.is_some_and(|b| goals_met(b, goals) && parity_cost > b.bytes)
            {
                break;
            }
            let tail = dist[r + 1..].iter().sum::<f64>();
            let at = dist[r];
            for h in 0..=usize::from(budget.extra_packets).saturating_sub(physical) {
                let Some(bytes) = h
                    .checked_mul(head_cost)
                    .and_then(|n| n.checked_add(parity_cost))
                else {
                    break;
                };
                if bytes > budget.extra_wire_bytes
                    || best.is_some_and(|b| goals_met(b, goals) && bytes > b.bytes)
                {
                    break;
                }
                let q = loss.powi((h + 1) as i32);
                // If the head is erased (after all its copies), it counts
                // as one of the lost unique source symbols. All other
                // sources and parity shards retain ordinary loss probability.
                let group = (tail + q * at).clamp(0., 1.);
                let head = (q * (tail + at)).clamp(0., 1.);
                offer(
                    &mut best,
                    Candidate {
                        kind: Kind::Fec {
                            parity: r as u16,
                            head: h as u16,
                        },
                        packets: (physical + h) as u16,
                        bytes,
                        group,
                        head,
                    },
                    goals,
                    budget,
                );
                if within(group, goals.group_failure) && within(head, goals.head_failure) {
                    break;
                }
            }
        }
    }
    let c = best.expect("zero-redundancy candidate is always available");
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
