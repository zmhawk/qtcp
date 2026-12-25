use qtcp_repair_fec_experiment::{Budget, Goals, Redundancy, choose_plan};
fn main() {
    let goals = Goals {
        group_failure: 0.01,
        head_failure: 0.001,
    };
    println!(
        "IID model example; goal group failure <=1%, priority head <=0.1%; source/extra wire cost 1400 B."
    );
    for p in [0.01, 0.05, 0.10] {
        for k in [1, 2, 4, 10, 20] {
            let plan = choose_plan(
                p,
                goals,
                &vec![1400; k],
                1400,
                Budget {
                    extra_packets: 32,
                    extra_wire_bytes: 32 * 1400,
                },
            )
            .unwrap();
            let kind = match plan.redundancy {
                Redundancy::Copies(c) => format!("copies {c:?}"),
                Redundancy::ClassicGf8 {
                    parity,
                    head_copies,
                } => format!("GF8 {k}:{parity}, head copies {head_copies}"),
            };
            println!(
                "p={:.0}% k={k:2} extra={:2} group={:.5}% head={:.5}% target={} {kind}",
                p * 100.,
                plan.extra_packets,
                plan.group_failure * 100.,
                plan.head_failure * 100.,
                plan.meets_goals
            );
        }
    }
}
