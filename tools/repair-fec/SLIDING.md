# Repair-only sliding GF8: cumulative protection experiment

Local offline comparison, not a QTCP network/throughput result. The existing
fixed-batch sender remains unchanged. The sliding modes exercise the same
classical GF8 code, not an adaptive algorithm selector. For cross-window
online decoding, the elimination approach follows the user's earlier
`sliding-fec` experiment, but uses the **actual classical systematic RS
parity rows**, obtained by encoding identity shards with the vendored codec.
Tests compare those rows with real 960-byte encoded payloads and recover
from two overlapping groups even though neither individually has enough
parity to decode. The large simulation verifies one recovered byte per
source symbol; it does not claim to benchmark full-payload online CPU.

## Semantics

- The ordinary retransmission (source symbol) is dispatched once and may
  itself be lost. Optional parity is additive, never a reason to delay it.
- Fixed groups seal at 16 or 8 new repairs, or at the 9 ms deadline (3% of
  300 ms RTT). Sliding W16/W32 seal every 8 new repairs or at the deadline,
  combining the fresh repairs with previous source ranges. No duplicate
  source delivery is counted as a new independent erasure opportunity.
- `slide*-match` decodes independently per RS group and iterates across
  groups. `online*` can combine equations from distinct overlapping groups
  using exact GF8 elimination. A window advances and prunes rows whose
  earliest pivot expired; the same source cannot be recovered from a header
  count alone. An insufficient rank is an unresolved source.
- `online*-cum` splits target success into nominal sub-targets per exposure
  (`1 - (1 - 0.9999)^(1/exposures)`, four exposures means 0.9), uses the
  planner's *conditional* fresh-cohort assumption that older data is known,
  then measures actual outcomes without assuming independent windows.
  This is an exploratory budget rule, not a guarantee. It can even choose
  no redundancy at sparse rates, which is why it must not be used as-is.
- `online*-budget` instead spends the same cumulative actual wire-byte
  budget as fixed16 with parity-only fractional credit carry; `-90%` etc.
  reduce that budget. These modes impose no separate per-window success
  target. Probability is measured after the source's overlapping windows,
  including failure propagation and rank deficiency. `conditional-unmet`
  in the executable is not evaluated for these parity-budget modes.
- The same two seeded ordinary repair erasure traces are used for each IID
  mode (3.2 million repair sources total). Parity and copies are independently
  erased at p=0.1. A second time-domain Gilbert-Elliott stress trace uses mean
  10% bad time slots, average four consecutive 1000-byte slots at line rate;
  losses are indexed by the modeled packet completion time. It is not a
  measured physical link or packet-level netem experiment.

## Wire and timing model

RTT 300 ms; 200 Mbps or 1 Gbps, with nominal ordinary repair rate 10% of
line rate. Evenly spaced ordinary repairs, each 960-byte payload + 40-byte
outer header (1000 bytes). Parity has 56 outer bytes and the existing 14-byte
header + 14 bytes per source descriptor; parity wire cost W8/W16/W32 is
1142/1254/1478 bytes respectively, confirmed by the actual serializer.
All modes use the identical source packet size to fit W32 within MTU 1500.
The current wire design does **not** fit full-MSS repair sources at W32;
compact metadata/MTU-safe framing remain separate work. Serialization of
extra packets is counted; CPU, new-data contention, RACK timing, retransmit
pacing and actual application HOL are not modeled. `extra/original` is the
extra wire fraction scaled by 10% initial erasure (excluding the ordinary
retransmission overhead). Delay measured from ordinary repair send until
successful reconstruction, with a constant one-way network delay canceled.
`head-p99` is the first missing source in a fresh cohort, not end-to-end
TCP application HOL. Unrestored sources are counted separately rather than
silently included as zero delay. The trace ends with the final group and
includes the finite tail; real idle/burst episodes need explicit tail
protection rather than assuming four future exposures.

## Results, 200 Mbps, IID 10%

Two seeds with 1.6 million repair sources each. The same fixed 16-source
blocks are evaluated after each mode finishes, regardless of its actual
batch size. This avoids comparing the per-window probability across
unequal group sizes. Values are percentages of **all ordinary repair
sources**, not merely those lost on the second transmission.

| Mode | Extra/original wire (approx.) | Final unresolved source | Same 16-source blocks still incomplete | Successful recovery p99 | Cohort head p99 |
|---|---:|---:|---:|---:|---:|
| Fixed16 (target .9999) | 7.054% | 0.00491% | 0.01200% | 6.204 ms | 6.255 ms |
| Fixed8 (target .9999) | 9.992% | 0.00181% | 0.00700% | 2.938 ms | 2.984 ms |
| Sliding16 / independent decode, strict per cohort | 10.972% | 0 observed | 0 observed | 2.953 ms | 3.004 ms |
| Sliding32 / independent decode, strict per cohort | 12.932% | 0 observed | 0 observed | 2.980 ms | 3.040 ms |
| Online W16, fixed16 budget | 7.054% | 0.00125% | 0.00600% | 3.651 ms | 3.004 ms |
| Online W32, fixed16 budget | 7.054% | 0.00013% | 0.00050% | 5.320 ms | 5.260 ms |
| Online W32, 90% of fixed16 budget | 6.348% | 0.00069% | 0.00250% | 5.780 ms | 5.780 ms |
| Online W32, 80% of fixed16 budget | 5.643% | 0.00363% | 0.01550% | 6.180 ms | 6.120 ms |
| Online W32, 70% of fixed16 budget | 4.938% | 0.01812% | 0.08250% | 8.520 ms | 8.120 ms |
| Online W32, naive 0.9 per exposure | 3.695% | 0.25469% | 1.27600% | 11.320 ms | 11.660 ms |

The same-budget W32 recovered all but 4 of 3.2M repair sources; at 90%
budget it recovered all but 22. These are samples, not mathematical success
guarantees. W32@90% budget is a promising candidate for IID links, with
a smaller wire budget and a lower residual rate in this sample. W32@80%
met a per-source 0.9999 target but did not meet that target for all 16
sources in a common block. Fixed16's observed group-failure rate is rare
and close to the configured 0.01% target; do not infer a deterministic
violation from limited random samples. At 1 Gbps, the same count-limited
IID source outcomes apply, and fixed16 / W32 same budget recovery p99 was
1.244 / 1.064 ms. At 25 Mbps, count-limited batches shrink to three source
packets on the 9ms timer; naive exposure budgeting can produce no parity,
illustrating why future source arrivals must not be assumed.

## Correlated erasure stress, 200 Mbps

| Mode | Approx. extra/original | Final unresolved sources | Common 16-source blocks still incomplete | Successful recovery p99 |
|---|---:|---:|---:|---:|
| Fixed16 | 7.054% | 0.29441% | 1.43750% | 6.204 ms |
| Online W16, same budget | 7.054% | 0.15000% | 0.90000% | 5.753 ms |
| Online W32, same budget | 7.054% | 0.01331% | 0.07450% | 8.520 ms |
| Online W32, 90% budget | 6.348% | 0.03200% | 0.17750% | 9.320 ms |
| Online W32, naive 0.9 exposure | 3.695% | 0.67059% | 3.52800% | 12.060 ms |

Cumulative sliding recovery offers much better reliability than fixed16
here, but correlation breaks the IID probability calculation: none of these
budget levels guarantees 0.9999. Start with the same-budget W32 candidate,
then use real recovery feedback, estimated loss correlation and explicit
idle-tail completion to calibrate cumulative protection; do not make the
naive per-exposure target or a fixed 90% budget the default. Actual CPU,
goodput, retransmit wire accounting, MTU and authentication are still open.

## Reproduction

From `tools/repair-fec`:

```sh
cargo test --locked --release --example sliding_trials
cargo run --locked --release --example sliding_trials -- 1600000
```

## Full-payload prototype after the simulation

`sender::sliding::SlidingConfig::default()` selects W32, stride8 and the
fixed16 reference budget, with the existing 0.9999 success target and
RTT-proportional batch deadline. `RollingSender::advance` consumes only
sealed batches of successfully dispatched ordinary repairs. For each fresh
cohort it earns fractional parity wire-byte credit from the cost-aware
fixed-group reference with the current loss estimate, and emits as many
new RS rows as fit the current actual caller-supplied packet/byte budget.
This is the same-budget baseline candidate, not yet an adaptive measured
cumulative probability estimator. When the geometry cannot fit the MTU,
it falls back to a cost-aware independent fresh cohort; it does not shrink
ordinary MSS or fragment parity implicitly. Overlapping ordinary retry ranges
start a new geometry instead of treating duplicate bytes as independent.

The caller confirms each optional parity row only after device acceptance;
preparation is not an emission. During idle, after one batch window with
no fresh ordinary repairs, `finish_idle` computes a whole trailing-window
RS target, counts only confirmed distinct rows of that exact geometry, and
creates additional unused parity coefficient rows rather than re-encoding
the same row. The plan explicitly reports insufficient optional budget.
The socket caller must not close a tail until the required rows have actually
been emitted. This conservative idle tail is its own target, not a promise
that a loss-correlated network will achieve 0.9999. No ordinary send waits.

`wire::sliding::OnlineReceiver` implements actual arbitrary-width RHS
elimination across serialized parity frames. The reused SIMD/scalar GF8
kernel now exposes narrow safe `FieldOps` and exact codec parity row
accessors; the core multiplication algorithms are unchanged. Receiver state
has caller-defined group/source limits and TTL. It validates group identity,
CRC, source lengths, reconstructed padding and range admission; overlapping
row geometry with different padded widths is supported. It caches only
known source ranges associated with live groups, abandons conflicting
optional equations on integrity failure, and never fabricates a cumulative
ACK or overwrites an already admitted range. Previously consumed sources
that were never referenced by a live group still need an appropriately
bounded real carrier cache if desired.

Opt-in socket APIs `set_lab_sliding_repair_fec_config`,
`take_lab_sliding_repair_fec_packets`, `confirm_lab_sliding_repair_fec_parity`
and `finish_lab_sliding_repair_fec_idle` expose actual post-RACK batches,
optional preparation and idle-tail work. A socket test dispatches actual
ordinary RACK repairs, loses a repair again, builds sliding parity and
recovers the missing payload through the real peer receive ring and
assembler, then consumes the real cumulative ACK. Tests also verify two
actual serialized parity frames from different windows recover two variable
length payloads that neither window could recover alone, late ordinary
arrival, duplicate/out-of-order frames, expiry and invalid input, MTU
fallback, fractional credit and idle-tail confirmation. The later opt-in laboratory authenticated on-wire carrier and first real
network A/B are recorded in [NETWORK.md](NETWORK.md); they establish
integrity but not acceptable performance or production readiness.
