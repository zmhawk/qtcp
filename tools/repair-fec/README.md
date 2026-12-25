# QTCP repair-only FEC on tiered SSD queues

See [HANDOFF.md](HANDOFF.md) for the SSD baseline, network results and reproduction steps. This branch keeps traditional renegable SACK and asynchronous retransmit reads. Only the opt-in lab carrier adds authenticated GF8 protection after ordinary retransmission. Offline planner results and previous network trials below are historical context.

## Preferred experimental storage layout

Use SSD for the sending queue and RAM for the receiving queue. Storage is
independent per direction; the experimental TX backend remains opt-in, and
the RX SSD backend is not required. Compare against RAM/RAM using the same
FEC and link configuration. This is a benchmark and development preference,
not an automatic production storage or link-layer configuration.

## Experimental compact parity carrier

Set `QTCP_LAB_FEC_COMPACT_ROWS=1` on both explicitly configured FEC lab
endpoints. Normal TCP MSS and ordinary retransmission segmentation are
unchanged; the legacy FEC MSS override is ignored in this mode. Compact
parity source descriptors preserve all offsets, lengths and CRC32 values.
A logical parity row larger than the path MTU is split into separately
authenticated packets, and counted as a usable row only after complete
reassembly. Planning uses physical packet cost and row erasure
probability, not an assumed independent loss for each part of the same
source packet. The compact-mode staging default is 128 ready cohorts
(configurable); the ordinary retransmission path does not await FEC.

## Reuse

`vendor/fec-classic` is the optimized local GF(256) RS library
from the user's FEC repository at cdecbfb, unchanged, including
AVX2/SSSE3/NEON/scalar implementation and license/provenance. The sliding
prototype exposes narrow safe field-row operations and coefficient accessors
without changing these kernels.
Only fixed classical GF8 is used by this experiment. No large-window
Leopard8/16 algorithm selection, external benchmark calibration,
new network dependency or modification to the main crate's Rust
MSRV is needed. See `vendor/fec-classic/LOCAL_PROVENANCE.md`,
`UPSTREAM.md` and `LICENSE-MIT`. Do not push or publish the
private vendored experiment until licensing/release is settled.

## Planner

Inputs: ordered ordinary retransmission wire sizes (earliest
urgent range first), exact parity wire size including framing,
estimated independent loss rate, one configured group success
target, caller-owned extra packet and wire-byte budget. The low-level
planner also supports a separately stricter head goal for historical
experiments, but the sender policy deliberately does not use it. The planner tests ordinary copies, fixed classic GF8
parity, and GF8 with optional extra copies of the urgent head.
It minimizes extra wire cost among these candidates satisfying
both goals (then packet count; copies win equal-cost ties).
If budget cannot meet the goals it reports that honestly,
preferring head reliability and then group reliability.
It never changes a loss mark, retransmission timing, or
available wire budget. Its estimates are for independent
erasures, not a guarantee under correlated or burst loss.

For the fixed GF8 batch K:R, if the head's effective erasure
probability after its optional copies is q, and X is the
binomial number of remaining source/parity erasures:
group failure = P(X > R) + q P(X = R), head failure =
q P(X >= R). Plain copies use independent per-source erasure
probabilities. The code uses exact binomial recurrence for
this small group geometry, without switching the FEC backend.

Example IID 10% packet loss, equal 1400-byte on-wire costs,
group failure target 1%, priority head target 0.1%:

| Ordinary repair count | Optional extra packet plan | Group failure | Head failure |
| --- | --- | ---: | ---: |
| 1 | two copies | 0.100% | 0.100% |
| 2 | GF8 2:2 and one head copy | 0.127% | 0.028% |
| 4 | GF8 4:2 and one head copy | 0.929% | 0.081% |
| 10 | GF8 10:4 and one head copy | 0.674% | 0.034% |
| 20 | GF8 20:6 and one head copy | 0.972% | 0.033% |

Actual costs and targets are caller inputs. The experimental sender
uses a single `repair_success_probability` default of 0.9999,
regardless of first, second or later ordinary repair. With independent
rounds, failure of both rounds is at most 1e-8 if each achieves this
target; correlated loss or exhausted optional budget can violate it.
The table above is a historical illustration using different targets.
A 10:3 group with looser targets produces the familiar 3.416%
group-failure probability at 10% loss, so the first repair round
fully recovers the group ~96.584% of the time under the model.

## Wire payload and receive socket adapter

Wire version 2 uses a 22-byte header including the minimum absolute 64-bit offset. Each 10-byte source descriptor carries a checked 32-bit displacement, 16-bit length and CRC32 in original GF8 column order. At MTU 1500 with 56 bytes of total envelope overhead and ten sources, the maximum padded width is 1322 bytes. The live W32 carrier at MSS 960 fits a 1400-byte MTU with the full authentication tag. Check RX-PEER-MSS on both peers for every comparison.

`wire::plan_wire` includes actual parity frame size, outer headers,
optional copies and the caller's remaining budget. `encode_group`
accepts only already-dispatched ordinary repair sources. The receiver
checks frame length, geometry, range overlap/overflow, caller-supplied
admission bounds, per-connection group limits and TTL; duplicate
parity is not counted twice and conflicting metadata is rejected.
CRC32 and zero-padding detect inconsistent reconstructed data but
are **not authentication**. Retired groups have bounded duplicate
suppression. Ordinary repair remains the fallback for any unavailable
or rejected optional group.

The opt-in QTCP Socket adapter reads sources only from actual queued
bytes or assembler-confirmed out-of-order bytes, and refuses holes,
consumed bytes and out-of-window ranges. Recovered data uses the same
receive storage/assembler admission as ordinary input, without
processing a synthetic ACK, RTT sample, FIN, or advertised remote
window. It sends cumulative ACK/SACK only for admitted bytes. Tests
cover normal and wrapping TCP sequence coordinates, duplicate/late
recovery, conflicting overlapping data, and post-FIN rejection.

## Sender staging in the real socket

The opt-in `set_lab_repair_fec_config` library API accepts `sender::Config`.
It preserves the ordinary send path: only successful device dispatch of
an already-sent data segment is observed, before ordinary accounting
continues. New data, keepalives, window probes, control flags, failed
emissions and legacy extra copies cannot enter a batch. Actual GSO chunks
are considered individually against the previous transmitted frontier.
The per-connection 64-bit offset advances only on validated cumulative
payload ACK; SYN/FIN do not count, and socket reuse resets the state.

Batch count, payload budget and optional batching time are explicit
caller-configurable parameters (experimental defaults: 16 sources,
32 KiB and `batch_delay_rtt_percent = 3`; four ready batches). At
300 ms measured RTT the group waits at most 9 ms, at 10 ms RTT only
0.3 ms. The fixed `batch_delay_us = 2000` is used before any RTT
measurement, or when the ratio is set to zero for fixed-window A/B
experiments. The deadline is snapshotted when the first ordinary
repair is emitted, so a later RTT sample cannot extend the batch.
A full group or expired timer seals the batch, not the ordinary repair. Overlapping source ranges
seal separate groups rather than counting duplicated bytes as two
independent sources, and pressure drops optional work. Cumulative ACK
removes already/partially acknowledged source ranges from pending
batches. `take_lab_repair_fec_batch` provides sealed batches to the lab carrier; `Batch::prepare` uses the current actual extra wire budget and
returns copies or fixed GF8 parity with exact wire costs. It reports
an unmet target when optional budget cannot achieve it.

The carrier consumes sealed batches with a W32 sliding window and stride 8. Optional staging pressure is counted separately in FEC-STAGING. A cold source remains an erasure until resident. Decoder lookups do not enqueue disk reads. Ordinary retransmissions retain priority and asynchronous cache bypass.

## Historical version 1 packet-erasure exercise

`wire_trials` runs actual serialized parity and exact recovered-byte
checks in 20,000 simulated IID 10% erasure groups per seed, each with
10 ordinary repair packets of 1200 payload bytes. The selected plan
was 4 parity packets plus 1 ordinary copy for the urgent head, costing
6880 optional wire bytes per 12400 ordinary repair wire bytes. It
uses example outer headers of 40/56 bytes, not measured network
headers. Results:

| Seed | Ordinary first-repair group failures | FEC group failures | Ordinary head failures | FEC head failures |
| --- | ---: | ---: | ---: | ---: |
| 319ba51 | 65.115% | 0.690% | 10.120% | 0.040% |
| 91fedb1 | 65.735% | 0.665% | 10.000% | 0.010% |

With the new uniform **0.9999** target (`wire_trials -- 0.9999 100000`),
the same K=10, 1200-byte scenario chooses seven GF8 parity packets and
one extra ordinary copy, 11110 bytes of extra wire cost per 12400 bytes
of ordinary repair (about 89.6% extra repair wire traffic, or about 9%
of original wire traffic when the original loss rate is 10%). Model
whole-group failure is about 0.0066%. Two independent deterministic
100,000-trial seeds measured whole-group failure 0.0040% and 0.0060%,
with 109438800 and 109251600 recovered bytes checked exactly.

These results validate the implementation under independent simulated
packet erasures; they do not establish actual throughput or burst-loss
performance. No main or SSD branch changes.

## Run

From `tools/repair-fec`:

```sh
cargo test --locked --release
cargo run --locked --release --example plan
cargo run --locked --release --example wire_trials
cargo run --locked --release --example wire_trials -- 0.9999 100000
```

The tests include all erasure patterns up to R for a small GF8
group, a known binomial case, budget compliance, strict head
targets and the one-packet copy case.

From the repository root (opt-in socket integration tests):

```sh
cargo test --features repair-fec-experiment --lib
```

## Cumulative sliding-window comparison

See [SLIDING.md](SLIDING.md) for historical offline comparisons using the original wire costs. Live results use the version 2 envelope.

## Opt-in laboratory on-wire carrier

The `repair-fec-experiment` feature now has a laboratory carrier. Set a shared
random 32-byte hex `QTCP_LAB_FEC_KEY` on **both isolated test peers**, with an
explicit `QTCP_LAB_FEC_LOSS` estimate (e.g. `0.1`). The cumulative target is fixed at `0.9999`. Enable traditional SACK on both peers. No key is logged; no default key or
production activation exists. The lab HMAC-SHA256 is bound to the ordered
live TCP SYN sequence origins and frame bytes. Production session-bound
TLS-derived authentication and measured repair loss feedback remain separate
work. Only the experiment's parity control uses the dedicated no-ACK URG
marker, an out-of-window sequence, and zero ordinary sequence-space length.
If a marker is lost, the packet has no ACK and isn't eligible as ordinary
established stream data. Unknown/unmatched parity has no RST response; bad
HMAC frames never reach the receive equations. A real RACK recovery test
serializes the actual control TCP packet, rejects a corrupted authentication
tag, then recovers and acknowledges the missing actual bytes.

Ordinary repairs and urgent ACK/window traffic precede optional parity;
new data shares the configured wire pacer. Optional bytes are charged to
pacing and held in an optional flight ledger for a measured RTT, deducted
from new-data/optional budget (not a requirement to postpone an eligible
ordinary repair). The experiment replaces legacy redundant-copy policy only
when the lab key is configured. The advertised MSS is reduced on the opt-in
carrier to fit the maximal W32 metadata and full HMAC tag in the chosen MTU;
`QTCP_LAB_FEC_MSS` can set the same explicit MSS for a non-FEC baseline.
If exact source metadata does not fit, the existing copy fallback applies.
The experiment is not production-compatible and must not be deployed in
normal tunnels without further validation. `FEC-STATS` reports parity
packets, optional copied packets, optional wire bytes, authenticated parity
frames admitted to decoder, and recovered bytes, in this order.

[NETWORK.md](NETWORK.md) records the original branch's historical trials. Use the SSD handoff for comparable measurements.
