# QTCP repair-only FEC experiment

This isolated package contains the **repair planner, experimental parity
payload, sender staging, and receive recovery**. The opt-in root crate feature
`repair-fec-experiment` captures actual successfully emitted ordinary
repair packets and exercises recovery against the real QTCP receive
ring/assembler. No network parity packet is emitted or intercepted yet,
and the experiment is not enabled by default. The ordinary retransmission is dispatched immediately;
the planner receives the selected source ranges and the real remaining
optional packet/wire-byte budget, then recommends only additional
copies or parity. Neither the SSD branch nor main is changed.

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

Each parity frame repeats the exact group geometry: 14-byte header
(version, K/R, parity index, padded width, group ID), 14 bytes per
source (64-bit unwrapped stream offset, actual 16-bit length, CRC32),
and one systematic GF8 parity shard of padded width. One parity
frame must fit a single IP packet after the actual outer headers and
authentication tag; no IP fragmentation or silently optimistic plan.
For example, MTU 1500, 56 outer bytes and 10 sources permits at most
1290 bytes of source payload. Full-size ordinary repairs that do not
fit are ineligible for this frame and the planner considers copies
instead. The transport experiment must explicitly test a smaller
MSS against a same-MSS non-FEC baseline or improve metadata packing;
it must not silently change the main/default MSS.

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
batches. `take_lab_repair_fec_batch` provides sealed batches to a future
carrier; `Batch::prepare` uses the current actual extra wire budget and
returns copies or fixed GF8 parity with exact wire costs. It reports
an unmet target when optional budget cannot achieve it.

The captured batch must still be serviced by a real carrier scheduler;
there is **no new network emission** or timer wakeup for FEC in this
checkpoint. Legacy optional-copy behavior is unchanged. Once the new
carrier is enabled it must avoid paying for both independent policies.

## Remaining transport integration

- Read recently consumed sources from a bounded recent-byte cache if
  necessary, never by reading free ring storage or blocking application
  reads. Resolve incoming unwrapped stream positions for the live socket.
- Add an explicitly enabled, authenticated parity control carrier in
  the actual QTCP packet path. Parity must have no stream sequence/ACK
  semantics, even if identification is lost; an unauthenticated control
  packet must never inject bytes. Bind control authentication to the
  live connection and reject replay. The CRC alone cannot do this.
- Charge real optional packets to the pacer and flight budget while
  keeping ordinary repair eligible first. Test actual RACK repair,
  mixed packet size, reorder, burst loss and wire-accounting regressions.

## Packet-erasure exercise (not a throughput benchmark)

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

See [SLIDING.md](SLIDING.md) for the offline fixed16 versus W16/W32 comparison,
including actual RS cross-window elimination, equal wire-byte-budget tests,
nominal cumulative targets, and a correlated-loss stress trace. The opt-in rolling sender and full-payload online receiver now also have
socket integration tests; no sliding mode is enabled in a tunnel or actual
network carrier yet.

## Opt-in laboratory on-wire carrier

The `repair-fec-experiment` feature now has a laboratory carrier. Set a shared
random 32-byte hex `QTCP_LAB_FEC_KEY` on **both isolated test peers**, with an
explicit `QTCP_LAB_FEC_LOSS` estimate (e.g. `0.1`) and optionally
`QTCP_LAB_FEC_SUCCESS` (default `0.9999`). No key is logged; no default key or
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

See [NETWORK.md](NETWORK.md) for the first real SHA-validated 300ms/10% H2
network comparison. No throughput default was accepted. The optional
`QTCP_LAB_FEC_INTERLEAVE=1` A/B had substantially worse throughput and is
left disabled. Cached matrix/plan changes reduce receive CPU but do not
solve high-tier performance.
