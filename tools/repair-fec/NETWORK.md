# First real network evaluation of repair-only FEC

> Historical non-SSD experiment. The old W32 layout caps FEC MSS at 866 for a 1400-byte tunnel MTU even when configured for 960. Do not use these figures as a matched-MSS comparison. See [HANDOFF.md](HANDOFF.md).

Local experimental branch only, no remote publication or production
configuration. All transfers used the user's isolated two-vCPU Sandbox,
both endpoints on the same guest, veth/netns test topology, offloads off,
H2+mTLS single flow, 300 ms RTT, nominal 10% forward random loss, 5 ms jitter,
1% explicit reordering, 2 Gbps modeled bottleneck. Both baseline and FEC
advertise MSS 960 to fit W32 control packets; the normal main default MSS
is not altered. The baseline is QTCP with its existing redundant repair
copies, not kernel TCP or Hy2. Both paths use the same fixed sent-rate target
and same seed; each 256 MiB transfer is SHA-256 checked. Because the peers
share two vCPUs, these runs do not establish independent endpoint CPU limits.

## Carrier verification

69ff997 implements experimental PSK/HMAC-SHA256 parity frames with no
ordinary sequence-space/ACK semantics, origin binding, device-emit-only
confirmation, real optional flight/pacing accounting, and controlled gap
admission. 64 MiB smoke at 200 Mbps seed9271 completed SHA, body 147.29 Mbps;
the peer received >2600 authenticated parity frames and approximately
0.98 MB worth of reconstructed source ranges in the periodic diagnostic.
The earlier byte counter included the whole recovered range when any gap
was admitted; the follow-up corrects it to count only fresh gap bytes.
Counters from first runs must not be interpreted as exact newly delivered
bytes. End-of-transfer periodic diagnostics may miss the last partial second.

## Initial same-MSS A/B

256 MiB body goodput (Mbps; shorter than a steady-state long flow):

| Configured sent rate | Seed | Baseline | Initial carrier | Cached GF8/plan |
|---|---:|---:|---:|---:|
| 200 | 9271 | 165.5 | 159.2 | 156.1 |
| 200 | 9272 | 165.1 | 159.2 | 159.7 |
| 1000 | 9271 | 246.3 | 330.4 | 173.7 |
| 1000 | 9272 | 326.7 | 118.5 | 169.9 |

Initial/cache CPU seconds per successfully delivered GiB (TX/RX):

| Rate / seed | Baseline | Initial FEC | Cached FEC |
|---|---:|---:|---:|
| 200/9271 | 20.8/24.5 | 35.9/36.6 | 36.2/25.5 |
| 200/9272 | 20.8/24.2 | 36.4/35.8 | 36.4/25.6 |
| 1000/9271 | 26.6/19.3 | 17.9/12.6 | 40.3/21.4 |
| 1000/9272 | 19.3/16.6 | 65.5/19.8 | 41.2/18.0 |

All eight initial and four cached runs verified. Reusing actual K/R parity
rows and K/R/width codec plans, refreshing only relevant missing/known
sources, and caching the matching fixed-reference plan reduce the repeated
matrix construction work. The 200 Mbps RX CPU/GiB dropped ~28–30%, but the
sender CPU is still elevated. Throughput did not improve reliably. The
1000 Mbps seed9272 initial run spent most of its approximately 18.12 s body
transfer at very low goodput before accelerating; its final 10s-to-end
interval was ~487 Mbps. Initial and cached high-tier profiles show very
few parity packets under continuous ordinary recovery and large stalled
periods; these are not a reliable throughput gain.

## Optional pacing-slot fairness (rejected A/B)

`QTCP_LAB_FEC_INTERLEAVE=1` is a separate *off-by-default* lab flag. It
allows an already-ready parity packet to occupy one available pacing slot
after a successful ordinary repair, even when another normal repair is
eligible. The next ordinary repair has priority again; sources never wait
for a group to fill. This keeps real wire accounting, but inevitably shares
wire service with ordinary repair. A deterministic test verifies the
strict versus interleave sequence and no batch-wait gate.

Both 1000 Mbps 256 MiB tests validated integrity, but the performance
screen **failed**: seed9271/9272 body 83.3/97.7 Mbps, TX CPU/GiB 94.5/80.5.
In seed9271 the sender emitted at least 65,575 parity packets / 91.8 MB of
optional wire traffic (periodic diagnostic), about 34% of the 256 MiB
business payload. Aggregate forward qdisc sent 426.8 MB. This shows that
applying the fixed-reference redundancy budget to the real quantity of
repair attempts can spend far more than the offline IID projection (which
assumed ordinary repairs were only about 10% of original transmissions).
The result is unacceptable for throughput and this flag remains disabled.

## Decision / next evidence

No main merge or performance default. Correctness of actual carrier plus
SHA is established for these isolated paths. The next optimization should
first measure unique lost ranges versus repeated/false/late repair attempts
and actual optional repair outcome, then calibrate cumulative redundancy
from those observations and actual constrained pacing capacity, rather than
expanding optional traffic on every observed retransmission indiscriminately.
The current 960-byte MSS is itself an overhead cost; a more compact MTU-safe
carrier is needed before evaluating realistic main-MSS gigabit efficiency.
PSK origin binding is a lab mechanism; TLS-exported per-session key material,
replay hardening, loss feedback and long-flow regression remain necessary
before any production consideration. Original strict priority and optimizations
are experimental; slot interleave is retained solely as an explicitly disabled
negative A/B. Sandbox namespaces and processes cleaned up.
