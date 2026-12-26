# Experimental: irrevocable SACK with retransmission FEC

The default tunnel still uses traditional SACK plus retransmission-only FEC.
This experiment allows both controlled tunnel endpoints to opt into the
irrevocable receipt contract while retaining the exact same authenticated
repair carrier and redundancy policy. This does not add a wire negotiation.
Both peers must be configured consistently. It does not enable SSD transmit
storage for the sparse queue; that configuration is still rejected.

```toml
[defaults]
experimental_traditional_sack = false
fec_enabled = true
# fec_key = "<same 32-byte hexadecimal repair authentication key on both peers>"
```

Only successfully transmitted ordinary repairs contribute source bytes to
the bounded FEC staging queue. Staging owns those bytes independently of
the sparse TCP send cache; early selective release therefore cannot
invalidate already captured sources. Optional repair copies revalidate
their source against current send storage; if absent, they are dropped.
The decoder continues to admit only actual receive gaps after validating
the authenticated frame, and ordinary retransmission is unchanged.

The combined regression serializes real authenticated FEC control packets.
It delivers one ordinary repair, selectively acknowledges that source and
proves its send-storage block is released before the parity frame is
emitted. It then recovers the missing first repair, verifies the complete
payload, and rejects tampered frames. The traditional tiered-storage
regression continues to exercise the same carrier.

## Planning hot path

Initial same-binary Linux H2 comparisons showed a sender CPU bottleneck:
at 300 ms RTT, 10% loss, 5 ms jitter, 1% reordering, 1,000 Mbps configured
goodput and 128 MiB TX, the combined mode averaged 226 Mbps / 35.34
sender CPU seconds per GiB versus 551 Mbps / 11.78 for traditional SACK
with identical FEC; all 16 full-file checksum checks passed. A separate
12-second CPU-clock sample attributed 54.46% of combined-mode sender
samples to plan search and its log1p, expm1 and integer-power functions.

The exact planner now skips infeasible parity geometries using the
non-head-loss lower bound, uses an already feasible parity plan as a strict
wire-byte upper bound on copies, and reuses identical power/log terms.
If neither kind can meet the goal, it retains the original fallback
prioritization. Candidate comparisons and tie behavior are unchanged.
The test-only old exhaustive implementation is used as an oracle for 815
cases, including varied loss, budgets, unequal packet costs, split rows
and fallback; chosen redundancy, cost and floating failure values match
bit-for-bit. A native release microbenchmark (1,000 32-source plans,
0.05–0.199 loss, 0.9999 success target) was 216.17 ms old versus 3.54 ms
new. These are planning CPU times, not a transport throughput claim.

## Same-binary A/B after the exact planner optimization

Linux dual-vCPU guest, isolated routed veth and netem, H2 over mutually
authenticated TLS (raw public key), RAM storage on both endpoints,
2 Gbps forward bottleneck, 300 ms RTT, forward independent 10% loss,
5 ms jitter and 1% reordering (clean control: all three zero). Both modes
use retransmission FEC, no repair copies, identical 128 MiB RX/H2 receive
windows, 128 MiB controlled span, gain 2 and received-goodput targets.
Two loss seeds (9271/9272), reversed execution order for seed 9272.
2 GiB per 1,000 Mbps run, 1 GiB per 200 Mbps run. All 16 SHA-verified
runs passed before optimization and all 16 after. The following are means
over both seeds; goodput and CPU are measured after the first 10 seconds,
RSS is median process resident memory per run; tail statistics are from
the whole application transfer.

| Target Mbps | Loss | TX MiB | SACK | Goodput Mbps | TX CPU s/GiB | RX CPU s/GiB | TX RSS MiB | RX RSS MiB | Gap P99.9 ms | Max gap ms |
|---:|---:|---:|:---|---:|---:|---:|---:|---:|---:|---:|
| 1000 | 10% | 128 | traditional | 566.18 | 11.37 | 7.74 | 154.45 | 145.40 | 139.36 | 412.81 |
| 1000 | 10% | 128 | irrevocable | 498.28 | 13.68 | 8.67 | 153.21 | 143.28 | 122.21 | 441.78 |
| 1000 | 10% | 64 | traditional | 532.45 | 12.60 | 8.30 | 87.39 | 145.75 | 123.69 | 318.45 |
| 1000 | 10% | 64 | irrevocable | 466.56 | 14.69 | 9.04 | 98.70 | 144.37 | 97.85 | 317.06 |
| 200 | 10% | 128 | traditional | 198.70 | 22.85 | 20.12 | 144.12 | 140.68 | 22.22 | 38.18 |
| 200 | 10% | 128 | irrevocable | 198.97 | 19.11 | 21.79 | 154.59 | 140.77 | 23.01 | 79.75 |
| 1000 | 0% | 128 | traditional | 546.38 | 10.01 | 10.59 | 160.25 | 162.96 | 51.92 | 362.25 |
| 1000 | 0% | 128 | irrevocable | 499.06 | 11.27 | 11.99 | 155.79 | 155.10 | 67.37 | 327.20 |

The planner optimization recovered most of the combined mode's initial
performance deficit, not all of it. Both modes meet the 200 Mbps target.
At 1,000 Mbps the traditional mode is still faster; neither saturates the
target in this two-vCPU topology. At 128 MiB the combined mode has roughly
the same resident memory as traditional FEC; at 64 MiB it uses about 11 MiB
more sender RSS than traditional FEC at the same setting. Early release of
logical payload is not equivalent to release of process RSS. The combined
mode reduces typical tail gaps in the lossy 1,000 Mbps cases, but the
128 MiB mode has more gaps at least 300 ms (mean 7 versus 4 per run).
These results do not justify changing the default yet.

Post-optimization regressions: 48 FEC tests (one ignored microbenchmark),
1,153 core tests (three ignored), seven integration tests and 70 Linux
tunnel tests (two ignored).

A separate post-optimization 12-second sender CPU sample on seed 9271,
1,000 Mbps, 128 MiB, 10% loss, with diagnostic logging and a 1 GiB verified
transfer, attributed 3.02% of samples to the same planner/probability
symbols (2.50% planner, 0.42% expm1, 0.10% powidf2; log1p not sampled),
versus 54.46% before. The remainder was distributed across kernel/network
processing, copying, sparse and delivery metadata lookup and cryptography;
the largest single symbol was kernel spin unlock at 9.38%. This is not
evidence of one dominant remaining planning bottleneck.

## Avoiding short, unemitted sparse allocations

The sparse sender originally ended an allocation run at each application
write, even if its last block was shorter than the effective MSS and had not
yet been emitted. This prevented the next write from filling that short
block, creating extra small packets and breaking adjacent software-GSO
trains. The new path fills such a tail only if **none** of its old bytes
have ever been transmitted. It uses the highest emission frontier,
including the saved frontier after a retransmission cursor rewind. An
emitted block is never extended, moved across a recovery-record boundary,
or resurrected after selective release. FEC source ownership and ordinary
retransmission are not changed.

The executable allowance calculation is verified by Verus; the actual
append code reuses the existing verified gather, admission, and accounting
primitives. Targeted tests cover partial emission, selective reclamation,
iterator admission, coordinate exhaustion and saved emission frontiers,
plus 48 × 600 randomized mixed-lifetime cases. The complete verifier passed
632 proofs in 35 modules without errors. This does not imply that all
socket/allocator interactions are formally verified.

A separate exact control for shared-journal receipt scanning did not
improve this tunnel's performance: the production profile already uses
the non-shared incremental receipt path. Turning off the general
incremental cursor was not a valid control for that proposed optimization;
it is not included in the retained change.

Using the same 800 µs experimental sparse-GSO quantum, two 1 GiB runs at
the lossy 1,000 Mbps target averaged 505.45 → 552.49 Mbps and sender CPU
13.03 → 11.21 s/GiB with short-tail packing. Diagnostic counters fell
from 49,136 to 35,582 batch calls and 232,779 to 180,289 single calls.
Approximately 11.7 MB of payload per GiB was packed into previously
short, unemitted tails. The 800 µs quantum separately compared favorably
to 1,600 µs in the screening runs. It is a software-train grouping
interval, not a change to the requested wire or useful-payload rate.

### Larger transfer and physical cache budget comparison

Same H2/RPK topology and settings as the earlier test, with a constant
128 MiB controlled sequence span and 128 MiB receiver/H2 window. The
physical sender budget varies independently. All 14 lossy gigabit runs
(2 GiB each) passed SHA verification, with both seeds represented in
each row. The optimized mode uses the 800 µs train quantum and packing;
the original combined control uses 1,600 µs and no packing.

| TX budget MiB | Mode | Goodput Mbps | TX CPU s/GiB | RX CPU s/GiB | TX RSS MiB | RX RSS MiB | Gap P99.9 ms | Max gap ms |
|---:|:---|---:|---:|---:|---:|---:|---:|---:|---:|
| 128 | original combined | 511.94 | 13.36 | 8.23 | 153.32 | 145.78 | 141.02 | 416.80 |
| 128 | traditional + FEC | 555.01 | 11.40 | 7.97 | 154.38 | 148.75 | 147.38 | 427.54 |
| 128 | optimized combined | 537.53 | 12.14 | 8.21 | 144.76 | 148.46 | 133.91 | 461.91 |
| 64 | traditional + FEC | 536.23 | 12.36 | 8.10 | 87.60 | 148.14 | 115.57 | 428.89 |
| 64 | optimized combined | 515.28 | 12.95 | 8.49 | 98.45 | 147.16 | 122.50 | 346.01 |
| 32 | traditional + FEC | 376.36 | 15.21 | 11.68 | 50.85 | 142.36 | 113.31 | 223.61 |
| 32 | optimized combined | 387.27 | 15.02 | 11.04 | 57.10 | 142.46 | 120.47 | 278.05 |

At 128 MiB the optimized combined mode is about 3% slower than traditional
FEC and uses about 10 MiB less median sender RSS, but its mean sender
peak RSS is higher (174 versus 158 MiB). At the smaller physical budgets
the traditional mode uses less RSS, and both modes are substantially slower
at 32 MiB than at 64 or 128 MiB. In this topology an earlier logical SACK
release does not establish an overall physical memory advantage. Retaining
the experimental combined mode is useful; switching the default receipt
contract is not justified by these results.

The remaining controls also passed two 1 GiB runs per mode at 200 Mbps
and two 2 GiB runs per mode without loss, making 22 verified transfers
in this second long-flow matrix.

| Target Mbps | Loss | Mode (128 MiB TX) | Goodput Mbps | TX CPU s/GiB | RX CPU s/GiB | TX RSS MiB | RX RSS MiB | Gap P99.9 ms | Max gap ms |
|---:|---:|:---|---:|---:|---:|---:|---:|---:|---:|
| 200 | 10% | traditional + FEC | 198.67 | 22.79 | 20.07 | 144.25 | 140.70 | 23.33 | 54.48 |
| 200 | 10% | optimized combined | 199.19 | 18.32 | 20.95 | 154.62 | 140.95 | 25.24 | 164.74 |
| 1000 | 0% | traditional + FEC | 506.77 | 10.61 | 11.90 | 159.76 | 142.97 | 46.94 | 313.82 |
| 1000 | 0% | optimized combined | 612.89 | 8.29 | 9.20 | 147.70 | 163.30 | 57.40 | 335.98 |

The 200 Mbps target remains achievable with either mode. The controlled
combined mode uses less sender CPU at this rate, but not less sender RSS.
The clean control has greater throughput with the optimized combination;
neither mode reaches the gigabit target in the dual-vCPU H2 topology.

### Actual default path confirmation

The final binary enables packing and the 800 µs grouping interval only
for the explicitly configured irrevocable-SACK + FEC mode; the shorter
interval is applied only when the device supports sparse aggregate
transmission. Traditional SACK remains the default, and a non-FEC
controlled socket retains its original behavior. No lab overrides were
set for this six-transfer verification. All six SHA checks passed.

| Target Mbps | Loss | Mode (128 MiB TX) | Seeds | Goodput Mbps | TX CPU s/GiB | TX RSS MiB | Gap P99.9 ms | Max gap ms |
|---:|---:|:---|---:|---:|---:|---:|---:|---:|
| 1000 | 10% | traditional + FEC | 2 | 563.56 | 11.48 | 151.15 | 142.59 | 472.96 |
| 1000 | 10% | optimized combined | 2 | 530.77 | 12.43 | 155.73 | 121.51 | 459.99 |
| 200 | 10% | optimized combined | 1 | 199.14 | 18.18 | 154.65 | 20.62 | 44.08 |
| 1000 | 0% | optimized combined | 1 | 569.12 | 9.24 | 142.73 | 72.54 | 330.83 |

The final confirmation reinforces the earlier conclusion: packing
improves the experimental mode and the performance gap is much smaller,
but there is no reliable physical RSS advantage over traditional SACK/FEC
at comparable useful throughput. This experiment remains on its own
branch, not the main receipt contract. SSD caching is likewise a separate
experiment; RAM remains the normal default.

Final source verification: 1,157 core tests (three ignored), seven
integration tests, 70 Linux tunnel tests (two ignored), no_std builds with
and without alloc, and 632 Verus proofs across 35 modules. The full second
optimization effort completed 26 screening, 22 long-flow matrix, and six
actual-default transfers with successful SHA checks (54 transfers total).
