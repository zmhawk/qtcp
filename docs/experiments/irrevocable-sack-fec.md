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
