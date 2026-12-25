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
