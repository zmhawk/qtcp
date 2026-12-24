# Experimental: traditional SACK with tiered payload storage

This is an independent experiment for qtcp's two controlled endpoints. The main
branch's mandatory irrevocable SACK remains unchanged. The compatibility branch
is a reference for traditional SACK behavior, not a base to roll back later
correctness or performance fixes.

## Hypothesis and comparisons

Compare A: current irrevocable SACK + RAM, B: traditional SACK + RAM, C:
traditional SACK + SSD. Compare C against B to isolate the storage effect, and B
against A to isolate receipt semantics. Also consider irrevocable SACK + SSD as
an ablation if results merit it. Separate logical sequence/window capacity,
resident memory, and disk quota. Keep the same congestion, pacing, and recovery
policy across configurations.

On a high-RTT connection, emitted payload is cold until likely recovery or ACK.
At 1 Gbit/s and 300 ms RTT the ideal one-RTT payload is 37.5 MB, before loss
recovery or head-of-line blocking. Standard SACK may require retaining a much
larger logical span until cumulative acknowledgement; a file-backed store can
hold cold payload without a per-packet heap allocation. Account for actual
monthly traffic and write amplification rather than hypothetical continuous
line-rate traffic.

## Send side

- Stage hot data in memory, emit normally, then asynchronously write contiguous
  completed/emitted ranges in larger extents. Start by comparing 256 KiB, 1 MiB
  and 4 MiB extents; compare low-RTT bypass thresholds 5/10/20 ms as candidates,
  not a fixed policy. Test RAM-pressure-triggered and eager-spill policies.
- Keep exact sequence/extent location, transmission/ACK and repair state in RAM.
  Only release the in-memory payload after a full successful write. SACK marks
  receipt but cannot release the last copy until cumulative ACK. The hot queue,
  in-progress writes, and near-term recovery/prefetch keep their own budget.
- RACK/retransmission asks for the original bytes; never manufacture or drop
  data. Disk reads and bounded readahead happen outside the protocol lock.
  Measure recovery latency to determine whether reads meet the existing
  recovery schedule. If not, reject that policy rather than inflate RTO.

## Receive side

- Start with RAM, serve contiguous bytes to the consumer immediately. Payload
  unconsumed for a few milliseconds becomes a candidate, with priority for
  large stable ranges behind unresolved gaps. Combine age, size, and likely
  consumption; do not turn a threshold into one synchronous write per packet.
- Async writes transfer ownership only on successful completion. A consumer
  racing an in-progress write can read existing RAM; a completed cold extent
  is prefetched before delivery. Never report an apparent byte range before
  storage is actually available. Already cumulatively ACKed but unconsumed
  bytes are not discardable even with traditional SACK.
- Preserve existing overlap/sequence/wrap/FIN and cancellation semantics.
  Backpressure if the reserved RAM/SSD capacity is insufficient. A read or
  write error must not silently lose ACKed bytes; fail the connection explicitly
  when recovery is impossible.

## Evaluation gates

1. Restore traditional renegable SACK semantics on the latest main code and
   test cumulative ACK boundaries, receiver reneging, RTO restoration of
   selectively acknowledged data, and real byte integrity; do not revert
   unrelated fixes or remove the current main contract.
2. Instrument the hot/cold age and contiguous extent distributions with no
   disk I/O. Record which bytes would spill, then which would need readback.
3. Implement a bounded, opt-in storage prototype behind a hosted-only API.
   Separate resident, pending I/O and logical capacity; preallocated bounded
   temporary storage, private file permissions and reliable cleanup. Measure
   physical RSS including the page cache, and disk bytes and I/O latency.
   Do not introduce synchronous disk IO into the socket/device poll path.
4. Fault injection for short I/O, disk full, write/read errors, concurrent ACK
   or consumer completion during I/O, cancellation and overlapping data.
   Verify every surviving byte, resource quota, and reclamation. Extend
   component proofs before production consideration.
5. Run same-topology long-stream full-checksum A/B/C benchmarks, high RTT with
   loss/jitter plus clean and low-RTT controls, multiple streams for memory
   constraints. Record goodput, stalls, RSS, CPU-seconds/GiB, disk read/write
   bytes and latency. A successful prototype should preserve throughput and
   meaningfully reduce RAM at equivalent configured capacity.

RFC 2018 sections 5 and 8 describe traditional SACK receiver reneging and sender
retention until cumulative acknowledgement:
https://datatracker.ietf.org/doc/html/rfc2018#section-8
