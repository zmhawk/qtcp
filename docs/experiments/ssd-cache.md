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

## Unified storage abstraction and common policy

Use one payload extent store for both send and receive and for both kinds of
SACK. The TCP state machine owns sequence coordinates, receipt state, timing and
recovery metadata; it never depends on the medium storing the payload. The
storage engine owns the bytes, extent allocation, lifetime, capacity and I/O
completion. The same API must support an in-memory backend, and a bounded
file-backed backend whose configured directory can be on SSD or an OS RAM disk
(e.g. tmpfs). RAM disk and SSD are the same file-backed mode, not distinct
protocol implementations.

The conceptual operations are reserve / submit write / complete and publish /
request range read / complete read / release. They use opaque, generation-safe
extent IDs and relative offsets rather than permanent borrowed slices. An
asynchronous submission is not storage completion; never release the preceding
valid copy on a failed or partial write. The RAM backend can complete operations
immediately; the file backend can complete asynchronously outside the protocol
lock. Reads must return the precise bytes for the requested sequence range.
Expose logical, resident, pending-I/O and backend usage independently; reserve
quota before acknowledging a transfer of storage responsibility.

The common policy selects extents using three orthogonal parameters:
- Backend and its capacity budget; RAM/file directory is independent of
  protocol policy and can be exchanged for A/B testing.
- Delay threshold in milliseconds; on transmit, measured RTT eligibility
  determines whether emitted bytes are likely cold long enough to justify
  spilling (or an optional age debounce). On receive, the actual elapsed
  unconsumed time determines eligibility. Unmeasured short-lived connections
  and ready-to-consume/retransmit bytes stay hot. Both use the same
  configurable threshold mechanism, with separate optional TX/RX overrides.
- Minimum eligible contiguous extent size; contiguous runs smaller than this
  remain in RAM and adjacent valid runs can coalesce. Never bridge an
  unreceived/unsent hole just to make a larger extent. Tail fragments,
  out-of-order I/O completion, and generation/sequence wrap are handled
  without padding application data or changing wire packet size.

Proposed experiment configuration shape (illustrative, not implemented and
not performance-tuned defaults):

```toml
[storage]
backend = "file"            # "ram" or "file"; file directory can be SSD or RAM disk
directory = "/path/to/cache" # required for file only
delay_threshold_ms = 10     # candidate; compare 5 / 10 / 20 etc.
min_block_kib = 256         # candidate; compare 256KiB / 1MiB / 4MiB
# tx_delay_threshold_ms = 10 # optional RTT eligibility override
# rx_delay_threshold_ms = 5 # optional unread-age override
# resident_mib = ...        # hot + pending RAM quota
# capacity_mib = ...        # bounded backend quota
```

Repeat A/B/C with identical logical capacity and separately vary RAM, file on
SSD and file on RAM disk. This separates bookkeeping cost from disk latency and
allows small-RAM VPS and large-RAM NAS deployments to use the same transport
logic. A lower delay threshold or smaller extent is not necessarily faster;
measure cold residency, read amplification, write amplification, I/O wait,
peak resident memory (including kernel page cache) and retransmission latency.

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

## Traditional-SACK baseline implementation

On this experiment branch only, configure both controlled endpoints with
`experimental_traditional_sack = true` in their tuning section. The default
remains irrevocable SACK. The baseline uses the ordinary RAM send ring and
negotiated standard SACK; it disables journal-preserving RTO so stale advisory
receipts cannot suppress replay of reneged bytes. All uncumulatively
acknowledged bytes remain in the send queue. Tests cover actual SYN/ACK
establishment, RTO replay of a formerly SACKed tail for both Brutal profiles,
and end-to-end byte integrity after synthetic loss. This is experiment B's
first correctness baseline, not a complete standards-compatibility claim or
a file-backed implementation. For A/B, match the logical send span and the
ordinary ring capacity explicitly.

## Standalone extent-store prototype

`storage::experimental_payload` is a hosted-only, worker-owned prototype.
RAM and file backends share identical reserve/write/publish/read/release
semantics and the same spill policy. A quota is reserved before writing,
published only after full successful I/O, and reclaimed after release.
Identifiers are monotonic within one store, preventing stale requests from
accessing a reused physical range. The file backend creates an exclusive
private temporary file and unlinks it before use; the directory determines
the actual medium (SSD, RAM disk, etc.). It does not promise crash recovery,
and page-cache residency is not yet controlled or measured. Caller-owned
read output is usable only after successful I/O.

This is not integrated into a socket; no transport hot path can call it.
The socket-side RAM accounting, cold extent telemetry, partial extent
reclamation, and prefetch scheduling remain
to be implemented before any end-to-end SSD benchmark. Tests exercise both
backends using tiny fixtures, reservation/reuse/fragmentation across 5,000
random operations, ID exhaustion, threshold boundaries and partial-write
failure. A failed read is surfaced without silently freeing the reservation.

### Cold-extent telemetry and recovery reads

Instrument before choosing a minimum block size. For traditional SACK the TX
retained *emitted* range is logically contiguous from SND.UNA through the
actual sent frontier: do not classify unsent queued payload as cold.
An ordinary RTO rewinds from SND.UNA and can often use sequential read-ahead;
time-based RACK repair of scattered missing packets instead risks random
small reads. Record repair byte ranges, distinct cold extents touched,
request coalescing, and time from repair eligibility to bytes ready.
Compare fetch-only-requested bytes with bounded per-extent prefetch. Do not
delay the ordinary retransmission algorithm to manufacture bigger reads.

On RX, random 10% first-pass loss produces runs averaging only about nine
full segments between holes. A 256 KiB contiguous minimum may initially
admit almost nothing; repairs can coalesce those runs later. Count eligible
ranges at the time of actual unread age, rather than assuming all queued
bytes are cold. Record logical span, actual resident bytes, the fraction
eligible to spill at each delay/size pair, and the fraction that would be
read again before cumulative release or application consumption. Report
both total physical bytes and I/O operation counts; SSD and HDD may have
very different read-latency tradeoffs.

### Nonblocking I/O worker prototype

The worker owns the backend and serializes reserve/write/read/release
requests. The reactor-side handle uses only nonblocking try_submit and
try_complete, and a completion notification callback can wake the reactor
instead of polling. Separate configurable operation and pending-byte
budgets include requests and unconsumed completions; rejected operations
return their input ownership. A failed write returns the original payload
along with its error and cannot publish an extent. A successful read transfers
its allocated output back to the caller, which must charge it to its own
resident quota. A disconnected worker is an explicit storage fault.
This is a worker prototype only: integration must choose a bounded shared
worker arrangement, handle connection cancellation and late completion, and
reserve actual resident capacity before submitting reads. It does not yet
replace either TCP buffer.

The isolated diagnostic flags `QTCP_LAB_STORAGE_STATS=1` (with TX stats)
and `QTCP_LAB_STORAGE_AGE=1` now expose once-per-second snapshots. The
latter tracks admitted versus consumed application byte positions, preserving
arrival age across overlapping retransmissions, without depending on TCP
sequence rollover. Arrival time is rounded conservatively upward to 1 ms.
The RX result is a matrix of *currently eligible unread bytes*, by
delay [5,10,20] ms and minimum continuous extent [256KiB,1MiB,4MiB].
A hole or young byte breaks a run; adjacent older ranges can merge. If the
tracker diverges from actual admitted bytes or exhausts its independent
diagnostic range budget, the age result is unavailable, not an estimate.
TX reports the logical emitted-retained span and measured RTT separately;
for irrevocable SACK this is not a physical RAM measurement. No disk writes
or changes to congestion/loss behavior are introduced by the telemetry.
Age tracking is disabled during normal throughput comparisons because
per-packet instrumentation can itself distort the result.

### Measured cold residency and repair-read model

At 300 ms RTT, 200 Mbit/s sent target, 10% forward loss, 5 ms jitter
and 1% reordering (seed 9272, 2 GiB verified with traditional SACK),
steady diagnostic samples showed median emitted/unacknowledged TX
19.93 MiB and out-of-order RX 13.12 MiB. Approximately 20.4% of sampled
RX resident bytes qualified at 10 ms and 256 KiB; 1 MiB and 4 MiB
qualified essentially none. These are occupancy snapshots, not a measured
disk-write rate. TX is the initial spill candidate.

With `QTCP_LAB_REPAIR_READS=1` and traditional SACK, actual successful
repeated TCP payload emissions (not first sends or fake probes) accumulate
four counters for 64 KiB, 256 KiB, 1 MiB and 4 MiB aligned extents:
repeated payload bytes, portion in fully emitted blocks, full block bytes
if fetched on every touch, and full block bytes if reused within one
fixed 10 ms epoch. Cumulative ACK retires the logical origin without
wrapping the stream coordinate. This is a no-I/O workload estimate,
not measured disk IOPS, real cache hit rate or an implemented prefetch
policy. A partial last block remains hot in the model.

The 200 Mbit/s trial above delivered 2 GiB successfully. The repeated
payload rate was about 3.6 MB/s. The hypothetical same-10-ms-epoch
full-block read rates for 64 KiB, 256 KiB, 1 MiB, 4 MiB were
65.5, 137.9, 301.4, 926.1 MB/s, respectively. Whole-block fetching
without retaining hot blocks across recovery epochs is potentially very
expensive. These are trace estimates, not storage benchmarks.

Two 8 GiB traditional-SACK loss trials again stalled after RTO, with
extra packet-socket drops and exhausted send rings. The old ordinary
RTO path discards the recovery journal for the entire old emitted span
and cannot use mature RACK for that span until a cumulative ACK retires
it. Test a separate renegable RTO replay path: retain exact transmission
ranges, clear old selective receipt bits and the scoreboard, replay all
outstanding ranges unless fresh reports or cumulative ACKs retire them,
and invalidate queued copy identities. Rebuild the unsacked indexes,
preserve valid RTT evidence and do not charge the replay sweep as proven
loss. Recovery uses only fresh bounded SACK scoreboard evidence, not
the persistent delivery sampler's historical receipts. This is an
experimental corrective candidate; not evidence of end-to-end fix
until the long-stream loss trials pass.

### First file-backed TCP sender path (experiment only)

The renegable RTO candidate above completed both 8 GiB loss seeds,
507.4 and 506.6 Mbit/s steady, each with one actual RTO and no reported
receiver packet-socket drops; 200 Mbit/s loss remained 165.4 Mbit/s.

The hosted opt-in TX queue now owns absolute stream coordinates independently
of resident bytes. The existing TCP socket sends from hot blocks, preserves
bytes during asynchronous writes, and reads spilled blocks asynchronously on
repair. Full emitted blocks with a measured RTT meeting the configured
threshold can move into the file backend. Cumulative ACK alone retires them.
The reactor is notified on worker completion; a cold miss emits no counterfeit
payload/FIN and reselects the repair after completion. Stale write completions
release their orphan extent, and stale read completions cannot be reused at a
different stream offset. The initial implementation keeps one whole read block
hot (bounded separately from write staging); it is intentionally a correctness
baseline, not the final grouped selected-range design. It also uses a serial
worker with at most one spill pending, not a disk bandwidth optimization.

For the experimental tunnel only, set traditional SACK on both endpoints and
explicitly set `QTCP_LAB_TIERED_TX_DIR` to an owned private directory, prior
to launching. The worker creates exclusive mode-0600 files and immediately
unlinks them; opening and payload operations execute on the worker, not in
the socket poll lock. The trial settings `QTCP_LAB_TIERED_TX_HOT_MIB`,
`QTCP_LAB_TIERED_TX_BLOCK_KIB`, and `QTCP_LAB_TIERED_TX_DELAY_MS` configure
independent hot admission, block size, and RTT eligibility. A worker or file
I/O failure aborts the affected connection; default sockets remain unchanged.
The logical send window remains the configured send capacity. This initial
implementation does not yet control OS page-cache residency, group RACK ranges,
or prove throughput, RAM/SSD efficiency, or production readiness.

A real socket test emits two blocks, waits for both to leave hot RAM, receives
an advisory SACK, then replays the original reneged data after RTO through an
actual temporary file and verifies every returned byte and cumulative retirement.
Additional queue tests cover ACK during pending write/read and low-RTT/unsent
retention. The next step is a small end-to-end smoke trial and selected-range
batch reads based on currently declared loss, keeping only repair bytes hot.

The first real tunnel smoke trials used 64 MiB, 200 Mbit/s target, 300 ms
RTT, 64 KiB blocks and 4 MiB hot staging. File-backed clean/loss trials
both verified SHA (body 193.82/125.43 Mbit/s); the same-binary RAM
control was 193.83/171.22 Mbit/s. The loss trial stored about 67 MB and
read about 274 MB, with approximately 19 MiB logical sender occupancy
and 4 MiB staging at the sampled busy points. This is a short smoke
comparison, not a long-flow benchmark. The OS page cache was not
controlled, so these numbers count queue-owned payload and logical file
I/O, not total machine RAM or physical SSD I/O.

The follow-up selected-read prototype takes the demanded sequence slice and
other already-declared lost segments in the same block from the current
RACK journal. The worker reads that block once, merges overlapping or
adjacent requested slices, and returns only those bytes. Already selected
repair payload can remain in a separate FIFO cache whose payload budget
equals the configured hot-staging budget; new misses evict old copies
rather than removing the authoritative file extent. ACK releases the
authoritative extent only after the entire block is retired. No fixed
millisecond batching delay is introduced, and all repair selection is
revalidated on completion. A unit test demonstrates one full read returning
only four selected bytes of an eight-byte extent, and subsequent new loss
requiring a fresh read; a real file-backed socket RTO test remains covered.

Cross-extent prefetch now immediately submits the demand block and additional
currently declared lost ranges in later cold blocks, while the existing
worker scratch/cache budgets permit. Completions are identified separately;
a demand completion or cumulative retirement wakes the send path, without
waiting for the entire batch. Previously selected fragments in a re-read
block are retained within the cache quota. `QTCP_LAB_TIERED_TX_PREFETCH=0`
disables later blocks for same-binary A/B. The 128 MiB loss smoke pair
(200 Mbit/s target, 300 ms RTT, 10% forward loss, 5 ms jitter, 1% reordering,
64 KiB blocks, 4 MiB staging) delivered 128.86→139.77 and 127.48→137.45
Mbit/s body goodput (both seeds fully verified). Read volume was still
roughly 494–509 MB from the logical file, not actual physical disk reads.
Prefetch was a small portion of requests and does not yet close the RAM
throughput gap. No production path or main branch was changed.

The next screening instrumentation measures wall-clock demand-wait time
(total/max microseconds), and counts proactive read requests. Experimental
`QTCP_LAB_TIERED_TX_PRIME=1` starts the oldest currently declared cold loss
on a fresh RACK mark before the exact paced dispatch, without authorizing
transmission. Worker payload quota can be compared with
`QTCP_LAB_TIERED_TX_IO_KIB` and `QTCP_LAB_TIERED_TX_IO_OPS` (defaults
unchanged). In a short one-seed screen the default 64 KiB/256 KiB worker
quota gave 133.45 Mbit/s; raising quota to 1 MiB gave 133.34 Mbit/s.
Proactive loading with 64 KiB gave 127.85 Mbit/s, not an improvement;
256 KiB proactive gave 137.44 Mbit/s but logical read volume approached
963 MB for 64 MiB of delivered data. The proactive mode stays off by
default. No recommendation of a larger block or pending quota follows
from these short trials.

The spill scan now retains a monotonic absolute next-block cursor rather
than walking the cold prefix every poll; a not-yet-complete or not-yet-emitted
block is reconsidered. The optional pressure policy
`QTCP_LAB_TIERED_TX_PRESSURE=1` only spills when hot staging is fully
allocated, allowing light flows to remain in RAM. The eager policy
remains the comparison default until pressure results are verified.
Tests cover the transition under pressure and a partially filled block,
along with existing failure, multiple pending, and real socket RTO tests.

Pressure-only vs eager (same binary, 128 MiB loss smoke, two seeds):
130.87→131.96 and 123.89→128.38 Mbit/s, all full SHA; pressure mode
spilled 130.35 MB vs 134.41 MB. No strong throughput claim. A low-rate
flow that never fills hot staging can now remain entirely in RAM. Linux
sampling of sender RSS and the unlinked file's resident pages with fincore:
peak sampled sender RSS around 24 MiB, file resident about 18–20 MB.
Process read_bytes remained zero in these buffered trials, i.e. all logical
file reads served from the guest page cache; this is not proof of physical
SSD throughput. Write_bytes is guest block-accounted writes, not device wear.

For a separate worst-case storage control, the Linux opt-in
`QTCP_LAB_TIERED_TX_DIRECT=1` opens the same private/unlinked file with
O_DIRECT. Explicit aligned 4 KiB-multiple extents and reusable aligned
scratch are required; unsupported/unaligned I/O fails the connection
rather than silently falling back to buffered I/O. This bypasses the guest
page cache, not necessarily the VM host cache or physical drive cache.
One serial worker retains at most an additional block-sized scratch plus
alignment bytes; selected payload staging remains separately bounded.
Default remains buffered. No production or main branch changes.

Guest direct-I/O smoke: 64 MiB verified, 200 Mbit/s target with 10% loss,
same-binary buffered/direct 134.30/103.67 Mbit/s, demand wait
0.37/1.52 seconds respectively. Direct file resident bytes were zero in
the guest, block-accounted reads ~176 MB, and sender RSS ~23 MiB. Host
cache remains outside this measurement.

An alternate experiment controls the memory tradeoff: set
`QTCP_LAB_TIERED_TX_REPAIR_KIB` to a separate completed read cache budget
(default equals staging), and `QTCP_LAB_TIERED_TX_CACHE_WHOLE=1` to keep
whole fetched blocks in that budget. It uses no different retransmit
decision and fetches only when there is declared loss. Selected slices
remain the default. Whole-cache mode can also transfer ownership of its
full read buffer directly instead of copying every slice. In the two
64 MiB direct-read smoke seeds with a 4 MiB repair cache, selected/whole
goodput was 104.79/115.13 and 101.85/109.51 Mbit/s; all SHA verified.
Logical reads fell from 179–180 MB to 83–87 MB, and sampled sender RSS
rose from ~23–24 MiB to ~27 MiB. This is a bounded memory/read-latency
tradeoff, not proof that whole blocks should be the default.

One-seed direct I/O block size screen (64 MiB SHA verified): with an equal
4 MiB completed repair cache and 4 MiB hot staging, whole-cache 64 KiB,
256 KiB and 1 MiB body goodput was 109.51, 122.43 and 151.09 Mbit/s.
256 KiB selected-only was 97.83 Mbit/s. Whole mode cut request counts
from roughly 1,266 (64 KiB) to 449 (256 KiB) to 112 (1 MiB); logical
read bytes actually increased (~83, 118, 117 MB) rather than decreasing.
Demand wait fell to ~0.41 s at 1 MiB. These are short one-seed screening
results, not a performance gate; paired longer controls are required.

Paired 128 MiB direct whole-cache block size results (200 Mbit/s target,
300 ms RTT, 10% loss, same 4 MiB staging and 4 MiB repair cache):
1 MiB 145.92/146.44 Mbit/s, 2 MiB 120.25/121.56, RAM 168.13/168.17.
2 MiB whole thrashes the two-block cache (~960 MB read each trial);
1 MiB read ~261–272 MB. Every leg verified full SHA.

An optional middle ground `QTCP_LAB_TIERED_TX_CACHE_UNCONFIRMED=1`:
when a block already needs an actual declared-loss read, retain its other
currently unconfirmed payload too, instead of the entire block. Fully
SACKed bytes need not take hot space. Only actually declared loss can
trigger another block prefetch; all dispatch still rechecks current
RACK decisions. The original file bytes stay until cumulative ACK.
RTO clearing the advisory scoreboard can require a new read. In the
one-seed 64 MiB direct smoke, 1 MiB unconfirmed/whole achieved
145.85/147.58 Mbit/s, read ~65/117 MB, and sampled sender RSS ~27/30 MiB.
2 MiB unconfirmed achieved 154.82 Mbit/s, ~124 MB logical reads;
256 KiB unconfirmed 132.71 Mbit/s, ~63 MB reads. This is a testable
tradeoff between strict selected-only and full-block caching; strict
selected-only remains the default. Paired confirmation pending.

Paired 128 MiB direct unconfirmed-cache 200 Mbit/s loss tests: 1 MiB
148.27 / 156.65 Mbit/s, 2 MiB 144.76 / 142.16. The 1 MiB strategy read
132–141 MB from its original ~132 MB stored data, rather than ~261–272 MB
for the same-size whole-cache control; every leg verified SHA. The
first 256 MiB 1000 Mbit/s target direct high-loss screen (1 MiB unconfirmed)
delivered 379.03 with 4 MiB hot / 4 MiB repair budget, 418.76 with 16 MiB
each, and the RAM control delivered 571.81 Mbit/s, all SHA verified.
These are short-flow diagnostics, not steady capacity measurements.

The user proposed temporary whole-block cache followed by trimming when
the block's initial loss decisions are known. Experimental
`QTCP_LAB_TIERED_TX_CACHE_WHOLE=1` plus
`QTCP_LAB_TIERED_TX_TRIM_RESOLVED=1` implements that two-phase policy.
A natural read boundary rechecks older full blocks; the RACK journal must
cover the entire still-live range and every record must already be SACKed,
declared lost, or retransmitted. Only then discard confirmed slices from
RAM, keeping the unresolved repair payload. The authoritative file extent
is unchanged, a later reneging can demand another read, and no fixed timer
or changed loss decision is involved. Tests verify unresolved/then resolved
trim, late demand re-read, and disposition across wrap and ordinary RTO.

The two-stage temporary whole-cache trim pair passed all 128 MiB SHA
checks: 138.45→156.97 and 140.55→148.78 Mbit/s body goodput. Logical
reads decreased from 258–266 MB to 132 MB, demand waits from 0.86–1.00 s
to 0.42–0.46 s, sampled sender peak RSS from 29–30 MB to 25–26 MB.
Guest page cache was zero for both arms. This is the requested
read-immediately then trim-after-disposition strategy; not a fixed-time
wait or a bandwidth gate.

### Receive side real cold storage

The 512 MiB no-I/O age telemetry shows eligible contiguous unread payload
at 10 ms, 16/64/256 KiB thresholds: 200 loss ~80/46/20%, 1000 loss
~84/58/37% (8 high-tier snapshots only, not steady throughput).

The opt-in hosted `RxQueue` variant uses the same bounded Store/Worker
RAM/file backend and separate absolute byte coordinates. The socket's
assembler still owns actual contiguous/SACK receipt metadata. Reserve
hot payload blocks before admitting packets, and write only holes of
the *old* assembler after the new admission succeeds, so even a late
conflicting duplicate cannot replace accepted bytes on disk. The logical
receive window stays unchanged. Hot allocations are demand based and
bounded by logical window plus block alignment, not a hard small hot
quota that could deadlock gap-filling packets. Consequently the hot
memory result is measured rather than guaranteed under arbitrary loss.
Full stable non-head blocks age before asynchronous spill; keep RAM until
successful write. In-flight application mutable access retains the hot
copy; completion of a cold head reads asynchronously before delivering,
and FIN/reset never manufactures EOF while accepted cold bytes remain.
File I/O failure is explicit error. The app callback may return a borrow,
so full consumed allocations are reclaimed only on the next mutable
operation. Worker notification and next RX service deadline wake the
reactor without artificially delaying ACKs or application reads.

Use `QTCP_LAB_TIERED_RX_DIR` private directory, RX_BLOCK_KIB (16/64
candidate), RX_DELAY_MS (10 candidate), RX_DIRECT=1 for explicit physical
guest I/O. Both peers traditional SACK, TX storage independently opt-in.
Socket test covers actual file spill of an out-of-order block across wire
wrap, conflicting duplicate, gap fill, FIN before read, byte-exact delivery
and EOF; queue tests cover partial consumption during pending spill and
failed reads. Native 1098 passed + 3 ignored, hosted and irrevocable 3 each,
both no_std checks. 64 MiB 200 loss direct RX-only smoke RAM/16KiB/64KiB
body 170.78/170.21/171.02 Mbps, all SHA verified; receiver VmHWM
75320/26172/22708 KiB. 64KiB CPU 19.22 seconds/GiB vs baseline 14.73
and 16KiB 27.39. Guest file pages resident zero. These are short one-seed
smokes, not steady-state gates. RX direct read currently demand-driven
(one block), so sequential read-ahead remains a promising optimization.

Further RX-only direct tests: 512 MiB at 200 Mbit/s target loss 64 KiB
164.29 vs RAM 166.14 Mbit/s, receiver VmHWM 22716 vs 272056 KiB.
At 1000 Mbit/s target one-head-read RX was 296.82 vs RAM 569.09 Mbit/s;
receiver VmHWM 223832 vs 400140 KiB. All full SHA. At this rate one
read per reactor return is a severe pipeline bottleneck.

Sequential read-ahead `QTCP_LAB_TIERED_RX_READ_AHEAD_KIB` defaults to one
block, can explicitly load contiguous accepted cold blocks ahead into a
separate bounded set, reserving one slot for any future head demand even
when a spill finishes underneath it. Does not read across an unfilled
gap. High loss 256 MiB smoke (same binary) 64 KiB one-block→1 MiB
ahead 288.52→473.97 Mbps, 16 KiB 1 MiB ahead 470.49, but 16 KiB
higher CPU/RSS. All SHA. Peak hot allocation is measured, not hidden
as a hard advertised-window limit.

Write queue depth option `QTCP_LAB_TIERED_RX_SPILL_AHEAD` default 1,
comparison value 3: queue multiple eligible complete cold blocks in
age order while independently reserving one worker op and payload
block for the next head-demand read; the backend is still a single
serial worker, all reads due before writes. High loss 256 MiB same-binary
two seeds 486.26→633.55 and 516.76→574.27 Mbps. Rx CPU sec/GiB
11.24→8.80 and 10.80→9.32. Peak RSS rose on one seed from 150076 to
205972 KiB (second 197184→199664), so this is a throughput improvement
with a memory tradeoff, not a claim that write batching reduced peak RAM.
Short screens, not a stable high-tier gate.

Combined direct TX/RX screen (both endpoints in one two-vCPU guest, so
they share simulated CPU and block-device resources). At 200 Mbit/s
target, 512 MiB, TX 1 MiB unconfirmed read cache / 4 MiB hot+4 MiB
repair, RX 64 KiB / 1 MiB read-ahead / 3 spill queue:
153.50 vs RAM 166.40 Mbit/s body, sender and receiver peak RSS
29456/26424 KiB vs RAM 150196/271684 KiB. At 1000 Mbit/s target
256 MiB short screen with TX 16 MiB hot+16 MiB repair and the same
RX settings, 379.27 vs RAM 648.19 Mbit/s; RSS 57744/96736 vs
169748/402864 KiB. All SHA verified. These results establish the
memory/throughput tradeoff, not peak capacity or a production claim.
The RX hot target remains soft; file cache zero in guest direct mode
does not establish physical host cache zero.

Additional native and Linux test gates cover RX spill/read/FIN, read
ahead reserving one head slot, multiple writes reserving one demand
read slot, stale claims and direct read errors. Linux core 1111 passed
(3 ignored), tunnel example 56 passed (2 real-device tests ignored);
Mac native 1100 passed + hosted/irrevocable 3 each + no_std two
configurations before the absolute RX coordinate guard; targeted
overflow test passed after that guard. The experimental branch remains
local, and the main branch is not changed.

### One-sided direct storage screen

Same e143206-era spill-ahead release, two-vCPU guest, four isolated
namespaces, 2 Gbit/s bottleneck, 1000 Mbit/s fixed send target, 300 ms
RTT, forward 10% loss / 5 ms jitter / 1% reorder; 256 MiB total body
per arm, both traditional SACK, 128 MiB TX capacity/span. Seed 9271
RAM→TX→RX→both, 9272 reverse; enable TX file only on the sending
endpoint and RX file only on the receiving endpoint. TX 1 MiB
unconfirmed cache with 16 MiB hot + 16 MiB repair, RX 64 KiB,
1 MiB read-ahead, 3 spill slots; direct I/O, no guest file pages
resident in sampled file descriptors. All eight bodies SHA verified.

| Storage | Body Mbps 9271 / 9272 | Full Mbps 9271 / 9272 | TX peak RSS MiB | RX peak RSS MiB |
| --- | ---: | ---: | ---: | ---: |
| RAM/RAM | 480.43 / 509.07 | 291.41 / 350.53 | 165.8 / 167.3 | 351.7 / 386.7 |
| SSD/RAM | 402.13 / 416.35 | 258.91 / 289.58 | 69.1 / 66.3 | 331.9 / 300.2 |
| RAM/SSD | 484.74 / 578.61 | 242.04 / 293.07 | 164.6 / 165.2 | 190.9 / 206.2 |
| SSD/SSD | 378.85 / 368.41 | 284.30 / 278.16 | 70.6 / 57.7 | 105.6 / 95.1 |

The four-arm comparison isolates one-sided storage overhead but all
traffic still shares the same guest CPUs and block device. RX-only
is promising but short-body rates are sensitive to initial recovery;
full transfer time is worse than RAM/RAM for both seeds. No claim
of steady-state throughput superiority or physical SSD performance.
The existing tunnel executable is Linux-specific; a separate Linux
guest on a separate host would help distinguish shared CPU and I/O
contention from protocol behavior.

### Split-host diagnostic (not a performance baseline)

A native ARM64 Linux tunnel executable ran in a disposable Mac
OrbStack container, with Sandbox x86_64 as sender. The two isolated
Ethernet endpoints connected via a temporary local WireGuard underlay;
that added routing, encryption and container-forwarding overhead.
Both use the experimental traditional-SACK mode. Initial 64 MiB
H2+mTLS transfer with no simulated impairment was SHA verified
(586.12 Mbps body). Once the simulated 300 ms RTT was added, the
512 MiB RAM/RAM no-loss arm achieved only 233.83 Mbps body / 219.20
Mbps full, while the simulated forward qdisc reported zero drops
and 1,170,762,745 bytes sent for 536,870,912 verified payload bytes.
The path therefore cannot establish the native LAN/qTCP throughput
ceiling or provide a fair high-bandwidth storage comparison.

Three 256 MiB high-loss arms (single seed 9271, nominal 10% forward
loss plus 5 ms jitter and 1% reorder) retained their SHA-verified
results. The both-SSD arm was interrupted before recording a SHA
receipt, and seed 9272 did not run.

| Storage | Body Mbps | Full Mbps | TX peak RSS MiB | RX peak RSS MiB |
| --- | ---: | ---: | ---: | ---: |
| RAM/RAM | 188.28 | 155.00 | 162.3 | 379.2 |
| SSD/RAM | 321.78 | 237.87 | 83.2 | 293.3 |
| RAM/SSD | 420.15 | 224.14 | 165.2 | 115.6 |

The measured forward simulator loss was approximately 10% in each arm;
the large additional traffic and inconsistent rates make throughput
comparisons unreliable. Actual guest read_bytes for TX-only and RX-only
were 267,386,880 and 255,115,264 respectively. Results demonstrate
one-sided storage operation on independent physical hosts, not
SSD outperforming RAM. The experiment containers, network, namespaces,
temporary private keys, fixture and UDP listener were removed and
their absence verified. No production network or main-branch changes.
A bridged Linux VM with direct LAN connectivity is a more useful
next test environment.

### Shared physical SSD headroom (two-seed short screen)

A proposed Sandbox/FNOS split was abandoned after isolated test ICMP
worked but TCP SYN reached the FNOS virtual NIC without reaching the
isolated endpoint. No production routing/firewall changes were made.
All newly created test namespaces, links, ports, private keys and
directories on FNOS and Sandbox were removed and their absence
verified. The two guest system disks are backed by the same Samsung
860 EVO 500 GB physical SSD (PVE local-lvm); thin pool was ~53% full.

The user chose to continue with both endpoints in Sandbox. Same
two-vCPU four-namespace 2 Gbit/s / 300 ms RTT / 10% forward loss /
5 ms jitter / 1% reorder experiment, same 128 MiB traditional-SACK
span and actual direct-I/O storage binary. Rate targets 200 and
1000 Mbit/s; respectively 512 MiB and 256 MiB full SHA per arm, seeds
9271/9272 reversed. TX 1 MiB unconfirmed cache, hot and repair budget
4+4 MiB or 16+16 MiB; RX 64 KiB blocks, 1 MiB read ahead, three spill
slots. All eight checksums matched.

| Target | Storage | Body Mbps seeds 9271 / 9272 | TX peak RSS MiB | RX peak RSS MiB |
| --- | --- | ---: | ---: | ---: |
| 200 | RAM/RAM | 163.96 / 166.15 | 146.6 / 147.3 | 265.2 / 265.1 |
| 200 | direct/direct | 154.53 / 152.76 | 27.5 / 28.2 | 23.0 / 22.5 |
| 1000 | RAM/RAM | 543.37 / 504.18 | 165.8 / 165.9 | 430.4 / 408.0 |
| 1000 | direct/direct | 375.71 / 372.85 | 57.5 / 69.5 | 95.5 / 108.8 |

One-second independent host PVE /proc/diskstats sampling of physical
sdb (not guest page-cache counters), host CPU/memory/swap. Compare
samples beginning four seconds after arm start through one second
before end to exclude fixture/cert setup and most teardown; the
high-tier arms only have six such samples each, so not steady-state.
Weighted await uses completed read+write I/O counts; other host
activity remains included, no attribution of every write to qtcp.

| Target | Storage | Mean SSD busy % | Peak 1 s busy % | Read MB/s mean | Write MB/s mean | I/O weighted await ms |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| 200 | RAM/RAM | 2.65 / 3.06 | 12.48 / 19.99 | 0.10 / 0.09 | 1.35 / 2.01 | 1.38 / 1.42 |
| 200 | direct/direct | 17.53 / 18.11 | 25.99 / 30.19 | 28.65 / 28.52 | 31.07 / 30.74 | 0.99 / 1.00 |
| 1000 | RAM/RAM | 6.10 / 1.45 | 16.39 / 2.30 | 0.20 / 0.00 | 13.90 / 0.09 | 6.21 / 1.57 |
| 1000 | direct/direct | 32.53 / 36.97 | 49.98 / 51.02 | 55.20 / 57.82 | 60.31 / 71.17 | 1.08 / 1.45 |

High-tier direct combined peak physical read/write per one-second
sample ~95/115 MB/s (not necessarily simultaneous); host iowait
mean ~6.8–7.8%, peak ~12%; no swapout during any arm. No saturated
physical SSD at achieved 373–376 Mbps. The large remaining
throughput gap is not explained by sustained physical disk busy
time alone, though demand-read latency and shared CPU can still
limit delivery. Do not extrapolate the utilization to true gigabit
or assert gigabit capacity without actual full-rate measurement.
All eight arms SHA verified; test queue, isolated namespaces and
PVE sampler stopped, payload directory reclaimed, no production
changes. Raw host/guest logs retained for later comparison.

### Experimental parallel positioned file lanes

The protocol reactor and its pending operation/byte accounting are
unchanged. An optional per-connection file coordinator owns the sole
extent allocator and publication state. Independent worker lanes use
cloned file descriptors with positional read/write operations and
separate aligned scratch, so they can perform actual I/O concurrently.
No seek cursor is shared. Submission remains FIFO at the coordinator:
a release cannot overtake an active operation for the same extent, nor
can a later allocation overtake that release. A spill reserves first,
publishes only after successful write, and reclaims an unpublished
reservation on failure while returning the user's original data.
Out-of-order completions retain their original request identities.
Cold reads are allowed only against a published validated extent.
Caller-disconnect closes the unlinked transient file after the
outstanding lane operations return.

Experimental hosted options:
- `QTCP_LAB_TIERED_TX_IO_CONCURRENCY` and
  `QTCP_LAB_TIERED_RX_IO_CONCURRENCY` explicitly select the parallel
  coordinator (including 1 for the same-coordinator serial-lane
  control). Omit them to preserve the previous single worker.
- `QTCP_LAB_TIERED_TX_IO_OPS/IO_KIB` remain the outstanding operation
  count and byte quota. RX now also supports
  `QTCP_LAB_TIERED_RX_IO_OPS/IO_KIB` with the former defaults unchanged.
  Pending limits include unconsumed completions, and the requested
  lanes must fit the configured operation quota.
- `io_execution_peak` logs actually overlapping lane execution per
  socket side, not the physical device's kernel queue depth.

Native targeted tests force two file lanes to overlap, verify distinct
payloads, ordered read/release/reallocation and stale identity rejection,
and failed direct-alignment spill rollback. Native full suite 1104
passed/3 ignored, hosted defaults and irrevocable-SACK integration
3 each, no_std alloc/nonalloc checks. Linux cross release built; 64 MiB
200 Mbit/s target direct both endpoints, four lanes, full SHA passed
and the receiver reported actual peak 4. The high-rate paired concurrency sweep used the same new binary,
dual direct I/O, 2-vCPU Sandbox, 300 ms RTT / 10% loss / 5 ms jitter /
1% reordering, 1000 Mbit/s target, 256 MiB SHA-verified bodies, seeds
9271 and 9272 in reverse order. TX 16+16 MiB, 1 MiB blocks; RX 64 KiB
blocks, 1 MiB read ahead; 16 outstanding requests per side (RX spill
ahead 15), per-end worker lanes changed together.

| Lanes per end | Body Mbit/s | Pair CPU s/GiB | RX peak RSS MiB | TX demand-read wait s | Physical mean QD |
| --- | ---: | ---: | ---: | ---: | ---: |
| 1 | 391.75 / 380.52 | 27.77 / 28.85 | 154.2 / 117.2 | 1.196 / 1.174 | 3.62 / 2.48 |
| 4 | 403.52 / 392.82 | 26.17 / 26.29 | 71.6 / 63.8 | 1.061 / 1.038 | 3.06 / 4.10 |
| 8 | 396.11 / 402.16 | 26.37 / 25.89 | 71.1 / 65.9 | 0.879 / 0.918 | 3.16 / 4.47 |
| 16 | 363.33 / 390.70 | 28.33 / 25.73 | 67.4 / 70.9 | 1.121 / 1.115 | 4.93 / 5.08 |

Actual overlapping lane peaks matched requests at 1/4/8; 16 reached
14/16 TX/RX. Four/eight reduced RSS, CPU and wait with only a modest
throughput gain. Sixteen raised physical queue depth without a stable
speed gain. Physical SSD average busy remained 26–42% (host
one-second samples), not saturated at this achieved bandwidth. This
is a short screening experiment, not a stable gigabit result.
The experimental branch remains local.

### Demand-read priority and bounded transmit spill-ahead

Optional `QTCP_LAB_TIERED_TX_SPILL_AHEAD` (default 1) allows more
than one independent TX block to be in flight, reserving one request
slot and two block-sized byte charges for repair reads. Each write
completion is tracked by request identity, including blocks retired
by cumulative ACK before completion. The original payload is retained
until successful write publication. Retransmission itself never
requires a new disk write.

With the parallel coordinator, optional
`QTCP_LAB_TIERED_TX_IO_READ_FIRST=1` and
`QTCP_LAB_TIERED_RX_IO_READ_FIRST=1` allow a demanded repair or
contiguous receive-head read to bypass unrelated queued work, but
never a same-extent predecessor or an active/unpublished extent.
A queued speculative read may be promoted when it becomes demanded.
Allocation/release ordering remains intact. New telemetry
`io_priority_bypass` counts actual overtaking; `rx_head_wait`
reports count, cumulative and maximum service-observed microseconds
with contiguous data held behind cold storage (not a network gap).
Storage stats are periodic, so final samples may precede the final
bytes.

Same QD4 per end, same 16-op/byte budgets as the preceding test,
1000 Mbit/s/300 ms RTT/10% loss/5 ms jitter/1% reorder, 256 MiB
SHA-verified bodies, seeds 9271 and 9272 in reverse mode order.
Mode 0 = one TX spill/FIFO; mode 1 = three TX spills/FIFO; mode 2 =
three TX spills/priority read on both sides.

| Mode | Body Mbit/s | Full Mbit/s | Pair CPU s/GiB (body) | TX demand wait s | RX cold-head wait s | Actual TX/RX bypass |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 0 | 383.60 / 375.58 | 244.58 / 249.60 | 27.81 / 29.29 | 1.016 / 0.810 | 1.266 / 0.610 | 0/0, 0/0 |
| 1 | 376.82 / 390.18 | 283.20 / 286.06 | 28.25 / 28.01 | 1.273 / 0.864 | 1.067 / 1.163 | 0/0, 0/0 |
| 2 | 406.23 / 374.65 | 234.37 / 281.48 | 25.57 / 28.93 | 1.137 / 1.065 | 0.952 / 0.961 | 0/8, 0/4 |

All six high-tier arms passed SHA; 200 Mbit/s 64 MiB mode-2 smoke
also passed (151.68 body Mbit/s). Actual execution peak 4/4 in every
high-tier arm. Observed physical SSD busy 28–42%, weighted queue
3.11–4.70, weighted I/O await ~1.4–1.8 ms; no swapout. Peak RSS
remains much smaller than the RAM reference; changing spill policy
did not deliver a repeatable throughput improvement. TX priority
did not overtake any request in these traces; RX only overtook
4–8 requests. Despite idle physical-device capacity, cold reads
still block progress for significant cumulative time. Increasing
lanes or spill-ahead alone does not remove this latency dependency.
Keep these options experimental and off by default; do not claim
gigabit throughput. Additional gains require reducing demand reads
or the dependency on their completion (not delaying retransmission).
Native tests: 1106 passed/3 ignored, hosted defaults and
irrevocable-SACK integration 3 each; no_std allocated and
nonallocated checks passed. Linux cross-build and seven isolated
real H2 checksums passed. Sandbox namespaces and payload files
reclaimed, host sampler stopped. No main or production changes.

### Read-wait latency decomposition

Set `QTCP_LAB_STORAGE_TRACE_READS=1` with the experimental parallel
worker to trace successful read requests. The normal option remains
off. Monotonic stamps record submission, coordinator receipt, dispatch,
lane start, positioned file call start/end, lane completion, completion
publication and reactor dequeue. Trace records are emitted after
applying a completion only if total or actual demand wait is at least
10 ms. `stages_us` is the nine consecutive durations, including final
dequeue-to-application. `demand_parts` additionally clips each duration
to the actual demand interval and includes any pre-submission delay.
Speculative reads that complete before demand are not counted as
demand stalls. TX stalls ending when queue space returns without
a matching read are reported separately.

Same dual-direct QD4, mode 2 above, 1000 Mbit/s target, 256 MiB body,
300 ms RTT / 10% loss / 5 ms jitter / 1% reorder, seed 9271 trace
off/on and 9272 trace on/off. All four full SHA checks passed.
Body Mbit/s trace off 414.82/384.22; on 406.34/382.17.
This is a short diagnostic, not a steady-state benchmark.

The following table counts actual demand intervals >=10 ms in
trace-enabled arms, from completion-linked records (not all reads):

| Seed / direction | Count | Total ms | Positioned file call ms | Completion published to reactor dequeue ms | Other ms |
| --- | ---: | ---: | ---: | ---: | ---: |
| 9271 TX | 30 | 577.74 | 322.13 | 224.68 | 30.93 |
| 9271 RX | 13 | 526.13 | 214.47 | 298.82 | 12.84 |
| 9272 TX | 15 | 338.97 | 174.22 | 144.44 | 20.31 |
| 9272 RX | 24 | 526.28 | 78.31 | 344.88 | 103.09 |
| Total | 82 | 1969.12 | 789.13 | 1012.82 | 167.17 |

Total includes independent (potentially overlapping) sender and
receiver stalls; it is not elapsed transfer time. Worst observed RX
demand interval 340.55 ms: 152.96 ms inside positioned read call
and 187.57 ms from completion publication to reactor dequeue. A
different RX interval waited 52.01 ms before request submission
then only 0.88 ms until processing. TX maximum 96.37 ms included
94.86 ms positioned file call; another 56.60 ms included 51.06 ms
waiting for reactor dequeuing and only 5.34 ms inside the call.
No TX queue-space-wait events >=10 ms in these traces.

Thus roughly 51% of long actual demand waits accrued **after
the result had been published**, 40% inside the guest's file
read call (including guest CPU scheduling / aligned-buffer copy,
not equivalent to physical device service), and 9% elsewhere.
Do not infer the physical disk itself requires 153 ms. Next
investigate reactor scheduling/lock acquisition/ingress and egress
poll spans before changing queue depth. A nominal <=10 ms reactor
poll timeout is not a bound on reactor service under load.

Native full 1107 passed/3 ignored; hosted defaults and irrevocable
SACK integration 3 each; no_std with/without alloc checks passed.
The regression checks monotonic ordering of trace stamps. Four
Linux H2 SHA checks passed. Sandbox namespaces and payloads reclaimed,
host physical-device sampler stopped, no production/main changes.

### Correlating the storage completion with reactor work

`QTCP_LAB_REACTOR_TRACE=1` adds coarse per-phase wall and
thread-CPU timings for >=3 ms spans in the hosted reactor. The
previous read trace now includes common process-monotonic
completion publication/dequeue timestamps, demand start, and
consumer thread name. Thread CPU time excludes time blocked or
descheduled; the difference is not necessarily pure runqueue wait.

Same QD4 mode-2 dual-direct configuration. Four 256 MiB H2 arms,
trace off/on in seed 9271 and on/off in seed 9272; full SHA passed.
For actual demand intervals overlapping >=10 ms between completion
publication and consumption, correlate the intersection with the
reactor spans (server/client use separate origins):

| Seed / direction | Completion wait ms | Cooperative poll overlap ms |
| --- | ---: | ---: |
| 9271 TX | 198.681 | 187.428 |
| 9271 RX | 444.279 | 442.708 |
| 9272 TX | 114.081 | 113.837 |
| 9272 RX | 204.626 | 202.598 |
| Total | 961.667 | 946.571 |

98.4% of these long post-completion demand waits occurred during
`poll_cooperative`, which previously yielded only for application
lock waiters. Largest RX post-completion wait 185.713 ms fell
within a 194.571 ms cooperative pass (80.991 ms on-CPU). Another
RX wait 79.491 ms overlapped an 89.823 ms pass (81.591 ms on-CPU).
The TX 115.697 ms example occurred within a 129.206 ms pass
(107.301 ms on-CPU). There was no evidence that the disk
scheduler queue itself was responsible for these waits.

### Read-completion-aware cooperative yield

`QTCP_LAB_STORAGE_YIELD_ON_READ=1` is an opt-in hosted
experiment. Workers distinguish published read completions from
other notifications. The reactor maintains a separate atomic
read-ready flag, independent of eventfd coalescing. Existing
cooperative packet polling checks that flag alongside the
application-waiter condition, yielding after actual packet work
instead of continuing to drain the ingress queue indefinitely.
Before servicing the active sockets the flag is atomically
cleared; read completions posted concurrently can set it again.
RX service and explicit TX storage service then consume ready
completions with existing socket accounting, without changing
normal retransmission/ACK semantics. Non-read completions retain
their original wake behavior; option off remains the control.

Same binary and both traces enabled throughout this first
confirmation: 256 MiB SHA-verified bodies, 300ms RTT/10% loss/
5ms jitter/1% reorder; seed 9271 off/on and 9272 on/off.

| Seed | Body Mbit/s off/on | Full Mbit/s off/on | Pair CPU s/GiB off/on | TX demand wait s off/on | RX cold-head wait s off/on |
| --- | ---: | ---: | ---: | ---: | ---: |
| 9271 | 386.02 / 425.14 | 286.82 / 287.53 | 28.97 / 25.89 | 1.024 / .645 | .868 / .427 |
| 9272 | 390.27 / 415.46 | 289.66 / 282.34 | 29.13 / 27.49 | .833 / .726 | 1.113 / .652 |

Largest observed post-completion demand wait in each seed fell
from 126.06/85.25 ms to 10.71/6.27 ms. The sum of post-completion
demand intervals >=10 ms fell from ~791 ms to ~11 ms; measured
overlap with long cooperative poll spans fell from ~768 ms to
zero. This directly addresses the observed scheduling dependency.
It does not eliminate remaining file call latency or establish
gigabit throughput. Larger no-trace confirmation follows below.
Native full 1109 passed/3 ignored, hosted defaults and irrevocable
SACK integration 3 each, no_std both profiles; added independent
serial/parallel tests that read notification follows published
completion and other outcomes are distinguished.

#### 1 GiB confirmation without trace logging

Identical binary and QD4/direct/1 MiB TX/64 KiB RX settings; both
trace options disabled, 1 GiB SHA per arm, seed 9271 off/on and
9272 on/off. All four verified. 10s-to-end is the body interval
after the first ten seconds, not the full 60-second steady gate.

| Seed | Body Mbit/s off/on | 10s-to-end Mbit/s off/on | Full Mbit/s off/on | Pair CPU s/GiB off/on | TX wait s off/on | RX wait s off/on |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 9271 | 391.21 / 401.88 | 409.74 / 411.85 | 360.09 / 355.52 | 29.60 / 28.47 | 3.845 / 2.729 | 4.558 / 2.433 |
| 9272 | 380.09 / 377.51 | 409.14 / 404.23 | 345.24 / 349.05 | 30.46 / 30.10 | 3.667 / 2.681 | 4.022 / 2.735 |

TX maximum actual demand wait 151.17/113.59 ms off and
98.33/38.95 ms on. RX maximum 185.46/276.73 ms off and
67.95/113.02 ms on. These include guest file-call latency,
unlike the post-completion-only metric. Physical SSD mean busy
34–41%, mean QD 3.58–4.48, no swapout. This confirms substantial
reduction in actual read wait per GiB but **not a consistent
long-flow goodput increase**. Keep the yield option experimental;
residual file-call stalls and shared CPU remain to be investigated.
No claim that sustained bandwidth is saturated. All 12 isolated
H2 arms across correlation/short/no-trace confirmation verified;
the namespaces, transient payloads and host sampler were cleaned.
No production/main changes.

### Exact file-read call and guest scheduler correlation

With storage read tracing active, the lane now also stamps the
actual positional `read_exact_at` call, separately from aligned
scratch preparation and the copy to the caller's buffer.
`io_sample` contains Linux thread ID, CLOCK_MONOTONIC start/end
nanoseconds, pre-call wall microseconds, call wall microseconds,
thread CPU microseconds, and post-call wall microseconds. Kernel
clocks are diagnostic only and the existing no-trace path does
not call them. The syscall wrapper may retry a short read; the
measured window includes those calls.

In an isolated temporary guest ftrace instance with the monotonic
clock, filter sched_switch and sched_wakeup to qtcp file-lane
threads. The 2-vCPU Sandbox kernel already had schedstats and
delayacct off; no global setting was changed. Correlate each
same-thread call window with switch-out, wakeup, and switch-in:
off CPU while blocked before wakeup vs runnable but not scheduled.
No trace buffer overruns/drops (142,890 records read); the
instance was deleted. Same dual-direct mode 2/QD4 with read-ready
yield, 300 ms RTT/10% loss/5 ms jitter/1% reorder, two 256 MiB
SHA arms seed 9271/9272, body 408.84/375.53 Mbit/s.

| Whole file call >=10ms | Calls | Wall ms | Guest blocked ms | Guest runnable wait ms | Thread CPU ms |
| --- | ---: | ---: | ---: | ---: | ---: |
| 9271 TX | 26 | 311.60 | 289.42 | 15.66 | 6.52 |
| 9271 RX | 35 | 575.95 | 501.55 | 67.73 | 4.98 |
| 9272 TX | 17 | 206.95 | 177.51 | 20.73 | 7.03 |
| 9272 RX | 21 | 340.81 | 315.15 | 21.43 | 4.21 |
| Total | 99 | 1435.31 | 1283.62 | 125.55 | 22.73 |

About 89.4% of those whole-call durations were guest blocked,
8.7% runnable wait, 1.6% on CPU and a small residual due to
clock/sampling resolution. These are slow file calls, not
necessarily the time that all calls were actively demanded.
Subset where actual demand >=10 ms and whole call >=10 ms:
20 calls, 297.60 ms whole-call summed; blocked 237.04 ms,
runnable 50.08 ms, CPU 7.13 ms (minor residual). Several RX
lanes had almost synchronous ~32 ms blocked intervals. This
rules out guest CPU run-queue waiting as the dominant source
in these traces; blocked time is not automatically the
physical media service time.

### Guest virtual block request latency

Sandbox virtual disk: virtio-scsi-single, dedicated I/O thread,
local-lvm, guest I/O scheduler none. A second isolated ftrace
instance captured read-only block_bio_queue/complete,
block_rq_insert/issue/complete for the test guest's disk. The
trace was written to a private bounded tmpfs file during tests,
then copied after completion; no global config change.
Two 256 MiB same dual-direct/yield-on arms passed SHA; body
362.29/386.44 Mbit/s. No trace drops/overruns. Matched 8,086
issue/complete pairs unambiguously by device, operation, sector
and sector count, with no overlapping duplicates or unpaired
requests (7,602 bio-queue events, some requests split into
multiple transfers; no insert/bio-complete events emitted).

| Guest request issue-to-complete | Latency ms |
| --- | ---: |
| Mean | 2.392 |
| P50 | 1.219 |
| P95 | 7.516 |
| P99 | 12.116 |
| Maximum | 72.655 |

158 requests >=10 ms, 5 >=50 ms. Correlating read-call thread
ID and monotonic interval with bio and issued sector ranges:
143 matched file calls >=10 ms accumulated 2135.02 ms in
whole-call latency; outstanding request union accounted for
1875.98 ms (87.9%); first bio-to-first-issue aggregate 38.32 ms.
For the longest 1 MiB call 74.63 ms, two split device requests
were outstanding for 72.66 ms, first bio-to-issue 0.075 ms.
The next 68.73 ms file call spent 67.94 ms with an issued
device request outstanding. Thus the major residual is AFTER
guest request issue, not user-space I/O queue or guest read
worker CPU scheduling. Host physical SSD one-second samples
mean busy 38.04/35.83%, mean sampled await 3.60/1.63ms, maximum
one-second sampled await 11.38/2.06ms. Physical request-specific
latency was not correlated; guest completion includes virtio,
host scheduling/block path, storage and guest completion
interrupt handling. Do not attribute the tail solely to SSD
media or claim host I/O-thread saturation.

Native full 1109 passed/3 ignored; hosted defaults and
irrevocable SACK 3 each; no_std alloc/noalloc passed. All four
Linux H2 checksums verified. Both temporary kernel trace
instances, tmpfs capture, isolated networking and transient
payloads reclaimed; read-only host monitoring stopped. Main
and production untouched. The diagnostic supports focusing on
latency hiding/read dependency and the virtual block path,
rather than further increasing worker concurrency by default.

### Speculative read-ahead across SACK/receive gaps

Optional `QTCP_LAB_TIERED_TX_GAP_PREFETCH_MS` and
`QTCP_LAB_TIERED_RX_GAP_PREFETCH_MS` (default zero) hide
measured long device latency with a configured time horizon.
Recent actual unique payload progression (TX newly emitted
frontier, RX newly admitted bytes) is sampled and smoothed;
lookahead bytes = observed rate × horizon, bounded by the
existing repair/read-ahead residency budget, with extent
granularity. The first test uses 50 ms based on measured
device tails; the time horizon is configurable rather than
itself automatically estimated from SSD latency.

TX uses the existing validated SACK scoreboard for the current
ACK and the exact unconfirmed journal. A later SACK is only a
read hint, never a declaration of loss. No additional send or
timer decision is made. The physical extent is read once and
only its unconfirmed slices are retained; ordinary demand may
read again if the cache is insufficient. Spare request/byte
quota remains available to normal repair reads. Speculation is
limited by the repair cache and does not intentionally evict
actual repair data just to submit another speculative request.
RX can prefetch fully admitted cold extents just past the
contiguous frontier and avoids spilling hot full blocks in
that small near-gap band. It still reserves the contiguous
head read's residency and worker charge and never advances
admitted/ready data before the transport assembler does.

Initial screen: QD4 both direct, read-ready yield enabled,
TX 1 MiB/16+16 MiB hot/repair, RX 64 KiB, read-ahead cap
4 MiB **identical in all arms** (prior experiments used 1 MiB),
256 MiB SHA, 1000 target / 300ms RTT / 10% loss / 5ms jitter /
1% reorder. Seed 9271 modes 0→1→2→3, seed 9272 reverse.
0 both off, 1 TX only, 2 RX only, 3 both.

| Mode | Body Mbps | Full Mbps | Pair CPU s/GiB | TX wait s | RX wait s | TX/RX speculative submits |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 0 | 410.42 / 440.02 | 281.28 / 291.74 | 26.73 / 25.01 | .801 / .633 | .227 / .226 | 0/0, 0/0 |
| 1 | 370.85 / 395.69 | 264.94 / 293.88 | 29.49 / 28.17 | .628 / .618 | .260 / .261 | 2/0, 2/0 |
| 2 | 441.56 / 369.81 | 259.41 / 245.98 | 24.57 / 28.53 | .556 / .689 | .127 / .098 | 0/608, 0/753 |
| 3 | 374.01 / 372.59 | 281.49 / 246.28 | 28.93 / 28.49 | .630 / .583 | .087 / .070 | 2/626, 2/737 |

All eight SHA arms passed; RX gap reads cut cold-head wait
but without consistent throughput improvement. TX's first
implementation searched a byte horizon from cumulative ACK;
it primed only two extents per arm, yet CPU and throughput
degraded. The RX/TX horizon telemetry showed real adaptive
changes (peak TX ~5.6–7.1 MiB, RX capped 4 MiB), but the
count evidence explains why the initial sender implementation
was ineffective. These values are not gigabit capacity.

Refine TX: use the horizon as a budget of speculative
resident/in-flight extents, rather than distance from SND.UNA,
and search forward to the actual SACK evidence for an
uncached cold block with unresolved journal bytes. Skip
redundant scans unless the ACK/SACK evidence, estimated
extent window, storage completion counters or worker/cache
quota changes. Existing normal repair path remains unchanged;
a test proves the one-block initial budget can prefetch an
evidenced third block even when the first two are not candidates.

Refined TX screen, same-cap baseline and TX only 50ms, 256 MiB
per arm, seeds 9271/9272 reversed, all four SHA passed:

| Seed | Body Mbps off/on | Full Mbps off/on | Pair CPU s/GiB off/on | TX wait s off/on | RX wait s off/on | Speculative TX reads |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 9271 | 396.96 / 370.96 | 275.10 / 278.52 | 27.09 / 29.49 | .664 / .751 | .496 / .403 | 21 |
| 9272 | 389.74 / 372.71 | 239.64 / 247.35 | 26.65 / 28.93 | .717 / .563 | .254 / .235 | 26 |

The refined horizon actually primed more extents (peak 4.78/5.42
MiB), but neither seed delivered better body goodput. CPU cost
increased and actual demand wait was mixed. Keep both modes
opt-in, no default change or saturation claim. At this loss
level the sender reads almost the entire 256 MiB stream from
SSD (~254 MB logical extent reads) even though only some packet
bytes require repair. This motivates a separate, aligned
selected-range read amplification experiment (merge contiguous
regions and compare read bytes, IOPS, latency and throughput),
not more speculative reads by default.

Native full 1112 passed/3 ignored, hosted defaults and
irrevocable SACK integrations 3 each, no_std alloc/noalloc
checks passed. Both targeted no-delivery/no-wait and farther
cold-extent tests passed. All twelve isolated Linux H2 checksums
passed; payloads/namespaces reclaimed and read-only host samplers
stopped. Main/production unchanged.

### Do not globally block payload on one unavailable cold repair

The original experimental socket had a global `storage_wait`
gate in dispatch and poll scheduling. One cold repair read
therefore stopped both other ready repairs and new payload,
despite available pacing/model/window credit.

`QTCP_LAB_TIERED_TX_NONBLOCKING_REPAIR=1` (initial A/B opt-in;
enabled by default in this SSD experiment after the paired confirmation;
set to 0 for the old control) removes this global suppression for ordinary model-window
RACK recovery in Established/CloseWait. The oldest eligible
cold repair still immediately requests storage. If it is not
resident, select another exact lost, unsacked record with
resident bytes and ordinary rwnd/model credit, without
changing the skipped record's loss/attempt state. If none
is ready, eligible new data can use the same remaining
congestion, remote-window and pacing budgets. Do not borrow
head repair credit for a different record. Optional
head copies/repair copies/tail probes do not overtake the
unavailable ordinary repair. RTO head exceptions, legacy
fast repair, PRR and closing paths keep their previous
ordering. With no eligible ready repair/new data, existing
ACK/timer/worker wake behavior remains; no busy polling.
`bypassed_repair=[new_payload_bytes,resident_repair_bytes]`
counts emitted payload on this bypass path.

Deterministic socket test holds a worker read blocked, emits
new payload at the real send frontier within model credit,
checks the original loss is still recorded and no busy poll
occurs, then releases I/O and retransmits the original
bytes at their exact original sequence. Journal unit test
checks later ready record selection, rwnd/credit and RTO
protection. Native full 1114 passed/3 ignored; hosted
defaults and irrevocable-SACK integration 3 each; no_std
with and without alloc checks passed.

First screen: same binary, 512 MiB full checksums, two
seeds 9271 off/on and 9272 on/off. 1000 Mbit/s target,
300ms RTT/10% loss/5ms jitter/1% reorder; QD4 dual direct,
TX 1 MiB hot16+repair16, RX64 KiB ahead1MiB, read priority
and read-ready yield enabled, gap prefetch off and detailed
traces off. Both seed pairs verified.

| Seed | Body Mbit/s off/on | Full Mbit/s off/on | Pair CPU s/GiB off/on | TX wait s off/on | RX wait s off/on | New/repair bytes sent despite blocked repair (MB) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 9271 | 377.33 / 416.09 | 322.69 / 338.93 | 30.08 / 27.42 | 1.392 / 1.269 | 1.006 / 1.696 | 109.20 / 2.91 |
| 9272 | 371.34 / 432.47 | 295.86 / 361.65 | 29.68 / 26.30 | 1.627 / .950 | 1.673 / 1.276 | 90.21 / 2.15 |

TX/RX peak RSS MiB seed 9271 82.2/77.2 → 95.8/163.9;
seed 9272 74.4/75.7 → 87.9/122.3. This is the tradeoff:
more useful new data crosses while an earlier gap remains,
but the receiver may temporarily hold more out-of-order
data. The original storage limits and remote window still
apply; no new hard receive cache quota. The 512 MiB screen
was ~10–11s of body data, not a full steady-state gate.
1 GiB confirmation follows below.

#### 1 GiB no-trace confirmation

Identical binary and controls, seed 9271 off/on and 9272 on/off;
four 1 GiB full SHA checks passed. The later interval is measured
from 10 seconds to end (~9–12 seconds), not a full 60-second
steady-state test.

| Seed | Body Mbit/s off/on | 10s-to-end Mbit/s off/on | Full Mbit/s off/on | Pair CPU s/GiB off/on | TX wait s off/on | RX wait s off/on | Bypass new/repair MB |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 9271 | 383.14 / 443.83 | 410.39 / 503.98 | 335.22 / 402.78 | 30.21 / 26.42 | 2.556 / 2.026 | 2.886 / 3.482 | 182.02 / 3.79 |
| 9272 | 377.56 / 441.06 | 395.97 / 489.62 | 348.89 / 394.24 | 30.54 / 27.02 | 2.525 / 1.904 | 2.208 / 3.606 | 181.91 / 4.58 |

Body goodput improved 15.8%/16.8%; 10s-to-end 22.8%/23.7%.
TX/RX RSS MiB 80.6/74.8 → 88.1/161.6 and
82.1/86.0 → 86.5/178.3; RX peak live hot payload 47.0/55.8
→ 128.0/139.4 MiB. The expected tradeoff is more out-of-order
pending bytes and potentially slower receiver spill/consumption
while the missing head is being repaired. Physical SSD average
busy ~34–39%, QD ~3.86–5.39. No claim that the configured 1000
Mbit/s sent budget is fully utilized; this removes a direct
idle dependency but more bottlenecks remain.

The consistently higher short and longer goodput and reduced
CPU/GiB justify enabling bypass for the **experimental tiered
TX** by default, with 0 explicitly selecting the old behavior
for A/B comparison. No change to non-storage sockets, main, or
production deployment. Default configuration smoke checks: 200 Mbit/s target, 64 MiB
SHA verified, 193.92 Mbit/s clean and 154.71 Mbit/s at 10%
loss with jitter/reorder. Bypass sent zero bytes while clean,
7.44 MB new payload waiting for a repair in the lossy arm.
The new default binary passed native 1114 tests (3 ignored),
hosted/irrevocable integration 3 each, both no_std checks.
All ten isolated H2 SHA tests passed; namespaces and transient
payloads reclaimed, host monitors stopped. No production changes.
