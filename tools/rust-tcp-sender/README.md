# Rust TCP Linux sender (lab)

Optional companion to the smoltcp integration branch. It uses this checkout
directly, not a vendored tree or the registry package. It includes the
Linux AF_PACKET sender, scatter/gather submission, ring and existing
experimental switches. Regular smoltcp builds do not build the tool or
enable the lab policies automatically.

The source snapshot matches the last bound-submit experiment in the local
`rust-tcp` project. The default-feature crate API and upstream main remain
separate. The independent `rust-tcp` repo retains the harnesses, patch
history, performance traces and frozen Linux comparisons; this folder does
not duplicate them. This is a test-only sender for isolated Linux fixtures,
not a production application or a claim of kernel throughput parity.

On Linux: `cargo build --locked --release --manifest-path tools/rust-tcp-sender/Cargo.toml`.
For the existing Mac cross-build workflow, with the musl Rust target
installed, use `bash tools/rust-tcp-sender/build.sh /absolute/path/to/sender`.

Integration verification: macOS library/test targets (736 passed), minimal
no-std IPv4/TCP check, and Linux examples/test build plus 735 Linux library
tests executed in an isolated Linux 7.3.10 environment. The Linux sender builds against the
local crate. Four isolated instrumented sender transfers (offloads on/off,
zero loss and configured 2% random loss) each verified all 8,388,625 bytes.
The data-integrity runs were not throughput remeasurements.

## Experimental TCP Brutal (per connection)

[本测试工具的环境变量与复测命令](lab-configuration.md) · [Rust 库接入文档](../../CONFIGURATION.md)

`SMOL_BRUTAL_MBPS=100 SMOL_BRUTAL_GAIN=15` selects a 100 Mbps IP-layer data wire-rate
target and a 1.5× window gain. Omit both to keep the previous behavior.
Do not set `SMOL_BBR_V1=1` or `SMOL_PACING` alongside Brutal.

The original implementation followed the single-socket rate/window policy of
[HyNetworks TCP Brutal v2.0.2](https://github.com/HyNetworks/tcp-brutal/tree/v2.0.2).
The current implementation uses four one-second bins and a 50-segment-equivalent
warm-up for delivery telemetry, with no loss-rate gross-up. The send window is
configured wire rate × SRTT × gain (minimum four segments). The Rust estimator
uses bytes rather than Linux's segment counters. Historical experiments with
the original payload-target semantics must not be compared as equal wire budgets. It consumes deduplicated ACK/SACK delivery and loss
declared by the mature recovery journal; fallback loss outside that journal
is not included. New data, retransmissions, extra copies and their IP/TCP headers share the existing pacer;
actual goodput can still be limited by the peer's advertised window, recovery
latency or the path. No TCP wire change, no new peer requirement, no FEC and
no multi-socket group scheduling. It does not discover capacity and should
not be configured above the path's sustained capacity.

On an isolated Linux host with BBR already available, `ip`, `tc`, `ethtool`,
and Python 3:

```sh
sudo bash tools/rust-tcp-sender/brutal-lab/compare.sh /path/to/sender /path/to/new-results
```

This runs Linux BBR, Rust BBR, and Rust Brutal on the same dual-veth topology,
300 ms RTT, 120 Mbit/s, with 0%, 2%, and 10% configured forward random loss.
It verifies the received test payload and records six-second post-warm-up
goodput, per-second bins, sender telemetry and qdisc stats. Set `RATE`,
`GAIN`, `SEED`, `LOSSES` or `MODES` through the environment. The optional
`linux-brutal` mode requires an already loaded upstream kernel module with
the v2 socket option. The runner does not install or load it.

For an isolated sender-only recovery comparison, run with
`MODES='rust-brutal rust-brutal-rack'` and leave the receiver unchanged.
The second mode enables the existing three-later-SACK RACK threshold (only
without recent reordering evidence). It is an opt-in experiment, not a new
default. In the Rust sender trace, `head` records the age of the oldest
outstanding segment's current transmission, retransmission count, whether
it is marked lost, how many later segments are SACKed, time until the
next loss timer, and whether recovery is active. A full-window sample with
a recent retransmission is not evidence that the scheduler failed to send it.

`MODES='rust-brutal-rack rust-brutal-rack-copy'` compares the same
early-RACK configuration with and without `SMOL_BRUTAL_HEAD_COPY=1`.
After the recovery journal retransmits the oldest unacknowledged segment,
the second mode may schedule one extra copy no sooner than 1 ms later.
An ACK advancing the head makes that copy ineligible, and no more than
one extra copy is sent per head or per 75 ms per connection. Copies reserve
room in the sender window, remain inside the peer window, and pay the
normal pacer for their IP/TCP wire bytes. They do not change the original
recovery timestamp or delivered-byte accounting. Off by default.

`MODES='rust-brutal-rack rust-brutal-rack-preserve'` isolates
`SMOL_BRUTAL_PRESERVE_RTO=1` on the sender. Normally, the legacy RTO fallback
clears the recovery journal and suspends re-tracking until the cumulative ACK
passes the old send frontier. The experiment instead keeps the existing
SACK evidence when the journal still covers that flight and the head can
be sent within the advertised window. It leaves entries eligible for paced
repair without counting all unsacked bytes as proven loss for Brutal's rate.
If the journal cannot be trusted or the head does not fit, the legacy
fallback still applies. `preserved_rtos` shows when the candidate ran.
`KEEP_FAILED=1` retains failed test legs with exit statuses and continues to
the next arm; the summary excludes their goodput. This is opt-in.

For a head-only RTO comparison use
`MODES='rust-brutal-rack rust-brutal-rack-preserve rust-brutal-rack-head'`.
The last arm uses `SMOL_BRUTAL_RTO_HEAD_ONLY=1`: it retains the usable
journal but initially repairs only the oldest unacknowledged segment.
Later repairs and new sends wait for a cumulative ACK covering that
segment. An unchanged ACK with SACK feedback does not release the hold.
If the repair is lost again, the backed-off RTO can retry it; the existing
fallback applies if the journal can no longer be trusted. The probe
replaces the timed-out segment, fits the advertised window, and pays the
normal pacer; it does not schedule a redundant copy. The sender reports
`rto_head_probes` separately from `preserved_rtos`. Off by default.

Add `rust-brutal-rack-bounded` to test `SMOL_BRUTAL_RTO_HEAD_BOUNDED=1`.
It starts a one-smoothed-RTT deadline when the head repair is sent, not when
RTO fires. If the cumulative ACK has not covered the head by the deadline,
it makes up to four oldest unsacked segments (including the head) eligible
for paced repair under the normal sender and receiver window limits.
Known losses can still be repaired normally after the hold. If there is no
RTT estimate, it uses the existing journal-preserving sweep. Report an
`rto_head_escalations` count separately from head probes. Off by default.

Use `rust-brutal-rack-rto-age` for the RFC 8985 §6.3
age-based classifier on the same sender, pacing and receiver. The RTO
classifies the oldest segment plus unsacked segments that have already
waited a recent RTT and reordering window since their latest transmission.
Known losses remain eligible and known received segments are skipped.
The initial repair is sent first; other eligible repairs use existing
credit with no extra ACK gate, delayed batch or duplicated copy. This
implements the loss classification, not Linux's congestion control.
`rack_rto` reports [handled timeouts, newly marked additional segments,
additional unclassified segments]. Off by default.

Add `rust-brutal-rack-rto-age-zero-reo` to isolate the RFC 8985
zero-window rule at RTO. It tracks the highest acknowledged sequence and
observes genuine reordering only when an original (never retransmitted)
segment below that frontier is newly acknowledged. With no such evidence
the RTO classifier uses zero reordering allowance; otherwise it retains
the existing adaptive allowance. Normal fast recovery and DSACK growth
rules are unchanged by this comparison. `rack_rto_reo` reports the most
recent window in microseconds, zero-window RTOs, and nonzero-window RTOs.

Compare `MODES='rust-brutal-rack-rto-age rust-brutal-rack-rto-age-copy'`
to isolate the paced head copy on the RFC-style baseline. Both arms keep the
age-based RTO classification and ordinary repair priority; only the second
eligible arm may send one extra copy for the current cumulative head, after
at least 1 ms and using the same sender window and wire pacing. Compare
receiver goodput and completed inter-delivery gaps in the measurement window
(300/600 ms thresholds); a pause that crosses either boundary is censored.

Use `rust-brutal-rack-rto-age-zero-reo-stall-copy` against
`rust-brutal-rack-rto-age-zero-reo` for the age-gated copy. A normal
retransmission must have already been attempted for the current head.
When the normal sender retries that head, arm an extra copy only if the
head has blocked cumulative progress for more than 1.5 smoothed RTTs
and a new SACK arrived since the previous repair, within one smoothed RTT.
The copy expires when that SACK stops being recent. Pacing, budget, the
one-copy limit and normal recovery scheduling are unchanged. Report
`copy_stall` as [evaluated repairs, qualified repairs]; actual sends are
separate in `head_copies`. Off by default.

Compare `rust-brutal-rack-rto-age-zero-reo-stall-copy-first-send` with that
arm to start the same 1.5 RTT clock at original transmission. A normal
repair does not reset it. Becoming the head and fresh SACK progress are
still required, but neither starts this clock. `copy_clock` counts
[head-clock, first-send-clock] qualifying repairs on the same connection
trace; actual sends may be lower due to pacing, the window and the copy cap.

To force a post-startup outage instead of relying only on random loss,
set `BURST_MS=900 LOSSES=0` (optionally `BURST_AT_S=4`, relative to sender
launch). The isolated router drops forward packets for that interval,
then returns to the configured random loss. This is a different fixture:
use the resulting samples only for same-fixture comparisons.


### Device profiles (isolated tests)

With `LINK_MBIT=100 QUEUE_PACKETS=1800`, compare `linux-bbr` and
`rust-brutal-profile-base` with the receiver's existing automatic buffer.
Set the link rate in the isolated fixture; the sender uses an IP-layer data wire-rate target,
not an additional payload-rate target.

Use `RX_SOCKET_MIB=8` for a socket-local controlled receiver buffer
(Linux reports twice the request through `SO_RCVBUF`; this is not the
advertised window). Compare `rust-brutal-profile-pc-4`, `rust-brutal-profile-pc-8`,
and `rust-brutal-profile-pc-16` for 4, 8 and 16 MiB send buffers; no SSD
or system-level receive buffer change is involved. Compare sender PSS,
receiver delivery gaps and how often remaining advertised window is zero.


For packet-level diagnosis, pass `TRACE_TCPDUMP=/path/to/tcpdump` and
optionally `TRACE_LIBRARY_PATH`. This captures the first 128 bytes of packets
from the synthetic test flow on the sender and receiver veths. Check each `.capture` log for
zero kernel capture drops before using `brutal-lab/ack-gaps.py TX RX`.
The analyzer assumes the 150 ms minimum forward delay and no sequence
wrap during the short test. Startup and unclosed gaps are excluded.


The mature lab RACK recovery does not cap fast reclassification by segment
retry count. A retransmission still needs acknowledgment of a later send
and an expired RACK reordering deadline; old evidence cannot mark the next
repair. Existing send-window and pacing checks, and the RTO fallback,
remain in place. `rack_late_retries` counts classifications beyond the
previous three-retry gate, separately for the head and other segments.

### Controlled receiver: irrevocable receipt prototype

`rust-brutal-sparse-enabled` uses the lab smoltcp receiver. It announces a
versioned capability over its application stream before transfer; the sender
must also have the isolated-lab opt-in. If the peer does not announce it,
the byte stream and the existing send ring are unchanged. Matching controls:
`rust-brutal-sparse-control` (same receiver, no announcement) and
`rust-brutal-sparse-stock` (stock Linux receiver, no announcement).

The sender then replaces the ring with small independently allocated blocks.
Only fully SACKed blocks lose their payload backing. Logical TCP offsets,
cumulative ACK, receive window, congestion control and the RACK record
remain. A legacy retransmit rewind that could need freed payload aborts
rather than transmitting fabricated bytes. This is a private prototype, not
an Internet negotiation or a new default. Build the lab receiver with a
sufficient assembler capacity (e.g. `SMOLTCP_ASSEMBLER_MAX_SEGMENT_COUNT=512`)
so it can retain out-of-order runs; the bound is the same in both controlled
arms. This tool's `build.sh` defaults to 512 and permits explicit overrides.
When invoking Cargo directly, set the capacity yourself. Use
`smoltcp-cost --build-config` or the `assembler_max_segment_count` field in
the sender/receiver reports to verify the actual build; the library's small
embedded default is unchanged. Do not opt in for receivers not contractually retaining their SACKs.

For an ablation using the same backing store and block size, compare
`rust-brutal-sparse-retain` (negotiates, but keeps data until cumulative ACK)
with `rust-brutal-sparse-enabled` (reclaims fully SACKed blocks).
`rust-brutal-sparse-pipe-cache` also maintains the existing RACK in-flight
estimate by increment and decrement, avoiding repeated queue scans. It
does not change which data are considered in flight or when to send repairs.
The sampled `sparse_wait_us` buckets are overlapping wait observations:
resident budget full, logical span full, repair pending, and repair pending
with neither sparse admission budget full and no separate receive-window wait.
They are not exclusive causal percentages or CPU time.

For the 8 MiB sender-payload-budget window ablation, run
`sudo bash brutal-lab/sparse-span-ab.sh SENDER OUTPUT_DIR` on the isolated
Linux host (build with the same 512-entry receiver assembler). The four Rust
arms independently vary the logical send span and receive window between
10 and 16 MiB. They share a 32,768-record experiment journal budget so the
default 8,192-record guard does not confound the comparison. The override
is enabled only after controlled-peer negotiation and is not preallocated;
the standard path keeps the default. The kernel baseline uses its own
standard receiver and provides context rather than isolating either window.
Compare receiver steady goodput, completed delivery gaps and send-side
wait counters; netem seeds reproduce the random source, not loss sequence
numbers across different send schedules.

Two follow-up arms keep both windows at 16 MiB and restrict only how far
the synthetic producer preloads unsent data (1,400 KiB). This is an
ablation, not a send-rate cap or a default. Summarize raw outputs with
`python3 brutal-lab/sparse-span-report.py OUTPUT_DIR`.

For lab loss timing, add `SMOL_LAB_LOSS_TRACE=1` to the dual-capture
`compare.sh` run. This records matched mature RACK/RTO decisions without
changing send behavior. Then run `python3 brutal-lab/rack-timeline.py PREFIX`,
where PREFIX is the run's result path without suffix. The analyzer rejects
incomplete captures, and correlates monotonic decision timestamps with the
guest's common capture clock. A landing attempt is reported only when there
is exactly one candidate within the 149–375 ms one-way envelope for this
100 Mbps, 150 ms each-way, 1,800-packet fixture. A missing decision or
ambiguous arrival is left unclassified. The reported ACK stall is not a new
latency metric for arbitrary application traffic.

For sender polling comparisons, leave both flags off for drain-all polling.
`SMOL_LAB_BOUNDED_POLL=1` alternates at most 64 ingress and 64 egress calls,
while retaining one timestamp for each poll round.
`SMOL_LAB_FRESH_CLOCK=1` uses the same quotas and also refreshes the timestamp
per ingress/egress call. Both are sender-only lab switches; do not apply them
to ordinary traffic based on captured goodput alone.

### Controlled-receiver goodput gate

Run `sudo bash brutal-lab/pc-goodput-gate.sh SENDER OUTPUT_DIR` and then
`python3 brutal-lab/pc-goodput-gate.py OUTPUT_DIR`. Use the 512-entry
assembler build. The baseline uses the same send-span and RX-window budget
and bounded fresh-clock polling as the treatments. The treatments separate
incremental in-flight accounting (`cache`), iterating only unsacked RACK records with cached accounting
(`indexed`), and changing only the pacing grid from 400 to 1,600 µs relative
to `cache` (`paced`). `paced2500` tests the same clock at 2,500 µs.
None changes the default sender profile.

A 75 or 80 Mbps pass requires at least three completed seed pairs, the
corresponding median goodput, and no increase in the total number of
completed receive delivery gaps of at least 500 ms within the steady
measurement interval. Frozen historical kernel results are unchanged.

The `staged` arm differs from `paced` only by
`SMOL_BRUTAL_STAGED_HEAD_COPY_MS=5`. After an ordinary recovery transmission
of the current cumulative head, the first retransmission adds no copy, the
second arms one copy, the third arms two, and later retransmissions arm
none. Copies wait at least 5 ms after the normal send or the previous
copy, and expire after 20 ms or when the cumulative head changes. Normal
repairs take precedence. All copies use the existing receive-window and
congestion credit and IP-wire pacer, without changing the normal repair
timestamp. `staged_head_copies` separates actual extra sends by the second
and third retry that armed them.

For a missed-pacing-credit diagnosis, run the same gate with
`SMOL_PACE_TRACE=1 ARMS='paced debt3200 debt6400'` and
`REVERSE_ARMS='debt6400 debt3200 paced'`. Report with
`pc-goodput-gate.py OUTPUT_DIR --reference paced`. Both treatments retain
the 1,600 µs grid, but bound the amount of late pacing credit to 3,200 or
6,400 µs instead of dropping all of it on a sufficiently late wake.
The pacing ledger measures scheduled wire time, discarded clock phase
(which can include non-pacing delays), and discard count over the same
sender-side steady interval. Neither treatment changes the default.

The separate `ingress16` arm keeps the baseline clock and pacing policy
but lets the fresh-clock sender handle at most 16 incoming packets before
checking egress (instead of 64). It does not change the receiver or skip
ACK processing. Lower ingress quota may help when a burst of reverse ACKs
would otherwise hold up ready sends; compare paired goodput and stall counts.

`debt3200-ingress16` combines only those two changes. Run either added arm
with its name in both `ARMS` and `REVERSE_ARMS` and share the same output
folder with the three baseline/debt arms for the paired report.

For ACK CPU sampling, set `SMOL_LAB_ACK_PROFILE=1` and run
`ARMS='debt3200 debt3200-bitmap debt3200-bitmap-cursor'` (reverse the
order for `REVERSE_ARMS` when running the full matrix). Report with
`pc-goodput-gate.py OUTPUT_DIR --reference debt3200`. Profiling takes
thread CPU timestamps on 1 in 64 mature RACK ACKs. The sampled total is
inclusive of the receipt scan and loss-mark scan, not all TCP or NIC work.
Both arms use the same 3.2 ms pacing credit and unchanged wire protocol.

The bitmap keeps one bit per journal record and only visits unsacked
records. It is tied to deque position, not the wrapping wire sequence.
The cursor visits already-sorted scoreboard intervals in order, checking
direct SACK reports outside the bounded scoreboard separately. It falls
back to the existing shared receipt-journal handling when that mode is
active. Neither optimization changes the default sender.

For throughput/tail revalidation, turn off `SMOL_LAB_ACK_PROFILE` and use
`ARMS='debt3200 debt3200-bitmap-cursor'` with the reversed order in
`REVERSE_ARMS`. The profiler is not a production setting.

For incremental SACK coverage, compare
`ARMS='debt3200-bitmap-cursor debt3200-bitmap-delta'` (and reverse it for
`REVERSE_ARMS`), then summarize with
`pc-goodput-gate.py OUTPUT_DIR --reference debt3200-bitmap-cursor`. The
`delta` arm caches only the last processed scoreboard and finds records
overlapping newly covered intervals. It still checks exact receipt
membership, including a record that straddles a previously covered edge,
and direct reports that missed the bounded scoreboard. Missing SACKs,
RTO journal fallback or sharing the delivery journal invalidates the
cache. No loss detector or pacing parameter changes in this comparison.

For the post-delta tail comparison, use
`ARMS='debt3200-bitmap-delta delta-staged delta-wide24'`
and reverse the treatment order in `REVERSE_ARMS`. Use the same
`--reference debt3200-bitmap-delta` when summarizing. These arms
independently cap the IP-wire pacer at 100 Mbps, use the existing staged
head-copy schedule, or increase both the logical sequence span and peer
receive window to 24 MiB (keeping the 8 MiB sender payload budget). The
three initial arms isolate each change. The widened receive window
belongs to the controlled PC fixture, not to an unmodified TCP peer.

`delta-wide24-staged` is the follow-on interaction check after the isolated
arms: 24 MiB on both sides of the sequence span, plus the same staggered
head copies. The `delta-wide24` and combined arms allocate 8 MiB more on
the controlled receiver; the sender retains its original 8 MiB payload
budget. The 80 Mbps gate uses the median of three untraced runs and the
same count threshold for completed receive gaps of at least 500 ms.

### Second-retransmission IID copy experiment (controlled PC only)

Compare `ARMS='delta-wide24 delta-wide24-second-iid'` (reverse it in
`REVERSE_ARMS`) with `TEST_LOSS=2` or `TEST_LOSS=10`. Use separate output
directories, and report with
`pc-goodput-gate.py OUTPUT_DIR --reference delta-wide24 --loss RATE`.
The no-copy and copy arms share the 24 MiB PC window/span and 8 MiB sender
payload budget. Only the second normal repair of the cumulative head arms
copies. The configured loss in ppm is a lab input, not a live estimator.
Exact integer arithmetic chooses the minimum total transmissions whose
IID all-lost probability is at most one in a million: 4 at 2%, 6 at 10%.
The normal repair is sent first; copies are spaced by at least 5 ms on the
sender clock, expire if not sent promptly, and yield to normal repairs
within the same pacing and congestion budget. An advancing ACK cancels
unsent copies for that head. No default policy is changed.

The sender's `second_head_copy` fields are input ppm, extra copies per
activation, activations, copies planned, and pending copies canceled by a
timely ACK. `head_copies` contains actual extra packets and IP wire bytes.
Use the short matrix to compare throughput and tail gaps, not to claim
observed one-in-a-million reliability or assume real losses are independent.

With both endpoint captures enabled, `second-copy-wire.py RUN_PREFIX`
checks for the short same-sequence trains. It compares the inferred packet
count to sender counters and does not identify which closely spaced copy
succeeded. Captured runs are diagnostic, not throughput-gate samples.

### Burst-loss spacing sweep (controlled PC only)

Use `TEST_LOSS=10 TEST_BURST_MODEL=1` with these lab arms, reversing
the middle seed's order as usual:

```sh
ARMS='delta-wide24 delta-wide24-second-iid delta-wide24-second-20 delta-wide24-second-40'
REVERSE_ARMS='delta-wide24-second-40 delta-wide24-second-20 delta-wide24-second-iid delta-wide24'
```

This compares no copies with 5, 20 and 40 ms spacing after the ordinary
second head repair. The corresponding full trains span at least 25,
100 and 200 ms; expiry also scales with the interval (35, 140 and 280 ms).
The sweep does not isolate spacing from expiry. The optional netem
Gilbert–Elliott model uses 0.04% entry and 0.36% exit probability **per
packet**, dropping all packets while in the bad state. Its nominal
long-run loss is 10%; observed qdisc drops include queue drops and short
runs need not land at 10%. Use separate output directories for independent
and clustered losses and keep captured runs out of the throughput gate.

To isolate spacing from the expiry measured after the ordinary second
repair, set `SECOND_COPY_LIFETIME_MS=280` for the gate (or set
`SMOL_BRUTAL_SECOND_COPY_LIFETIME_MS=280` directly on the lab sender).
A fixed expiry must allow time for all configured copies under ideal
scheduling. Leave it unset to retain the original spacing-linked
expiry. Ordinary repairs remain higher priority, and advancing ACKs
still cancel pending copies. A segment already repaired twice before
it became the cumulative head cannot trigger the existing second-only
policy on its first repair as head.

### Recover a late-arriving head (experimental)

For each of the independent and clustered 10% fixtures, compare
`delta-wide24 delta-wide24-second-40 delta-wide24-late-40` at
`SECOND_COPY_LIFETIME_MS=280`. Reverse the order for the middle seed.
Only the last arm enables `SMOL_BRUTAL_SECOND_COPY_LATE_HEAD=1`.
It arms a train on the first **ordinary** retry of the current head
whose total retry ordinal is at least two. A partial ACK into a
previously protected range cannot re-arm that range; even an expired
train consumes its opportunity. Pacing, window checks, ACK cancellation
and ordinary repair priority are unchanged. `second_copy_late_head`
reports [trains first armed on retry 3 or later, extra packets sent for
those trains]. Compare with the exact-second-only arm to isolate the
trigger rather than spacing.

### One extra copy versus five

Compare `delta-wide24`, `delta-wide24-late-one-40` and
`delta-wide24-late-40` at `SECOND_COPY_LIFETIME_MS=280`. The one-copy
arm caps the laboratory budget at one extra while keeping the same
eligibility, first-copy spacing, expiry, and shared pacer. The cap is
not a change to the IID budget estimator or a claim of equivalent
packet-level reliability.

For separate diagnostic captures use `SMOL_LAB_COPY_WIRE_MARK=1` on
the Linux ring device. The lab device marks only extra copies in the
IPv4 ID of unfragmented DF packets and recomputes the IP header checksum.
This setting is for this IPv4 veth fixture, not production traffic.
Run `copy-rescue-wire.py PREFIX` on the two endpoint captures. The
analyzer checks marker counts and requires the marked packet to be the
first observed arrival covering the current cumulative ACK edge, with
later packets already waiting and an ACK advancing beyond the marked
range. Missing and ambiguous cases are omitted. Keep these instrumented
runs out of the untraced throughput gate.

### Copy each segment on every ordinary retry from the second

With the laboratory copy budget enabled, set
`SMOL_BRUTAL_EVERY_REPAIR_COPY=1` instead of the one-shot head-only mode.
The ordinary recovery journal supplies each exact range's retry ordinal
(including the repair just emitted). Every ordinal >= 2 creates a separate
train, even beyond the cumulative head and even if an earlier retry of
the same range already armed a train. Lost-range selection and normal
repair priority are unchanged. Copies use the same pacer and spare model
window credit; a copy does not increment the ordinary retry count or
reset its timer. Received (ACK or SACK), no-longer-exact and expired
ranges are not copied.

Compare `delta-wide24-late-one-40 delta-wide24-every-one-40
delta-wide24-every-five-40` with `SECOND_COPY_LIFETIME_MS=280`.
The every-repair summary is [trains, non-head trains, trains on retry 3+,
planned extras, sent extras, extra IP bytes, discarded unsent extras].
Outstanding work at the end is not classified as a discard. The copy
budget and expiry are experimental, and the default remains unchanged.

For a residual-target-only comparison, use `delta-wide24-every-target10-40`
and `delta-wide24-every-five-40` with `SECOND_COPY_LIFETIME_MS=280`.
`SMOL_BRUTAL_SECOND_COPY_TARGET_PPM` sets the modeled loss probability
of the entire ordinary-retry-plus-extras train (default 1 ppm when the
experimental budget is enabled); it is distinct from
`SMOL_BRUTAL_SECOND_COPY_LOSS_PPM`, the input path loss estimate.
At the same 100,000 ppm (10%) input, a target of 10 ppm uses four
extras and a target of 1 ppm uses five. The benchmark holds the loss
input fixed to isolate the target; it does not enable a live estimator.
The IID calculation is a budget rule, not a guarantee under correlated losses.

### Online copy-loss feedback (experimental)

[重传副本配置：目标、公式与参数](lab-configuration.md#重传副本实验选项默认关闭)

For the every-repair policy add `SMOL_BRUTAL_REPAIR_LOSS_FEEDBACK=1`.
The online gate arm `delta-wide24-every-feedback-40` sets the residual
target to 10 ppm and the static seed input to zero: it does not use the
netem configured loss to choose a budget. Compare with
`delta-wide24-every-target10-40` using the same 40 ms spacing and
`SECOND_COPY_LIFETIME_MS=280`.

A fully ACKed/SACKed original is a success sample once. If regular loss
recovery actually retransmits it before such receipt, it is a missed
sample once. The first ordinary retry (which itself has no proactive
copies) gets separate diagnostic counters; recovery from the second
retry onward never turns the earlier missed sample into a success.
A retry without journal loss evidence is ambiguous and is not a loss
sample. Tracking is sender-inferred: an unusually delayed or reordered
original may look lost, and fallback/untracked records are not samples.
Standard TCP cannot identify every individual duplicate's disposition.

The estimate uses four 500 ms buckets of resolved original attempts
and needs 128 recent observations; its window is approximately 1.5–2 s.
There is no fixed loss assumption during warm-up or stale feedback.
Each eligible ordinary retransmission snapshots the resulting budget;
already scheduled trains are unchanged. When the modeled target cannot
be met within five extras, the online arm uses five and reports a
separate saturation counter instead of treating the target as met.
Neither the congestion controller nor the default behavior changes.

The sender trace `repair_loss_feedback` is [estimated ppm or null,
recent counters, cumulative counters]. Each counter array is
[original acked, original inferred missed, first retry acked, first
retry inferred missed]. `adaptive_copy_budgets` counts [trains choosing
0 through 5 extras, no-estimate omissions, saturated targets].
For an isolated response-to-change check, `TEST_LOSS=0 FEEDBACK_STEPS=1`
starts clean, changes netem to 10% at 3 s and to 2% at 7 s. Do not use
that step profile as a steady-state A/B sample.
