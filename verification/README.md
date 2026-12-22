# Verus verification

The ordinary Rust build has no Verus dependencies or proof runtime. Each
verified executable function lives in the source used by the production qtcp
data path. Only the `qtcp_verus` verification configuration activates proof
annotations.

Use [Verus release 0.2026.12.20.7c69201](https://github.com/verus-lang/verus/releases/tag/release/0.2026.12.20.7c69201)
with its Rust 1.100.1 toolchain. Set `VERUS` to the executable if it is not
on PATH, then run:

```sh
VERUS=/path/to/verus ./verification/check.sh
```

The check runs with `--no-cheating`. It is separate from Cargo's normal
build/test and does not switch the project's toolchain. Do not replace actual
implementations with independently implemented models or assume an
unverified implementation satisfies the property being claimed.

## Coverage

| Production path | Properties proven | Not yet proven |
| --- | --- | --- |
| Linux GRO/GSO segment geometry (`src/verified/segment_geometry.rs`, called by `linux_rx_offload.rs`) | No out-of-bounds payload range, no skipped or overlapping payload intervals across successful cursor steps, positive progress and exact MSS/last segment sizing; rejection when source/output is truncated or no payload remains; modulo-2³² sequence advancement for a u32 offset; CWR/FIN/PSH flags only on the proper wire boundary, other flags preserved; exact copy of the requested bytes and preservation of other destination bytes; rounded-up segment count without arithmetic overflow for positive MSS. | Entire packet parser, checksum calculation, caller invariants across socket state, actual kernel I/O, network delivery and throughput. The cursor-step contract establishes the interval relation per call; the caller stores the returned cursor. |
| TCP sequence arithmetic (`src/verified/tcp_sequence.rs`, called by `wire/tcp.rs`) | Exact modular addition, subtraction, and signed serial-space distance for every i32 representation and valid distance; incoming SACK report accepted exactly when its ordered offsets lie within one unambiguous already-sent flight. | Exactly half the serial space is ambiguous, not a valid TCP window order; the legacy operator behavior is unchanged. The proof does not establish that every caller validates cumulative ACK/window bounds, or that the entire TCP socket maintains every caller invariant. |
| Irrevocable SACK sparse send-cache range selection (`src/verified/sparse_ranges.rs`, called by `socket/lab_sparse_tx.rs`) | Every selected complete allocation lies within the confirmed interval (including a short tail); every eligible live-index block is selected; no index beyond the slot count, no arithmetic overflow with positive block size; occupied slot transfers its owned payload and decrements the occupancy count exactly once, repeat release does neither. | Assumes the queue's run representation maps indices to consecutive allocations; whole-run occupancy invariant, resident-byte/recycled allocation bookkeeping, cursor/state transitions and negotiation are not yet formally proven. |
| SACK scoreboard transitions (`src/verified/sack_board.rs`, called by `socket/tcp.rs`) | Inductively preserve nonempty, ordered, non-overlapping and non-adjacent intervals. Insertion uses binary search and merges exactly the union (no invented receipts); all receipts retained if capacity permits or if the incoming report merges with an existing interval; at capacity, all old ranges except possibly the farthest are preserved. ACK advancement retains and exactly rebases every complete range strictly beyond the new cumulative ACK, dropping ranges touching or preceding it. Bounds and arithmetic proven for every legal input interval set. | The enclosing socket’s cumulative ACK validation and ordering, the full RACK journal and its lifetime invariants still require separate verification. |
| SACK history delta and direct reports (`src/verified/sack_delta.rs`, called by `socket/lab_mature.rs`) | Exact set difference between the current scoreboard and the prior scoreboard translated to the current ACK coordinate; no omitted, invented, overlapping or repeated delta bytes. Ordered disjoint delta intervals fit within the sum of both input interval counts (64 for two 32-range scoreboards); all present direct reports are appended exactly once and preserve the delta prefix. A newly completed segment with at least one newly covered byte must overlap a delta interval. | History selection/reset and actual serial ACK translation at the caller, standard-library sort of the combined candidate list, candidate index searches and the whole record/bitmap lifetime invariant. Direct reports can intentionally overlap delta intervals; final per-record marking is separately deduplicated. |
| RACK bitmap primitives (`src/verified/rack_bitmap.rs`, called by `socket/lab_mature.rs`) | Mask includes exactly the records below the scan frontier; ascending and descending bit extraction selects exactly the next set bit, clears only that bit and strictly decreases the remaining word; individual bit modification preserves all unrelated records; front cursor rolls over at 64. The real packed VecDeque maintains exact word count, no set bits outside the live journal, and equivalence to an abstract sequence of record flags: append adds true, selective ACK sets exactly one flag false, cumulative ACK removes exactly the first flag, reset clears all flags. These are inductive transition properties. | Call sites must supply the actual journal length and synchronize record and bitmap updates. Full socket-level proof of caller invariants, later-SACK threshold accounting, RACK timing and recovery decisions across histories remain open. Existing differential tests compare the optimized scanner with the full scanner. |
| Retransmission copy planning and priority (`src/verified/repair_budget.rs`, called by `socket/lab_brutal.rs` and `socket/tcp.rs`) | Integer probability calculation returns the smallest additional-copy count meeting the target within one to six sends, or None if impossible/invalid; multiplication fits u128; online copy count stays between one and configured cap; initial/first retry and empty data do not arm; selected copy gate excludes pending ordinary recovery and TLP. | Independence of actual losses, timing/pacing scheduling across events, exact identity/lifetime of pending copies. |
| Pacing wire accounting (`src/verified/pacing.rs`, called by `socket/tcp.rs`) | Aggregate byte charge includes all TCP/IP headers, even the short final segment; fixed-rate delay rounds upward (explicit saturated arithmetic case); elapsed credit yields the exact existing batch budget, including one initial slot and the existing 44-segment per-batch limit; true idle discards past credit but never future debt. | Integration with all packet categories, caller bounds for aggregate multiplication, revaluation when send rate changes, Linux wakeups/queue delay, controller convergence and actual throughput. |

The proof uses Verus's standard library specifications for Rust slice indexing,
copying, and integer arithmetic. Ordinary regression tests still cover the full
wire reconstruction and IPv4/IPv6 checksums. Verification is not a claim about
all of qtcp, all input histories, or real-world network behavior.
