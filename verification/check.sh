#!/usr/bin/env bash
# Verify the exact source also compiled into qtcp; never a parallel model.
set -euo pipefail
cd "$(dirname "$0")/.."
VERUS=${VERUS:-verus}
release=0.2026.12.20.7c69201
version=$("$VERUS" --version)
grep -Fq "Version: $release" <<<"$version" || {
  printf 'Expected pinned Verus %s, got:\n%s\n' "$release" "$version" >&2
  exit 1
}
"$VERUS" --no-cheating --cfg qtcp_verus --crate-type lib src/verified/segment_geometry.rs
"$VERUS" --no-cheating --cfg qtcp_verus --crate-type lib src/verified/tcp_sequence.rs
"$VERUS" --no-cheating --cfg qtcp_verus --crate-type lib src/verified/sparse_ranges.rs
"$VERUS" --no-cheating --cfg qtcp_verus --crate-type lib src/verified/rack_bitmap.rs
"$VERUS" --no-cheating --cfg qtcp_verus --crate-type lib src/verified/repair_budget.rs
"$VERUS" --no-cheating --cfg qtcp_verus --crate-type lib src/verified/pacing.rs
"$VERUS" --no-cheating --cfg qtcp_verus --crate-type lib src/verified/sack_board.rs
"$VERUS" --no-cheating --cfg qtcp_verus --crate-type lib src/verified/sack_delta.rs
"$VERUS" --no-cheating --cfg qtcp_verus --crate-type lib src/verified/rack_timing.rs
"$VERUS" --no-cheating --cfg qtcp_verus --crate-type lib src/verified/pipe_accounting.rs
"$VERUS" --no-cheating --cfg qtcp_verus --crate-type lib src/verified/sparse_memory.rs
"$VERUS" --no-cheating --cfg qtcp_verus --crate-type lib src/verified/sparse_layout.rs
"$VERUS" --no-cheating --cfg qtcp_verus --crate-type lib src/verified/rx_ring.rs
"$VERUS" --no-cheating --cfg qtcp_verus --crate-type lib src/verified/rx_assembly.rs
"$VERUS" --no-cheating --cfg qtcp_verus --crate-type lib src/verified/wire_sack.rs

"$VERUS" --no-cheating --cfg qtcp_verus --crate-type lib src/verified/rx_lifecycle.rs
"$VERUS" --no-cheating --cfg qtcp_verus --crate-type lib src/verified/receipt_bitmap.rs
"$VERUS" --no-cheating --cfg qtcp_verus --crate-type lib src/verified/delivery_sample.rs
"$VERUS" --no-cheating --cfg qtcp_verus --crate-type lib src/verified/delivery_ranges.rs
"$VERUS" --no-cheating --cfg qtcp_verus --crate-type lib src/verified/record_budget.rs
"$VERUS" --no-cheating --cfg qtcp_verus --crate-type lib src/verified/delivery_journal.rs
"$VERUS" --no-cheating --cfg qtcp_verus --crate-type lib src/verified/rack_record.rs

"$VERUS" --no-cheating --cfg qtcp_verus --crate-type lib src/verified/copy_feedback.rs

"$VERUS" --no-cheating --cfg qtcp_verus --crate-type lib src/verified/brutal_math.rs

"$VERUS" --no-cheating --cfg qtcp_verus --crate-type lib src/verified/smart_brutal.rs

"$VERUS" --no-cheating --cfg qtcp_verus --crate-type lib src/verified/path_history.rs

"$VERUS" --no-cheating --cfg qtcp_verus --crate-type lib src/verified/tcp_time.rs
"$VERUS" --no-cheating --cfg qtcp_verus --crate-type lib src/verified/tx_admission.rs
"$VERUS" --no-cheating --cfg qtcp_verus --crate-type lib src/verified/connection_admission.rs
"$VERUS" --no-cheating --cfg qtcp_verus --crate-type lib src/verified/h2_flow.rs
"$VERUS" --no-cheating --cfg qtcp_verus --crate-type lib src/verified/handshake.rs

"$VERUS" --no-cheating --cfg qtcp_verus --crate-type lib src/verified/wire_tcp_header.rs

"$VERUS" --no-cheating --cfg qtcp_verus --crate-type lib src/verified/prr_accounting.rs

"$VERUS" --no-cheating --cfg qtcp_verus --crate-type lib src/verified/reverse_assignment.rs

"$VERUS" --no-cheating --cfg qtcp_verus --crate-type lib src/verified/route_policy.rs
