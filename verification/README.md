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

The proof uses Verus's standard library specifications for Rust slice indexing,
copying, and integer arithmetic. Ordinary regression tests still cover the full
wire reconstruction and IPv4/IPv6 checksums. Verification is not a claim about
all of qtcp, all input histories, or real-world network behavior.
