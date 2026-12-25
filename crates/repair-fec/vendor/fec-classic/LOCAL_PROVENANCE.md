Local experimental reuse from the user's independent FEC repository at
commit cdecbfb ("加入借用分片的固定 FEC 编解码接口"), path
crates/fec-classic. The crate was copied unchanged. Preserve LICENSE-MIT
and UPSTREAM.md with this source and all embedded upstream notices.
The local FEC project is not publicly licensed as a whole; this private
experiment does not publish or relicense it. Review full licensing
and explicit release permission before any public distribution.

Local sliding experiment: `src/lib.rs` adds safe `FieldOps` wrappers around
existing GF8 kernel multiplication and a read-only `Codec::parity_coefficients`
accessor for cross-window equation elimination. Existing field arithmetic,
SIMD dispatch, classical encoding/recovery, and Leopard kernels are unchanged.
