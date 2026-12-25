# Classic GF8 upstream provenance

Selected code is taken from MIT-licensed [rustfs-erasure-codec 9.2.0](https://github.com/houseme/rustfs-erasure-codec/tree/8cfa2c5038dede8cebb91af2cf4764d4a6cc30cd), upstream commit
`8cfa2c5038dede8cebb91af2cf4764d4a6cc30cd`. The original license and all copyright lines are in [LICENSE-MIT](LICENSE-MIT).

| Upstream path | Here | Changes |
|---|---|---|
| `src/galois_8/scalar.rs` | `src/field/scalar.rs` | Keep only scalar multiply and multiply-XOR leaves. |
| `src/galois_8/x86/{avx2,ssse3}.rs` | Same leaf names under `src/field/x86` | Drop original feature gates and tests; narrow unsafe entry points to checked local dispatch. |
| `src/galois_8/aarch64/neon.rs` | `src/field/aarch64/neon.rs` | Keep multiply and XOR intrinsics; remove profiling/gates and replace architecture assumption with checked dispatch. |
| `build.rs`, `src/galois_8/x86/mod.rs` | `src/field/mod.rs`, `src/field/x86/mod.rs` | Convert GF(256) tables to compile-time const generation and retain the nibble lookup helper. |
| `src/matrix.rs` (`vandermonde`, `gaussian_elim`, `invert`), `src/core/codec.rs` (`build_matrix`) | `src/lib.rs` | Adapt systematic Vandermonde construction and elimination to u8 rows only. |
| `src/core/reconstruct.rs` (`build_data_decode_matrix`) | `src/lib.rs` | Adapt compact `[C \| B \| I]` decode algebra, always retaining only missing-data rows, no caching or parity rebuild. |

This is not the complete upstream fast path: no generated multi-output kernels, AVX-512, GFNI, VSX, other matrices, Leopard, streams, full rebuild, parity verify, profiling or Rayon. Equivalence and throughput are verified against the original separately. Keep upstream notices on any further derivative.


`src/leopard.rs` 与 `src/leopard_fft.rs` 是本库的独立实现；共享本库维护的多输出 SIMD，
不使用经典 Vandermonde 校验矩阵。为与 Leopard 格式兼容，Cantor 基底和多项式与
[Celestia 0.4.1 的 build.rs](https://github.com/celestiaorg/leopard-codec/blob/213785f8c3a4a0e8d9e1deb494597170d3842e62/build.rs)
一致，固定档插值缩放经该依赖的公共编码接口确定。
