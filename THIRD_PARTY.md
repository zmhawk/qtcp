# 上游来源与许可

本仓选取了上游经典 GF8 的一小部分源码，内核在 `crates/fec-classic`。
逐文件来源、差异与原许可证见 [UPSTREAM.md](crates/fec-classic/UPSTREAM.md) 和 [LICENSE-MIT](crates/fec-classic/LICENSE-MIT)。
其余上游由 Cargo 锁版本；不 vendoring 整库。
本工程源码作为研究存档公开；本地实现自身未另行授予许可证，第三方代码仍遵循其原许可证。

| 依赖 | 用途 | 上游版本/源提交 | 上游许可 |
|---|---|---|---|
| [rustfs-erasure-codec](https://github.com/houseme/rustfs-erasure-codec) | Vandermonde 矩阵 GF8、Leopard GF8 | 9.2.0 / `8cfa2c5038dede8cebb91af2cf4764d4a6cc30cd` | MIT |
| [leopard-codec](https://github.com/celestiaorg/leopard-codec) | Celestia 的 Leopard GF8 实现 | 0.4.1 / `213785f8c3a4a0e8d9e1deb494597170d3842e62` | Apache-2.0 |
| [reed-solomon-simd](https://github.com/AndersTrier/reed-solomon-simd) | Leopard GF16 的低层 FFT、有限域表和非 AVX2 乘法；原已是 Celestia 的传递依赖 | 3.1.0 / `df1b4fee7f28e2ea9b02e05169b7b93150fdf932` | MIT AND BSD-3-Clause |
| [sia_reed_solomon](https://github.com/SiaFoundation/reed_solomon_rs) | 仅 dev/bench 的经典 GF8 SIMD 对照，禁用并行 | 0.3.0 / `bd8b89cdf98e2b4bde9e68d13d373fa5459cca14` | MIT |
| [klauspost/reedsolomon](https://github.com/klauspost/reedsolomon/tree/v1.12.4) | 已生成参考向量和同机上游基准；无 Go 源码或依赖 | 1.12.4，Leopard 关闭反演缓存 | MIT |

若以后复制代码：必须记录源文件路径、具体提交和改动，保留版权行及许可全文，
Apache-2.0 如上游有 NOTICE 也应按其条款保留，审查嵌入的其他代码。
`crates/fec-classic/src/leopard{,_fft}.rs` 为本库重写的本地 Leopard GF8 内核：
Cantor 基底和多项式按 Leopard 实现的线格式，具体常数参照上述 Celestia
`build.rs`；FFT 按归一化子空间多项式生成计划，不复制上游 FFT 源码。
固定档构造调用锁定版 Celestia 的公开编码 API 校准插值缩放，回退继续使用该依赖。
未新增上游源码、Go 工具或构建依赖。

`crates/fec-leopard16` 使用 `reed-solomon-simd` 的公开 `engine` 接口和固定 GF16 表；
高码率格式的变换次序参照该 crate 的公开语义以及 Celestia 0.4.1 的 `src/gf16.rs`；
本库实现数据分块、错误定位、AVX2 写目标乘法与跳过无用输出的蝶形调度。
未复制上游实现文件；Go 仍只用于仓外验证。

当前未发布二进制；如果分发，须另做完整的传递依赖许可清单。
