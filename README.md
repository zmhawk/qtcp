# FEC

独立的 Rust 库：把数据拆成等宽分片，为固定的 K:R 生成校验分片，并恢复已知丢失的数据。
不依赖任何旧仓库、Go 工具、隧道或网络协议。调用方为每个组决定档位，并负责一致的分组元数据和完整性验证。

## 使用

```rust
use fec::{Backend, FixedFec};

let codec = FixedFec::new(Backend::RustfsClassic, 4, 2, 3).unwrap();
let mut shards = vec![vec![0; codec.width()]; 6];
shards[0].copy_from_slice(&[1, 2, 3]);
codec.encode(&mut shards).unwrap();

let mut received: Vec<_> = shards.into_iter().map(Some).collect();
received[0] = None;
codec.recover_data(&mut received).unwrap();
assert_eq!(received[0].as_deref(), Some(&[1, 2, 3][..]));
```

前 K 片是数据，后 R 片是校验。Leopard 将长度向上对齐至 64 字节；调用方按 `width()` 分配并补零。
恢复接受已知的擦除位置，不纠正身份不明的坏分片，也不承诺重建校验片。

## 借用缓冲区

可用 `FixedFec::encode_borrowed` 直接写调用方的校验片，
或用 `recover_borrowed` 传整组等宽缓冲区和已收位图，把缺失数据写回预留槽。返回 `Ok(false)`
表示该后端/路径需要既有自有缓冲 API，未写入调用方缓冲。借用模式不承诺消除 FFT 内部工作区；
它不会持有调用方分片，也不负责鉴权。经典 GF8、本地 Leopard GF16 和支持的 Leopard GF8 稀疏路径
可直接恢复；重擦除或没有本地计划的 GF8 走既有回退。

## 裁剪版经典 GF8

选择 `Backend::LocalClassic` 使用本地裁剪实现。它独立放在 `crates/fec-classic`，没有
第三方 crate 依赖，保留 AVX2 / SSSE3 / NEON 和标量回退、系统 Vandermonde 校验与
仅恢复原始数据。x86-64 AVX2 下，K≥12、R≥3 且片宽≥512 B 时，编码按每批最多 12 个
输出融合。每个实例额外保留 32 × K × R 字节的查表数据（48:12 为 18 KiB），建议按档位
复用实例；其他情况保持原路径。莱帕德算法不在此子 crate 里。原 rustfs 后端仍可用来对照，
不自动替换调用方的后端选择。

若只要本地经典 GF8 和 Celestia GF8，可用依赖配置 `default-features = false`
去掉 `rustfs-backends`，不编进完整 rustfs、Rayon 或 parking_lot；需要纯经典内核时，
可直接使用 `fec-classic`。来源和许可在 [裁剪清单](crates/fec-classic/UPSTREAM.md)。

## 本地 Leopard GF8

`Backend::LocalLeopard8` 与 `CelestiaLeopard8` 使用相同的 Cantor GF8 码和 64 B
片宽补齐，可逐字节互操作。支持上限仍是 `K + next_power_of_two(R) ≤ 256`，不转 GF16。
新后端在 AVX2 非 GFNI 的常见档位使用预排蝶形的本地 FFT 编码（极小组直接乘表），少量数据
擦除时只插值缺失数据，不补校验。其余情况继续用 Celestia；既有后端选择不变。
[算法、触发范围和同机对照](results/diagnostics/leopard-local.md)。

## 本地 Leopard GF16

选择 `Backend::LocalLeopard16`；用 `Backend::CelestiaLeopard16` 可显式选同格式参考实现。
这里**强制 GF16**，即使只有少量分片，也不能和 GF8 混用。每片补齐到 64 B；每个连续的
64 B 内，前 32 B 是元素的低字节，后 32 B 是对应的高字节（不是交错的小端 u16 数组）。
修复片必须保留完整对齐宽度，不能按原始 payload 截短。
`K + next_power_of_two(R) ≤ 65,536`；200:40、200:50 和 256:64 均可用。
仅恢复原始数据，留存的缺失校验片不会自动补齐。本地按条带调度 FFT，并有 AVX2 数据恢复快路径。
[实测和校验向量](results/diagnostics/leopard16-local.md)。

## 上游基准

```sh
cargo test --locked --release --workspace
cargo test --locked --release --workspace --no-default-features
cargo bench --locked --bench upstream -- 2048 1000
# 只跑本库与相同版本上游的配对对照；可加 --reverse 反转执行顺序
cargo bench --locked --bench upstream -- 1024 1000 --paired
# 只测裁剪版与未改的经典 rustfs；第二次可加 --reverse
cargo bench --locked --bench upstream -- 2048 1000 --classic-trim
# 仅 Leopard GF8 的本库与上游对照
cargo bench --locked --bench upstream -- 2048 1000 --leopard
# 强制 GF16，包含超过 256 个总分片的档位
cargo bench --locked --bench upstream -- 1024 1000 --leopard16
```

`2048` 为每档抽样组数；`1000` 为 1000 bp，即每个分片独立 10% 擦除。
基准将本库 API 和同版本上游直接调用分开测。本库 API 的列才是后续优化的基线；
直接调用列作为不经过本库封装的控制组。经典 RS 的「本库」列用 LocalClassic，外部 Rust 对照 [Sia](https://github.com/SiaFoundation/reed_solomon_rs) 不进入本库的常规依赖和 API。
还保留同机直接测官方 [klauspost/reedsolomon](https://github.com/klauspost/reedsolomon/tree/v1.12.4)
的独立数据。历史生成器不属于仓库现在的构建，也不依赖旧网络项目。完整结果、参数及限制见
[results/README.md](results/README.md)，来源见 [THIRD_PARTY.md](THIRD_PARTY.md)。

固定档位仍是默认用法。可选的 [fec-selector](crates/fec-selector/README.md) 是独立的发送端策略 crate，
从实测锚点按配置启动建表；不把反馈、模型或网络带进编解码器。源码作为研究存档公开，尚未发布软件包。
