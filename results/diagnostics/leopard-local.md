# 本地 Leopard GF8：预排 FFT 和只恢复数据

此处对照的是 Leopard 的 **GF8** 线格式，不是经典 Vandermonde 码，也没有转 GF16。
新后端为 `Backend::LocalLeopard8`；`CelestiaLeopard8`、`RustfsLeopard8` 原 API 和行为不变。

## 两处优化

- **编码：** 固定档在构造时列出每层蝶形的分片索引和 Cantor GF8 系数，运行时用预排的高/低半字节乘法表，四行一组完成两层；跳过已知补零区。每 1 KiB 一条带，两个工作块从线程缓存复用。两个工作块合计最多请求 128 KiB/线程，无每组新建 FFT 工作区、展开 GF 常数表和发现层级。小档 K≤16、R≤4 用直接的预排系数矩阵，避免 FFT 启动；K≤32 且 R 5–8 的档位保留 Celestia 编码，避免实测 24:6 退步。
- **恢复：** 生成矩阵在 Cantor 点位上是按行列缩放的 Cauchy 矩阵。构造时从 Celestia 的公开编码接口取得第一行和第一列，确定缩放并核验整张生成矩阵（不能假定每个不整块档都是未经缩放的直接拉格朗日插值）。有擦除时，用最早可用的校验片替换等量的缺失数据点，增加/减去相应的对数因子，对最多 20 个缺失数据片求值，复用 Classic 的多输出 SIMD 内层。只分配需恢复的数据片，不补校验，也不保留擦除位置缓存。更密集的擦除回退 Celestia FFT。

只有支持 AVX2 且无 GFNI 的 x86-64，K 8–192、R 3–64、对齐后片宽 512–4096 B 才启用本地计划；其余走 Celestia。
选择依据是 Dok 的原型扫描，而不是通用于所有架构的交叉点。192:48 有效（192 + 64 = 256），200:40 不支持。公共 API 仍要求对齐、零补齐和足量可用片。

## Dok 同轮固定档

主表使用[三轮数据](dok-leopard-local-iid10.csv)的中位数。预填 1,350 B 数据，补齐后片宽 1,408 B，
每轮 2,048 组，在数据与校验上独立注入 10% IID 擦除，各后端枚举同一擦除序列。每次都检查恢复字节。
有效源字节用于折算 MiB/s；编码/解码计时不含复制测试输入、验收、实例创建或网络。
编码 32 次预热，五次取中位；恢复仅统计确实缺数据且可恢复的组。本库和 Go 不缓存反演结果，原上游 Rust 保持其基准配置。
运行于 Dok 单 vCPU i3-8100，Linux AVX2，Rust 1.100.0 release musl；Go 1.27.1 linux/amd64、`GOMAXPROCS=1`。

结果见[主表](../README.md#leopard-gf8)。9 个档的恢复中位数均高于本次最快的旧 Rust 对照，
领先约 14%–224%；对未改 Go 高约 31%–338%。编码不全面领先：48:9 比 Go 慢约 0.8%，
24:6、48:18、96:18、96:24 与较快 Rust 对照在 2% 内。48:12 新版编码三轮是 4,730/6,732/6,611 MiB/s，
Go 为 6,357/5,026/5,194 MiB/s，不能把中位数差当作稳定的每轮优势。
192:48 编码为 4,683 MiB/s，约高于最快旧 Rust 39%、高于 Go 8%。

三轮验收口径：固定档与同版本 Celestia 逐字节对照；集成测试还与冻结的官方 Go 摘要对照，
覆盖短组、全数据丢失但校验可恢复/全数据齐全、混合擦除、对齐边界和 256 点上限。Mac 未运行测试或基准。

Classic GF8 不改校验算法。共享 SIMD 后，1,350 B 同二进制对照
[`ef415f9` 的五轮复核](dok-classic-leopard-regression.csv)（各 1,024 次）：
48:12 为 16.14→15.95 µs，200:40 为 251.88→249.63 µs，校验逐字节一致。
宽度扫描中有个别轮次慢样本，未在 200:40 的复测中复现。

## 复跑

- Rust：`cargo bench --locked --bench upstream -- 2048 1000 --leopard`；次轮加 `--reverse`。
- Go：仓外用历史驱动 `bf1e919:tools/go-fixture/cmd/bench/main.go` 仅枚举 Leopard GF8（`[]bool{true}`）。
  使用[未修改的 v1.12.4](https://github.com/klauspost/reedsolomon/tree/v1.12.4)，
  `WithLeopardGF(true)`、`WithInversionCache(false)` 与 `WithMaxGoroutines(1)`。禁用反演缓存以避免该版本
  某些擦除模式的错误恢复，不把关闭缓存算作本库修复。缓冲按 Go 自身的 `AllocAligned` 分配。
- 三轮两语言调用顺序：Rust/Go、Go/Rust、Rust/Go。表中 rustfs、Celestia 均为直调，
  Celestia 包含为调用方 `Option<Vec<u8>>` 转交所有权的适配和其恢复校验的工作；原 API 封装列保留在原始数据。
