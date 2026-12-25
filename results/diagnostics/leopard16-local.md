# Leopard GF16：有界工作区和只恢复缺片

`LocalLeopard16` 对应显式 Leopard GF16，和 Go 的 `WithLeopardGF16(true)` 一致；不是把 GF8 放大、也不会自动切换格式。
每 64 B 编码 32 个 Cantor 元素，低、高字节各占连续 32 B；固定片宽为源片长度向上对齐到 64 B。
允许 `K + next_power_of_two(R) ≤ 65,536`。200:40 的 GF16 是有效档，而它的 GF8 不支持。
直接用同锁版本 `CelestiaLeopard16` 作为基线。

## 瓶颈与改法

- **编码：** 沿用 `reed-solomon-simd` 的 GF16 FFT 原语，自己按列条带处理，FFT 工作区只保留累积块和一个临时块（各最多 `next_power_of_two(R)` 行）。不为所有原始片保留一整份 FFT 行阵；每线程复用不超过约 1 MiB 的常驻 scratch，极大档临时分配后释放。
- **恢复：** 大档生成常数、乘法/复制、整棵 FFT 都要付出成本，尤其 `R′ + K` 跨过 2 的幂后。例如 192:48 只有 256 行，200:40 需要 512 行。折叠后的 Walsh 权重从前 n 项对数直接构造，不生成整张 65,536 点定位表。AVX2 从源片乘系数时直接写 FFT 工作区或最终缺片，省掉另一次整片复制。前向 FFT 只访问有待恢复数据的子树，最后只输出原始缺片。非 AVX2 用相同有界调度和通用 engine 的乘法/FFT。
- **原型控制：** 只增加前向 FFT 剪枝的同机 512 组探索样本，200:50 恢复约 591→651 MiB/s，48:12 约 1355→1460 MiB/s；这不是三轮正式性能增幅。编码没有依赖插值路线，重擦除用同一个 FFT 恢复入口。

## 可比口径

[三轮原始数据](dok-leopard16-local-iid10.csv)：Dok i3-8100、单 vCPU、Linux x86-64 AVX2，
Rust 1.100.0 release musl；Go 1.27.1 linux/amd64，`GOMAXPROCS=1`。每档 1,024 组，
源片 1,350 B、补齐到 1,408 B，逐片独立 10% IID 擦除。每个后端每轮同一原始数据和擦除序列；
两语言的运行顺序 Rust/Go、Go/Rust、Rust/Go。编码预热 32 次，每轮五次取中值，然后三轮取中值。
只在实际缺数据且可恢复的组上计恢复耗时。不算实例创建、造擦除输入、验收或网络。
未改 Go v1.12.4 强制 GF16、关闭反演缓存、单 goroutine 和 `AllocAligned`；Celestia 用 Go 兼容 GF16。
本库与 Go 只恢复数据，Celestia 直调还会恢复缺失校验，因此恢复数包含 API 工作量差异。

完整数字见[主表](../README.md#leopard-gf16)。编码比本轮强制 GF16 的 Go 慢 12%–18%；
与 Celestia 直调相比，9 档快 3%–12%，512:96 略慢约 3.5%。恢复在所测 10 档均领先
Celestia 直调和 Go；例如 200:40 为 **656 / 573 / 203 MiB/s**，256:64 为 **733 / 655 / 253 MiB/s**。
更宽的编码条带在 512:96 单档约快 3%，但没有普适优势，256 KiB 工作集目标保留。

## 正确性与复跑

- [16 个官方 Go v1.12.4 摘要](../../tests/klauspost-v1.12.4-leopard16.csv)覆盖小档、低速率档、部分实填、200:40、200:50、256:64 和 512:96。数据片 i 的字节 j 为
  `(i*131 + j*17 + i*j%251) % 256`；只填 `i<actual`、`j<payload`，其余为零。摘要为所有校验片按顺序拼接后的 SHA-256。
- 另外验证混合、重擦除（只留下 K 片）、无原始丢失、错长度、非整条带和 65,536 点边界。
  对照低层完整错误定位器；在 Dok 对本地 AVX2 及不使用本地 AVX2 专用路径的结果逐字节对照。
- Rust：`cargo bench --locked --bench upstream -- 1024 1000 --leopard16`；次轮加 `--reverse`。
- Go：从 `bf1e919:tools/go-fixture/cmd/bench/main.go` 取外置驱动，只枚举 `[]bool{true}`，
  用这里同一批 K:R，把构造参数替换为 `WithLeopardGF16(true)`，去掉 GF8 的 256 点检查；
  保持 64 B 对齐、`WithMaxGoroutines(1)` 和 `WithInversionCache(false)`。无需引入 Go 源码或依赖。
- 本轮未运行 Mac／其他 CPU 的测试或测速；不从 Dok 结果外推其他架构。
