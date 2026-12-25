- updated: 2026-12-16T20:09:53+08:00
- updated_by: codex/gpt-6.2-sol

## 当前状态

- `FixedFec` 新增借用分片编码/恢复，直写调用方 parity 与缺失数据；本地经典 GF8/GF16 与本地 GF8 稀疏恢复支持，重擦除/移植回退仍走自有缓冲。Dok 逐字节与固定 48:12 档通过，未改线协议或校验格式。
- 可选发送端策略 `fec-selector` 从外置校准点启动建表，K 步长 4、实际 K:R 编解码；未改固定库、未实现协议头或接入 HY2。Dok 5 项验证通过，默认 7650 项中 408 项有模型估计，约 11 ms（含解析）；自定义最大 K=96/35% 得 2460 项。详见 [策略用法](../../crates/fec-selector/README.md) 与[码型盲测](../../results/diagnostics/codec-selector.md)。
- Leopard GF16 已新增 `LocalLeopard16`（本库的条带 FFT、错误定位和剪枝/AVX2 恢复）和 `CelestiaLeopard16`（对照）。强制 GF16，K+R′≤65,536；与 GF8 校验不互用。Dok 三轮 200:40 为 3132/656 MiB/s，Celestia 2977/573、Go 3565/203；Go 编码仍领先，本库恢复领先。官方 16 组摘要、边界与混合擦除均通过；Linux 默认/精简各 12 项，未测 Mac。[记录](../../results/diagnostics/leopard16-local.md)。
- 新增显式 `Backend::LocalLeopard8`：预排 AVX2 FFT、小组直算、至多 20 数据擦除直接插值；重擦除、GFNI 或非 AVX2、适用范围外保留 Celestia。协议 GF8/64B 补齐不变；192:48 可用，200:40 拒绝。Dok 三轮 48:12 为 6611/2586 MiB/s，Go 5194/1755（v1.12.4 关闭反演缓存），编码并非每档领先。Linux 默认与精简各 7 项通过；Mac 未运行测试。[详细记录](../../results/diagnostics/leopard-local.md)。
- LocalClassic 的 AVX2 编码（K≥12、R≥3、片宽≥512 B）按 48 输入、最多 12 输出分块。复用档位，预排表 32×K×R B；恢复逻辑和 API 不变。Dok 单 vCPU 三轮 48:12/1350 B 编码 3953 MiB/s，旧版 c5b9ced 与 Go v1.12.4 见[同轮对照](../../results/diagnostics/encode-multi.md)。Linux 默认/精简测试及 42 种片宽×档位校验通过；本轮未跑 Mac。
- 经典 RS 基准的「本库」只指 LocalClassic，结果并入经典 RS 表；保留 rustfs 直调、Sia、klauspost。已去除旧未开 SIMD 的 Rust 对照，运行时后端未变。
- 裁剪 GF8 阶段诊断见 [diagnostics](../../results/diagnostics/README.md)。Dok 48:12 缺五片的 SIMD 扫包约 65%，输出分配约 26%，矩阵消元约 4%。临时复用缓冲使 10% IID 每组耗时 12:3 −36%、48:12 −20%；尚未改库。
- 裁剪经典 GF8 在 crates/fec-classic，独立无依赖；AVX2/SSSE3/NEON 对标量与固定向量正确。Backend::LocalClassic 显式选择，--no-default-features 可不链接完整 rustfs。文档有 Dok/Mac 裁剪对照；未替换原后端。
- Dok 三轮配对基准将本库 FixedFec 与同版本同后端的直调分列。基准用同一二进制和擦除样本，未来优化以配对为准。
- 独立 Rust 库 `fec`，固定档编解码，无旧实验的代码、构建依赖或协议。保留官方 Go 上游数据及参考向量，但没有 Go 工具或源码。
- Sia 仅为 Rust bench 的 dev-dependency；常规调用方不带比较后端。固定档基准见 [results](../../results/README.md)。
- 历史 Mac 和 Dok 数据使用同种子 10% 固定档；本轮未重跑 doctest。未发布。
