# fec-selector

可选的发送端码型选择器。使用方给定**实际** `K:R`，本 crate 只返回支持的本地后端，不负责凑组、选冗余、反馈、鉴权或定义分片头。在接收端直接用组头约定的码型和实际几何实例化 `fec::FixedFec`，不加载选择器。

```rust
use fec_selector::{Calibration, Config, Selector};

let calibration = Calibration::from_grid_csv(&std::fs::read_to_string("device-fec-grid.csv")?)?;
let table = Selector::build(Config {
    max_k: 96,
    max_repair_bp: 3500, // 35% of actual K
    ..Config::default()
}, &calibration)?;
let backend = table.select(17, 4, 1000)?; // actual 17:4, observed raw loss 10%
// Construct FixedFec using the returned backend and actual 17:4, never the K bucket.
# Ok::<(), Box<dyn std::error::Error>>(())
```

默认最大 K=200、冗余上限 25%、原片宽 1350 B、六个丢包率采样中心。K 以 4 为步长取最近档，正中取高档，非整数倍的最大 K 保留为末档；R 不舍入。支持调用者通过 `backends` 传入双方支持的交集，并指定缺数据时的优先顺序。当前第一版限制最大 K 至 512、冗余上限至 100%、表容量至 262,144 项。

- 只携带本机校准点，**不需要发布生成后的表**。本 crate 不内嵌 Dok 样本，调用方选择自己的校准文件。没校准时可把 `Calibration::default()` 传入，只按已允许码型的顺序回退。
- 预测时按 IID 丢包分布加权恢复耗时，对每个码型算两端较慢的一侧；可以传接收端相对成本。只在相同宽度、实现路径内插值，或取最多相差 4 个 K、2 个 R 的近邻。若对有资格的码型缺同口径估计、实际 K 跟桶跨实现路径、丢包率在校准档之外等情况，回退到允许列表里首个支持实际 `K:R` 的后端。
- `calibrated_entries` 统计有模型选择的格子，不是独立实测数量，更不保证跨设备最优。当前 Dok 校准默认生成 7,650 个一字节格子，其中 408 个有可比较的估计；其余按回退规则。未实测的 `48:13` 仍是建议优先加校准的档。
- 冗余预算使用实际 K 向下取整；`R=0` 返回不做 FEC。所有路径都校验实际 `K:R` 是否受所选后端支持；发送端仍需把实际 `K:R` 和码型告诉接收端。

从仓库根目录复跑（这里用 Dok 的校准样本示例，不要当成各机器通用数据）：

```sh
cargo run --release -p fec-selector --example startup -- results/diagnostics/dok-kr-grid.csv
cargo run --release -p fec-selector --example startup -- results/diagnostics/dok-kr-grid.csv 96 3500
cargo test --release -p fec-selector
```
