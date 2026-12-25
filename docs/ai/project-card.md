# FEC 项目卡片

- 范围：独立 Rust 固定档分片纠错库，库核心不懂隧道、链路和自适应。
- 库入口：src/lib.rs；本地 GF8：crates/fec-classic；本地 Leopard GF16：crates/fec-leopard16；公开 API：FixedFec、Backend；基准：benches/upstream.rs。
- 上游固定向量和 Rust 比较库为验证资料，不进入常规依赖。
- 结果：Apple ARM64、Dok 单 vCPU，纯内存，不等同公网吞吐；见 results/README.md。
- 可选发送端策略在 crates/fec-selector，从外置校准点启动建表；固定编解码不依赖它。未公开发布或推送。
