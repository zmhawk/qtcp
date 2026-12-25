# qtcp

**一个用 Rust 编写的高性能用户态 TCP 协议栈，面向双端受控的隧道、组网与端口转发，尤其适合高 RTT、丢包和带宽波动明显的链路，追求高吞吐、低延迟。**

基于 [smoltcp](https://github.com/smoltcp-rs/smoltcp)，目标是提高有效吞吐，减少有序交付的长停顿。

## 核心设计

- **Smart Brutal：** 参考 [TCP Brutal](https://github.com/HyNetworks/tcp-brutal)，默认按 ACK/SACK 探测有效吞吐，并根据实际发送成本换算发包预算；也支持固定 IP 层总发包速率。新数据、重传、FEC、副本与协议头共享发送预算。
- **重传 FEC：** 仅保护正常重传数据，争取在第一次重传补齐缺口，不延迟正常重传；采用传统 SACK，支持纯内存及异步 SSD 缓存方案。

Smart Brutal 为默认档，BBR Next 为实验档，BBRv1 用于基准对照。隧道默认启用重传 FEC，使用时需配置两端相同的认证密钥。

## 项目背景

Homelab玩家，多台 vps 瞎折腾。tailscale有时会因为UDP限流而不稳定。easytier有时会因为tcp单流队首阻塞而不稳定。rathole反代一个js文件下了半分钟，大概也是因为tcp拥堵。hysteria2 虽然很强但并不是内网穿透和组网的工具，并且也会受udp限流的影响。

因此尝试基于 TCP 实验一个高性能用户态隧道工具。实验阶段，技术方案与使用方式均不保证稳定。

本项目代码 100% 由 AI 完成，大部分为 Dot 长程自主开发。

流量伪装、协议混淆及规避网络审查不属于本项目的设计目标。本项目未针对这些场景进行专门设计、优化或测试，也不提供相关保证。

## 兼容性

正式支持和性能验收以 **qtcp ↔ qtcp** 双端受控连接为准。不支持标准 TCP 对端，不提供确认语义回退，也不以替换操作系统内核 TCP 为目标。纯 Rust 标准 TCP 兼容性研究保留在实验分支 `experiments/rust-tcp-compat`。两端须使用兼容的 qtcp 版本。隧道认证由上层 TLS/访问控制负责。

## 性能测试

| 测试参数 | 设置 |
| --- | --- |
| 测试机 | KVM，2 vCPU，Intel Core i3-8100 @ 3.60 GHz，1.85 GiB RAM，Linux 7.3.10 |
| 拓扑 | 相同 Linux namespace / 双 veth / tc netem，RTT 300 ms，MTU 1500，损伤仅在正向 |
| 测试方式 | 单连接、裸数据流，不启用 TLS；每轮 2 GiB，随机种子 9271 / 9272，逐字节校验 |
| qtcp | 双端内存，数据方向发送/接收各 128 MiB、反向各 16 MiB，窗口增益 2，Native GSO，重传 FEC（W32 / stride 8） |
| Linux TCP | 内核 TCP BBR / TCP Brutal v2.0.2；发送缓冲 128 MiB，接收缓冲（内核计账）256 MiB |

有效实收吞吐统计首 64 KiB 后至传输结束；P99.9 为应用层每 64 KiB 数据交付间隔。两轮分别列出。

### 千兆固定速率：qtcp vs TCP Brutal

正向瓶颈 2 Gbps。qtcp 固定 IP 层实发预算 1,000 Mbps（含重传、FEC 与协议头）；TCP Brutal 按实收目标配置，无丢包为 1,000 Mbps、10% 丢包为 900 Mbps。

![固定速率有效吞吐对照](docs/benchmarks/fixed-rate-goodput.svg)

| 链路条件 | qtcp 实收 (Mbps) | TCP Brutal 实收 (Mbps) | qtcp P99.9 (ms) | TCP Brutal P99.9 (ms) |
| --- | ---: | ---: | ---: | ---: |
| 无损伤 | 966.6 / 962.9 | 995.0 / 994.1 | 6.9 / 6.8 | 3.2 / 3.1 |
| 10% 丢包 | 808.4 / 808.7 | 460.2 / 454.3 | 12.5 / 15.5 | 310.3 / 313.8 |
| 10% 丢包 + 5 ms 抖动 + 1% 乱序 | 801.4 / 789.2 | 230.3 / 325.9 | 132.0 / 123.8 | 591.6 / 445.6 |

### 自动探速：qtcp vs Linux BBR

正向瓶颈 500 Mbps，双方均自动探测可用带宽，不指定发送速率。

![自动探速有效吞吐对照](docs/benchmarks/auto-rate-goodput.svg)

| 链路条件 | qtcp Smart Brutal 实收 (Mbps) | Linux BBR 实收 (Mbps) | qtcp Smart Brutal P99.9 (ms) | Linux BBR P99.9 (ms) |
| --- | ---: | ---: | ---: | ---: |
| 无损伤 | 467.9 / 467.9 | 428.7 / 428.9 | 13.4 / 13.4 | 15.0 / 14.9 |
| 10% 丢包 | 348.7 / 358.5 | 322.6 / 319.7 | 52.1 / 35.9 | 358.0 / 357.6 |
| 10% 丢包 + 5 ms 抖动 + 1% 乱序 | 371.2 / 372.7 | 258.2 / 250.6 | 49.5 / 57.1 | 500.9 / 510.3 |

自动组仅 10% 丢包时，qtcp 在瓶颈队列另有丢包（两轮 67,634 / 76,060 包）。

全部 24 轮、48 GiB 数据逐字节校验通过。[逐轮吞吐、尾延迟、整机 CPU 与实际链路流量](docs/benchmarks/2026-12-25-protocol-comparison.json)。

## 使用

- [Rust 库接入与配置](CONFIGURATION.md)
- [qtcp Tunnel 示例](examples/TUNNELS.md)：透明 TCP 与 HTTP/2 CONNECT 固定目标转发，支持 TLS 1.3。
- [实验工具与复测](tools/rust-tcp-sender/README.md)

## 形式化验证

关键数据面算法逐步接入 Verus，直接验证生产 Rust 代码中的指定性质。完整协议行为与性能仍需回归和实测。见 [验证范围与复现方式](verification/README.md)。

[原始 smoltcp README](README.smoltcp.md) · [0BSD 许可证](LICENSE-0BSD.txt)
