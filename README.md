# qtcp

**一个用 Rust 编写的高性能用户态 TCP 协议栈，面向双端受控的隧道、组网与端口转发，尤其适合高 RTT、丢包和带宽波动明显的链路，追求高吞吐、低延迟。**

基于 [smoltcp](https://github.com/smoltcp-rs/smoltcp)，目标是提高有效吞吐，减少有序交付的长停顿。

## 核心设计

- **Smart Brutal：** 参考 [TCP Brutal](https://github.com/HyNetworks/tcp-brutal)，默认按 ACK/SACK 探测有效吞吐，并根据实际发送成本换算发包预算；也支持固定有效实收速率。固定档与自动档均根据实际发送成本换算 IP 层发包预算。新数据、重传、FEC、副本与协议头共享发送预算。
- **重传 FEC：** 仅保护正常重传数据，争取在第一次重传补齐缺口，不延迟正常重传；采用传统 SACK 与纯内存缓存。

Smart Brutal 为默认档，BBR Next 为实验档，BBRv1 用于基准对照。隧道默认启用重传 FEC，使用时需配置两端相同的认证密钥。 SSD 缓存作为[独立实验](https://github.com/zmhawk/qtcp/tree/experiments/ssd-cache)保留，默认关闭。

## 项目背景

Homelab玩家，多台 vps 瞎折腾。tailscale有时会因为UDP限流而不稳定。easytier有时会因为tcp单流队首阻塞而不稳定。rathole反代一个js文件下了半分钟，大概也是因为tcp拥堵。hysteria2 虽然很强但并不是内网穿透和组网的工具，并且也会受udp限流的影响。

因此尝试基于 TCP 实验一个高性能用户态隧道工具。实验阶段，技术方案与使用方式均不保证稳定。

本项目代码 100% 由 AI 完成，大部分为 Dot 长程自主开发。

流量伪装、协议混淆及规避网络审查不属于本项目的设计目标。本项目未针对这些场景进行专门设计、优化或测试，也不提供相关保证。

## 兼容性

正式支持和性能验收以 **qtcp ↔ qtcp** 双端受控连接为准。不支持标准 TCP 对端，不提供确认语义回退，也不以替换操作系统内核 TCP 为目标。纯 Rust 标准 TCP 兼容性研究保留在实验分支 `experiments/rust-tcp-compat`。两端须使用兼容的 qtcp 版本。隧道默认使用 TLS 1.3 原始公钥双向认证及服务访问控制。

## 性能测试

详见[统一性能基准与回归入口](tools/benchmark/README.md)：默认使用实际 H2 + TLS 1.3 双向公钥认证隧道，直接继承生产调优配置。

### 默认隧道基准

实际 H2 + TLS 1.3 双向公钥认证隧道，生产默认调优，固定有效实收目标 1,000 Mbps；2 vCPU i3-8100，双 veth 逐包 netem，RTT 300 ms、2 Gbps 正向瓶颈，MTU 1500。每个工况两轮，10 s 预热 + 30 s 测量，种子 9271 / 9272，全部已收数据逐字节校验通过；宿主 TCP 内存阈值保持原始默认。

| 链路条件 | 实收 (Mbps) | P99.9 (ms) | 发送 CPU 秒/GiB | 接收 CPU 秒/GiB |
| --- | ---: | ---: | ---: | ---: |
| 无损伤 | 465.8 | 62.4 | 14.0 | 14.7 |
| 10% 丢包 | 752.4 | 101.6 | 8.6 | 6.0 |
| 10% 丢包 + 5 ms 抖动 + 1% 乱序 | 639.1 | 107.6 | 10.4 | 8.2 |

无损伤两轮外部链路与实验网卡均无丢包，但 qtcp 本机 packet socket 接收队列分别丢 44.99 万、59.57 万包；其余四轮该队列丢包为零。[逐轮数据与配置](docs/benchmarks/2026-12-26-tunnel-defaults.json)。

### 裸协议对照

| 测试参数 | 设置 |
| --- | --- |
| 测试机 | 2 vCPU，Intel Core i3-8100 @ 3.60 GHz，1.85 GiB RAM，Linux 7.3.10 |
| 拓扑 | 双 veth / 逐包 netem，RTT 300 ms、MTU 1500，损伤仅正向 |
| 测试方式 | 单连接、无 TLS，10 s 预热 + 30 s 测量，种子 9271 / 9272，全部已收数据逐字节校验 |
| 缓冲区 | qtcp 生产默认每端发送 128 MiB / 接收 256 MiB；Linux 同名义容量（双倍计账 256 / 512 MiB），TCP 内存阈值 256 / 512 / 768 MiB |
| qtcp | 默认调优，未启用 Native GSO；Linux TCP Brutal v2.0.2 / BBR |

图表均为两轮算术平均，P99.9 为测量窗内每 64 KiB 的应用交付间隔（含边界停顿）。

#### 千兆固定速率：qtcp vs TCP Brutal

正向瓶颈 2 Gbps，双方均配置固定有效实收目标 1,000 Mbps。

![固定速率有效吞吐对照](docs/benchmarks/fixed-rate-goodput.svg)

| 链路条件 | qtcp 实收 (Mbps) | TCP Brutal 实收 (Mbps) | qtcp P99.9 (ms) | TCP Brutal P99.9 (ms) |
| --- | ---: | ---: | ---: | ---: |
| 无损伤 | 838.6 | 988.6 | 20.6 | 4.0 |
| 10% 丢包 | 811.6 | 810.7 | 120.9 | 204.4 |
| 10% 丢包 + 5 ms 抖动 + 1% 乱序 | 678.9 | 316.7 | 111.0 | 632.8 |

#### 自动探速：qtcp vs Linux BBR

正向瓶颈 1,000 Mbps，双方自动探测可用带宽。

![自动探速有效吞吐对照](docs/benchmarks/auto-rate-goodput.svg)

| 链路条件 | qtcp Smart Brutal 实收 (Mbps) | Linux BBR 实收 (Mbps) | qtcp Smart Brutal P99.9 (ms) | Linux BBR P99.9 (ms) |
| --- | ---: | ---: | ---: | ---: |
| 无损伤 | 661.6 | 893.5 | 16.6 | 3.2 |
| 10% 丢包 | 567.8 | 666.9 | 250.6 | 306.9 |
| 10% 丢包 + 5 ms 抖动 + 1% 乱序 | 514.5 | 419.8 | 147.7 | 427.1 |

全部 24 轮计时与字节校验通过，外部链路损伤、实验设备丢包及协议接收队列计数分别记录。内核 TCP 未发生内存压力；qtcp 无损伤固定与自动档存在本机 packet socket 接收队列丢包，成绩保留实际影响。

[固定 qtcp](docs/benchmarks/2026-12-26-qtcp-fixed.json) · [TCP Brutal](docs/benchmarks/2026-12-26-tcp-brutal-fixed.json) · [自动 qtcp](docs/benchmarks/2026-12-26-qtcp-auto.json) · [Linux BBR](docs/benchmarks/2026-12-26-linux-bbr-auto.json)

## 使用

- [Rust 库接入与配置](CONFIGURATION.md)
- [qtcp Tunnel 示例](examples/TUNNELS.md)：透明 TCP 与 HTTP/2 CONNECT 固定目标转发，默认启用 TLS 1.3。
- [EasyTier 组网示例](examples/easytier/README.md)：通过 Git 依赖直接接入 qtcp，无需 fork。
- [实验工具与复测](tools/rust-tcp-sender/README.md)

## 形式化验证

关键数据面算法逐步接入 Verus，直接验证生产 Rust 代码中的指定性质。完整协议行为与性能仍需回归和实测。见 [验证范围与复现方式](verification/README.md)。

[原始 smoltcp README](README.smoltcp.md) · [0BSD 许可证](LICENSE-0BSD.txt)
