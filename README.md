# qtcp

**一个用 Rust 编写的高性能用户态 TCP 协议栈，面向双端受控的隧道、组网与端口转发，尤其适合高 RTT、丢包和带宽波动明显的链路。**

基于 [smoltcp](https://github.com/smoltcp-rs/smoltcp)，目标是提高有效吞吐，减少有序交付的长停顿。

## 核心设计

- **Smart Brutal：** 参考 [TCP Brutal](https://github.com/HyNetworks/tcp-brutal)，默认按 ACK/SACK 探测有效吞吐，并根据实际发送成本换算发包预算；也支持固定 IP 层总发包速率。新数据、重传、FEC、副本与协议头共享发送预算。
- **不可撤销 SACK：** 借鉴 [QUIC 的确认语义](https://www.rfc-editor.org/rfc/rfc9002.html#section-4.4)，双端固定采用同一确认契约，无需私有能力协商，允许提前释放已选择确认的数据，降低发送缓存压力。
- **时间型 RACK 判丢：** 按时间容忍乱序，支持多缺口恢复与尾部丢包探测。
- **重传副本：** 从同一数据段第 2 次正常重传起，错开发送额外副本，降低连续丢包导致的队首阻塞；不延迟正常重传。
- **重传 FEC（实验）：** 仅保护正常重传数据，争取在第一次重传补齐缺口，不延迟正常重传；支持纯内存及异步 SSD 缓存方案。
- **高性能收发：** 批量收发、发包节拍控制和缓冲区优化。

Smart Brutal 为默认档，BBR Next 为实验档，BBRv1 用于基准对照。

## 兼容性

正式支持和性能验收以 **qtcp ↔ qtcp** 双端受控连接为准。不支持标准 TCP 对端，不提供确认语义回退，也不以替换操作系统内核 TCP 为目标。纯 Rust 标准 TCP 兼容性研究保留在实验分支 `experiments/rust-tcp-compat`。两端须使用兼容的 qtcp 版本。隧道认证由上层 TLS/访问控制负责。

## 性能测试

### 千兆固定速率

| 测试参数 | 设置 |
| --- | --- |
| 测试机 | KVM，2 vCPU，Intel Core i3-8100 @ 3.60 GHz，1.85 GiB RAM，Linux 7.3.10 |
| 链路 | Linux namespace / 双 veth / tc netem，正向 2 Gbps，RTT 300 ms |
| 发送预算 | 1,000 Mbps（IP 层实发，含重传、FEC 与协议头），窗口增益 2.0 |
| 损伤 | 无损伤 / 正向 10% 随机丢包、5 ms 抖动、1% 乱序 |
| 缓存 | 双端纯内存，数据方向发送/接收各 128 MiB，反向各 16 MiB |
| 协议配置 | MTU 1500，Native GSO 显式启用，传统 SACK，重传 FEC（W32 / stride 8，紧凑校验分片） |
| 采样 | 单连接，每轮 4 GiB；每格两轮，逐字节校验 |

| 有效实收吞吐 (Mbps，两轮分别列出) | 无损伤 | 10% 丢包 + 抖动 + 乱序 |
| --- | ---: | ---: |
| 裸 qtcp | 966.2 / 964.0 | 795.2 / 791.0 |
| qtcp + mTLS 1.3 | 961.9 / 963.3 | 770.6 / 770.3 |
| TCP 隧道 + mTLS 1.3 | 914.6 / 687.3 | 743.1 / 743.4 |
| HTTP/2 CONNECT 隧道 + mTLS 1.3 | 964.3 / 936.4 | 710.1 / 760.5 |

裸 qtcp 与直接 mTLS 组均无本地接收队列丢包；实际隧道的无损伤组出现本地接收队列丢包，10% 丢包组无额外本地丢包。所有 64 GiB 数据逐字节校验通过。以上是指定测试参数下的实测，不是默认配置或任意物理设备的吞吐保证。

### 自动探速

相同 RTT、损伤及纯内存配置，正向物理模拟瓶颈改为 **500 Mbps**，不指定固定速率。每轮 2 GiB，以下为首 10 秒后至传输结束的稳态实收速率。

| 有效实收吞吐 (Mbps) | 换算修复前 | 当前 |
| --- | ---: | ---: |
| 无损伤 | 480.9 | 480.9 |
| 10% 丢包 + 抖动 + 乱序（第 1 轮） | 342.6 | 409.8 |
| 10% 丢包 + 抖动 + 乱序（第 2 轮） | 352.8 | 414.9 |

全部 12 GiB 逐字节校验通过，无额外本地接收队列丢包。10% 丢包时当前版本实发约 484 Mbps，约占瓶颈带宽的 97%。

[逐轮吞吐、CPU、尾延迟与实发速率数据](tools/repair-fec/benchmarks/2026-12-25-throughput.json) · [更早 Linux BBR 与 TCP Brutal 对照](docs/tcp-brutal-goodput.svg)（测试拓扑与配置不同，不与本表直接比较）

## 使用

- [Rust 库接入与配置](CONFIGURATION.md)
- [qtcp Tunnel 示例](examples/TUNNELS.md)：透明 TCP 与 HTTP/2 CONNECT 固定目标转发，支持 TLS 1.3。
- [实验工具与复测](tools/rust-tcp-sender/README.md)

## 形式化验证

关键数据面算法逐步接入 Verus，直接验证生产 Rust 代码中的指定性质。完整协议行为与性能仍需回归和实测。见 [验证范围与复现方式](verification/README.md)。

[原始 smoltcp README](README.smoltcp.md) · [0BSD 许可证](LICENSE-0BSD.txt)
