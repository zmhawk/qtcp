# qtcp

**一个用 Rust 编写的高性能用户态 TCP 协议栈，面向双端受控的隧道、组网与端口转发，尤其适合高 RTT、丢包和带宽波动明显的链路。**

基于 [smoltcp](https://github.com/smoltcp-rs/smoltcp)，目标是提高有效吞吐，减少有序交付的长停顿。

## 核心设计

- **Smart Brutal：** 参考 [TCP Brutal](https://github.com/HyNetworks/tcp-brutal)，默认自动探速；也支持固定总发包速率。新数据、重传、副本与协议头共享发送预算。
- **不可撤销 SACK：** 借鉴 [QUIC 的确认语义](https://www.rfc-editor.org/rfc/rfc9002.html#section-4.4)，双端通过 SYN 协商，允许提前释放已选择确认的数据，降低发送缓存压力。
- **时间型 RACK 判丢：** 按时间容忍乱序，支持多缺口恢复与尾部丢包探测。
- **重传副本：** 从同一数据段第 2 次正常重传起，错开发送额外副本，降低连续丢包导致的队首阻塞；不延迟正常重传。
- **高性能收发：** 批量收发、发包节拍控制和缓冲区优化。

Smart Brutal 为默认档，BBR Next 为实验档，BBRv1 用于基准对照。

## 兼容性

正式支持和性能验收以 **qtcp ↔ qtcp** 双端受控连接为准。标准 TCP 对端的兼容性仅为低优先级实验特性，不保证性能或全面互操作性；不以替换操作系统内核 TCP 为目标。未协商不可撤销 SACK 时保留普通 TCP 的确认语义。

## 性能测试

双端 qtcp 固定 Brutal 与 Linux [TCP Brutal v2.0.2](https://github.com/HyNetworks/tcp-brutal/releases/tag/v2.0.2) 对比，均为单连接、无额外隧道封装。

| 测试参数 | 设置 |
| --- | --- |
| 测试机 | KVM，2 vCPU，Intel Core i3-8100 @ 3.60 GHz，1.85 GiB RAM，Linux 7.3.10 |
| 链路 | Linux namespace / veth / tc netem，正向 2 Gbps |
| 基础 RTT | 300 ms |
| 损伤方向 | 正向；反向不注入丢包、抖动或乱序 |
| 固定目标速率 | 无损伤：双方 1,000 Mbps；10% 丢包：Linux 实收目标 900 Mbps，qtcp IP 层实发目标 1,000 Mbps |
| 窗口增益 | 2.0 |
| 发送缓存 / 接收窗口 | 128 MiB / 128 MiB（配置值；Linux 接收缓存记账为 256 MiB） |
| Linux TCP 内存阈值 | 压力 512 MiB，上限 768 MiB |
| MTU / 网卡卸载 | 1500 B / 关闭 |
| 采样 | 控制组单轮 15 秒；正式组三轮 30 秒，均去掉前 2 秒 |

![TCP Brutal 与双端 qtcp 有效吞吐对照](docs/tcp-brutal-goodput.svg)

| 实收吞吐（Mbps） | Linux TCP Brutal | qtcp |
| --- | ---: | ---: |
| 无损伤（控制组） | 993.4 | 970.9 |
| 10% 随机丢包，无抖动或乱序（控制组） | 457.8 | 531.7 |
| 10% 丢包、5 ms 抖动、1% 乱序（第 1 轮） | 211.2 | 443.8 |
| 10% 丢包、5 ms 抖动、1% 乱序（第 2 轮） | 161.2 | 441.3 |
| 10% 丢包、5 ms 抖动、1% 乱序（第 3 轮） | 179.7 | 445.7 |
| **正式组中位数** | **179.7** | **443.8** |

| 正式组资源指标（三轮中位数） | Linux TCP Brutal | qtcp |
| --- | ---: | ---: |
| 正向链路实际发送量（GB/轮） | 1.45 | 2.11 |
| 正向链路平均发送速率（Mbps，含启动和收尾） | 345.0 | 472.6 |
| 最长交付停顿（秒） | 1.99 | 0.48 |
| 发送端 CPU（单核为 100%） | 8.5% | 79.4% |
| 接收端 CPU（单核为 100%） | 2.2% | 45.7% |
| 整机 CPU（2 vCPU 合计为 100%） | 26.1% | 71.6% |
| 发送端内存峰值（MiB） | 149.9 | 157.1 |
| 接收端内存峰值（MiB） | 160.6 | 129.6 |

全部通过内容校验，未出现额外本地掉包。目标速率按标称丢包换算，并非强制相等的实际发包速率；不同实收吞吐下的 CPU 占用不是等负载效率对比。

[完整逐轮数据](tools/rust-tcp-sender/brutal-lab/local-benchmark-brutal-results.json) · [复测脚本](tools/rust-tcp-sender/brutal-lab/local-benchmark.sh)

## 使用

- [Rust 库接入与配置](CONFIGURATION.md)
- [qtcp Tunnel 示例](examples/TUNNELS.md)：透明 TCP 与 HTTP/2 CONNECT 固定目标转发，支持 TLS 1.3。
- [实验工具与复测](tools/rust-tcp-sender/README.md)

## 形式化验证

关键数据面算法逐步接入 Verus，直接验证生产 Rust 代码中的指定性质。完整协议行为与性能仍需回归和实测。见 [验证范围与复现方式](verification/README.md)。

[原始 smoltcp README](README.smoltcp.md) · [0BSD 许可证](LICENSE-0BSD.txt)
