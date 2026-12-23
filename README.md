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

### 高 RTT、丢包与乱序

双端 qtcp（Smart Brutal 自动档、不可撤销 SACK）对比双端 Linux 内核 TCP（BBR），均为单连接、无额外隧道封装。

| 测试参数 | 设置 |
| --- | --- |
| 测试机 | KVM，2 vCPU，Intel Core i3-8100 @ 3.60 GHz，1.85 GiB RAM，Linux 7.3.10 |
| 链路 | Linux namespace / veth / tc netem |
| 正向瓶颈带宽 | 2 Gbps |
| 基础 RTT | 300 ms |
| 正向 / 反向丢包 | 10% 随机 / 0% |
| 正向逐包抖动 / 显式乱序 | 5 ms / 1% |
| 发送缓存 / 接收窗口 | 128 MiB / 128 MiB（配置值） |
| MTU / 网卡卸载 | 1500 B / 关闭 |
| 测试时长 | 30 秒，去掉前 2 秒，3 轮配对 |

| 实收吞吐 | Linux BBR | qtcp |
| --- | ---: | ---: |
| 第 1 轮 | 2.095 Mbps | 402.463 Mbps |
| 第 2 轮 | 2.343 Mbps | 402.965 Mbps |
| 第 3 轮 | 3.190 Mbps | 416.105 Mbps |
| **中位数** | **2.343 Mbps** | **402.965 Mbps** |

| 指标（三轮中位数） | Linux BBR | qtcp |
| --- | ---: | ---: |
| 最长交付停顿 | 2.73 s | 0.50 s |
| 发送端 CPU（单核为 100%） | 0.84% | 77.98% |
| 接收端 CPU（单核为 100%） | 0.18% | 46.56% |
| 整机 CPU（2 vCPU 合计为 100%） | 2.48% | 66.51% |
| 发送端内存峰值 | 104.4 MiB | 157.2 MiB |
| 接收端内存峰值 | 16.0 MiB | 129.6 MiB |

全部通过内容校验。不同吞吐下的 CPU 占用不代表同等负载下的资源效率；结果仅代表上述测试条件，不是协议吞吐上限。

[完整逐轮数据](tools/rust-tcp-sender/brutal-lab/local-benchmark-dual-results.json) · [复测脚本](tools/rust-tcp-sender/brutal-lab/local-benchmark.sh)

## 使用

- [Rust 库接入与配置](CONFIGURATION.md)
- [qtcp Tunnel 示例](examples/TUNNELS.md)：透明 TCP 与 HTTP/2 CONNECT 固定目标转发，支持 TLS 1.3。
- [实验工具与复测](tools/rust-tcp-sender/README.md)

## 形式化验证

关键数据面算法逐步接入 Verus，直接验证生产 Rust 代码中的指定性质。完整协议行为与性能仍需回归和实测。见 [验证范围与复现方式](verification/README.md)。

[原始 smoltcp README](README.smoltcp.md) · [0BSD 许可证](LICENSE-0BSD.txt)
