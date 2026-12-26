# 普通 IP 路由档对照

本记录属于 Native GSO 默认启用之前的版本及双 veth 拓扑，不能与三 veth 分段后逐包损伤的结果直接配对。

## 性能测试

详见[统一性能基准与回归入口](../../tools/benchmark/README.md)：默认使用实际 H2 + TLS 1.3 双向公钥认证隧道，直接继承生产调优配置。

### 默认隧道基准

实际 H2 + TLS 1.3 双向公钥认证隧道，生产默认调优，固定有效实收目标 1,000 Mbps；2 vCPU i3-8100，双 veth 逐包 netem，RTT 300 ms、2 Gbps 正向瓶颈，MTU 1500。每个工况两轮，10 s 预热 + 30 s 测量，种子 9271 / 9272，全部已收数据逐字节校验通过；宿主 TCP 内存阈值 256 / 512 / 768 MiB。

| 链路条件 | 实收 (Mbps) | P99.9 (ms) | 发送 CPU 秒/GiB | 接收 CPU 秒/GiB |
| --- | ---: | ---: | ---: | ---: |
| 无损伤 | 996.8 | 65.8 | 6.1 | 3.5 |
| 10% 丢包 | 739.4 | 101.0 | 8.8 | 6.2 |
| 10% 丢包 + 5 ms 抖动 + 1% 乱序 | 634.2 | 112.8 | 10.5 | 8.4 |

全部六轮 qtcp 本机 packet socket 接收队列丢包为零。[逐轮数据与配置](2026-12-26-tunnel-defaults.json)。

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

![固定速率有效吞吐对照](fixed-rate-goodput.svg)

| 链路条件 | qtcp 实收 (Mbps) | TCP Brutal 实收 (Mbps) | qtcp P99.9 (ms) | TCP Brutal P99.9 (ms) |
| --- | ---: | ---: | ---: | ---: |
| 无损伤 | 996.9 | 985.4 | 47.9 | 4.0 |
| 10% 丢包 | 823.5 | 801.6 | 129.2 | 225.5 |
| 10% 丢包 + 5 ms 抖动 + 1% 乱序 | 707.3 | 379.3 | 110.1 | 552.9 |

#### 自动探速：qtcp vs Linux BBR

正向瓶颈 1,000 Mbps，双方自动探测可用带宽。

![自动探速有效吞吐对照](auto-rate-goodput.svg)

| 链路条件 | qtcp Smart Brutal 实收 (Mbps) | Linux BBR 实收 (Mbps) | qtcp Smart Brutal P99.9 (ms) | Linux BBR P99.9 (ms) |
| --- | ---: | ---: | ---: | ---: |
| 无损伤 | 770.0 | 872.0 | 13.2 | 5.8 |
| 10% 丢包 | 567.8 | 658.1 | 236.9 | 300.0 |
| 10% 丢包 + 5 ms 抖动 + 1% 乱序 | 509.8 | 324.3 | 143.8 | 502.7 |

全部 24 轮计时与字节校验通过，累计校验 78.60 GiB。内核 TCP 未发生内存压力，qtcp 本机 packet socket 接收队列丢包为零。

[固定 qtcp](2026-12-26-qtcp-fixed.json) · [TCP Brutal](2026-12-26-tcp-brutal-fixed.json) · [自动 qtcp](2026-12-26-qtcp-auto.json) · [Linux BBR](2026-12-26-linux-bbr-auto.json)
