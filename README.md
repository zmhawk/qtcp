# Rust TCP

**一个用 Rust 编写、面向双端受控隧道的高性能用户态 TCP 协议栈，适用于高 RTT、丢包和带宽波动明显的链路。**

项目以 [smoltcp](https://github.com/smoltcp-rs/smoltcp) 为底座。补齐发送端 SACK、多缺口恢复、RACK 判丢、尾部丢包探测等能力后，又针对发包节拍、批量收发和缓冲区进行了性能优化。在同一隔离环境下的短 RTT、不限速基准里，单流极限吞吐约为 Linux 内核 TCP 的 **90%**。

目标是在长时延、丢包或带宽波动时，提高有效吞吐并减少有序交付的长停顿。

## 核心设计

- **拥塞控制参考 [TCP Brutal](https://github.com/HyNetworks/tcp-brutal)。** 发送端按 IP 层总数据发包目标控制节奏，自动档根据交付反馈探速。新数据、正常重传、副本及 TCP/IP 头共用发送预算，正常重传优先；不因丢包自动扩大预算，目标速率不是实收吞吐的保证。
- **借鉴 [QUIC 的不可撤销确认](https://www.rfc-editor.org/rfc/rfc9002.html#section-4.4)。** 两端均运行 qtcp 时，使用 SYN 能力标记协商此能力；不支持时保守回退普通 TCP 语义。启用后，接收端承诺保留已选择确认的数据。发送端可提前释放已确认的数据块，不必因为前面还有一个缺口，就把后面已到达的数据全留在重传缓存里。这减轻的是发送缓存压力，不会扩大对端通告窗口，也不会取消 TCP 的有序交付。
- **从第 2 次重传起补副本。** 第 1 次只发正常重传。对同一数据段，第 2 次及之后每次正常重传都安排一组副本，不必等它成为队首。先发正常重传，再按固定的小间隔错开发送副本；如果已经确认收到，未发出的副本就取消。这样能在缺口挡住后续数据之前把它补上，降低队首阻塞持续一轮又一轮 RTT 的风险。

[在 Rust 应用中接入并配置本库](CONFIGURATION.md) · [智能 Brutal 自动档](CONFIGURATION.md#智能-brutal自动档显式启用)

另有 [BBR Next 实验档](CONFIGURATION.md#自研-bbr-next实验档)，原始 BBRv1 保留用于对照，两项实验策略均不随 BBR Next 默认启用。

## 兼容性与现状

- 仍然使用 TCP，不是 QUIC，也不提供 QUIC 的多流能力。正式支持目标是双端受控的 qtcp 隧道和组网连接。普通 TCP 对端只保留实验性兼容，不保证性能或全面互操作性，也不建议用于替代内核 TCP；**不能把普通 SACK 当成不可撤销确认**。
- 当前验证集中在隔离 Linux 环境。Smart Brutal 和固定档的正式默认均启用重传副本与时间型 RACK 判丢。上线前还需验证多连接竞争和实际链路下的表现。

## 实验结果

### 极限吞吐

在单 vCPU 的 Linux 隔离环境中，使用双 `veth`、相同的 C 接收器、短 RTT 且不注入丢包。接口卸载全开时，Rust 版跑到同轮 Linux 内核 TCP 的 **87.5%–89.2%**；卸载全关时为 **89.7%–90.1%**。这是该测试拓扑的对照结果，不是物理网卡的上限。强制 AF_XDP 零拷贝在该 `veth` 上失败，自动模式仍走复制路径；全链路零拷贝尚未验证。

### 高 RTT 丢包链路

Linux 隔离链路：300 ms RTT、100 Mbps 瓶颈，注入标称 10% 正向丢包。使用旧版有效载荷目标语义，固定 Brutal 目标为 100 Mbps；随机丢包和突发丢包各用相同的 5 个种子配对测试，每组只切换重传副本。开启组从第 2 次重传起发副本，本实验固定使用 4 份额外副本、40 ms 间隔；关闭组仍做正常重传。

| 场景 | 关副本 | 开副本 |
| --- | ---: | ---: |
| 随机丢包：稳态实收中位数 | 92.6 Mbps | 91.2 Mbps |
| 随机丢包：≥500 ms 交付停顿 | 6 次 | 0 次 |
| 突发丢包：稳态实收中位数 | 95.6 Mbps | 85.8 Mbps |
| 突发丢包：≥500 ms 交付停顿 | 10 次 | 0 次 |

实收取首批数据到达后第 2–8 秒的稳态区间，停顿次数是在同一区间内对 5 轮求和。20 次测试均通过内容校验；这组结果不代表公网性能。

[重传实验摘要与复测入口](tools/rust-tcp-sender/brutal-lab/README.md)

### 固定链路性能与资源对照

使用同一台 Linux 测试机内的独立网络 namespace、veth 与 `tc netem`，顺序运行**两端 Linux 内核 TCP（发送端 BBR）与两端 qtcp（发送端 Smart Brutal 自动档）**。两端 qtcp 均运行真实用户态协议栈，通过 SYN 能力标记协商不可撤销 SACK，不使用额外隧道封装、应用层握手模拟或历史带宽。两端使用相同测试负载、MTU 和链路配置。

| 测试条件 | 设置 |
| --- | --- |
| 正向瓶颈带宽 | 2 Gbit/s，先限速再注入丢包 |
| 基础 RTT | 300 ms（正反各 150 ms） |
| 正向随机丢包 | 10%，反向 0% |
| 正向逐包抖动 | 5 ms，netem 默认分布 |
| 显式乱序 | 1%，相关性 0%；逐包抖动本身也可能大量引入乱序 |
| 发送缓存 | 两者配置 128 MiB；Linux 为 `SO_SNDBUF` 内核记账值，qtcp 为有效载荷缓存 |
| 接收窗口 | 两者配置 128 MiB；Linux `SO_RCVBUF` 实际 256 MiB，TCP 窗口上限动态调整；qtcp 有效载荷接收缓存 128 MiB |
| MTU / 卸载 | 1500 B，关闭 TSO、GSO、GRO 和发送校验和卸载 |
| 采样 | 首批数据到达起 30 秒，丢弃前 2 秒；3 个随机种子配对，交替测试顺序 |

该链路的带宽时延积约 71.5 MiB。发送缓冲和接收窗口预算覆盖带宽时延积，拥塞窗口由各自算法决定。Linux socket 缓冲计入包元数据，且实测窗口上限为 128–153 MiB，所以配置相同不意味着所有内核记账值相同。相同随机种子固定随机源，实际受损的序列号由各自发包时序决定。

#### 实测结果

本地 KVM 隔离测试机，2 vCPU（Intel Core i3-8100 @ 3.60 GHz）、约 1.85 GiB 可见内存，Linux 7.3.10。2026-12-23 使用协议栈提交 `d418b1c` 和双端基准工具构建。

| 种子 | Linux BBR | qtcp ↔ qtcp |
| --- | ---: | ---: |
| 9271 | 2.095 Mbps | 402.463 Mbps |
| 9272 | 2.343 Mbps | 402.965 Mbps |
| 9273 | 3.190 Mbps | 416.105 Mbps |
| 中位数 | 2.343 Mbps | 402.965 Mbps |

| 资源指标（三轮中位数） | Linux BBR | qtcp ↔ qtcp |
| --- | ---: | ---: |
| 发送端 CPU（单核为 100%） | 0.84% | 77.98% |
| 接收端 CPU（单核为 100%） | 0.18% | 46.56% |
| 整机 CPU（2 vCPU 合计为 100%） | 2.48% | 66.51% |
| 发送端 cgroup 内存峰值 | 104.4 MiB | 157.2 MiB |
| 接收端 cgroup 内存峰值 | 16.0 MiB | 129.6 MiB |
| 每轮最长交付停顿的中位数 | 2.73 s | 0.50 s |

六次试验均通过数据校验，实际注入丢包率约为 9.99%–10.06%；限速队列、反向队列及 qtcp 两端 packet socket 无额外掉包。三轮 qtcp 都实际协商不可撤销 SACK，记账 guard 为 0、RACK 无回退。CPU 和内存覆盖完整试验周期，包含负载生成、内容校验及相应内核处理；两种协议栈实收吞吐相差很大，不能直接把 CPU 百分比当成同吞吐下的效率比较。

逐包抖动在高包率下可造成大量乱序。结果仅代表这组人工配置与硬件，不证明 qtcp 在所有链路均优于 Linux TCP，也不代表 2 Gbps 已跑满。普通 Linux TCP 对端的单端 qtcp 兼容性测试不是正式性能验收。

[完整逐轮数据、队列参数及二进制指纹](tools/rust-tcp-sender/brutal-lab/local-benchmark-dual-results.json)

复测入口（需要 Linux、BBR 已加载、cgroup v2、iproute2、ethtool 和 Python 3）：

```sh
sudo bash tools/rust-tcp-sender/brutal-lab/local-benchmark.sh /path/to/sender /path/to/new-results
```

## Rust 库接入

在应用的 `Cargo.toml` 中依赖本 fork，创建 smoltcp TCP socket，并在建连前通过 Rust API 设置 Brutal、发送速率目标和可选的重传副本策略。见 [库接入与配置示例](CONFIGURATION.md)。

## 隧道示例

[运行 qtcp Tunnel](examples/TUNNELS.md)。单一程序支持透明 TCP 与 HTTP/2 CONNECT 两种固定目标转发模式，共用 qtcp 数据面；TCP 可选 TLS 1.3，H2 默认启用 TLS 1.3。

## 形式化验证

关键数据面算法逐步接入 Verus，验证的是正常 Rust 构建直接使用的执行代码，而非独立简化模型。当前覆盖分段边界、序列号、SACK 区间合并、移动及增量确认、发送缓存分块选择、回收槽位、内存预算及连续字节复制、RACK 位图槽位生命周期、扫描计数及判丢时间、在途字节记账、重传副本概率与 pacing 记账中的指定性质。证明注解不参与普通运行时；完整协议状态与真实性能仍由回归和实测验证。见 [验证范围与复现方式](verification/README.md)。

## 构建与复测（实验工具）

在 Linux 上构建实验发送端：

```sh
SMOLTCP_ASSEMBLER_MAX_SEGMENT_COUNT=512 \
  cargo build --locked --release --manifest-path tools/rust-tcp-sender/Cargo.toml
```

[Linux 发送端、实验参数与隔离复测](tools/rust-tcp-sender/README.md) · [原始 smoltcp README](README.smoltcp.md) · [0BSD 许可证](LICENSE-0BSD.txt)
