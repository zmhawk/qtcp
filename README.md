# Rust TCP

**一个用 Rust 编写的高性能用户态 TCP 协议栈，面向高 RTT、丢包和带宽波动明显的链路。**

项目以 [smoltcp](https://github.com/smoltcp-rs/smoltcp) 为底座。补齐发送端 SACK、多缺口恢复、RACK 判丢、尾部丢包探测等能力后，又针对发包节拍、批量收发和缓冲区进行了性能优化。在同一隔离环境下的短 RTT、不限速基准里，单流极限吞吐约为 Linux 内核 TCP 的 **90%**。

目标是在长时延、丢包或带宽波动时，提高有效吞吐并减少有序交付的长停顿。

## 核心设计

- **拥塞控制参考 [TCP Brutal](https://github.com/HyNetworks/tcp-brutal)。** 发送端按 IP 层总数据发包目标控制节奏，自动档根据交付反馈探速。新数据、正常重传、副本及 TCP/IP 头共用发送预算，正常重传优先；不因丢包自动扩大预算，目标速率不是实收吞吐的保证。
- **借鉴 [QUIC 的不可撤销确认](https://www.rfc-editor.org/rfc/rfc9002.html#section-4.4)。** 两端都受控时，可在已有的应用握手中协商此能力；不支持时保留标准 TCP 语义。启用后，接收端承诺保留已选择确认的数据。发送端可提前释放已确认的数据块，不必因为前面还有一个缺口，就把后面已到达的数据全留在重传缓存里。这减轻的是发送缓存压力，不会扩大对端通告窗口，也不会取消 TCP 的有序交付。
- **从第 2 次重传起补副本。** 第 1 次只发正常重传。对同一数据段，第 2 次及之后每次正常重传都安排一组副本，不必等它成为队首。先发正常重传，再按固定的小间隔错开发送副本；如果已经确认收到，未发出的副本就取消。这样能在缺口挡住后续数据之前把它补上，降低队首阻塞持续一轮又一轮 RTT 的风险。

[在 Rust 应用中接入并配置本库](CONFIGURATION.md) · [智能 Brutal 自动档](CONFIGURATION.md#智能-brutal自动档显式启用)

另有 [BBR Next 实验档](CONFIGURATION.md#自研-bbr-next实验档)，原始 BBRv1 保留用于对照，两项实验策略均不随 BBR Next 默认启用。

## 兼容性与现状

- 仍然使用 TCP，不是 QUIC，也不提供 QUIC 的多流能力。普通 TCP 对端继续使用标准 ACK/SACK 语义；**不能把普通 SACK 当成不可撤销确认**。
- 当前验证集中在隔离 Linux 环境。副本策略仍是显式启用的实验选项。上线前还需验证多连接竞争和实际链路下的表现。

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

### 公网裸链路对照

发送端是公网 VPS，接收端通过宽带接入，经 NAT 发起连接。三个方案在同一条公网 IPv4 路径上用单连接下载同一份 200 MB 文件，不使用额外的应用层封装。每项跑两轮，第二轮反向排序。实收按首字节到收完的正文传输时间计，六轮内容校验均通过。

| 角色 | 运行环境 | CPU | 内存 | 系统 |
| --- | --- | --- | ---: | --- |
| 发送端 | KVM VPS | 1 vCPU，来宾识别为 Xeon Gold 6152 @ 2.10 GHz | 约 1 GiB | Debian 13，Linux 6.12.118 |
| 接收端 | 宽带侧 LXC | 4 个可用 CPU，Core i3-8100 @ 3.60 GHz | 容器可见 2 GiB | Debian 13，Linux 7.0.2-6-pve |

测试后从接收端做了 30 次空载 IPv4 ICMP 探测：RTT 最小／平均／最大为 **289／299／312 ms**，27 次有应答（3 次未应答）。两轮裸 TCP 下载的发送端重传字节约占发送字节的 **7.8%／8.7%**。ICMP 未应答率和 TCP 重传字节占比都不等于实际数据包丢包率。

| 方案 | 第 1 轮 | 第 2 轮 | 两轮平均 |
| --- | ---: | ---: | ---: |
| 裸 TCP（Linux BBR） | 37.3 Mbps | 31.3 Mbps | 34.3 Mbps |
| 裸 qtcp（固定目标 220 Mbps） | 157.3 Mbps | 155.0 Mbps | 156.2 Mbps |
| QUIC 对照（固定目标 220 Mbps） | 97.6 Mbps | 102.5 Mbps | 100.0 Mbps |

此表运行时的旧版 Brutal 使用 220 Mbps 有效载荷目标，非现行的 IP 层总发包目标；也不是实收值。结果只代表该路径的两轮实测，不是协议的理论上限。

## Rust 库接入

在应用的 `Cargo.toml` 中依赖本 fork，创建 smoltcp TCP socket，并在建连前通过 Rust API 设置 Brutal、发送速率目标和可选的重传副本策略。见 [库接入与配置示例](CONFIGURATION.md)。

## 隧道示例

[运行 qtcp Tunnel](examples/TUNNELS.md)。单一程序支持透明 TCP 与 HTTP/2 CONNECT 两种固定目标转发模式，共用 qtcp 数据面；TCP 可选 TLS 1.3，H2 默认启用 TLS 1.3。

## 构建与复测（实验工具）

在 Linux 上构建实验发送端：

```sh
SMOLTCP_ASSEMBLER_MAX_SEGMENT_COUNT=512 \
  cargo build --locked --release --manifest-path tools/rust-tcp-sender/Cargo.toml
```

[Linux 发送端、实验参数与隔离复测](tools/rust-tcp-sender/README.md) · [原始 smoltcp README](README.smoltcp.md) · [0BSD 许可证](LICENSE-0BSD.txt)
