# Rust TCP

**一个用 Rust 编写的高性能用户态 TCP 协议栈，面向 UDP 受限、TCP 容易拥堵，以及高 RTT、高丢包率的链路。**

项目以 [smoltcp](https://github.com/smoltcp-rs/smoltcp) 为底座。补齐发送端 SACK、多缺口恢复、RACK 判丢、尾部丢包探测等能力后，又针对发包节拍、批量收发和缓冲区进行了性能优化。在同一隔离环境下的短 RTT、不限速基准里，单流极限吞吐约为 Linux 内核 TCP 的 **90%**。测试用的 `veth` 虚拟接口不支持 AF_XDP 真零拷贝，数据复制仍有开销；在这个环境里，继续抬高极限吞吐暂时受限。

在 UDP 传输不理想时，本项目提供 TCP 选项。针对长距离、有丢包的链路，目标不只是跑满带宽，也是在链路波动时减少有序交付的长停顿。

## 核心设计

- **拥塞控制参考 [TCP Brutal](https://github.com/HyNetworks/tcp-brutal)。** 发送端按配置的目标速率控制发包节奏，结合交付和丢包反馈调整发送预算。新数据、正常重传和副本共用发送预算，正常重传优先；目标速率不是实收吞吐的保证。
- **借鉴 [QUIC 的不可撤销确认](https://www.rfc-editor.org/rfc/rfc9002.html#section-4.4)。** 两端都受控时，可在已有的应用握手中协商此能力；不支持时保留标准 TCP 语义。启用后，接收端承诺保留已选择确认的数据。发送端可提前释放已确认的数据块，不必因为前面还有一个缺口，就把后面已到达的数据全留在重传缓存里。这减轻的是发送缓存压力，不会扩大对端通告窗口，也不会取消 TCP 的有序交付。
- **从第 2 次重传起补副本。** 第 1 次只发正常重传。对同一数据段，第 2 次及之后每次正常重传都安排一组副本，不必等它成为队首。先发正常重传，再按固定的小间隔错开发送副本；如果已经确认收到，未发出的副本就取消。这样能在缺口挡住后续数据之前把它补上，降低队首阻塞持续一轮又一轮 RTT 的风险。

[在 Rust 应用中接入并配置本库](CONFIGURATION.md) · [智能 Brutal 自动档](CONFIGURATION.md#智能-brutal自动档显式启用)

另有 [BBR Next 实验档](CONFIGURATION.md#自研-bbr-next实验档)，原始 BBRv1 保留用于对照，两项实验策略均不随 BBR Next 默认启用。

## 兼容性与现状

- 仍然使用 TCP，不是 QUIC，也不提供 QUIC 的多流能力。普通 TCP 对端继续使用标准 ACK/SACK 语义；**不能把普通 SACK 当成不可撤销确认**。
- 当前验证集中在隔离 Linux 环境。副本策略仍是显式启用的实验选项。上线前还需验证多连接竞争和实际链路下的表现。

## 实验结果

### 极限吞吐

在单 vCPU 的 Sandbox 隔离环境中，使用双 `veth`、相同的 C 接收器、短 RTT 且不注入丢包。接口卸载全开时，Rust 版跑到同轮 Linux 内核 TCP 的 **87.5%–89.2%**；卸载全关时为 **89.7%–90.1%**。这是该测试拓扑的对照结果，不是物理网卡的上限。强制 AF_XDP 零拷贝在该 `veth` 上失败，自动模式仍走复制路径；全链路零拷贝尚未验证。

### 高 RTT 丢包链路

300 ms RTT、100 Mbps 瓶颈，标称 10% 正向丢包；每种丢包模型做 5 组配对。下表对比逐段补副本的两个目标，不代表公网性能。

| 场景 | 十万分之一：4 份副本 | 百万分之一：5 份副本 |
| --- | ---: | ---: |
| 随机丢包：中位实收 | 82.2 Mbps | 80.2 Mbps |
| 随机丢包：≥500 ms 停顿 | 0 次 | 0 次 |
| 突发丢包：中位实收 | 85.3 Mbps | 81.8 Mbps |
| 突发丢包：≥500 ms 停顿 | 6 次 | 5 次 |

[重传实验摘要与复测入口](tools/rust-tcp-sender/brutal-lab/README.md)

## Rust 库接入

在应用的 `Cargo.toml` 中依赖本 fork，创建 smoltcp TCP socket，并在建连前通过 Rust API 设置 Brutal、速率上限和可选的重传副本策略。见 [库接入与配置示例](CONFIGURATION.md)。

## 构建与复测（实验工具）

在 Linux 上构建实验发送端：

```sh
SMOLTCP_ASSEMBLER_MAX_SEGMENT_COUNT=512 \
  cargo build --locked --release --manifest-path tools/rust-tcp-sender/Cargo.toml
```

[Linux 发送端、实验参数与隔离复测](tools/rust-tcp-sender/README.md) · [原始 smoltcp README](README.smoltcp.md) · [0BSD 许可证](LICENSE-0BSD.txt)
