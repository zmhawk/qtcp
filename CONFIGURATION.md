# Rust TCP 库接入与配置

这个仓库提供的是 **用户态 TCP 协议栈**，不是独立运行的应用程序。应用提供收发 IP 包或以太网帧的设备，实现或选用 smoltcp 的 `phy::Device`，用 `Interface` 驱动 `SocketSet`。策略配在 **每个 `tcp::Socket`** 上，不作用于系统的 `std::net::TcpStream`，也不改 Linux 内核参数。

## Linux 收包后端与乱序默认值

Linux 应用启用 Cargo 的 `phy-linux-tcp`（默认 Cargo 功能已包含），使用
`phy::LinuxTcpDevice::<1400>::new(interface, local_ip, peer_ip, ports)`。这里的
`1400` 是示例 IP MTU，`ports` 使用 `LinuxTcpPorts` 限定对端端口和本地端口。
Linux 接收路径默认使用非阻塞 `recvmmsg` 批量获取报文，不等待凑满批次；普通报文直接借用接收缓冲区，GRO 记录逐段拆分并复用同一段缓冲区，避免每包分配。这里减少的是用户态接收路径的复制，不是端到端零拷贝。

后端自动读取 Linux 网卡给出的 Virtio 元数据、拆分 GRO 记录，并补全明确标记
为 partial 的校验和，不需要关闭网卡卸载。默认模式在元数据不可用时明确报错；
只有调用方显式选择 `LinuxTcpRxMode::LegacyIpv4` 才禁用这项能力。接收侧计数
通过 `rx_stats()` 获取，接收事件循环可等待 `rx_fd()`；若使用单包轮询，应先通过 `rx_buffered()` 判断是否仍有已读入用户态的记录，再决定是否休眠。

该后端用于 Linux 上受控 IPv4/IPv6 TCP 两端和无 VLAN 标签的 Ethernet 接口，IPv6 使用普通无扩展头的 TCP 数据报。
需要 `CAP_NET_RAW`。双栈应用可使用 `LinuxTcpDevice::new_ip` 与 `listen_ip`；后者使用 `0.0.0.0` 或 `::` 时只接收本机拥有的地址，定期刷新地址列表。应用驱动 Interface 时需启用 AnyIP，并隔离对应地址族的系统 TCP。它不接管路由、防火墙或系统 TCP 的 RST。 AF_PACKET 接收队列默认申请 32 MiB（Linux 通常将记账值加倍）；具备 CAP_NET_ADMIN 时，如普通套接字受系统上限裁剪，会自动尝试仅此套接字的 RCVBUFFORCE，不修改全系统参数。可通过 `packet_rx_queue_stats()` 查看实际队列容量及累计接收丢包。应用若提供
自定义 `Device`，需要自行交给协议栈正常的数据报；不会自动适配网卡元数据。

专用 Ethernet 链路可显式调用 `LinuxTcpDevice::enable_native_link_gso_auto(interface)` 开启原生 IPv4 TCP GSO：库通过内核 rtnetlink 查询实际有向 IPv4 路由，检查路径 MTU、出站接口并从邻居表读取下一跳 MAC，无需人工配置地址。解析失败或不适用时保留普通路由发送。已有手工地址接口 `enable_native_link_gso` 仍可供明确控制的设备使用。此模式将最多 65535 字节的 IP 聚合交给内核分段。提交失败时仍走原有路由分段发送，统计原生提交、回退、反压和 errno。该接口必须与接收设备一致；调用方负责正确的源 MAC、下一跳、MTU 和链路策略。**它不是普通 IPv4 OUTPUT 路径，不默认启用，也不适用于需要 IP OUTPUT 防火墙、NAT 或策略路由处理的发送链路。** 不改变宿主机 qdisc、路由或网卡卸载配置。


启用 `std` 的实际构建，TCP 乱序重组默认容纳 **8192 个不连续区间**，不依赖下游的
构建脚本或环境变量；`no_std` 默认仍为 4，保留嵌入式内存预算。显式
`assembler-max-segment-count-*` 功能和 `SMOLTCP_ASSEMBLER_MAX_SEGMENT_COUNT`
仍可覆盖默认值（环境变量优先）。这里的分段容量与接收窗口字节数是两回事。

### 受控对端上的确认协商、分段批发和带宽历史

调用 `Socket::set_controlled_peer_sack(Some(span_bytes))` 后再建立 TCP 连接，
受控双方才交换私有的 SYN 能力标记；不改变应用字节流。对端不支持、标记
缺失或版本不匹配时保留普通 SACK，不提前释放数据。qtcp 的正式支持目标为双端受控的连接与隧道；直接连接普通 TCP 对端仅为低优先级实验性兼容，不承诺性能或全面互操作性，不用于替代系统 TCP。
可用 `controlled_peer_sack_active()` 查询，`send_room()` 查看可安全入队的
实际空间，`send_slice()` 可用于大小块发送，`send_slices()` 可将多段应用缓冲区一次写入并跨切片边界拼接 TCP 段。仅在部署双方受控且协议兼容时开启。

协商成功后，发送端按配置的发送序号跨度自动配置重传记录容量，无需额外参数。
短段过多耗尽记录时，仅暂停发送新数据；正常重传和确认仍会继续，累计 ACK
释放记录后恢复发送，不会丢弃恢复记录或重新读取已释放的载荷。

Linux TCP 后端默认支持把成组的 TCP 数据段交给 `sendmmsg`：库内按 pacing 的实际时间预算软件分段和计算 TCP 校验和，每个报文分别引用包头与原始载荷，不必再次复制载荷；只有暂未提交的后缀需要保存并批量重试。软件聚合可覆盖 65535 字节 IP 报文长度，每次系统调用处理有限批次，不代表强制的发送速率或批次。仍使用普通 IP 路由与防火墙，不是原生 GSO/TSO。
受控协商成立且设备支持批发时才启用小块批发路径；`tx_stats()` 可查实际组数、
发送调用、批量重试与丢弃，不能仅凭设备能力标记宣称发送已经合批。发送套接字默认申请 4 MiB 缓冲（Linux 记账容量通常为 8 MiB）；具备 CAP_NET_ADMIN 且普通申请被系统上限裁剪时，自动尝试仅此套接字的 SNDBUFFORCE。权限不足则保留系统许可容量，不修改全局 sysctl；`tx_socket_buffer_bytes()` 可查看实际记账容量。

Smart Brutal 默认在 `Interface` 内按有向的本地 IP、对端 IP 自动共享已验证的交付峰值。
按每天六个四小时时段保存各自的最高有效交付率；同一时段有记录时以该时段为启动依据，
没有记录时参考全时段历史峰值，旧峰值仍可指导后续探速。不会因空闲、低负载或时间经过删除峰值。

内置 Linux TCP 设备还默认把历史写入用户状态目录 `$XDG_STATE_HOME/qtcp/bandwidth`
（未设置时为 `$HOME/.local/state/qtcp/bandwidth`）。根据接口、MAC、本地 IP、对端 IP
生成有向路径标识，不包含连接临时端口。下次启动设备时自动读取，后台线程合并持久化峰值，
ACK 路径不进行磁盘读写。存储不可用时保留内存记忆，`brutal_path_persistence_active()`
可查询是否可用。自定义设备提供稳定身份的 `Device::brutal_history_path()` 后同样自动持久化；
没有稳定身份的设备仍默认共享进程内历史。应用可用 `brutal_path_bandwidth`
与 `remember_brutal_path_bandwidth` 导出或导入其它可信历史，但不需要为普通隧道重复实现。

## 1. 添加依赖

把此 fork 的检出目录加入应用的 `Cargo.toml`，路径按项目布局调整：

```toml
[dependencies]
smoltcp = { path = "../smoltcp", default-features = false, features = ["std", "medium-ip", "proto-ipv4", "socket-tcp"] }
```

这里以 IPv4、IP 层设备为例；以太网设备改用 `medium-ethernet`。这些实验策略需要 `alloc`，`std` 已包含它。使用本 fork 的应用应固定所用版本；`set_lab_*` 是实验 API，不是上游 smoltcp 的稳定接口。

## 2. 创建 socket 并配置策略

qtcp 默认关闭 Nagle，未收到前一段的 ACK 时也允许发送短段，避免交互流量、TLS 握手尾段等平白多等一个 RTT。希望减少小包数量的应用可以显式调用 `socket.set_nagle_enabled(true)`。这个默认值不改变延迟 ACK、重传和拥塞控制。

应用自行选择配置来源（例如自己的 TOML 或命令行），把值传给下列 API。**库不读取测试工具的 `SMOL_*` 运行时环境变量。** 默认使用完整 Smart Brutal 档；指定线路发包预算时使用同一套恢复能力的固定档。

```rust
use smoltcp::socket::tcp::{HostedBufferConfig, SmartBrutalConfig, Socket};

fn new_sender(fixed_bps: Option<u64>) -> Socket<'static> {
    let mut socket = Socket::new_hosted(HostedBufferConfig::default());
    let profile = SmartBrutalConfig::default();
    assert!(match fixed_bps {
        Some(rate) => socket.set_fixed_brutal(rate, profile),
        None => socket.set_smart_brutal(profile),
    });
    socket
}
```

`new_sender(None)` 自动调速；`new_sender(Some(100_000_000))` 固定 IP 层总发包预算 100 Mbps。两者默认均启用重传副本和受控 SACK 协商，普通 TCP 对端实验性回退标准 SACK。正式性能基准使用两端 qtcp。若需要对照关闭副本，可显式设置 `SmartBrutalConfig::repair_copies = false`。默认 RACK 按发送时间、RTT 和乱序容忍窗口判丢；只有实验对照才显式启用 `SmartBrutalConfig::rack_packet_shortcuts = true`。

拿到 socket 后：

1. 出站用 `socket.connect(iface.context(), remote, local_port)`；入站用 `socket.listen(local_port)`。示例中的策略应在调用这两者**之前**设置。正式双端 qtcp 连接应在两端设置生产策略，以便 SYN 时协商不可撤销 SACK；只配置发送端属于普通 TCP 兼容性实验。
2. 用 `sockets.add(socket)` 注册到应用的 `SocketSet`。在设备可读或定时器到期时调用 `iface.poll(now, &mut device, &mut sockets)`；用 `iface.poll_delay(now, &sockets)` 安排下次唤醒，别只在收到包时才驱动协议栈。 Linux 后端遇到本机发送背压会暂存未提交的包；当 `device.tx_pending()` 时，仍要监听 `rx_fd()` 可读事件；同时根据 `tx_retry_delay()` 安排重试或监听 `tx_fd()` 可写事件。 `iface.poll_egress()` 会批量刷新设备已接收但尚未提交的队列，即使此时 socket 已没有新数据。不能把非阻塞发送失败当成已发到公网。
   内置 Linux 后端在 `iface.poll()` 中自动刷新接收阶段的单调时钟，不会把长 ACK 批次误记为同一时刻。通用自定义设备若有真实单调时钟可实现 `Device::poll_clock()`，否则调用方可用 `poll_maintenance(now)`、`poll_ingress_single(now, ...)` 和 `poll_egress(now, ...)` 分步驱动并及时刷新时钟。
3. 通过 socket 的 `send_slice` / `recv_slice` 收发应用数据，按返回的实际字节数推进缓冲区。设备、地址、路由和连接生命周期由应用管理。完整事件循环可参考 [smoltcp 客户端示例](examples/client.rs)。

## API 与单位

| API | 配置含义 |
| --- | --- |
| `set_smart_brutal(config)` | 正式自动档：完整恢复、SACK 协商、历史带宽和自动探速。 |
| `set_fixed_brutal(target_bps, config)` | 正式固定档：相同恢复与缓存策略；目标为 IP 层总数据发包预算 bit/s，历史不覆盖显式目标。 |
| `set_lab_brutal(target_bps, gain_tenths)` | 低层实验入口，不自动配置完整 qtcp 档。IP 层总数据发包目标（新数据、重传、副本及 TCP/IP 头），单位 bit/s，必须大于 0；窗口倍率以十分之一为单位，`5–100` 对应 0.5×–10×。不保证实收速率。 |
| `set_lab_bbr(true)` | 实验 BBRv1，对照用。与 Brutal、独立 pacing 三选一，不要叠用。 |
| `set_lab_second_copy_target(loss_ppm, target_ppm, spacing_ms, lifetime_ms)` | 先启用 Brutal，再配置副本预算。固定估计范围 0–100000 ppm，目标 1–1000000 ppm，间隔 1–100 ms；`None` 表示自动计算有效期。返回 `false` 表示预算参数未被接受。应用读入外部配置时，应先验证范围，因为部分非法值会触发断言。 |
| `set_brutal_repair_copy_policy(target_ppm, spacing_ms, max_extra)` | 正式 Brutal 在线副本配置，在 connect/listen 前调用。目标 ppm、间隔 ms、额外副本上限 1–5；不指定原始丢包率，根据反馈估计，第二次及以后正常重传至少一份额外副本。 |
| `set_lab_every_repair_copy()` | 配好预算后调用，使用固定丢包估计。可先用 `set_lab_second_copy_cap(1..=5)` 限制额外份数。 |
| `set_lab_every_repair_feedback()` | 配好预算后调用，代替上一项。在线模式用 ACK/SACK 和常规重传记录估计原包丢失，固定丢包参数填 0；若显式配置有效期，必须严格大于间隔的 5 倍。在线模式默认至多 5 份额外副本；正式 API 可下调上限。 |

### Hosted TCP 收发缓冲区

运行在普通操作系统上的 qtcp 集成应调用 `Socket::new_hosted(HostedBufferConfig::default())`，
由库统一提供每连接 **接收 256 MiB、发送 128 MiB** 的默认值，不按客户端或服务端区分。
接收缓存用于保留乱序数据，由库按 TCP 窗口缩放规则通告给对端；它不是网卡队列。
有内存预算或链路需求时，使用 `HostedBufferConfig::new(rx_bytes, tx_bytes)?` 分别覆盖。
不可撤销 SACK 的默认逻辑发送跨度为 256 MiB，不是额外分配 256 MiB 载荷内存。默认容量按 2 Gbps、300 ms RTT 留余量（带宽时延积约 71.5 MiB），接收缓存约为 3.6 倍 BDP，发送缓存约为 1.8 倍 BDP；这不是链路速率上限。实际占用取决于分配器和负载；内存受限时可显式配置更小的缓存。
嵌入式调用方仍通过 `Socket::new(rx, tx)` 自带存储，库不会替它分配缓冲。

### 智能 Brutal（qtcp 转发器默认档）

实际 qtcp 转发器默认选择 Smart Brutal，BBRv1 只用于基准，BBR Next 只用于实验。协议库的 `Socket::new` 本身不替应用选择拥塞控制；集成转发器应显式应用自己的默认档。

指定目标时使用 `set_fixed_brutal(target_bps, SmartBrutalConfig::default())`，保留与自动档相同的恢复、副本、SACK 与 pacing；历史不会改变固定目标。**只有应用选了 Brutal 但未指定目标**，才调用以下自动档；不要把所有没配置速率的 TCP 连接默认切到 Brutal。

```rust
use smoltcp::socket::tcp::SmartBrutalConfig;

// 在 connect/listen 前。默认冷启动 40 Mbps，拥塞窗口倍率 2.0×。
assert!(socket.set_smart_brutal(SmartBrutalConfig::default()));
```

该档统一开启相位 pacing、RACK 丢包恢复和按发送时间筛选超时重传、二次及之后按反馈发副本（8 ms 间隔、最多 5 份额外副本、10 ppm 整组失败目标），以及不可撤销 SACK 私有握手。普通对端仍用标准 SACK。受控 Brutal 连接按实测 RTT 对顺序数据的累计 ACK 做亚毫秒合批（最多 500 µs），乱序、补缺口、控制报文和必要窗口更新不延迟；普通对端保持原 ACK 策略。Linux 设备自动使用内核提供的 GRO 元数据：受控 Brutal 连接的完整顺序数据批次可直接处理，同一批次的累积 ACK 只处理一次；乱序、窗口重叠、SACK 或控制报文仍逐段处理。仅对设备已重建校验和的报文避免重复验算，普通收到的报文继续正常校验。默认逻辑发送跨度取接收缓存和发送缓存 1.5 倍中较大者（默认 256 MiB）；物理发送缓存默认 128 MiB，已确认数据可回收，记录按实际逻辑发送跨度动态分配，带宽采样和 RACK 的容量按每条记录至少占用一个有效载荷字节的上界配置，不再依赖固定的报文数或 SACK 区间数。发送载荷按应用写入批次建立索引、按 MSS 独立回收；近期回收的完整 MSS 载荷可在同一物理缓存预算内复用，空队列释放载荷储备，不改变 SACK 确认语义。 在发送队列暂时没有新数据、当前队首属于恢复期或已经重传过、且没有已判丢待重传段时，如果累计确认仍堵在旧缺口，Brutal 可以在该段最后一次发送后两倍平滑 RTT 启动静默尾部探测，并批量安排其余未确认重传段在各自的探测时限到达后发送。不同缺口不必等待队首逐个恢复，正常 RACK/RTO 调度及副本策略保留。仅剩本端 FIN 未确认时，受控 Brutal 连接可在最后一次正常 FIN 发送后两倍平滑 RTT 额外探测一次，原有 RTO 不延迟、不取消。对照实验可显式覆盖配置；通用 TCP 不受影响。

`SmartBrutalConfig::historical_bps` 仅用于显式提供进程外已验证路径历史，默认 `None` 不代表关闭自动历史。库在同一 Interface 内按本地地址与目标地址的有向路径查找已学习峰值。有历史时，仍以历史实收的 90% 起步。 建连后仍保留已确认的历史和本连接测到的高点，不随近期交付窗口滚出。巡航和排队阶段继续用近期交付率；若历史高点高于常规上探目标，上探阶段会尝试历史高点，一个最小 RTT 后进入排空队列阶段，不把上探目标当成已交付带宽。没有有效的网络交付样本前，使用配置的起点，不拿握手小包或应用空闲估带宽。

自动档按 ACK/SACK 的有效交付样本估带宽，保留最近 10 个有效交付轮次的峰值。冷启动用约 2.89 倍的估计交付率作为目标；连续 3 个有效轮次没有至少 25% 的带宽增长，先降速排空队列，再进入 1.25、0.75、1.0 倍的周期探速。阶段按实测 RTT 和在途数据推进，不按固定秒数逐档验收。

固定和自动 Brutal 的节拍统一使用 **IP 层总数据发包目标**：新数据、正常重传、副本以及每个数据报文的 TCP/IP 头均占用同一预算，不再以丢包率或协议头额外放大目标。纯 ACK、建连及关闭等控制报文保持独立及时发送，不含以太网等链路层开销。固定档直接填写线路带宽；自动档可按交付样本持续上探或降速，目标不是探速硬上限。接口 `lab_brutal_auto_stats()` 返回 `[交付率模型, 可保存的实收峰值, 有效带宽样本数, 目标上调次数, 目标下调次数]`。历史只存由连续有效交付轮次支持的实收，不存探速目标或发送速率。

同路径的连接自动共享历史知识，但尚不共享发送预算。库默认跨进程持久化路径历史，但不内置跨进程发送预算协调，生产应用仍需管理同路径的并发预算。Linux 实验发送端已内置按路径与 4 小时档保存历史，并对同一路径的自动探速实例加锁，详见[实验发送端开关](tools/rust-tcp-sender/lab-configuration.md#智能-brutal-自动档)。

### BBR 短流节奏对照（实验）

对照时可在选择 BBR 后、建连前使用 `set_lab_bbr_short_spacing_ms(ms)`。0 关闭，5–40 ms 可配；只有高 RTT 下的小队列、非恢复阶段的正常单段才有额外额度，每个平滑 RTT 最多约 8 段额度，不扩大拥塞窗口或接收窗口。它不是 Smart Brutal 的默认路径。异步或非阻塞的转发器还应在确认应用暂时没有数据时调用 `lab_delivery_workload(false)`，避免把应用空闲错误地解释成带宽不足；窗口受限或正在丢包恢复时，库会自行排除。

### 自研 BBR Next（实验档）


在 `connect` / `listen` 前调用 `socket.set_lab_bbr_next()`。它以本项目 BBRv1 为底座，沿用现有的 SACK/RACK/TLP 恢复，同时允许独立演进，不限于调整 BBRv1 的参数：

- **ACK 批量到达**：只给拥塞窗口留有限余量，不提高 pacing 速率。
- **启动遇丢包**：如果重传 RTT 没有明显排队，每次带宽平台期最多额外检查两轮；估值再涨至少 25% 时，平台计数和复查额度都会重置，避免把恢复限速误当成链路上限。
- **ProbeRTT**：Next 探测最小 RTT 时，把临时在途上限设为约半个估计带宽时延积（至少四个 MSS）；排空到同一阈值后，仍需等满 200 ms 且完成一个 ACK 轮次。BBRv1 仍用四个 MSS。
- **限制上探持续时间**：ProbeBW 上探最多持续两个最小 RTT（在收到 ACK 时更新）；正在恢复时，最早一个 RTT 后退出上探。
- **ACK 抬高发包目标时解长等待**：只在已有时钟还要等超过一个平滑 RTT（阈值至少 250 ms）时，把剩余等待折算到新速率。不增加发包额度；正常节拍和降速仍按原有路径处理。只在 Next 生效，实验对照可用 `set_lab_bbr_ack_retime(false)` 关闭。

**协商与回退。** 拥塞控制本身是发送端策略，手动选 Next 不要求改对端。若希望只有已确认能力的连接才选 Next，应用先把发送 socket 设成 BBRv1，然后在 TCP 已连接、这一方向还没发送任何数据时，把当前连接经过验证的对端应用握手版本交给 `negotiate_lab_bbr_next(Some(LAB_BBR_NEXT_V1))`。无版本、未知版本或太晚收到，继续用 BBRv1，已选 Next 不因重复调用而退回。对于建连之前就已确认能力的场景，可以用 `set_lab_bbr_negotiated(verified_peer_version)` 直接选择；`None` 选择 BBRv1。两种接口都不会添加线上的 TCP 选项或流字节，也不会代替不可撤销 SACK 的独立协商。


#### 两端受控桌面客户端的接收缓冲

普通操作系统集成统一使用上述 Hosted TCP 默认缓冲（接收 256 MiB），
不因选择 BBR Next 改成另一套默认值。不改系统 TCP，不假设普通对端能调整窗口。
窗口大小由接收端自己通告；BBR Next 和不可撤销 SACK 的能力协商仍然独立。

需要显式调整发送容量而保留默认接收容量时：

```rust
use smoltcp::socket::tcp::{HostedBufferConfig, HostedBufferError, Socket};

fn new_managed_desktop_receiver(tx_bytes: usize) -> Result<Socket<'static>, HostedBufferError> {
    let buffers = HostedBufferConfig::new(HostedBufferConfig::DEFAULT_RX_BYTES, tx_bytes)?;
    Ok(Socket::new_hosted(buffers))
}
```

接收缓存给缺口后的乱序数据留空间，不能跳过队首缺口，也不会替代拥塞窗口。
内存受限设备可以显式选择更小的容量，多连接应用应按实际总内存预算安排并发。

原始实验 BBRv1 继续使用 `socket.set_lab_bbr(true)`，本档不自动启用不可撤销 SACK 或重传副本。对端支持时，可按下文协商不可撤销 SACK。需要做副本对照时，再调用 `socket.set_lab_bbr_repair_feedback(10, 40, 280)`（目标 ppm、间隔 ms、有效期 ms），它用 BBR 的节拍和在途窗口，不启用 Brutal。BBRv1 若单独试副本，也须在建连前配置成熟 SACK/RACK 恢复。副本开关在实验发送端对应 `SMOL_BBR_REPAIR_FEEDBACK=1`；不是库自动读取的变量。

如需单独验证启动复查，建连前可调用 `set_lab_bbr_startup_deferral_budget(Some(2))`，把整个 Startup 的额外复查限制为两轮；`Some(0)` 关闭，`None` 保留每次平台期两轮的现行规则。此参数不限制有真实增长时的 Startup，也不更改发包倍率。

另一个默认关闭的对照是 `set_lab_bbr_startup_delivery_watermark(true)`。它只用至少一个最小 RTT 内首次确认的字节速率来验证 Startup 的增长水位（与现有最大带宽样本取较小值），不让一个孤立峰值重置平台计数。它不改 pacing/BDP 用的带宽滤波器，也不把应用供数不足算作链路已满。

在建连前调用 `set_lab_bbr_head_credit()` 可开启默认关闭的队首恢复实验：普通恢复额度不足时，只允许已经判丢的队首重传暂时多用至多 1 MSS，每连接至多每个平滑 RTT 一次。仍受接收窗口和 pacing 约束；新数据、副本和判丢规则不获得额外额度。

打开 BBR 副本后，可在建连前另设 `socket.set_lab_bbr_copy_spare_only(true)`，启用保守的副本预算对照。发送副本前，为普通数据和正常重传保留至少 4 MSS 或拥塞窗口的 1/8（取较大者），并将额外副本的在途载荷限制在 1 MSS 或窗口的 1/16（取较大者）以内。正常重传的优先级、丢包估计和节拍速率都不变。这个开关默认关闭。

### 副本数与在线估计

逐段模式从第 2 次正常重传起安排副本，不只保护队首。取满足 `p^(1+k) ≤ q` 的最小非负整数 `k`：`p` 是单份丢包概率，`q` 是本次全部丢失的目标，`1` 是正常重传。比如 `p=10%`、`q=10 ppm` 时，发 1 份正常重传和 4 份副本，刚好达到模型目标。该公式以各份独立丢包为前提，不保证突发丢包时的实际结果。

在线模式至少需要 128 个近期有效样本才能估算丢包率。从第 2 次正常重传起，在线模式至少安排 1 份副本；样本不足或已过期时只安排这 1 份，不把它当作达到概率目标的保证。仍遵守 pacing 和可用的发送窗口。可以用 `lab_feedback_copy_budgets()` 查看样本不足的回退次数和预算饱和计数；`lab_copy_loss_feedback(now)` 提供当前估计及样本计数。

### 两端受控的不可撤销 SACK（进阶实验）

**默认尝试协商，不默认改变 TCP 语义。** 仅在两端受控、已有能力交换的协议中使用。不改 TCP 选项，也不会自动往字节流写标记。能力按连接、按数据方向生效：

1. **建连前准备发送端：** Brutal 模式须另调用 `socket.set_lab_brutal_rack_rto(false)`；BBR Next 已启用相同的保留式恢复。
2. **接收端发送能力：** TCP 建立后，把 `socket.irrevocable_sack_receive_version()` 返回的 `Option<u8>` 作为可选字段放进应用原有的握手。版本 1 表示本端承诺保留已经 SACK 的数据，直到能按序交付或连接结束。不要替独立的下游 TCP 接收端代发承诺。
3. **发送端应用结果：** 从已验证、绑定到当前连接的握手取出对端接收方向的版本。在本端握手字节已获累计 ACK、业务数据尚未排队时，调用 `socket.negotiate_irrevocable_sack(peer_version, seq_span_bytes)`。序列跨度不得小于发送缓冲区；例如 4 MiB 发送缓冲可配 16 MiB 跨度。
4. **不支持就保守回退（实验）：** 没有字段、版本不匹配、对端不支持普通 SACK 或本地前置条件不满足，都不会启用提前回收。不要为了探测而向标准对端的业务流插入字节。启用后不在连接中途撤销；新连接重新协商。

Brutal 和重传副本都不依赖这项扩展。它只减少发送端保留的数据，不扩大对端接收窗口，也不改变 TCP 有序交付。集成方负责已有握手的字段编码、对端验证与调用时机。隔离测试工具中的专用标记只属于其旧测试协议。

## 实验工具

[Linux 实验发送端配置](tools/rust-tcp-sender/lab-configuration.md) 单独记录环境变量与复测命令，不是库的配置方式。
