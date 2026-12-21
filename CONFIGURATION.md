# Rust TCP 库接入与配置

这个仓库提供的是 **用户态 TCP 协议栈**，不是可直接部署的代理。应用提供收发 IP 包或以太网帧的设备，实现或选用 smoltcp 的 `phy::Device`，用 `Interface` 驱动 `SocketSet`。策略配在 **每个 `tcp::Socket`** 上，不作用于系统的 `std::net::TcpStream`，也不改 Linux 内核参数。

## 1. 添加依赖

把此 fork 的检出目录加入应用的 `Cargo.toml`，路径按项目布局调整：

```toml
[dependencies]
smoltcp = { path = "../smoltcp", default-features = false, features = ["std", "medium-ip", "proto-ipv4", "socket-tcp"] }
```

这里以 IPv4、IP 层设备为例；以太网设备改用 `medium-ethernet`。这些实验策略需要 `alloc`，`std` 已包含它。使用本 fork 的应用应固定所用版本；`set_lab_*` 是实验 API，不是上游 smoltcp 的稳定接口。

## 2. 创建 socket 并配置策略

应用自行选择配置来源（例如自己的 TOML 或命令行），把值传给下列 API。**库不读取测试工具的 `SMOL_*` 运行时环境变量。** 以下示例启用 Brutal，并可选择开启在线重传副本：

```rust
use smoltcp::socket::tcp::{Socket, SocketBuffer};

fn new_sender(online_repair: bool) -> Socket<'static> {
    let rx = SocketBuffer::new(vec![0u8; 256 * 1024]);
    let tx = SocketBuffer::new(vec![0u8; 4 * 1024 * 1024]);
    let mut socket = Socket::new(rx, tx);

    socket.set_lab_brutal(100_000_000, 15); // 目标 100 Mbps；窗口倍率 1.5×
    socket.set_lab_brutal_wire_cap(100_000_000); // 可选：总发包预算 100 Mbps

    if online_repair {
        // 固定估计占位 0 ppm，模型目标 10 ppm，间隔 40 ms，有效期 280 ms。
        assert!(socket.set_lab_second_copy_target(0, 10, 40, Some(280)));
        socket.set_lab_every_repair_feedback();
    }
    socket
}
```

调用 `new_sender(false)` 只启用 Brutal，`new_sender(true)` 同时启用在线副本策略。普通 TCP 对端无需修改。拿到 socket 后：

1. 出站用 `socket.connect(iface.context(), remote, local_port)`；入站用 `socket.listen(local_port)`。示例中的策略应在调用这两者**之前**设置。代理下载场景要给**发送下载数据**的这一侧设置。
2. 用 `sockets.add(socket)` 注册到应用的 `SocketSet`。在设备可读或定时器到期时调用 `iface.poll(now, &mut device, &mut sockets)`；用 `iface.poll_delay(now, &sockets)` 安排下次唤醒，别只在收到包时才驱动协议栈。
   使用 BBR 且一次可能积压大量 ACK 时，不要给整个长批次沿用一个时间戳。用 `poll_maintenance(now)`、`poll_ingress_single(now, ...)` 和 `poll_egress(now, ...)` 分步驱动，及时刷新单调时钟，并限制单次处理的包数。
3. 通过 socket 的 `send_slice` / `recv_slice` 收发应用数据，按返回的实际字节数推进缓冲区。设备、地址、路由和连接生命周期由应用管理。完整事件循环可参考 [smoltcp 客户端示例](examples/client.rs)。

## API 与单位

| API | 配置含义 |
| --- | --- |
| `set_lab_brutal(target_bps, gain_tenths)` | 有效载荷目标，单位 bit/s，必须大于 0；窗口倍率以十分之一为单位，`5–100` 对应 0.5×–10×。不保证实收速率。 |
| `set_lab_brutal_wire_cap(bps)` | 可选；启用 Brutal 后设置。限制被节拍器调度的 IP 数据包速率，计入 TCP/IP 头、新数据、正常重传和副本；不含以太网开销。 |
| `set_lab_bbr(true)` | 实验 BBRv1，对照用。与 Brutal、独立 pacing 三选一，不要叠用。 |
| `set_lab_second_copy_target(loss_ppm, target_ppm, spacing_ms, lifetime_ms)` | 先启用 Brutal，再配置副本预算。固定估计范围 0–100000 ppm，目标 1–1000000 ppm，间隔 1–100 ms；`None` 表示自动计算有效期。返回 `false` 表示预算参数未被接受。应用读入外部配置时，应先验证范围，因为部分非法值会触发断言。 |
| `set_lab_every_repair_copy()` | 配好预算后调用，使用固定丢包估计。可先用 `set_lab_second_copy_cap(1..=5)` 限制额外份数。 |
| `set_lab_every_repair_feedback()` | 配好预算后调用，代替上一项。在线模式用 ACK/SACK 和常规重传记录估计原包丢失，固定丢包参数填 0；若显式配置有效期，必须严格大于间隔的 5 倍。在线模式至多 5 份额外副本。 |

### 智能 Brutal（自动档，显式启用）

指定目标时继续调用 `set_lab_brutal(target_bps, gain_tenths)`。**只有应用选了 Brutal 但未指定目标**，才调用以下自动档；不要把所有没配置速率的 TCP 连接默认切到 Brutal。

```rust
// 在 connect/listen 前。单位为 payload bit/s；此例为无历史时从 40 起步、
// 自动目标最多 150 Mbps。最后一项 15 表示原来的 1.5× 窗口倍率。
assert!(socket.set_lab_brutal_auto(history_bps, 40_000_000, 150_000_000, 15));
// 可选：若有独立的线路总发包预算，仍可另设 set_lab_brutal_wire_cap。
```

`history_bps: Option<u64>` 来自应用对**同出站路径、同目标、同传输方向、同时段**的历史记录。无可信记录传 `None`；不要把不同接口、家庭网络/移动网络或不同代理路径混起来。当前以历史实收的 90% 起步；按秒汇总去重的 ACK/SACK 实收量，以新旧各约一半更新 EMA。低排队且实收能支撑时，允许有界上探；连续两个合格观测周期排队偏高且实收偏低（或排队持续严重）才退档。空闲、应用供数不足和接收窗口受限不是降速证据。

发包节拍、正常重传顺序、丢包补偿和副本策略沿用固定 Brutal。配置的上下限是 **payload 目标**，不是总占用带宽；硬性的 IP 发包预算应使用 `set_lab_brutal_wire_cap`。接口 `lab_brutal_auto_stats()` 返回 `[平滑实收, 可保存的实收峰值, 有效更新次数, 上探次数, 降档次数]`。只存经过确认的实收峰值，不存估算目标或补偿后的发速。没有排队信号的硬丢弃限速不保证能识别，应保留配置上限。

第一版每条路径建议只运行一个自动探速的隧道连接；在其中复用短流。库不内置跨进程协调或历史写盘，生产应用必须管理同路径的并发预算。Linux 实验发送端已内置按路径与 4 小时档保存历史，并对同一路径的自动探速实例加锁，详见[实验发送端开关](tools/rust-tcp-sender/lab-configuration.md#智能-brutal-自动档)。

### 自研 BBR Next（实验档）


在 `connect` / `listen` 前调用 `socket.set_lab_bbr_next()`。它以本项目 BBRv1 为底座，沿用现有的 SACK/RACK/TLP 恢复，同时允许独立演进，不限于调整 BBRv1 的参数：

- **ACK 批量到达**：只给拥塞窗口留有限余量，不提高 pacing 速率。
- **启动遇丢包**：如果重传 RTT 没有明显排队，每次带宽平台期最多额外检查两轮；估值再涨至少 25% 时，平台计数和复查额度都会重置，避免把恢复限速误当成链路上限。
- **ProbeRTT**：Next 探测最小 RTT 时，把临时在途上限设为约半个估计带宽时延积（至少四个 MSS）；排空到同一阈值后，仍需等满 200 ms 且完成一个 ACK 轮次。BBRv1 仍用四个 MSS。
- **限制上探持续时间**：ProbeBW 上探最多持续两个最小 RTT（在收到 ACK 时更新）；正在恢复时，最早一个 RTT 后退出上探。
- **ACK 抬高发包目标时解长等待**：只在已有时钟还要等超过一个平滑 RTT（阈值至少 250 ms）时，把剩余等待折算到新速率。不增加发包额度；正常节拍和降速仍按原有路径处理。只在 Next 生效，实验对照可用 `set_lab_bbr_ack_retime(false)` 关闭。

**协商与回退。** 拥塞控制本身是发送端策略，手动选 Next 不要求改对端。若希望只有已确认能力的连接才选 Next，应用先把发送 socket 设成 BBRv1，然后在 TCP 已连接、这一方向还没发送任何数据时，把当前连接经过验证的对端应用握手版本交给 `negotiate_lab_bbr_next(Some(LAB_BBR_NEXT_V1))`。无版本、未知版本或太晚收到，继续用 BBRv1，已选 Next 不因重复调用而退回。对于建连之前就已确认能力的场景，可以用 `set_lab_bbr_negotiated(verified_peer_version)` 直接选择；`None` 选择 BBRv1。两种接口都不会添加线上的 TCP 选项或流字节，也不会代替不可撤销 SACK 的独立协商。


#### 两端受控桌面客户端：64 MiB 接收档

已知是自己的桌面客户端时，在建连或监听前分配 **64 MiB** 的 TCP 接收缓冲。
把原来的小窗口留给普通对端和内存受限设备，不改系统 TCP，不假设普通客户端能调整窗口。
窗口大小由接收端自己通告；BBR Next 和不可撤销 SACK 的能力协商仍然独立。

```rust
use smoltcp::socket::tcp::{Socket, SocketBuffer};

fn new_managed_desktop_receiver(tx_bytes: usize) -> Socket<'static> {
    const DESKTOP_RX_BYTES: usize = 64 * 1024 * 1024;
    Socket::new(
        SocketBuffer::new(vec![0u8; DESKTOP_RX_BYTES]),
        SocketBuffer::new(vec![0u8; tx_bytes]),
    )
}
```

这是每条连接的接收内存预算，不是要求发送端也分配 64 MiB。它给缺口后的乱序数据留空间，
不能跳过队首缺口，也不会替代拥塞窗口。多连接应用应单独限制大窗口连接数；没有受控身份或内存预算时用普通档。

原始实验 BBRv1 继续使用 `socket.set_lab_bbr(true)`，本档不自动启用不可撤销 SACK 或重传副本。对端支持时，可按下文协商不可撤销 SACK。需要做副本对照时，再调用 `socket.set_lab_bbr_repair_feedback(10, 40, 280)`（目标 ppm、间隔 ms、有效期 ms），它用 BBR 的节拍和在途窗口，不启用 Brutal。BBRv1 若单独试副本，也须在建连前配置成熟 SACK/RACK 恢复。副本开关在实验发送端对应 `SMOL_BBR_REPAIR_FEEDBACK=1`；不是库自动读取的变量。

如需单独验证启动复查，建连前可调用 `set_lab_bbr_startup_deferral_budget(Some(2))`，把整个 Startup 的额外复查限制为两轮；`Some(0)` 关闭，`None` 保留每次平台期两轮的现行规则。此参数不限制有真实增长时的 Startup，也不更改发包倍率。

另一个默认关闭的对照是 `set_lab_bbr_startup_delivery_watermark(true)`。它只用至少一个最小 RTT 内首次确认的字节速率来验证 Startup 的增长水位（与现有最大带宽样本取较小值），不让一个孤立峰值重置平台计数。它不改 pacing/BDP 用的带宽滤波器，也不把应用供数不足算作链路已满。

在建连前调用 `set_lab_bbr_head_credit()` 可开启默认关闭的队首恢复实验：普通恢复额度不足时，只允许已经判丢的队首重传暂时多用至多 1 MSS，每连接至多每个平滑 RTT 一次。仍受接收窗口和 pacing 约束；新数据、副本和判丢规则不获得额外额度。

打开 BBR 副本后，可在建连前另设 `socket.set_lab_bbr_copy_spare_only(true)`，启用保守的副本预算对照。发送副本前，为普通数据和正常重传保留至少 4 MSS 或拥塞窗口的 1/8（取较大者），并将额外副本的在途载荷限制在 1 MSS 或窗口的 1/16（取较大者）以内。正常重传的优先级、丢包估计和节拍速率都不变。这个开关默认关闭。

### 副本数与在线估计

逐段模式从第 2 次正常重传起安排副本，不只保护队首。取满足 `p^(1+k) ≤ q` 的最小非负整数 `k`：`p` 是单份丢包概率，`q` 是本次全部丢失的目标，`1` 是正常重传。比如 `p=10%`、`q=10 ppm` 时，发 1 份正常重传和 4 份副本，刚好达到模型目标。该公式以各份独立丢包为前提，不保证突发丢包时的实际结果。

在线模式至少需要 128 个近期有效样本，不够时不猜副本数。预算不足时可以用 `lab_feedback_copy_budgets()` 查看饱和计数；`lab_copy_loss_feedback(now)` 提供当前估计及样本计数。

### 两端受控的不可撤销 SACK（进阶实验）

**默认尝试协商，不默认改变 TCP 语义。** 仅在两端受控、已有能力交换的协议中使用。不改 TCP 选项，也不会自动往字节流写标记。能力按连接、按数据方向生效：

1. **建连前准备发送端：** Brutal 模式须另调用 `socket.set_lab_brutal_rack_rto(false)`；BBR Next 已启用相同的保留式恢复。
2. **接收端发送能力：** TCP 建立后，把 `socket.irrevocable_sack_receive_version()` 返回的 `Option<u8>` 作为可选字段放进应用原有的握手。版本 1 表示本端承诺保留已经 SACK 的数据，直到能按序交付或连接结束。不要替独立的下游 TCP 接收端代发承诺。
3. **发送端应用结果：** 从已验证、绑定到当前连接的握手取出对端接收方向的版本。在本端握手字节已获累计 ACK、业务数据尚未排队时，调用 `socket.negotiate_irrevocable_sack(peer_version, seq_span_bytes)`。序列跨度不得小于发送缓冲区；例如 4 MiB 发送缓冲可配 16 MiB 跨度。
4. **不支持就照常收发：** 没有字段、版本不匹配、对端不支持普通 SACK 或本地前置条件不满足，都不会启用提前回收。不要为了探测而向标准对端的业务流插入字节。启用后不在连接中途撤销；新连接重新协商。

Brutal 和重传副本都不依赖这项扩展。它只减少发送端保留的数据，不扩大对端接收窗口，也不改变 TCP 有序交付。当前仓库没有通用隧道应用；集成方负责已有握手的字段编码、对端验证与调用时机。隔离测试工具中的专用标记只属于其旧测试协议。

## 实验工具

[Linux 实验发送端配置](tools/rust-tcp-sender/lab-configuration.md) 单独记录环境变量与复测命令，不是库的配置方式。
