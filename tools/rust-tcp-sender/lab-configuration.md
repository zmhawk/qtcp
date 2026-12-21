# Linux 实验发送端配置

本页仅适用于 Linux 实验发送端 `smoltcp-cost`。集成到自己的 Rust 应用时，请看 [库接入与配置](../../CONFIGURATION.md)。

## 拥塞控制与发送速率

| 参数 | 默认值 | 作用 |
| --- | --- | --- |
| `SMOL_BRUTAL_MBPS` | 未设置，Brutal 关闭 | 正整数 Mbps，设定单连接的 TCP 有效载荷目标。不是实收保证，也不是总发包上限。 |
| `SMOL_BRUTAL_GAIN` | `15`（1.5×） | 拥塞窗口倍率，以十分之一为单位，范围 `5–100`（0.5×–10×）。只影响在途窗口，不会把发送速率乘上该倍率。 |
| `SMOL_BRUTAL_WIRE_CAP_MBPS` | 未设置，无额外上限 | 正整数 Mbps，限制被节拍器调度的 IP 数据包速率：计入 TCP/IP 头、新数据、正常重传和副本，不含以太网开销。 |
| `SMOL_BBR_V1=1` | 关闭 | 启用实验 BBRv1，用于对照。 |
| `SMOL_PACING` | 未设置 | 独立节拍实验：`model` 或正整数 Mbps。 |

Brutal、BBRv1 和独立 pacing 三选一；实验发送端同时开启会拒绝运行。三者都不启用时，发送端使用 CUBIC。Brutal 不自动探测链路容量；丢包补偿最多把节拍目标提高到有效载荷目标的 1.25 倍，仍受总速率上限和对端接收窗口约束。

仅启用 Brutal 的示例（在已搭好的隔离拓扑里运行）：

```sh
SMOL_BRUTAL_MBPS=100 SMOL_BRUTAL_GAIN=15 SMOL_BRUTAL_WIRE_CAP_MBPS=100 \
  ./smoltcp-cost eth0 02:00:00:00:00:01 brutal-cap100 0
```

最后一个位置参数是应用层供数速率，`0` 表示应用层不限速；服务器地址和端口由实验发送端写死，不能用这条命令直接测速任意服务器。

## BBR Next 对照

隔离测试端显式选择 `SMOL_PC_RECEIVER=irrevocable` 时，默认提供 **64 MiB** TCP 接收缓冲；
标准接收端维持 **10 MiB**。A/B 时给运行器传 `PC_RX_MIB=10` 或 `PC_RX_MIB=64`；
直接启动接收器时，对应变量是 `SMOL_PC_RX_MIB`。显式数值优先，且不改独立的网卡收包队列。
原对照脚本若显式指定窗口，仍以脚本传入值为准。

`SMOL_BBR_NEXT=1` 选择候选档，不和 `SMOL_BBR_V1=1`、`SMOL_PACING` 或 Brutal 同时使用。默认不开副本；`SMOL_BBR_REPAIR_FEEDBACK=1` 只用于显式副本 A/B。下面的配对命令显式固定 24 MiB，以免把接收窗口差异算到控制器上：

```sh
sudo env SEED=9271 LOSSES='0 10' LINK_MBIT=100 PC_RX_MIB=24 BBR_CONTROLLED_BASELINE=1 \
  MODES='linux-bbr bbr-controlled-base bbr-controlled-next bbr-controlled-next-sack' \
  bash tools/rust-tcp-sender/brutal-lab/compare.sh /path/to/smoltcp-cost /path/outside/repo/results
```

`bbr-controlled-base` 是 BBRv1 控制器，使用相同的 RACK 恢复、发送缓冲和接收端；`bbr-controlled-next` 只换 BBR 档，`bbr-controlled-next-sack` 另外协商不可撤销 SACK。可以再加 `bbr-controlled-next-both` 独立看副本开销。

固定 Next + 不可撤销 SACK 时，可用 `MODES='bbr-controlled-next-sack bbr-controlled-next-both bbr-controlled-next-spare'` 对照无副本、原副本预算、保留余量的副本预算。保守臂对应 `SMOL_BBR_REPAIR_FEEDBACK=1 SMOL_BBR_REPAIR_SPARE_ONLY=1`，三组使用相同的 BBR、时钟、接收端和 RACK 配置。

要单独比较 Startup 延后退出，可固定 Next + SACK + 留余量副本，选择 `bbr-controlled-next-spare`（现行每平台最多两轮）、`bbr-controlled-next-spare-recheck0`（关闭复查）或 `bbr-controlled-next-spare-recheck2`（整个 Startup 最多延后两轮）。也可以直接设置 `SMOL_BBR_STARTUP_RECHECK_BUDGET`。发送端的 `bbr_startup` 依次记录：已确认的带宽增长水位、累计的平坦轮次、当前平台的延后轮次、本连接累计延后轮次、当前恢复 RTT（微秒；无则为零）。

如果要隔离「少数峰值重置 Startup」的影响，可选择 `bbr-controlled-next-spare-delivery` 或 `bbr-controlled-next-sack-delivery`，分别与去掉 `-delivery` 的同配置组配对。该模式对应 `SMOL_BBR_STARTUP_DELIVERY_WATERMARK=1`，日志增加 `bbr_startup_delivery_bps`，这是用来验证增长的区间交付率，不是 pacing 目标。

使用 `bbr-controlled-next-spare-conserve` 与 `bbr-controlled-next-spare` 对照，可只启用现有的 `SMOL_BBR_CONSERVE=1` 恢复窗口策略。该策略在恢复期保留已有窗口，零字节 ACK 不给额外发送额度。它不改 RACK 判丢、pacing 或副本参数。可用双端抓包加 `SMOL_LAB_LOSS_TRACE=1` 区分「再次判丢耗时」与「判丢后排队等窗口」。

用 `bbr-controlled-next-spare-headcredit` 和 `bbr-controlled-next-spare` 配对，只打开 `SMOL_BBR_HEAD_CREDIT=1` 的队首例外。发送摘要的 `bbr_head_credit_sends` 是实际用到例外的包数（不是安排次数或首次判丢次数）。

对照 `bbr-controlled-next-spare-headcredit-evidence` 与 `bbr-controlled-next-spare-headcredit`，只改变 `SMOL_RACK_RETRANS_EVIDENCE=1`：较晚发出的重传段被 ACK/SACK 确认，且距该次重传至少一个已知最小 RTT，才允许成为 RACK 时间证据。它仍受 RACK 的乱序容忍限制，不改变拥塞窗口预算。时间下限可以排除过早回执，但不能证明回执必定对应重传而不是迟到的原件，所以仍是实验选项。

乱序对照还可加 `bbr-controlled-next-spare-headcredit-evidence-keepreo`：与 `-evidence` 相比，只停用「看到后续三个选择确认就把 RACK 乱序等待置零」的捷径（`SMOL_RACK_KEEP_REO=1`），恢复原有的乱序等待计算，不改变 RTO 或窗口配置。


`-keepreo` 仍允许旧的重复 ACK / SACK 提示把队首直接标丢。将对应测试名再加 `-rackonly` 会在 RACK 记录有效时停用这条捷径；加 `-startuphead` 则只在 BBR Startup 保留它。两个实验都保留 RTO、TLP 和无有效记录时的原有退路，不是默认生产策略。

可用 `BBR_TEST_FORWARD_JITTER_MS=5` 给判丢对照叠加乱序压力。它在限速和随机丢包之后通过独立 L2 桥加 20 ms 延迟及 5 ms 抖动，同时把前一段固定延迟从 150 降到 130 ms，让名义 RTT 仍为 300 ms。发送端的 fq 不变。首先以 `LOSSES=0` 运行清洁对照，用两端抓包验证乱序确实发生，并检查 `.tc` 和 `.jitter.tc` 两级队列有没有丢包；随后再测 `LOSSES=10`。仅配置抖动不等于实测到了乱序。

固定开局丢包时用 `LOSSES=0 BBR_TEST_DROP_DATA_ORDINAL=4`，在隔离路由命名空间内丢弃第 4 个 IPv4 总长度至少 1024 B 的正向 TCP 数据包；再设 `BBR_TEST_DROP_DATA_REPAIR=1`，同起始序号的第一份大包重传也丢弃。需要实验机提供 nftables，规则会随命名空间清理。用 `BBR_TEST_FLOW_SEED=9271` 让 Rust 各实验臂共用随机种子和源端口；内核对照仍用其原生连接。 设 `BBR_TEST_STATIC_NEIGH=1` 可固定实验路由器两侧的 MAC 映射，避免路由器等待 ARP 使 SYN 超时、首批发包量因此不同。用 `.start-drop.json` 验证规则计数，再用抓包核对丢失段的相对字节位置和分段大小；同一个包序号不自动保证内核与 Rust 丢失的是同一字节位置。

`BBR_TEST_DROP_INITIAL_SYN=1` 在同一隔离路由器上只丢第一个 SYN，用于复现握手重试后 BBR 低速起步的情形。用 `LOSSES=0` 排除后续随机丢包；抓包应确认两边的 SYN 尝试次数与首批数据大小一致。Next 发送端默认只对超过一个 RTT（至少 250 ms）的旧等待做 ACK 重算；在 `-keepreo-rackonly` 测试名后加 `-oldclock`（发送工具开关 `SMOL_BBR_ACK_RETIME=0`）可得到同版旧时钟对照。发送摘要的 `bbr_profile` 和 `ack_retimes` 记录实际档位、提前调度次数及总共缩短的等待微秒。

受控 BBR 实验默认逐包更新时间（`BBR_CONTROLLED_FRESH_CLOCK=1`）。`=0` 只用于复现旧实验：旧的清空式轮询会给整个 ACK 批次沿用开始时间，重负载时可能把 RTT 明显低估。在 300 ms 模拟链路上，抓包曾对齐到同一数据段用时约 300 ms、模型却记成约 83 ms。旧结果须与新时钟下的结果分开记录，不覆盖原始基准。

## 重传副本（实验选项，默认关闭）

逐段模式从第 2 次正常重传起安排额外副本，非队首也生效。正常重传优先，不会等副本；已经确认或过期的副本不再发送。此功能不要求对端实现不可撤销 SACK。

| 参数 | 默认值 | 作用 |
| --- | --- | --- |
| `SMOL_BRUTAL_SECOND_COPY_LOSS_PPM` | 未设置，关闭本预算策略 | 固定单份丢包估计，范围 `0–100000` ppm（0–10%）。也是预算策略的启用参数。在线模式仍需设置，填 `0` 即可。 |
| `SMOL_BRUTAL_EVERY_REPAIR_COPY=1` | 关闭 | 启用逐段模式；只设置丢包估计、不设此项时，是旧的队首实验策略。 |
| `SMOL_BRUTAL_REPAIR_LOSS_FEEDBACK=1` | 关闭 | 配合逐段模式启用在线估计，替代固定输入。 |
| `SMOL_BRUTAL_SECOND_COPY_TARGET_PPM` | `1` ppm | 本次正常重传和副本全丢的模型目标，范围 `1–1000000` ppm。配对实验常用 `10` ppm（十万分之一），不是代码默认。 |
| `SMOL_BRUTAL_SECOND_COPY_SPACING_MS` | `5` ms | 相邻发送的最小间隔，范围 `1–100` ms。 |
| `SMOL_BRUTAL_SECOND_COPY_LIFETIME_MS` | 自动计算 | 从正常重传发出算起的有效期，范围 `1–700` ms。固定模式默认是间隔 ×（副本数 + 2）；在线模式默认是间隔 × 7，显式配置必须大于间隔 × 5。 |
| `SMOL_BRUTAL_SECOND_COPY_CAP` | 未设置 | 固定估计模式的额外副本上限，可设 `1–5`。不限制在线模式，在线模式最多 5 份。 |

**计算规则：** 设单份丢包概率为 `p`、本轮目标为 `q`。取使 `p^(1+k) ≤ q` 的最小非负整数 `k`。其中 `1` 是正常重传，`k` 是额外副本。对 `0 < p < 1`，等价于 `k = max(0, ceil(log(q) / log(p)) - 1)`；代码直接按整数比较，不用浮点对数。比如 `p=10%`、`q=10 ppm` 时，需要正常重传 1 份 + 额外副本 4 份，刚好等于目标。相关或突发丢包不满足独立假设，实际结果也受预算、确认和过期影响，不能把目标当成实测保证。

**在线估计：** 从发送端 ACK/SACK 和有判丢依据的正常重传推断原始发送的丢包率。约使用最近 1.5–2 秒内的结果，至少需要 128 个有效样本，样本不够或过期时不猜副本数。第 1 次重传的结果另行统计，不用于这一版的副本预算。估计需要超过 5 份时只安排 5 份，并记录预算不足。不要与旧的仅补队首副本实验开关混用。

## 对端兼容性、缓冲区与复测

- **普通 TCP 对端：** 无需改接收端即可用 Brutal 和发送端副本策略。对端通告的接收窗口仍然有效。
- **两端受控的不可撤销 SACK 实验：** 发送端设置 `SMOL_PC_ALLOW_IRREVOCABLE=1`，且收到配套接收端的实验能力标记后才启用；普通 SACK 不得视为不可撤销。`SMOL_PC_TX_SPAN_MIB` 调整此模式的序列跨度，不会扩大对端接收窗口。
- **发送端缓冲：** `SMOL_LAB_TX_MIB` 调整实验工具的发送缓冲区，默认 `16` MiB，限于 `1–16` MiB。

在隔离 Linux 环境里，从仓库根目录用相同种子对比固定估计和在线估计。用实际发送端路径替换占位路径，把输出留在仓库外：

```sh
sudo env TEST_LOSS=10 SEEDS=9271 SECOND_COPY_LIFETIME_MS=280 \
  ARMS='delta-wide24-every-target10-40 delta-wide24-every-feedback-40' \
  bash tools/rust-tcp-sender/brutal-lab/pc-goodput-gate.sh \
  /path/to/smoltcp-cost /path/outside/repo/results
```

此例两组都使用 10 ppm 目标、40 ms 间隔；固定组按 10% 配置副本预算，在线组靠反馈估计。构建、隔离环境、旧实验开关和遥测字段见 [Linux 实验发送端说明](README.md)，历史结果见 [实验摘要](brutal-lab/README.md)。

要进一步复现小段先 ACK、导致起步速率偏低的情况，可在上述 SYN 场景用 `BBR_TEST_SLOW_FIRST_SEQ=4243549731`，配合 `BBR_TEST_FLOW_SEED=9271` 和 `BBR_TEST_FORWARD_JITTER_MS=5`。桥接实验队列给这个序号的完整数据段单独加延迟，不影响小段或发送端的限速设置。序号来自该测试流抓包；换种子或版本要重新确认。本选项只用于 Rust 实验臂，内核仍是普通队列对照。


## 智能 Brutal 自动档

- `SMOL_BRUTAL_AUTO=1` 显式选自动档。若同时有 `SMOL_BRUTAL_MBPS`，固定速率优先，不加载或改写历史。
- `SMOL_BRUTAL_AUTO_START_MBPS`、`SMOL_BRUTAL_AUTO_MAX_MBPS` 默认 40、200，分别为无历史起点与自动有效载荷目标上限。已有的 `SMOL_BRUTAL_WIRE_CAP_MBPS` 仍单独生效。
- 如需跨连接记忆，同时设置 `SMOL_BRUTAL_HISTORY_DIR`（应用私有目录）与 `SMOL_BRUTAL_PATH`（明确绑定出站路径、目标及方向的名称，只用字母数字和 `._-`，首字符必须是字母或数字）。都不填也可自动调速，只是不继承历史。
- `SMOL_BRUTAL_TZ_OFFSET_MIN` 默认 480。以本地每 4 小时为一档、保留最近 7 天，不足三条取较低记录，较多记录取 P80。同一连接周期性用经过确认的实收高位更新同一条记录。
- 同一目录和路径标识只允许一个自动探速进程；发现占用会明确退出，而不是再开一个各自估计整条线路的连接。不同路径标识不会自动识别共享瓶颈。此工具是测试收发器，不是通用代理进程。

环境变量只由 Linux 测试工具读取；正式应用接入请看[库 API](../../CONFIGURATION.md#智能-brutal自动档显式启用)。
