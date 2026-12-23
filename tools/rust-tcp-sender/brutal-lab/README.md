# TCP Brutal 实验摘要

以下结果来自单 vCPU 的 Linux 隔离测试，不代表公网表现。高延迟实验采用 300 ms RTT、100 Mbps 瓶颈；正向独立随机丢包和突发丢包分别测试。

- **逐段补副本。** 与只保护较老队首缺口的实验版本相比，从第 2 次正常重传开始保护每个待重传段，在标称 10% 随机丢包下，把观察到的最长交付停顿从 542 ms 缩到 243 ms（5 份额外副本这一档）。突发丢包下仍出现超过 500 ms 的停顿。
- **副本预算。** 标称 10% 正向丢包、每种模型 5 组配对，十万分之一的模型目标比百万分之一少用一份额外副本。在随机和突发两种模型中，中位实收吞吐分别是 82.2 对 80.2 Mbps、85.3 对 81.8 Mbps。概率目标基于独立丢包假设，不是实测保证。
- **在线丢包估计。** 无排队丢包的对照里，没有发出额外副本。受控的 0% → 10% → 2% 阶跃中，稳定区间的估计中位数为 0% → 9.91% → 2.03%。突发丢包下有低估，暂不作为默认策略。

[发送端构建与隔离复测](../README.md) · [统一配置](../../../CONFIGURATION.md)

逐轮 JSON、时间序列和抓包留在 Git 仓库之外。复测时把脚本的输出目录也设在仓库外；不需要历史报告才能运行仓库里的复测脚本。

## 双端 qtcp 与内核 TCP Brutal 对照

在专用 Linux 测试机上预先加载官方 TCP Brutal v2.0.2；脚本不会安装模块或更改系统默认拥塞控制。使用对齐损失补偿口径的目标和相同窗口增益，双端 qtcp 调用正式固定 Brutal 库入口并验证不可撤销 SACK 协商。内核发送端则逐 socket 选择 Brutal，并回读版本及设置。

```sh
sudo env BENCH_LINUX_MODE=linux-brutal BENCH_QTCP_MODE=qtcp-dual-fixed \
  BENCH_LINUX_RATE_MBPS=900 BENCH_QTCP_RATE_MBPS=1000 BENCH_GAIN=20 \
  bash tools/rust-tcp-sender/brutal-lab/local-benchmark.sh /path/to/sender /path/to/results
```

默认链路为 2 Gbps、300 ms RTT、10% 正向随机丢包、5 ms 逐包抖动和 1% 显式乱序；三轮配对，30 秒采样。也可设置 `BENCH_LOSS_PCT=0`、`BENCH_JITTER_MS=0`、`BENCH_REORDER_PCT=0` 测无损伤对照，或设置 `BENCH_LOSS_PCT=10` 保持丢包而关闭抖动和乱序。不同算法的速率参数语义不同：Linux TCP Brutal 会根据确认率补偿发包速率，qtcp 固定档为 IP 层总发送预算。按标称 10% 丢包将 Linux 目标设置为 900 Mbps、qtcp 为 1000 Mbps，使预期发包目标接近；实际发包量仍取决于内核丢包估计及包头开销。以有效实收为主指标，同时保留链路实际发送字节、内存和 CPU 统计。无损伤对照时两边目标都设 1000 Mbps。

Linux BBR 对照沿用同一参数，设 `BENCH_LINUX_MODE=linux-bbr`、`BENCH_QTCP_MODE=qtcp-dual-fixed`；BBR 不使用固定目标速率。两种 Linux 基线分别与 qtcp 配对，不合并两批 qtcp 实收。

## 常规主动发送器：时钟 A/B 对照

这里走常规主动连接的
`smoltcp-cost` → RawSocket ring → TCP 接收端路径，使用 BBR Next 和现有
SACK/RACK 配置。各 Rust 档只更改发包时钟；不启用实验 CE 调速，不改默认行为。

- `bbr-controlled-next-clock-stock`：逐包定时，晚醒后重排。
- `bbr-controlled-next-clock-bounded`：逐包定时，保留原定节奏，最多补偿一个包周期；长时间空闲不累积发送额度。
- `bbr-controlled-next-clock-batch`：常规实验原有的 400 µs 网格，叠加已有相位配置。
- `linux-bbr`：同一接收端和链路的 Linux 内核基准。

```sh
modes="linux-bbr bbr-controlled-next-clock-stock bbr-controlled-next-clock-bounded bbr-controlled-next-clock-batch"
for round in 1 2; do
  seed=$((9265 + round * 6))
  order="$modes"
  if [ "$round" = 2 ]; then
    order="bbr-controlled-next-clock-batch bbr-controlled-next-clock-bounded bbr-controlled-next-clock-stock linux-bbr"
  fi
  for case_id in a b; do
    if [ "$case_id" = a ]; then rtt=40; rate=40; loss=0; else rtt=300; rate=120; loss=2; fi
    sudo env BBR_TEST_MEASURE_SECS=5 BBR_TEST_RTT_MS="$rtt" SEED="$seed" BBR_TEST_FLOW_SEED="$seed" \
      BBR_TEST_STATIC_NEIGH=1 BBR_CONTROLLED_BASELINE=1 LINK_MBIT="$rate" LOSSES="$loss" MODES="$order" \
      bash tools/rust-tcp-sender/brutal-lab/compare.sh /tmp/smoltcp-cost "/var/tmp/active-clock/$case_id$round"
  done
done
python3 tools/rust-tcp-sender/brutal-lab/verify-active-clock.py /var/tmp/active-clock
```

接收端验应用字节；比较接收后第 2～5 秒的实收和同一轮内核基线。300 ms 丢包场景可能仍在起速，不把这段直接当成稳态。逐包补偿不叠加
全局定时器权限调整。周期、时钟和样本只对本机容器/虚拟链路有效，不是公网部署。另用种子 9301、相同 300 ms / 120 Mbps / 2% 配置，不设 BBR_TEST_MEASURE_SECS，跑 8 秒观察窗到 high-long/，由同一分析器单独列出，不与短窗取中位数。

## 长 RTT 丢包：发送缓存 A/B

同一隔离链路（300 ms / 120 Mbit/s / 2% 正向独立随机丢包），接收端
固定 10 MiB，保留标准 SACK。只把逐包补偿档的**发送端**缓存从 4 MiB
改为 8 MiB，算法、接收窗口和机器配置不动；每轮带 Linux BBR 同路径基准。

```sh
lab=tools/rust-tcp-sender/brutal-lab
a=bbr-controlled-next-clock-bounded; b=$a-8mib; k=linux-bbr
for seed in 9301 9313 9323; do
  case "$seed" in
    9301) order="$k $a $b";;
    9323) order="$k $b $a";;
    9313) order="$a $b $k";;
  esac
  sudo env BBR_TEST_MEASURE_SECS=8 BBR_TEST_RTT_MS=300 BBR_TEST_STATIC_NEIGH=1 \
    BBR_CONTROLLED_BASELINE=1 PC_RX_MIB=10 LINK_MBIT=120 LOSSES=2 \
    SEED="$seed" BBR_TEST_FLOW_SEED="$seed" MODES="$order" \
    bash "$lab/compare.sh" /tmp/smoltcp-cost "/var/tmp/active-buffer/$seed"
done
python3 "$lab/verify-active-buffer.py" /var/tmp/active-buffer 9301 9313 9323
```

接收端从首批应用数据起计时，报告第 2–8 秒及后段第 5–8 秒的实收，
不把后者保证为稳态。发送端诊断使用自己的第 4–8 秒：分别记录
「已发未累积确认的序号跨度接近发送缓存上限」及「达到该上限时拥塞窗口和
接收窗口仍各有至少一个 MSS 的余量」。序号跨度包含已选择性确认但尚不能
释放的字节，不等于真实在途字节数；不把快照比例当作精确停顿时间。


本轮 4 个配对均完成载荷校验；两组 Rust 发端出现本地 AF_PACKET 接收丢包，
不计入纯链路丢包汇总。下面两组的 Rust 发端本地接收丢包为零：

| 种子 | Linux BBR | Rust 4 MiB | Rust 8 MiB |
| --- | ---: | ---: | ---: |
| 9301 | 61.76 | 37.96 | 55.57 |
| 9313 | 72.21 | 31.20 | 53.41 |

单位为 Mbps，接收端第 2–8 秒。两组中 4 MiB 档有 45–50% 的发端诊断
快照撞到发送缓存、两个窗口仍有余量，8 MiB 档仅为 0–2.5%。8 MiB 的
发端进程 PSS 增加约 4.3 MiB；没有改变库、生产服务或旧基线。
历史上 9277/9323 分别有 178/364 个发端本地接收丢包，因此本轮实际汇总
只给校验器传入 9301、9313；新复测遇到本地丢包时也保留原始数据并另跑配对。

## BBR Next 主测：两端受控，协商成功即启用

长 RTT 主测默认用 **8 MiB 发送缓存 + 逐包补偿 + 不可撤销 SACK 协商 + 重传副本**。
接收端仍是 10 MiB。设 `BBR_TEST_TX_MIB=4` 只用于小内存对照，不改变主测默认值。
同轮回退档只让接收端不提供能力；发送端仍开启副本，不把独立的发送策略与
对端能力混为一谈。同路径 Linux BBR 保留为基线。
用 `BBR_TEST_SACK_ONLY=1` 才关闭两个 Rust 档的额外副本，用于单独衡量 SACK；
这不是默认主测。正常重传在所有档都保留。

```sh
sudo bash tools/rust-tcp-sender/brutal-lab/active-sack-ab.sh \
  /tmp/smoltcp-cost /var/tmp/active-sack
```

发送业务载荷前即核验协商结果：主测必须启用提前释放，回退必须没有启用；
错误直接失败，不隐式用标准档代替。报告还核验接收方确实提供能力、发送方
确实提前释放了 SACK 字节、实际副本策略和发送包数，并核对接收载荷。默认运行三组配对，标出本地
套接字丢包污染的组，不把它们混入三档汇总。仅回退档有本地丢包时，主档和内核
仍可进入独立的两档对照，但不会参与回退档比较。数据保存在指定目录，不提交到 Git。
实验使用现有隔离标记，不改变公网 TCP 或库的应用层协商接口。独立运行校验工具时，
默认拒收不符合 8 MiB 主测的结果；读历史和小内存对照数据需明示 `--tx-mib 4`。

历史 4 MiB、关闭副本的拆分对照中，无发端本地套接字丢包的两组（9301/9313）中位实收为：协商档
49.46、回退档 39.11、内核 59.73 Mbps（接收端第 2–8 秒）；协商档是
同轮内核的 78.7% 和 87.6%。协商档在 4 MiB 的常驻载荷预算下，把已发未
累积确认的序号跨度拉到 6.52–6.90 MiB。回退档有 57.5%/70.0% 的发送端
快照处于没有待发数据、拥塞及接收窗口仍有余量的状态；协商档这两轮为零。
9337 组虽完成业务载荷检查，但协商档发生 282 个本地套接字接收丢包，未纳入汇总。

## Linux Ring 接收自动处理 TCP 卸载

`smoltcp-cost` 的 `Ring` 设备（包括 `SMOL_PC_RECEIVER` 走的接收路径）
启动时在自己的 AF_PACKET 套接字请求 virtio 元数据。不需要配置
`SMOL_LAB_RX_AUX`、调整物理网卡或关闭虚拟网卡卸载。工具用内核给出的
分段大小拆开普通 IPv4/IPv6 TCP 聚合帧，并补齐各段的长度、序号和校验和；
普通帧只有在元数据表明校验和未完成时才补算，smoltcp 的常规校验没有关闭。
旧内核不提供 virtio 元数据时，自动用 `PACKET_AUXDATA` 接收普通帧；
无法安全解析的记录会报诊断并计入 `rx_rejected`，不会把截断包交给协议栈。
当前路径不支持 BIG TCP 超常规长度记录、带 IPv6 扩展头或封装的聚合帧，
也不改变库的 TCP 核心、其他 I/O 后端或外部应用。普通的非聚合报文仍走原有协议栈路径。

```sh
sudo bash tools/rust-tcp-sender/brutal-lab/rx-offload-smoke.sh \
  /tmp/smoltcp-cost /var/tmp/rx-offload-smoke
```

该复测用临时双命名空间和 veth，不改卸载设置。Linux 内核发送，工具以
单包和批量收包模式各校验 8,388,625 字节；必须实际处理到聚合记录且没有
不支持的记录，否则失败。看接收 JSON 的 `io.rx_gro_records`、
`io.rx_gro_segments` 和 `io.rx_rejected`，不要只看套接字丢包计数。

VPS 至 Linux 接收端公网复测：保持 TSO/GSO 和 TX 校验和卸载开启，未设置
`SMOL_LAB_RX_AUX`。同一 RN 发送器和 100 Mbps Brutal 目标，两轮应用实收
78.3 / 79.2 Mbps，约 98.7 / 96.9 MB分别逐字节验证通过。工具内部
拆了 12,151 / 23,449 条 GRO 记录，两轮套接字丢弃与 `rx_rejected` 均为 0。
这是公网接收功能验证，不拿它与历史 76.4 Mbps 宣称性能提升。

### 历史诊断：工具还没有自动拆包时

隔离 netem 基准会关闭测试网卡的卸载。公网到 Linux 宿主时，物理入口可能
把多段 TCP 合为一条 GRO 记录；若宿主把这条聚合记录直接交给用户态接收
veth，按 MTU 读包的简化接收器会截断它。在宿主侧的**专用接收测试 veth**
关闭 TSO/GSO，让内核先拆包。只拆包仍可能留下尚未完成的校验和：
当时该测试 veth 可关闭 TX checksum offload；或者旧测试接收器启用
`SMOL_LAB_RX_AUX=1`，按内核明确的未完成校验和元数据完成校验和，再走
普通校验。不要关闭校验，也不用改物理网卡的卸载设置。

同一 100 Mbps Brutal 目标，8 MiB 发送预算、24 MiB 接收窗口、不可撤销
SACK 和逐段重传副本保留。公网这组对照应用实收为：未拆包 0、仅拆包
6.7、拆包且内核完成校验和 73.3、拆包且接收端按元数据完成校验和
76.4 Mbps。未拆包时内侧捕获到约 74% 的 TCP 载荷在超 MTU 的合包中，
拆包后内侧没有这类帧。接收应用报告的 `packet_socket_drops` 是套接字
队列丢弃数；零不代表没有截断、校验失败或栈内拒收。

使用两端同长度数据段对比前应先验证抓包点的卸载状态：宿主物理入口
的 GRO 合包会改变段边界，不能直接把「两边没有相同 seq/len 组合」
当成公网丢包率。对照用随机 10% 正向丢包、300 ms RTT、100 Mbps 的
同版本 netem 复测为 83.7 Mbps 应用实收；不是 100 Mbps 应用实收基准。

## RACK 扫描的 CPU 开销

增量 SACK 负责记录新收到的区间；RACK 位图跳过已 SACK 的段，但两者都
不能保证每个未确认段当下可以判丢。本轮不为恢复期间追加的新数据无条件
重扫发送日志。ACK、重传及到期计时器保持原有处理；队首专项恢复也保留。
RACK 位图判丢时，以最新交付证据和首次发送时间限定检查范围；范围外较晚
收到的 SACK 仍计入包数门槛。保留 RTO 恢复或时钟倒退等情形继续全扫。

公网 CPU 对照应关掉抓包，保留诊断计数、不可撤销 SACK、重传副本和
8 MiB 发送预算。链路瞬时丢包率会变，除应用吞吐和 CPU 占用外，同时报告
CPU 核秒 / Gbit（发送口径）、接收端套接字丢弃及 GRO 拒收。不要把
套接字队列丢包当成线路丢包，也不要通过修改测试网卡来掩盖工具的收包开销。

## 交付采样器跳过已处理的 SACK 范围

发送日志的交付采样器与 RACK 判丢是两个步骤。对重复扩展的 SACK，
采样器用上一组有效 SACK 的绝对偏移剪掉已记账部分，再用原有按段/按字节
覆盖记录处理剩下的范围。缓存只是提示，不参与 SACK 协商，不替代真实覆盖记录，
也不改变对重传歧义、RTT、带宽或丢包反馈的计算。跨序号回绕、重叠与部分确认
测试逐次核对了有无提示缓存的交付计数和采样结果。

```sh
cargo test --release --lib journal_sack_delta_microbench -- --ignored --nocapture
```

固定队首缺口、SACK 每个 ACK 扩一段的微基准，平均每 ACK 约
1.04 µs → 0.055 µs。它放大了重复扫描，不能当作整条公网链路的倍数。

## 数据接收端为 GRO 突发预留套接字队列

`SMOL_PC_RECEIVER` 启动时为自己的 AF_PACKET 数据接收套接字请求
**2 MiB 有效接收队列**。这不是 smoltcp 的 TCP 接收窗口，不修改 NIC、
全局 sysctl 或发送端的 ACK 套接字。用普通 `SO_RCVBUF`，不提权、不覆盖
系统上限；若内核限得更小，启动时提示，JSON 报告实际值
`packet_rcvbuf_bytes`。队列按收包动态使用，不是预分配 2 MiB 用户态缓冲。
`receiver_cpu_pct` 是应用计时第 2 秒到测量结束的接收线程 CPU，
不包含调度到其他进程或线程的工作。

做对照时 `SMOL_LAB_PACKET_RX_KIB=0` 保持系统的原始队列档；
512/2048 等值请求对应的有效 KiB。不要用系统级配置把对照端的队列也放大。
已知内核允许至少 2 MiB 时，可以令
`RX_SMOKE_EXPECT_PACKET_BYTES=2097152` 让 GRO 冒烟测试额外检查默认值。

VPS 至 Linux 接收端，Brutal 目标 300 Mbps、同一发送器、三档反向重复各两轮：
208 KiB 队列丢 408 / 2,092 个记录，512 KiB 丢 122 / 675 个，2 MiB
两轮归零。对应应用实收的两轮中位数约为 106 / 101 / 122 Mbps。
GRO 记录拒收均为零。公网波动使 512 KiB 轮次的实收未必随队列丢弃减少而提高；
本对照首先验收队列丢弃，不把单轮实收当成线路极限。

## 普通区间采样不再重扫整个发送前缀

上面的「交付采样器跳过已处理的 SACK 范围」针对按发送记录保存收据的可选
采样模式。RN 常用的 Brutal 对照默认仍走标准的区间采样模式，不依赖打开
`SMOL_BBR_SACK_JOURNAL`。这条默认路径现在从区间合并得到新增覆盖的首尾，
二分定位到受影响的发送记录，再检查真正满足完整确认条件的记录。旧覆盖
不再从发送队首重查；即使本次确认由多个旧区间和新字节合成，依然只计账一次。
发送记录本身按绝对序号存于可回绕队列，追加和退除队首不走树；
部分收据和旧的可选模式保留。

```sh
cargo test --release --lib active_scoreboard_sack_delta_microbench -- --ignored --nocapture
```

该专项对照固定队首缺口，逐次增加 SACK；两档使用相同的区间合并，只比较
旧的全前缀扫描与新增范围扫描。公网对照仍保持自动 GRO、不可撤销 SACK、
重传副本和数据收包队列配置。不以加大缓存或换用实验采样模式作为测试前提。

4,096 段的上述微基准在 Mac 上，全前缀扫描约 1.02–1.19 µs/ACK，
新增范围扫描约 0.058–0.062 µs/ACK。这个刻意重复扩展 SACK 的场景仅用于
证实去掉了重复工作，不代表公网吞吐的增幅。

## RN 公网单流的 CPU 验收

用同一收发路径连续采至少三条稳定样本；每条输出一对同名 `.tx` / `.rx`。
以下命令的参数是这些配对文件的前缀：

```sh
python3 tools/rust-tcp-sender/brutal-lab/cpu-goodput-gate.py /var/tmp/run1 /var/tmp/run2 /var/tmp/run3
```

默认每轮都要求应用实收不低于 **200 Mbps**、RN 发送进程使用 **少于 0.1 核**，
并且两端套接字没有本地丢弃、接收端没有 GRO 拒收。CPU 用发送 trace 的
进程 CPU 时间差除以墙钟时间差，应用吞吐用接收端第 2–8 秒，不能用含
重传的线上字节替换。验收要求保留不可撤销 SACK 和反馈式副本，不含已退役的
ECN 调速。UDP 和内核 BBR 只作为路线参照，不给这个 gate 当样本。

### 隔离链路的 CPU 对照

从 Linux 测试机用同一个发送器先跑 0%、再跑 2% 随机丢包，RTT 都是
300 ms，其他协议选项不变。脚本只通过 `compare.sh` 创建临时网络命名空间，
不修改真实网卡。第二个参数必须是尚未存在的目录。

```sh
sudo bash tools/rust-tcp-sender/brutal-lab/fixed-goodput-cpu.sh /path/to/sender /var/tmp/control-200
```

看 `cpu-summary.json` 的接收端实收、发送进程核数，以及抽样估算的 ACK 触发
RACK CPU（不含定时器触发部分）。若两臂没有都跑到 200 Mbps、实收相差超过
5%，或出现本地丢弃，不把 CPU 差值归因于丢包。可用 `CLEAN_RATE`、
`LOSSY_RATE` 调整目标速率，`SEED` 复测；隔离链路对照不是 RN 公网验收。

### 发端合并 ACK 触发的 RACK 扫描（实验）

Brutal 发端可在配置发送套接字之后、入队应用数据之前调用
`socket.set_lab_brutal_defer_ack_marks(true)`。测试发送器使用
`SMOL_LAB_DEFER_ACK_MARKS=1`，接收端不需要新增开关或改线路协议。
ACK 不丢弃：累计确认、SACK、RTT 和接收窗口仍逐个处理。可合并的扫描在下一次
发送调度前补齐；如果连续处理的 ACK 时间戳相差达到 250 µs，也会立即扫描。
这不是新的判丢阈值。保留 RTO 恢复、队首救援和 PRR 的逐次扫描逻辑。
使用固定时间戳处理无限长的 ingress 队列时，250 µs 不是独立墙钟定时器；
照常以有界的 ingress 批次交还 egress。

`ack_mark_counts` 依次是进入合批路径的 ACK 数、处理这批 ACK 的实际扫描数。
ACK 线程内的抽样 CPU 不涵盖挪到 egress 的扫描，不能单用该字段宣称省了总 CPU。
通过接收端逐字节校验、应用实收、发送进程 CPU 和交付停顿共同验收。
实验不改变普通 TCP、BBR 或现有部署的默认配置。

### 小缓存块直接构建 GSO 批次（实验）

在 Brutal 发送端完成不可撤销 SACK 协商后、发送应用数据前，用
`socket.set_lab_sparse_gso_train(true)` 开启。Linux 测试发送器用
`SMOL_DIRECT_GSO=1 SMOL_LAB_SPARSE_GSO_TRAIN=1`；接收端不需要新配置。
不支持分段卸载的设备仍走普通发送路径。

只用连续、且各段仍可从原缓存块单独重传的字节组成批次。遇到短尾、未存储区间
或发送窗口/节奏预算限制就停止组批。原缓存块仍单独计账、单独回收；
临时组包会复制有效载荷一次，不是零拷贝。TCP 仍按线上的分段记账，
不会把一个 GSO 提交误当成一个 TCP 段。
比对 `batch.ring_records`（提交记录）、`batch.messages`（线上分段）、
`batch.gso_frames`（通过 GSO 提交的分段）以及接收端实收 CPU 对照，
不以仅打开卸载标志作为验收。
