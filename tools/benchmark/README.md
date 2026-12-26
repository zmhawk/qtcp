# 可复现性能基准

Linux 上使用实际 `qtcp_tunnel` 入口，默认 H2 + TLS 1.3 双向公钥认证、内存、Smart Brutal/重传 FEC 等均继承程序的生产默认值；固定有效实收目标 1000 Mbps 是测试变量，不是生产默认带宽。除了诊断计数，清除已有 QTCP 环境变量；Native GSO 使用实际产品默认，不需要额外参数；JSON 的 `native_gso` 是历史保留的手工 MAC 实验覆盖标志，实际是否发生原生聚合以 `runs[].native_gso_trains` 为准。

要求 Linux root、iproute2（ip/tc/ss）、ethtool、Python 3.11+ 和内核 network namespace 支持。测试在独立网络与挂载命名空间中运行，不修改宿主机路由、网卡或防火墙。安装依赖、加载内核模块由操作者决定。

```bash
cargo build --release --features repair-fec --example qtcp_tunnel --example qtcp_stream_bench
sudo python3 tools/benchmark/tunnel.py \
  --binary target/release/examples/qtcp_tunnel --output /tmp/qtcp-default.json
```

默认每轮首个有效载荷后预热 10 秒、测量 30 秒，2 种子 × 3 工况，300 ms RTT，MTU 1500，2 Gbps 正向瓶颈。测量截止用独立 STOP/END/ACK 握手，继续排空并校验全部已收数据（含边界半块），仅统计测量窗收到的字节；强制中止不是成功。输出逐轮 JSON（有效实收、P99.9、最长交付停顿、CPU 秒/GiB、峰值内存、实际链路包数/丢包、GSO 计数），不是仅记录均值。可用 `--warmup-seconds 1 --measure-seconds 3 --cases harsh --seeds 9271` 进行短时验收，或 `--size-mib 64` 运行旧的固定大小校验模式；不得混用短测与正式持续吞吐成绩。标准拓扑为双 veth，发送网卡关闭普通 GSO/TSO 以软件分段，下一跳施加逐包 netem；qtcp 使用产品默认 Native GSO 自动选择，不传额外 GSO 开关。核对实际逐包丢包比例和平均包长，三 veth 仅用于诊断，不与双 veth 数据直接比较。自动探速通过 `--rate auto` 指定，TCP+TLS 隧道通过 `--protocol tcp` 指定。

回归测试复用完全相同的入口，以此前同环境、同配置、同工况及同种子 JSON 为基线；默认任一轮有效实收下降超过 10% 时返回非零状态。不同拓扑、后端、网卡卸载设置和机器不可直接作为性能回归基线。

```bash
sudo python3 tools/benchmark/tunnel.py \
  --binary target/release/examples/qtcp_tunnel --reference /tmp/qtcp-default.json \
  --output /tmp/qtcp-regression.json
```

## 裸协议对照（不是默认隧道成绩）

同一拓扑、相同测试数据、无 TLS，1000 Mbps 有效实收目标，或在 1000 Mbps 瓶颈上自动探速。Linux BBR / TCP Brutal v2.0.2 必须已由操作者加载。TCP Brutal 使用 gain 2。裸 qtcp 继承实际生产默认缓冲区；Linux 使用同一 qtcp 二进制报告的名义发送/接收容量，并核验 Linux 双倍内存计账值和实际接收窗口上限。运行器不修改全局 `tcp_mem`；结果记录全局阈值、内核内存压力与各虚拟网卡丢包。出现内核内存压力、缓冲区不匹配或实验虚拟网卡明显额外丢包（单方向 >0.1% 且 >10 包）的结果不得计入配对；实际协议接收队列丢包则独立报告。

```bash
sudo python3 tools/benchmark/tunnel.py --backend direct-qtcp \
  --binary target/release/examples/qtcp_stream_bench --output /tmp/qtcp-fixed.json
sudo python3 tools/benchmark/tunnel.py --backend tcp-brutal \
  --binary target/release/examples/qtcp_stream_bench --output /tmp/brutal-fixed.json
sudo python3 tools/benchmark/tunnel.py --backend direct-qtcp --rate auto --bottleneck 1000 \
  --binary target/release/examples/qtcp_stream_bench --output /tmp/qtcp-auto.json
sudo python3 tools/benchmark/tunnel.py --backend linux-bbr --rate auto --bottleneck 1000 \
  --binary target/release/examples/qtcp_stream_bench --output /tmp/bbr-auto.json
```

只将相同链路条件、种子、测量窗及真实匹配缓冲区配对；裸协议结果不能与 H2 隧道结果直接比较。相同测试脚本、链路、测量配置、实际匹配缓存与宿主环境允许复用独立内核对照，无需因 qtcp 二进制改变而重测对照。无测试脚本指纹的旧记录通常要求相同来源与二进制；仅对逐项审核过、绑定确切记录与运行器哈希的历史独立对照保留例外。链路拓扑或对照环境变化应重测。默认记录本次 checkout 的 commit，若二进制来自其他 checkout，必须使用 `--source-commit` 指明实际来源，同时存储二进制 SHA256。

配对汇总（拒绝不同环境、链路条件、卸载设置和实验档混用）。JSON schema 3 增加持续时间与实际缓冲区核验，不允许与旧固定大小/不同缓冲区的实验配对。对于回归检查，请以当前 schema 3 重新建立参考基线。

```bash
python3 tools/benchmark/compare.py /tmp/qtcp-fixed.json /tmp/brutal-fixed.json --svg /tmp/fixed.svg
python3 tools/benchmark/compare.py /tmp/qtcp-auto.json /tmp/bbr-auto.json --svg /tmp/auto.svg
```

## EasyTier 自动探速对照

同一固定 Git 版本、同一个 EasyTier 可执行文件、同一虚拟网卡与 Noise 认证加密配置，仅切换外层传输。实际负载通过虚拟 IPv4 地址 `10.77.0.1` 传输；两组内层 TCP 均明确使用 CUBIC，外层分别为默认 qtcp Smart Brutal 和 Linux BBR。Linux 的发送与接收缓存名义上限与二进制报告的 qtcp 默认一致，在隔离 netns 内核验实际双倍计账；不调整宿主配置、TUN 队列或 qtcp 调优。记录 TUN MTU、队列长度、qdisc、内外层 TCP 内存压力与 TUN/ET 接收发送丢包，拒绝不匹配条件。原生 CUBIC 仅供短时路径验收，不计入正式 BBR 对比。

```bash
cd examples/easytier
cargo build --release --locked --target-dir target
cd ../..
sudo python3 tools/benchmark/tunnel.py --backend et-qtcp --rate auto --bottleneck 1000 \
  --binary examples/easytier/target/release/qtcp-easytier --output /tmp/et-qtcp.json
sudo python3 tools/benchmark/tunnel.py --backend et-bbr --rate auto --bottleneck 1000 \
  --binary examples/easytier/target/release/qtcp-easytier --output /tmp/et-bbr.json
python3 tools/benchmark/compare.py /tmp/et-qtcp.json /tmp/et-bbr.json --svg /tmp/et-auto.svg
```

BBR 模块需由操作者预先启用，测试脚本不加载内核模块。
