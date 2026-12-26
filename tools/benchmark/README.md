# 可复现性能基准

Linux 上使用实际 `qtcp_tunnel` 入口，默认 H2 + TLS 1.3 双向公钥认证、内存、Smart Brutal/重传 FEC 等均继承程序的生产默认值；固定有效实收目标 1000 Mbps 是测试变量，不是生产默认带宽。除了诊断计数，清除已有 QTCP 环境变量；Native GSO 作为独立实验档。

要求 Linux root、iproute2（ip/tc/ss）、ethtool、Python 3.11+ 和内核 network namespace 支持。测试在独立网络与挂载命名空间中运行，不修改宿主机路由、网卡或防火墙。安装依赖、加载内核模块由操作者决定。

```bash
cargo build --release --features repair-fec --example qtcp_tunnel --example qtcp_stream_bench
sudo python3 tools/benchmark/tunnel.py \
  --binary target/release/examples/qtcp_tunnel --output /tmp/qtcp-default.json
```

默认 2 GiB × 2 种子 × 3 工况，300 ms RTT，MTU 1500，2 Gbps 正向瓶颈。完整字节校验，输出逐轮 JSON（有效实收、P99.9、最长交付停顿、CPU 秒/GiB、峰值内存、实际链路包数/丢包、GSO 计数），不是仅记录均值。可用 `--size-mib 64 --cases harsh --seeds 9271` 进行连通性短测；短测成绩不可作为持续吞吐结果。独立实验档通过 `--native-gso` 指定。自动探速通过 `--rate auto` 指定，TCP+TLS 隧道通过 `--protocol tcp` 指定。

回归测试复用完全相同的入口，以此前同环境、同配置、同工况及同种子 JSON 为基线；默认任一轮有效实收下降超过 10% 时返回非零状态。不同拓扑、后端、网卡卸载设置和机器不可直接作为性能回归基线。

```bash
sudo python3 tools/benchmark/tunnel.py \
  --binary target/release/examples/qtcp_tunnel --reference /tmp/qtcp-default.json \
  --output /tmp/qtcp-regression.json
```

## 裸协议对照（不是默认隧道成绩）

同一拓扑、相同测试数据、无 TLS，1000 Mbps 有效实收目标，或在 500 Mbps 瓶颈上自动探速。Linux BBR / TCP Brutal v2.0.2 必须已由操作者加载。TCP Brutal 使用 gain 2。内核 TCP 使用系统默认的缓冲区自动调节，不强制扩大窗口，不修改全局 `tcp_mem`；结果记录实际 socket 缓冲区、全局 TCP 内存阈值、内核内存压力与虚拟网卡丢包。默认参数下可能因高 RTT 与资源限制无法在限定时间完成 2 GiB；未完成的试验不能计入配对成绩。

```bash
sudo python3 tools/benchmark/tunnel.py --backend direct-qtcp \
  --binary target/release/examples/qtcp_stream_bench --output /tmp/qtcp-fixed.json
sudo python3 tools/benchmark/tunnel.py --backend tcp-brutal \
  --output /tmp/brutal-fixed.json
sudo python3 tools/benchmark/tunnel.py --backend direct-qtcp --rate auto --bottleneck 500 \
  --binary target/release/examples/qtcp_stream_bench --output /tmp/qtcp-auto.json
sudo python3 tools/benchmark/tunnel.py --backend linux-bbr --rate auto --bottleneck 500 \
  --output /tmp/bbr-auto.json
```

只将相同链路条件、种子和大小配对；裸协议结果不能与 H2 隧道结果直接比较。默认记录本次 checkout 的 commit，若二进制来自其他 checkout，必须使用 `--source-commit` 指明实际来源，同时存储二进制 SHA256。

配对汇总（拒绝不同环境、链路条件、卸载设置和实验档混用）。JSON schema 2 新增上述诊断，旧 schema 1 的裸 qtcp 数据仅在源码、环境及测试矩阵严格一致时可与 schema 2 的默认内核结果配对；旧版内核大窗口数据不可混用。对于回归检查，请先以当前 schema 2 重新建立参考基线。

```bash
python3 tools/benchmark/compare.py /tmp/qtcp-fixed.json /tmp/brutal-fixed.json --svg /tmp/fixed.svg
python3 tools/benchmark/compare.py /tmp/qtcp-auto.json /tmp/bbr-auto.json --svg /tmp/auto.svg
```
