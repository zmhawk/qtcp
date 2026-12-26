# qtcp 隧道隔离实验（可选）

此文档仅用于本机创建独立网络命名空间及使用旧的显式命令验证协议，不是实际部署的步骤。正式使用请见 [TOML 单命令启动](TUNNELS.md)。

## 公共测试环境

以下命令需要 `iproute2`、`iptables`、Python 和 curl。先在上一步构建完成，再在仓库根目录运行。仅在临时命名空间里屏蔽该连接对应的内核 RST，不改宿主的防火墙。示例数据端口为 41000；客户端 qtcp 源端口是 24000–24999，别让内核应用占这段端口。

```sh
sudo ip netns add qtcp-left
sudo ip netns add qtcp-right
sudo ip link add qtcp-vl type veth peer name qtcp-vr
sudo ip link set qtcp-vl netns qtcp-left
sudo ip link set qtcp-vr netns qtcp-right
sudo ip -n qtcp-left addr add 192.0.2.1/30 dev qtcp-vl
sudo ip -n qtcp-right addr add 192.0.2.2/30 dev qtcp-vr
sudo ip -n qtcp-left link set qtcp-vl up
sudo ip -n qtcp-right link set qtcp-vr up
sudo ip -n qtcp-left link set lo up
sudo ip -n qtcp-right link set lo up
sudo ip netns exec qtcp-left iptables -A OUTPUT -p tcp -s 192.0.2.1 -d 192.0.2.2 \
  --sport 24000:24999 --dport 41000 --tcp-flags RST RST -j DROP
sudo ip netns exec qtcp-right iptables -A OUTPUT -p tcp -s 192.0.2.2 -d 192.0.2.1 \
  --sport 41000 --dport 24000:24999 --tcp-flags RST RST -j DROP
```

## TCP 透明转发

在右侧启动本地后端（后续各模式共用）：

```sh
sudo ip netns exec qtcp-right python3 -m http.server 8080 --bind 127.0.0.1 --directory examples
```

分别在两个终端启动：

```sh
sudo ip netns exec qtcp-right target/release/examples/qtcp_tunnel tcp accept qtcp-vr 192.0.2.2 192.0.2.1 41000 127.0.0.1:8080 --plaintext
sudo ip netns exec qtcp-left target/release/examples/qtcp_tunnel tcp dial qtcp-vl 192.0.2.1 192.0.2.2 41000 127.0.0.1:18080 --plaintext
```

```sh
sudo ip netns exec qtcp-left curl --fail --max-time 10 http://127.0.0.1:18080/TUNNELS.md
```

如需 TCP 模式的 TLS，停止原来两个进程，将各自的 `--plaintext` 参数替换为：

- 服务端：`--tls server-chain.pem server-key.pem`
- 客户端：`--tls ca.pem demo.test`

使用自己的 PEM 证书文件；服务端证书须包含对应的 DNS SAN。TLS 1.3，不跳过证书验证，不自动降级明文。

## HTTP/2 CONNECT

停止 TCP 模式两个进程，保留右侧后端。只改变协议模式与 TLS 参数：

```sh
sudo ip netns exec qtcp-right target/release/examples/qtcp_tunnel h2 accept qtcp-vr 192.0.2.2 192.0.2.1 41000 127.0.0.1:8080 server-chain.pem server-key.pem
sudo ip netns exec qtcp-left target/release/examples/qtcp_tunnel h2 dial qtcp-vl 192.0.2.1 192.0.2.2 41000 127.0.0.1:18080 ca.pem demo.test
```

使用前面的 curl 命令验证。H2 默认 TLS 1.3，强制 ALPN `h2`；缺少证书参数直接退出。可信隔离测试可将两端的证书参数全部替换为 `--h2c`。无论是否启用 TLS，H2 数据面始终是 qtcp。

## 双向 TLS（两种模式通用）

mTLS 使用 [TOML 配置](TUNNELS.md#公钥指纹与客户端权限)，默认由本机启动时生成身份密钥并手动交换公钥指纹。旧的显式命令不提供命名授权，不能用于 mTLS 服务端。私钥不得提交至仓库。


退出实验程序及本地后端后清理命名空间：

```sh
sudo ip netns del qtcp-left
sudo ip netns del qtcp-right
```

### Experimental Linux kernel pacing

原生 GSO 默认自动尝试；诊断可通过 `QTCP_NATIVE_LINK_GSO=0` 强制普通 IP 发送（产品配置使用 `native_gso = false`）；库自动根据内核路由及邻居表识别源 MAC 和下一跳，无需手填。独立后台路由监控订阅网卡、IPv4/IPv6 地址、路由、策略和邻居变化，通知到达后使旧结果失效并重新解析，每秒定期刷新；超过两秒未刷新的结果也会失效。启动时邻居未解析、路径失效或发送失败会回退原路由发送，路径恢复后自动恢复 GSO。监听端可省略 `peer` 并配置明确的 `interface`，按实际 IP 数据包的源地址与目的地址分别缓存路由；首次遇到某个对端时先走普通 IP 发送，后台解析成功后使用 GSO。每个设备最多缓存 256 条地址对路由，30 秒未使用即回收。`native_gso_route_ready` 表示至少有一条可用路径，`native_gso_cached_routes`、`native_gso_ready_routes` 和 `native_gso_route_fallbacks` 分别报告缓存数、可用数和因路由不可用而回退的批次数。它走 AF_PACKET 链路层发送而不是普通 IP OUTPUT，必须确认链路和安全策略允许，不适合直接替换一般公网路由模式。默认尝试原生 GSO，普通 IP 路由为兼容回退；专用传输命名空间也支持 IPv4/IPv6 原生 GSO，见路由与防火墙部署说明。设置 `QTCP_TX_STATS=1` 可以只读查看发送缓冲容量、批次、重试和丢弃等设备统计，不改变发送策略。Pacing 的 `idle_by_gate` 按进入空闲时的原因累计未使用微秒：发送队列空、两个窗口同时耗尽、拥塞窗口、接收窗口、重传记录空间不足、其他；其中 `rto_idle_us` 单独统计进入等待 RTO 队首确认时开始的空闲时间，属于上述空闲时间的子集；`rx_queue` 报告 Linux AF_PACKET 实际接收缓存及累积内核丢弃计数（不等同于 TCP 接收窗口）。诊断不改变发送预算。原有 `QTCP_NATIVE_LINK_GSO_NEXT_HOP=<下一跳MAC>` 仅用于明确指定专用链路。

`QTCP_KERNEL_TXTIME=1` opts the tunnel example into `SO_TXTIME` on Linux.
The example verifies a root `fq` qdisc on the configured interface using
`tc`; if it cannot verify the qdisc or enable the socket option, the
established user-space pacing remains active. It does not modify qdisc or
host settings. The library exposes `LinuxTcpDevice::enable_kernel_txtime`
for applications that have verified their own egress qdisc and provide a
monotonic stack clock. Only the controlled-peer Smart Brutal path uses
timed trains; the ordinary congestion and receive-window constraints
remain. Short RTTs that cannot accommodate one train within the recovery
timing budget fall back to user-space pacing.

同时启用 `QTCP_NATIVE_LINK_GSO=1` 和 `QTCP_KERNEL_TXTIME=1` 时，IPv4 链路 GSO 在 AF_PACKET 套接字上采用 `SCM_TXTIME`。单批最多 16 个分段，首尾原定发送时刻相距不超过 200 微秒，聚合包以最后一个分段的原定时刻作为最早发送时刻。每个分段仍按原来的 IP/TCP 线字节预算计费。低速或过大的批次、路由不可用、套接字定时不受支持或聚合提交失败时，保留逐段定时的软件批量发送。`native_gso_timed_trains`、`native_gso_timed_segments`、`native_gso_timing_fallbacks` 分别统计有定时的原生聚合、其逻辑分段数和定时条件不满足的回退批次数。实际突发间隔和吞吐取决于 qdisc 与网卡。

This is an experimental backend, not the default; throughput and CPU
benefits depend on the workload and kernel.
