# 链路 GSO、路由与防火墙实验部署

为 qtcp 传输线程创建独立 Linux 网络命名空间，通过专用 veth 接入应用所在的网络命名空间。路由端以普通 IP 转发处理 qtcp 报文，入站经过 PREROUTING（含 DNAT）、FORWARD，再进入 qtcp 设备；出站经过 PREROUTING、FORWARD、POSTROUTING（含 SNAT）。应用监听、认证、后端连接和 DNS 仍在原来的命名空间内，可以继续使用本地回环地址。

需要 Linux、iproute2（含 `tc`）、nftables、iptables 和 Python 3。创建拓扑、管理规则需 root；qtcp 进入传输命名空间、使用链路设备和管理其防火墙需要相应的 `CAP_SYS_ADMIN`、`CAP_NET_RAW`、`CAP_NET_ADMIN` 权限。辅助工具支持 IPv4 和 IPv6 原生路由及可选 NAT，每个专用 veth 配置一种地址族。传输命名空间必须仅含 lo 和指定 veth，veth 对端必须在应用启动所在命名空间。

## 主动连接端

以下地址仅供示例，按实际部署替换接口、网段、地址和端口。先在路由命名空间启用 IPv4 转发（`net.ipv4.ip_forward=1`），根据现有防火墙配置允许所需转发。

```sh
sudo tools/qtcp-router.py create --namespace qtcp-client --host-if qc-host --transport-if qc-net \
    --host-address 192.0.2.1/30 --transport-address 192.0.2.2/30
sudo tools/qtcp-router.py policy --table qtcp_client --host-if qc-host --wan-if eth0 \
    --transport-ip 192.0.2.2 --peer 203.0.113.10:42000 --masquerade
```

可选择固定 SNAT，例如 `--snat 198.51.100.10:35000-35100`。`--peer` 可重复添加允许连接的远端 IP 与 TCP 端口，主动连接使用 qtcp 的 24000–24999 本地端口池。

现有 TOML 主动端配置中增加以下传输参数：

```toml
[peers.server]
protocol = "tcp"
peer = "203.0.113.10"
port = 42000
interface = "qc-net"
local_ip = "192.0.2.2"
transport_namespace = "qtcp-client"
```

## 接受连接端

```sh
sudo tools/qtcp-router.py create --namespace qtcp-server --host-if qs-host --transport-if qs-net \
    --host-address 198.51.100.1/30 --transport-address 198.51.100.2/30
sudo tools/qtcp-router.py policy --table qtcp_server --host-if qs-host --wan-if eth0 \
    --transport-ip 198.51.100.2 --publish 203.0.113.10:42000:41000
```

```toml
[listen]
protocol = "tcp"
port = 41000
interface = "qs-net"
local_ip = "198.51.100.2"
transport_namespace = "qtcp-server"
```

`--publish` 可重复指定外部地址、外部端口和传输端口。辅助工具实现来自 WAN 的 DNAT，宿主本地访问外部地址的 hairpin/OUTPUT NAT 需自行配置。服务、转发、FEC 共享密钥、公钥指纹等 TOML 段照常配置，完整示例见 [隧道说明](TUNNELS.md)。应用仍在宿主直接启动，无需 `ip netns exec`。

## IPv6 路由与 NAT66

在路由命名空间启用 IPv6 转发（`net.ipv6.conf.all.forwarding=1`），为传输 veth 分配可路由 IPv6 子网，并确保上游路由能够到达该子网。客户端可以使用明确的 IPv6 地址和端口作为对端，服务端可以直接开放传输端口。

```sh
sudo tools/qtcp-router.py create --namespace qtcp-client6 --host-if qc6-host --transport-if qc6-net \
    --host-address 2001:db8:1::1/64 --transport-address 2001:db8:1::2/64
sudo tools/qtcp-router.py policy --table qtcp_client6 --host-if qc6-host --wan-if eth0 \
    --transport-ip 2001:db8:1::2 --peer '[2001:db8:2::2]:41000'
sudo tools/qtcp-router.py create --namespace qtcp-server6 --host-if qs6-host --transport-if qs6-net \
    --host-address 2001:db8:2::1/64 --transport-address 2001:db8:2::2/64
sudo tools/qtcp-router.py policy --table qtcp_server6 --host-if qs6-host --wan-if eth0 \
    --transport-ip 2001:db8:2::2 --listen-port 41000
```

TOML 中使用相应的 IPv6 `local_ip` 和 `peer`，其余字段与 IPv4 一致。必要时可以使用 NAT66，带端口的 IPv6 地址需使用方括号，例如 `--snat '[2001:db8:3::10]:35000-35100'` 或 `--publish '[2001:db8:3::10]:42000:41000'`，也支持 `--masquerade`。IPv6 防火墙允许专用 veth 上 hop limit 为 255 的邻居请求与邻居通告，以及与连接关联的 ICMPv6 错误。原生 TCPv6 GSO 使用内核 IPv6 路由及 NDP 邻居表，无法解析时回退到常规 IPv6 路由发送。当前隧道设备 MTU 固定为 1400 字节，要求路径 MTU 至少为 1400 字节，动态缩小 TCP MSS 尚待实现。

## 防火墙约束

- 专用 nftables 表只管理指定 veth 上的流量，允许明确配置的 TCP 会话、conntrack 关联 ICMP；丢弃其他 veth 转发以及来自 veth 的宿主 INPUT 流量。支持双向 conntrack 和端口转换。
- 既有宿主 FORWARD 策略仍然生效，原有的 OUTPUT 规则需要按实际传输路径在 FORWARD 中配置。辅助工具不会修改全局转发开关、覆盖现有表或清空现有规则。安装策略后再启动隧道。
- `manage_firewall` 默认启用，仅隔离传输命名空间内的内核 TCP，退出时清理。原生链路 GSO 和软件分段回退共用该 veth 路径。
- 停止隧道后可通过 `nft delete table inet qtcp_client` 删除专用过滤表，如创建过 NAT 表再执行 `nft delete table ip qtcp_client`（IPv6 使用 `ip6`），最后使用 `ip netns del qtcp-client` 删除专用命名空间及 veth。服务端对应使用 `qtcp_server` 和 `qtcp-server`。

## 验证

```sh
cargo build --release --example qtcp_tunnel --features repair-fec
sudo tools/qtcp-router-smoke.sh target/release/examples/qtcp_tunnel ipv4-nat
sudo tools/qtcp-router-smoke.sh target/release/examples/qtcp_tunnel ipv6-routed
sudo tools/qtcp-router-smoke.sh target/release/examples/qtcp_tunnel ipv6-nat
sudo tools/qtcp-router-smoke.sh target/release/examples/qtcp_tunnel ipv6-masquerade
```

测试在独立的挂载和网络命名空间中建立双端拓扑，实际运行 qtcp TCP 隧道和公钥指纹双向认证（启用默认重传 FEC；可设置 `QTCP_SMOKE_PROTOCOL=h2` 测试 H2），检查 1 MiB 双向数据一致性、两端原生 GSO 计数、SNAT/DNAT 地址及端口转换、已建立连接两个方向的 FORWARD 丢弃计数，以及取消拒绝规则后的恢复和退出清理。
