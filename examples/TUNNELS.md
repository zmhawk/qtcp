# qtcp Tunnel 示例

一个程序，两种隧道协议，均使用 qtcp 数据面：

| 协议 | 作用 | TLS |
| --- | --- | --- |
| `tcp` | 每条业务流独立建立透明 TCP 隧道 | 默认 TLS 1.3 公钥指纹双向认证 |
| `h2` | HTTP/2 CONNECT，多路复用，固定映射或任意 TCP 目标 | 默认 TLS 1.3 公钥指纹双向认证；任意目标和反向注册必须 mTLS |

两端必须运行兼容的 qtcp，隧道使用传统 SACK 和重传 FEC，不回退普通 TCP 客户端。FEC 默认启用，两端需配置相同的认证密钥；请同时升级两端。

## 快速开始

在 Linux 构建一次：

```sh
cargo build --release --example qtcp_tunnel --features phy-linux-tcp,repair-fec
```

Linux musl 版使用 jemalloc，需要 GNU make 和目标平台的 C 工具链。

只需两份完整注释模板：[server.toml](tunnel/configs/server.toml) 和 [client.toml](tunnel/configs/client.toml)。在各机器启动对应配置：

```sh
sudo ./qtcp_tunnel -c server.toml
sudo ./qtcp_tunnel -c client.toml
```

首次启动自动在配置文件同目录生成 Ed25519 私钥 `qtcp.key`（权限 0600），输出本机公钥指纹。以后启动复用该身份，同一配置目录内的多个 peer 和 listen 默认共享。交换指纹（不交换私钥），填写模板对应的 `fingerprint` 和 `server_fingerprint` 后再次启动。缺少或错误的对端指纹不会自动信任；需要提前生成也可使用 `qtcp_tunnel keygen qtcp.key`，查看已有身份用 `qtcp_tunnel fingerprint qtcp.key`。

先用 `openssl rand -hex 32` 生成一个密钥，安全地配置在双方的 `[defaults]` 或对应入口/peer 的 `fec_key`。不要提交密钥到版本库。FEC 密钥用于恢复数据的认证，不替代 TLS 或访问控制。

无参数读取当前目录的 `qtcp.toml`。程序角色由配置决定，不是两个不同程序。同一个文件可以同时具有服务端和客户端能力。

## 平级配置模型

| 配置表 | 作用 |
| --- | --- |
| `[listen]` | 本机接受 qtcp 网络连接的入口；省略则是纯客户端 |
| `[peers.NAME]` | 主动建立连接的远端入口；可定义多个 |
| `[clients.NAME]` | 本机明确授权的客户端公钥身份 |
| `[services.NAME]` | 发布的本地后端服务 |
| `[forwards.NAME]` | 本地访问远端服务的业务监听入口 |
| `[defaults]` | 公共调优默认值（可选） |

这些表彼此独立，不把 services、forwards 或 clients 嵌套在 listen / peers 内。连接的 `protocol` 和 `port` 必填，主动连接还需 `peer`。不需要 mode 或 reverse 方向开关。两端网络端口必须一致。

主动连接的本机 IP 和网卡默认由系统路由识别；多网卡环境可显式设置 `interface` 和 `local_ip`。监听端未指定 `peer` 且省略 `local_ip` 时默认同时监听 `0.0.0.0` 和 `::`，双栈共享服务、认证及连接限额。显式设置 `0.0.0.0` 或 `::` 仅监听对应地址族，也可指定实际地址或网卡收窄范围；通配监听自动更新本机地址。主动端可配置不同地址族的 peers。可选填 `listen.peer` 限定固定来源。客户端 IP 改变后，重新连接仍使用同一公钥身份。程序需要 Linux、iproute2、iptables/ip6tables、CAP_NET_RAW 与 CAP_NET_ADMIN（通常 sudo）；自动管理仅匹配本端 qtcp 流的内核 TCP 隔离规则，不修改全局防火墙策略、路由、qdisc 或 sysctl。正常退出清理自身规则。若强制 SIGKILL，可按 `qtcp-tunnel-<pid>` 注释清理遗留规则。

## 正向映射

服务端发布本地后端，并显式授权命名客户端（以下片段假定双方已在 `[defaults]` 或入口配置中设置相同的 `fec_key`，完整文件见模板）：

```toml
[listen]
protocol = "h2"
port = 41000

[services.web]
target = "127.0.0.1:8080"

[clients.workstation]
fingerprint = "SHA256:AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI" # 替换为客户端实际指纹
services = ["web"]
```

客户端连接远端，业务入口显式引用远端别名和服务名：

```toml
[peers.primary]
protocol = "h2"
peer = "192.0.2.1"
port = 41000

[peers.primary.tls]
server_fingerprint = "SHA256:AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM" # 替换为服务端实际指纹

[forwards.primary_web]
peer = "primary"
service = "web"
listen = "127.0.0.1:18080"
```

本地访问 18080 端口即可连接远端 web 服务。访问入口名称只是本地别名，可以与远端服务名不同。同一远端可访问多个服务，多个远端可拥有相同的服务名，通过不同 peer 别名区分。TCP 和 H2 均支持半关闭。

## 反向映射（内网穿透）

客户端发布本地后端，显式列出要主动注册的远端：

```toml
[services.home_ssh]
target = "127.0.0.1:22"
peers = ["primary"]
# reverse_pool = 1
```

服务端定义访问入口，明确选择客户端身份与它发布的服务：

```toml
[forwards.home_ssh]
client = "workstation"
service = "home_ssh"
listen = "127.0.0.1:10022"
```

客户端必须通过所选公钥身份注册。只有该命名客户端可以注册到这个访问入口，其他客户端即使发布同名服务也无法占用。服务端无法指定客户端未发布的任意内网地址。多个设备可以共用同一公钥身份，相同服务的注册可共同供应待用连接。若需要访问某个确定的设备，请给它单独私钥和身份名称。

TCP 维持待用 qtcp/TLS 连接；H2 在已有会话上维持待用 CONNECT 流。业务建立时自动取用并补充待用连接或流。TCP 待用连接计入 `max_connections`，H2 待用流不额外占用底层连接。无客户端在线时，业务连接等待既有的 10 秒建连超时。来访客户端访问本机服务使用 `clients.NAME.services` 授权；反向注册则由 `forwards.NAME.client` 明确授权，不需要重复填写另一张权限表。

## 公钥指纹与客户端权限

默认使用 TLS 1.3 Raw Public Key（RFC 7250）双向认证，无需 CA 或 X.509 证书。双方预先信任对端公钥的 SHA-256 指纹（对 DER SubjectPublicKeyInfo 计算，格式 `SHA256:<无填充 Base64>`），TLS 握手验证私钥持有证明，不使用域名、来源 IP 或首次连接自动信任。需要查看已有 PEM 私钥或公钥的指纹时，运行 `qtcp_tunnel fingerprint key.pem`。

服务端 `[clients.NAME].fingerprint` 绑定客户端身份与授权服务；客户端 `[peers.NAME.tls].server_fingerprint` 固定服务端公钥。重复公钥身份、未知公钥、错误私钥和越权服务均拒绝；空 `[clients]` 拒绝所有客户端。更换私钥时须同步更新对端指纹。默认私钥为配置文件同目录的 `qtcp.key`，可用 `tls.key` 指定其他相对或绝对路径；缺失时自动生成，已有损坏或不可读密钥不会被覆盖。私钥和 FEC 密钥不得提交版本库。

既有显式 CA/证书配置仍可使用 X.509 TLS；两种认证方式不能混配，也不会自动回退。固定目标可在受信网络显式设置 `tls.enabled = false` 关闭 TLS；任意目标和反向注册必须双向认证。

## H2 特性

相同远端且有效调优配置完全相同的业务流共享长 qtcp + TLS + H2 会话，每条业务连接使用独立 CONNECT 流。不需每次重做 TCP/TLS 握手；不同调优配置建立独立会话。所有共享流共同使用底层发送预算和拥塞控制，但也可能受到 TCP 队首阻塞影响。空闲发送 H2 PING；断开后下一次请求自动重建，已中断的业务流不透明重放。

任意目标模式：服务端定义 `[services.proxy] dynamic = true` 并授予对应客户端权限，客户端配置：

```toml
[forwards.remote_proxy]
peer = "primary"
service = "proxy"
dynamic = true
listen = "127.0.0.1:1080"
```

本地通过 SOCKS5 CONNECT 指定 DNS 名或 IPv4/IPv6 地址；远端解析和连接真实目标。可选配置 `[forwards.remote_proxy.socks5]` 的用户名/密码；省略则不进行本地 SOCKS5 认证。无认证的非回环监听仅适用于可信网络，不应将其直接暴露到公网。本地 SOCKS5 认证不加密局域网链路；跨端连接由 mTLS 保护。任意出站服务仅授权可信客户端。

## 调优

库默认值 → `[defaults]` → `[listen.tuning]` 或 `[peers.NAME.tuning]` → 主动端局部业务配置（`[forwards.NAME.tuning]` / 发布至指定 peers 的 `[services.NAME.tuning]`）。只需要填写被覆盖的字段。接收端共享入口调优，业务级调优只作用于主动端。两端使用各自发送预算。重传 FEC 自动依据近期原始发送的 ACK/SACK 与判丢反馈估算丢包率；Nagle 固定关闭。

| 调优字段 | 默认值与含义 |
| --- | --- |
| `rate_mbps` | `"auto"` 为 Smart Brutal（ACK/SACK 实收载荷估计，按近期实际 IP 层发送成本换算发包预算）；正整数为固定有效实收载荷目标（Mbps），用相同实际发送成本换算发送预算；重传、FEC 与协议头计入预算，不是线路实发上限 |
| `cold_start_mbps` | 40，无已知路径历史时起步速率，不限制上探 |
| `window_gain` | 2.0，拥塞窗口相对 BDP 倍率（0.5–10.0，精度 0.1） |
| `receive_mib` / `send_mib` | 256 / 128，每连接 TCP 收发缓存，MiB |
| `h2_receive_mib` | 自动跟随 TCP 接收缓存；显式设置可覆盖 H2 流与连接窗口，MiB |
| `controlled_span_mib` | 自动，根据收发缓存计算；逻辑发送跨度，不额外分配等额载荷内存 |
| `fec_enabled` | true；关闭后只进行正常重传，两端应保持一致 |
| `fec_key` | 64 位十六进制字符串，双方配置相同的 32 字节密钥；FEC 开启时必填 |
| `fec_success_probability` | 0.9999，冗余计算的成功概率目标，范围 `(0, 1)` |
| `timeout_secs` | 60，TCP 超时，0 关闭超时 |

FEC 只保护已经正常发出的重传，不延迟或取消普通重传。成功概率只用于计算冗余，并非实测保证；丢包率估计不是自动探速的带宽参数。密钥与 FEC 开关属于底层入口或 peer，不允许业务级覆盖。相同远端、相同调优配置仍共享 H2 会话。

### 发送缓存

默认双端均使用内存。如果需要减少高 RTT 链路下的发送缓存占用，可为某个端点配置异步 SSD 发送缓存，接收仍在内存中：

```toml
[listen.send_cache] # 主动端使用 [peers.NAME.send_cache]
directory = "/var/cache/qtcp" # 已存在的专用目录
hot_mib = 16
block_kib = 1024
delay_ms = 10
```

缓存块须 4 KiB 对齐，热缓存须包含完整块且不超过 `send_mib`。SSD 使用 direct I/O；请使用支持该模式的本地文件系统。文件是连接生命周期内的临时缓存，不是持久化数据。省略整张表即使用纯内存。

## 配置参考

| 字段 | 含义 |
| --- | --- |
| endpoint `protocol` / `port` | 必填，隧道协议及 qtcp 网络端口 |
| peer `peer` | 必填，对端 IPv4 或 IPv6 地址 |
| listen `peer` | 可选，限定来访来源 IP |
| endpoint `max_connections` | 底层 qtcp 连接数，默认 8，不是 H2 CONNECT 流数 |
| endpoint `interface` / `local_ip` | 主动端按路由识别；监听端默认 IPv4 + IPv6，指定 `0.0.0.0` 或 `::` 限定地址族 |
| endpoint `send_cache` | 可选的异步 SSD 发送缓存配置，接收端仍使用内存 |
| endpoint `transport_namespace` | 可选，专用 veth 传输命名空间，启用原生链路 GSO，详见 [路由与防火墙部署](TUNNELS-ROUTER.md) |
| endpoint `manage_firewall` | 默认 true；false 表示自行隔离系统 TCP |
| `services.NAME.target` | 发布本机固定后端 |
| `services.NAME.peers` | 显式发布到指定主动连接远端；缺省不主动发布 |
| `services.NAME.dynamic` | true：H2 任意目标服务，只用于接受端 |
| `services.NAME.reverse_pool` | 主动发布时的待用连接/流数量，默认 1 |
| `forwards.NAME.listen` | 本机业务监听地址 |
| `forwards.NAME.peer` / `forwards.NAME.client` | 二选一，访问指定远端服务端或来访客户端 |
| `forwards.NAME.service` | 必填，对端发布的服务名 |
| `forwards.NAME.dynamic` | true：H2 SOCKS5 CONNECT 任意目标（主动端） |
| `clients.NAME.fingerprint` / `clients.NAME.services` | 客户端公钥指纹及明确允许访问的本地服务 |

## 实验与兼容

旧命令、模拟链路与底层收发诊断仅用于隔离测试，见 [TUNNELS-LAB.md](TUNNELS-LAB.md)。实际部署使用上述 TOML 配置。

### Experimental Linux kernel pacing

专用测试 Ethernet 链路可通过 `QTCP_NATIVE_LINK_GSO=1` 显式选择原生 GSO；库自动根据内核路由及邻居表识别源 MAC 和下一跳，无需手填。独立后台路由监控订阅网卡、IPv4/IPv6 地址、路由、策略和邻居变化，通知到达后使旧结果失效并重新解析，每秒定期刷新；超过两秒未刷新的结果也会失效。启动时邻居未解析、路径失效或发送失败会回退原路由发送，路径恢复后自动恢复 GSO。监听端可省略 `peer` 并配置明确的 `interface`，按实际 IP 数据包的源地址与目的地址分别缓存路由；首次遇到某个对端时先走普通 IP 发送，后台解析成功后使用 GSO。每个设备最多缓存 256 条地址对路由，30 秒未使用即回收。`native_gso_route_ready` 表示至少有一条可用路径，`native_gso_cached_routes`、`native_gso_ready_routes` 和 `native_gso_route_fallbacks` 分别报告缓存数、可用数和因路由不可用而回退的批次数。它走 AF_PACKET 链路层发送而不是普通 IP OUTPUT，必须确认链路和安全策略允许，不适合直接替换一般公网路由模式。默认仍是正常 IP 路由；配置专用传输命名空间后自动启用 IPv4/IPv6 原生 GSO，见路由与防火墙部署说明。设置 `QTCP_TX_STATS=1` 可以只读查看发送缓冲容量、批次、重试和丢弃等设备统计，不改变发送策略。Pacing 的 `idle_by_gate` 按进入空闲时的原因累计未使用微秒：发送队列空、两个窗口同时耗尽、拥塞窗口、接收窗口、重传记录空间不足、其他；其中 `rto_idle_us` 单独统计进入等待 RTO 队首确认时开始的空闲时间，属于上述空闲时间的子集；`rx_queue` 报告 Linux AF_PACKET 实际接收缓存及累积内核丢弃计数（不等同于 TCP 接收窗口）。诊断不改变发送预算。原有 `QTCP_NATIVE_LINK_GSO_NEXT_HOP=<下一跳MAC>` 仅用于明确指定专用链路。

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
