# qtcp Tunnel 示例

一个程序，两种隧道协议，均使用 qtcp 数据面：

| 协议 | 作用 | TLS |
| --- | --- | --- |
| `tcp` | 每条业务流独立建立透明 TCP 隧道 | 默认关闭，可启用 TLS 1.3 |
| `h2` | HTTP/2 CONNECT，多路复用，固定映射或任意 TCP 目标 | 默认 TLS 1.3；任意目标和反向注册必须 mTLS |

两端必须运行兼容的 qtcp，默认固定启用不可撤销 SACK，不协商或回退普通 TCP。旧版配置若显式设置了 `controlled_sack`，请删除该字段并同时升级两端。

## 快速开始

在 Linux 构建一次：

```sh
cargo build --release --example qtcp_tunnel --features phy-linux-tcp
```

Linux musl 版 `qtcp_tunnel` 使用 jemalloc 复用短期缓冲区的内存页。构建时需要 GNU make 和目标平台的 C 工具链。交叉编译时请确保 `AR` 和 `RANLIB` 能处理目标平台的对象文件。qtcp 库本身不指定全局分配器。分配器可能在流量停止后继续保留内存。按默认窗口做单连接 H2 + mTLS 长流测试时，千兆丢包组接收端平均峰值 RSS 从 438 MiB 增至 504 MiB，另一次传输结束后空闲 30 秒仍占用 389 MiB。部署时请为缓存复用留出余量。

只需两份完整注释模板：[server.toml](tunnel/configs/server.toml) 和 [client.toml](tunnel/configs/client.toml)。修改网络地址、业务端口和证书路径后分别启动：

```sh
sudo ./qtcp_tunnel -c server.toml
sudo ./qtcp_tunnel -c client.toml
```

无参数读取当前目录的 `qtcp.toml`。程序角色由配置决定，不是两个不同程序。同一个文件可以同时具有服务端和客户端能力。

## 平级配置模型

| 配置表 | 作用 |
| --- | --- |
| `[listen]` | 本机接受 qtcp 网络连接的入口；省略则是纯客户端 |
| `[peers.NAME]` | 主动建立连接的远端入口；可定义多个 |
| `[clients.NAME]` | 本机明确授权的客户端证书身份 |
| `[services.NAME]` | 发布的本地后端服务 |
| `[forwards.NAME]` | 本地访问远端服务的业务监听入口 |
| `[defaults]` | 公共调优默认值（可选） |

这些表彼此独立，不把 services、forwards 或 clients 嵌套在 listen / peers 内。连接的 `protocol` 和 `port` 必填，主动连接还需 `peer`。不需要 mode 或 reverse 方向开关。两端网络端口必须一致。

主动连接的本机 IP 和网卡默认由系统路由识别；多网卡环境可显式设置 `interface` 和 `local_ip`。监听端省略 `local_ip` 时默认监听 `0.0.0.0`（所有本机 IPv4），设为 `::` 则监听所有本机 IPv6，可指定实际地址或网卡收窄范围；通配监听自动更新本机地址，不要求地址变化后重启。IPv4 和 IPv6 可分别启动监听端点，主动端可配置多个不同地址族的 peers。可选填 `listen.peer` 限定固定来源。客户端 IP 改变后，重新连接仍使用同一证书身份。程序需要 Linux、iproute2、iptables/ip6tables、CAP_NET_RAW 与 CAP_NET_ADMIN（通常 sudo）；自动管理仅匹配本端 qtcp 流的内核 TCP 隔离规则，不修改全局防火墙策略、路由、qdisc 或 sysctl。正常退出清理自身规则。若强制 SIGKILL，可按 `qtcp-tunnel-<pid>` 注释清理遗留规则。

## 正向映射

服务端发布本地后端，并显式授权命名客户端（示例中省略 TLS 字段的说明，完整文件见上方模板）：

```toml
[listen]
protocol = "h2"
port = 41000

[listen.tls]
cert = "server.pem"
key = "server.key"
client_ca = "client-ca.pem"

[services.web]
target = "127.0.0.1:8080"

[clients.workstation]
cert = "client.pem"
services = ["web"]
```

客户端连接远端，业务入口显式引用远端别名和服务名：

```toml
[peers.primary]
protocol = "h2"
peer = "192.0.2.1"
port = 41000

[peers.primary.tls]
ca = "server-ca.pem"
server_name = "tunnel.example"
cert = "client.pem"
key = "client.key"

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

客户端必须通过所选证书身份注册。只有该命名客户端可以注册到这个访问入口，其他客户端即使发布同名服务也无法占用。服务端无法指定客户端未发布的任意内网地址。多个设备可以共用同一证书身份，相同服务的注册可共同供应待用连接。若需要访问某个确定的设备，请给它单独证书和身份名称。

TCP 维持待用 qtcp/TLS 连接；H2 在已有会话上维持待用 CONNECT 流。业务建立时自动取用并补充待用连接或流。TCP 待用连接计入 `max_connections`，H2 待用流不额外占用底层连接。无客户端在线时，业务连接等待既有的 10 秒建连超时。来访客户端访问本机服务使用 `clients.NAME.services` 授权；反向注册则由 `forwards.NAME.client` 明确授权，不需要重复填写另一张权限表。

## 证书与客户端权限

TLS 1.3 验证证书链和私钥持有证明。客户端使用 `[peers.NAME.tls]`；本机网络入口使用 `[listen.tls]`。配置 `client_ca` 后必须显式配置 `[clients.NAME]`，仅通过 CA 验证不会授予服务权限。每个命名客户端使用其公开叶证书（不是私钥）与权限列表；可由多个设备共用。未列出的证书、错误证书、越权服务一律拒绝。显式空的 `[clients]` 表拒绝所有客户端；省略整个权限表时配置客户端 CA 会直接报错。更新叶证书需同步更新授权配置。

固定目标可在受信网络显式选择无客户端认证的 TLS 或明文；此时所有未指定主动发布 peers 的本地服务供能连入该入口的对端访问，并不具备逐客户端授权。明确发布给主动远端的服务不会因此自动开放给无认证的入站连接。任意 TCP 目标和反向注册不允许无客户端认证。监听公网业务端口需确保真实后端也具备相应访问控制。证书和私钥路径相对配置文件，也支持绝对路径。私钥和密码不得提交版本库。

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

库默认值 → `[defaults]` → `[listen.tuning]` 或 `[peers.NAME.tuning]` → 主动端局部业务配置（`[forwards.NAME.tuning]` / 发布至指定 peers 的 `[services.NAME.tuning]`）。只需要填写被覆盖的字段。接收端共享入口调优，业务级调优只作用于主动端。两端使用各自发送预算。

| 调优字段 | 默认值与含义 |
| --- | --- |
| `rate_mbps` | `"auto"` 为 Smart Brutal（ACK/SACK 实收载荷估计，按近期实际 IP 层发送成本换算发包预算）；正整数为固定 IP 层总发包目标，包含正常重传、副本与协议头，不是实收速率 |
| `cold_start_mbps` | 40，无已知路径历史时起步速率，不限制上探 |
| `window_gain` | 2.0，拥塞窗口相对 BDP 倍率（0.5–10.0，精度 0.1） |
| `receive_mib` / `send_mib` | 256 / 128，每连接 TCP 收发缓存，MiB |
| `h2_receive_mib` | 自动跟随 TCP 接收缓存；显式设置可覆盖 H2 流与连接窗口，MiB |
| `controlled_span_mib` | 自动，根据收发缓存计算；逻辑发送跨度，不额外分配等额载荷内存 |
| `phase_pacing` | true，相位发包调度 |
| `repair_copies` | true，第二次及以后普通重传附加副本 |
| `repair_target_ppm` | 10（十万分之一），基于反馈丢包估计的整组失败概率目标 |
| `repair_spacing_ms` | 8，副本间隔（1–100 ms） |
| `repair_max_extra` | 5，额外副本最多 1–5 份，不包含正常重传 |
| `nagle` | false，小包默认不等待 |
| `timeout_secs` | 60，TCP 超时，0 关闭超时 |

副本目标采用独立丢包近似；当上限不足以满足目标时优先遵守配置的副本上限，不保证达到该概率。所有设置均应用于正式 qtcp socket，不是测试脚本参数。客户端 TCP 模式为每条业务连接应用最终配置；H2 模式只在新建底层会话时应用该配置。同一远端、相同配置的服务和访问入口共享会话速率，不是每个流一份速率。若不提供任何调优字段，完整使用默认档。历史带宽仍由库自动维护。速率统一写在调优表中。

## 配置参考

| 字段 | 含义 |
| --- | --- |
| endpoint `protocol` / `port` | 必填，隧道协议及 qtcp 网络端口 |
| peer `peer` | 必填，对端 IPv4 或 IPv6 地址 |
| listen `peer` | 可选，限定来访来源 IP |
| endpoint `max_connections` | 底层 qtcp 连接数，默认 8，不是 H2 CONNECT 流数 |
| endpoint `interface` / `local_ip` | 主动端按路由识别；监听端默认全本机 IPv4，可指定 `::` 为全部本机 IPv6 |
| endpoint `manage_firewall` | 默认 true；false 表示自行隔离系统 TCP |
| `services.NAME.target` | 发布本机固定后端 |
| `services.NAME.peers` | 显式发布到指定主动连接远端；缺省不主动发布 |
| `services.NAME.dynamic` | true：H2 任意目标服务，只用于接受端 |
| `services.NAME.reverse_pool` | 主动发布时的待用连接/流数量，默认 1 |
| `forwards.NAME.listen` | 本机业务监听地址 |
| `forwards.NAME.peer` / `forwards.NAME.client` | 二选一，访问指定远端服务端或来访客户端 |
| `forwards.NAME.service` | 必填，对端发布的服务名 |
| `forwards.NAME.dynamic` | true：H2 SOCKS5 CONNECT 任意目标（主动端） |
| `clients.NAME.cert` / `clients.NAME.services` | 客户端公开叶证书及明确允许访问的本地服务 |

## 实验与兼容

旧的显式命令继续支持，用于已有自动化或隔离测试，旧命令模式不自动管理防火墙，调用方继续负责内核 TCP 的隔离：

```text
qtcp_tunnel tcp|h2 dial|accept interface local-ip peer-ip qtcp-port loopback-app:port [TLS_ARGS]
```

[独立网络命名空间实验步骤](TUNNELS-LAB.md)、模拟丢包、限速、延迟等只属于实验拓扑，不是实际部署的前置步骤。可在实验命名空间里以 TOML 启动，自动隔离该命名空间中的内核 TCP。旧命令仅适用于不使用客户端证书认证的隔离实验；mTLS 必须用 TOML 命名授权。旧命令的 `QTCP_BRUTAL_BPS` 环境变量仍支持；TOML 在 `[defaults]`、`[listen.tuning]`、`[peers.NAME.tuning]` 或主动端业务调优表中设置 `rate_mbps`。

两种模式共用 qtcp 数据面、收发缓存、Smart Brutal、TLS 配置与连接管理。历史带宽由库自动共享和持久化，H2 默认接收窗口跟随实际配置的 TCP 接收缓存（默认 256 MiB），也可显式覆盖。H2 本地编码队列 4 MiB、DATA 帧最大 64 KiB、读取批量 256 KiB。Tokio 适配层直接使用库的 `send_slices()`、`unsent_bytes()`、`receive_window_update_due()`，设备线程在应用等待时使用 `Interface::poll_cooperative()`。明文 TCP 直接将 qtcp 接收缓存写入应用 TCP socket，保留背压和半关闭语义。核心库不依赖 TLS、SOCKS5 或 H2。

## 代码结构

- `qtcp_tunnel.rs`：唯一入口与两端连接管理。
- `tunnel/config.rs`：TOML 配置、系统路由识别和旧命令兼容。
- `tunnel/firewall.rs`：精确连接的内核 TCP 隔离与清理。
- `tunnel/qtcp_stream.rs`：统一的 qtcp 异步数据面。
- `tunnel/tls_config.rs`：TLS 1.3 配置。
- `tunnel/services.rs`：命名映射和服务名选择协议。
- `tunnel/reverse.rs`：反向注册与本地业务连接分配。
- `tunnel/permissions.rs`：客户端叶证书身份与服务授权。
- `tunnel/http2.rs`、`tunnel/socks5.rs`：CONNECT、流量控制和本地请求适配。

### Experimental Linux kernel pacing

专用测试 Ethernet 链路可通过 `QTCP_NATIVE_LINK_GSO=1` 显式选择原生 GSO；库自动根据内核路由及邻居表识别源 MAC 和下一跳，不需手填，各种不适用路径或发送失败会回退原路由发送。它走 AF_PACKET 链路层发送而不是普通 IPv4 OUTPUT，必须确认链路和安全策略允许，不适合直接替换一般公网路由模式。默认仍是正常 IP 路由；IPv6 使用软件分段批量发送，原生链路 GSO 实验仅支持 IPv4。设置 `QTCP_TX_STATS=1` 可以只读查看发送缓冲容量、批次、重试和丢弃等设备统计，不改变发送策略。Pacing 的 `idle_by_gate` 按进入空闲时的原因累计未使用微秒：发送队列空、两个窗口同时耗尽、拥塞窗口、接收窗口、重传记录空间不足、其他；其中 `rto_idle_us` 单独统计进入等待 RTO 队首确认时开始的空闲时间，属于上述空闲时间的子集；`rx_queue` 报告 Linux AF_PACKET 实际接收缓存及累积内核丢弃计数（不等同于 TCP 接收窗口）。诊断不改变发送预算。原有 `QTCP_NATIVE_LINK_GSO_NEXT_HOP=<下一跳MAC>` 仅用于明确指定专用链路。

H2 心跳在 PONG 尚未到达但持续收到入站数据时不会中断活跃连接；无入站进展仍按原来的 10 秒静默预算关闭。`QTCP_H2_HEARTBEAT_STATS=1` 可记录因实际入站进展继续等待 PONG 的事件。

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

This is an experimental backend, not the default; throughput and CPU
benefits depend on the workload and kernel.
