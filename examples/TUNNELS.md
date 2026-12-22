# qtcp Tunnel 示例

一个程序，两种协议模式，均使用 qtcp 数据面：

| 模式 | 作用 | 默认 TLS |
| --- | --- | --- |
| `tcp` | 固定目标透明字节流 | 关闭，可启用 TLS 1.3 |
| `h2` | HTTP/2 CONNECT；固定映射或由客户端逐连接指定 TCP 目标 | TLS 1.3；任意目标模式必须使用双向 TLS |

## 快速开始

在 Linux 构建一次：

```sh
cargo build --release --example qtcp_tunnel --features phy-linux-tcp
```

复制对应的 [TOML 示例配置](tunnel/configs/)，客户端填写服务端 IPv4 地址，按需配置证书；服务端无需提前获知客户端地址。把二进制和本端配置放到各自机器上；**每端只需一条启动命令**：

```sh
sudo ./qtcp_tunnel -c accept.toml
```

```sh
sudo ./qtcp_tunnel -c dial.toml
```

也能用 `--config`；无参数时读取当前目录下的 `qtcp.toml`。默认根据对端 IPv4 的系统路由识别网卡和本端源地址，自动安装仅隔离本端 qtcp 专用端口（客户端匹配服务器及源端口池；服务端如配置 peer 则限定来源）的 INPUT 规则，防止系统 TCP 争抢这些报文。无需手工配置命名空间、iptables 或网卡卸载。需要 Linux、iproute2、iptables 及 CAP_NET_RAW / CAP_NET_ADMIN（通常直接 sudo）。正常退出，包括 SIGTERM/SIGINT，自动删除自己的规则。若强制 SIGKILL，可能留下带 `qtcp-tunnel-<pid>` 注释的精确规则，管理员可按该注释检查清理。不会修改全局防火墙策略、路由、qdisc 或 sysctl。

客户端必须填写服务端 IPv4；服务端默认接受不同来源的 IPv4 连接，客户端公网地址变化后可直接建立新连接。仅当确实需要限制固定来源时，服务端才设置 peer（NAT 时为实际看到的公网源地址）。两端统一 `port`，默认 41000；该专用 TCP 端口不可与系统 TCP 服务重叠。

## 以服务名定义多个端口映射

参考常见隧道的命名服务模型：一份配置、一个 qtcp 网络入口、多个本地应用端口。两端按相同的服务名匹配，不必为每个后端单独开放 qtcp 端口。

接收端 `accept.toml`：

```toml
protocol = "tcp"
mode = "accept"
# port = 41000

[services.web]
target = "127.0.0.1:8080"

[services.ssh]
target = "127.0.0.1:22"
```

发起端 `dial.toml`：

```toml
protocol = "tcp"
mode = "dial"
peer = "192.0.2.1"
# port = 41000

[services.web]
listen = "127.0.0.1:18080"

[services.ssh]
listen = "127.0.0.1:10022"
```

一个本地端口对应一个命名服务。TCP 命名模式在每条 qtcp 连接开头递交服务名，不等待额外往返；接收端选择固定目标后只转发原始应用字节。H2 通过 CONNECT 的服务名请求头选择服务。未知或错配服务不会回退到其他目标。服务名不是身份认证；跨公共网络建议按需启用 TLS（任意目标必须 mTLS），TCP 固定端口映射在可信环境仍可明文。单服务旧的顶层 `target` / `listen` 配置保持兼容、不增加服务名开销。

现成的完整注释模板：[tcp-accept.toml](tunnel/configs/tcp-accept.toml)、[tcp-dial.toml](tunnel/configs/tcp-dial.toml)。

## H2：固定映射与任意 TCP 目标混用

接收端 [h2-accept.toml](tunnel/configs/h2-accept.toml) 和发起端 [h2-dial.toml](tunnel/configs/h2-dial.toml) 既有 `web`、`ssh` 固定服务，也有 `proxy` 任意出站服务。例如：

```toml
# 接收端
[services.web]
target = "127.0.0.1:8080"

[services.proxy]
dynamic = true
```

```toml
# 发起端
[services.web]
listen = "127.0.0.1:18080"

[services.proxy]
dynamic = true
listen = "127.0.0.1:1080"
```

`proxy` 的客户端在标准 SOCKS5 请求中指定域名、IPv4 或 IPv6 和端口；程序将其作为 HTTP/2 CONNECT authority 发送，服务端解析和连接目的地址。只有远端确认成功后才返回 SOCKS5 成功；连接失败则返回错误，支持两个方向的半关闭。此模式仍使用 qtcp，而非操作系统 TCP，作为两端间的传输层。支持 TCP CONNECT，不支持 SOCKS5 UDP ASSOCIATE 或 BIND。H2 的每条本地 TCP 连接使用独立 CONNECT 流，但相同调优配置的流共享长连接。

如果有任意出站服务，整个 H2 入口必须使用双向 TLS 1.3，请使用专用客户端 CA，只签发给受信客户端。SOCKS5 示例仅监听回环；需要局域网入口时，显式修改对应服务的 `listen`，并配置 `[services.NAME.socks5]` 用户名、密码。SOCKS5 本地认证不加密局域网流量；两端间数据由 TLS 加密认证。不得把证书私钥、认证密码提交仓库；本地含密码的 TOML 配置建议设置为仅所有者可读取（0600）。

一个 accept 可同时接收不同 IPv4 来源的连接，客户端公网地址变化后无需修改服务端。各来源沿各自系统路由发送并独立学习带宽历史。

## 一个客户端连接多个服务端

以 [multi-dial.toml](tunnel/configs/multi-dial.toml) 为模板，将各远端入口放入 `[connections.NAME]`，在每个入口的 `[connections.NAME.services.SERVICE]` 中配置命名映射。例如：

```toml
[connections.site_a]
protocol = "tcp"
mode = "dial"
peer = "192.0.2.1"

[connections.site_a.services.web]
listen = "127.0.0.1:18080"

[connections.site_b]
protocol = "tcp"
mode = "dial"
peer = "198.51.100.1"

[connections.site_b.services.web]
listen = "127.0.0.1:28080"
```

这里两个 `web` 分别匹配各自服务端的 `[services.web]`，不发生冲突；本地监听地址应不同。不同连接组可以使用不同协议、端口、TLS 证书、固定发包预算；每组只有一个 qtcp 数据面和自己的路径历史，并且在该组内共享端点与 TLS 配置，客户端服务可单独覆盖调优参数。也可配置多个 `mode = "accept"` 的独立入口。单组时仍可使用原来的顶层配置，不必写 `connections`。普通服务连接失败不会使其他端点的服务停止；不合法的整体配置或入口启动错误会明确报错，避免部分监听造成误判。

服务端同一个入口可接受多个客户端程序，客户端可配置服务端所声明服务的任意子集。所有客户端使用同一名称映射表；服务名本身不是权限凭据。可通过下面的客户端授权表限定每个身份可访问的服务。

## 客户端证书身份与逐服务权限

TCP 和 H2 均支持基于 mTLS 的客户端权限。服务端的 `[tls]` 必须包含服务端证书、私钥和 `client_ca`，并定义命名服务。随后在同一连接组中配置：

```toml
[clients.workstation]
cert = "workstation.pem"   # 客户端公开叶证书，不是私钥
services = ["web", "ssh"]

[clients.laptop]
cert = "laptop.pem"
services = ["web"]
```

客户端只需在自己的 `[tls]` 中配置相应的证书和私钥；不需要传递用户名或配置源 IP。服务端先按 CA 验证证书链和私钥持有证明，再比对客户端实际提交的叶证书。证书文件路径相对于服务端配置文件。多连接组使用 `[connections.NAME.clients.workstation]`。每张叶证书只允许绑定一个身份；CA 证书不能代替客户端叶证书。更新证书时需同步更新服务端授权表并重启示例程序。

启用 `clients` 后，未列出的证书（即使同 CA 签发）也会被拒绝；只有列出的服务名被授权。H2 对越权服务返回 403，TCP 关闭连接，均不会连接后端。空服务列表不授予任何权限；显式空的 `[clients]` 表拒绝所有客户端。完全省略 `clients` 则保持此前的 CA 认证行为（适用于管理独立专用 CA 的部署）。任意目标服务具有访问服务端网络的能力，仅应授权给可信客户端。


## H2 多路复用

客户端首次访问时建立 qtcp + TLS + H2 会话，之后重复使用。每条业务 TCP 连接使用独立的 HTTP/2 CONNECT stream，因此不必重复进行 TCP/TLS 握手。同一连接组中有效调优配置完全相同的服务共享一个会话；不同配置建立独立会话。H2 会话中的所有流共享底层发送预算和拥塞控制，丢包也可能造成共享 TCP 字节流的队首阻塞。TCP 模式仍为每条业务连接独立建连。

会话在空闲时发送 H2 PING，断开后下一次 CONNECT 自动重建；正在中断的业务流不会被透明重放。 `max_connections` 约束的是 qtcp 连接数，而不是 H2 并发 CONNECT 流数。

## 双向映射（反向内网穿透）

同一入口可以同时定义正向和反向服务。反向连接始终由客户端主动发起，适用于客户端在 NAT 后、服务端无法向客户端发起 TCP 连接的情形。

服务端：

```toml
[services.home_ssh]
reverse = true
listen = "127.0.0.1:10022"

[clients.workstation]
cert = "workstation.pem"
services = ["web"]              # 客户端可访问的服务端服务
reverse_services = ["home_ssh"] # 客户端可以注册到服务端监听端口的反向服务
```

客户端：

```toml
[services.home_ssh]
reverse = true
target = "127.0.0.1:22"
# reverse_pool = 1
```

反向映射必须双向 TLS。客户端的固定 `target` 决定授权服务端访问的本地服务；服务端的固定 `listen` 决定发布地址。服务端的 `reverse_services` 列表仅授权相应客户端注册发布端口，防止其他客户端冒名占用；它不是服务端访问客户端任意目标的权限。正向访问使用独立的 `services` 列表，两个列表都默认空。服务端业务监听地址默认由配置明确指定；监听公网地址会公开该服务的本地端口，需要后端自身访问控制。一个反向服务名可允许多个客户端注册，服务端将新业务连接交给一个可用的、已授权的注册者。若希望访问某一台确定的客户端，应给它独立服务名。

TCP 反向映射维持待用 qtcp/TLS 连接，服务端接受业务连接后取用其中一条，客户端连接本地后端并自动补充下一条待用连接。H2 则在已有会话上维持待用 CONNECT 流，新的业务流无需底层重新握手。 `reverse_pool` 可按需增加待用数量；TCP 待用连接计入入口的 `max_connections`，H2 待用流不额外占用 qtcp 连接。无客户端在线时，服务端本地连接最多等待现有的 10 秒建连超时。反向服务经过固定目标映射，不接受远端任意指定客户端内网地址。

## 调优参数继承

以下是发起端的多连接组示例。库默认值 → 全局 `[defaults]` → 连接组 `[connections.NAME.tuning]` → 发起端服务 `[connections.NAME.services.NAME.tuning]`，后一级只覆盖明确填写的字段。单连接组配置使用 `[tuning]` 和 `[services.NAME.tuning]`。接收端仅配置全局与入口级调优，不能配置服务级调优，因为它在 TCP 握手前尚不知道请求的服务。两端调优独立，各自发送方向由自己的速率配置控制。

```toml
[defaults]
rate_mbps = "auto"
receive_mib = 256
send_mib = 128

[connections.site_a]
protocol = "tcp"
mode = "dial"
peer = "192.0.2.1"

[connections.site_a.tuning]
rate_mbps = 250

[connections.site_a.services.web]
listen = "127.0.0.1:18080"

[connections.site_a.services.ssh]
listen = "127.0.0.1:10022"

[connections.site_a.services.ssh.tuning]
rate_mbps = "auto"       # 仅 SSH 恢复自动调速
receive_mib = 16
send_mib = 16
```

| 调优字段 | 默认值与含义 |
| --- | --- |
| `rate_mbps` | `"auto"` 为 Smart Brutal；正整数为固定 IP 层总发包目标，包含正常重传、副本与协议头，不是实收速率 |
| `cold_start_mbps` | 40，无已知路径历史时起步速率，不限制上探 |
| `window_gain` | 2.0，拥塞窗口相对 BDP 倍率（0.5–10.0，精度 0.1） |
| `receive_mib` / `send_mib` | 256 / 128，每连接 TCP 收发缓存，MiB |
| `h2_receive_mib` | 自动跟随 TCP 接收缓存；显式设置可覆盖 H2 流与连接窗口，MiB |
| `controlled_sack` | true，双方协商通过才使用不可撤销 SACK |
| `controlled_span_mib` | 自动，根据收发缓存计算；逻辑发送跨度，不额外分配等额载荷内存 |
| `phase_pacing` | true，相位发包调度 |
| `repair_copies` | true，第二次及以后普通重传附加副本 |
| `repair_target_ppm` | 10（十万分之一），基于反馈丢包估计的整组失败概率目标 |
| `repair_spacing_ms` | 8，副本间隔（1–100 ms） |
| `repair_max_extra` | 5，额外副本最多 1–5 份，不包含正常重传 |
| `nagle` | false，小包默认不等待 |
| `timeout_secs` | 60，TCP 超时，0 关闭超时 |

副本目标采用独立丢包近似；当上限不足以满足目标时优先遵守配置的副本上限，不保证达到该概率。所有设置均应用于正式 qtcp socket，不是测试脚本参数。客户端 TCP 模式为每条业务连接应用最终配置；H2 模式只在新建底层会话时应用该配置。相同配置的服务共享会话速率，不是每个流一份速率。若不提供任何调优字段，完整使用默认档。历史带宽仍由库自动维护。速率统一写在调优表中。

## 配置参考

| 字段 | 默认 / 用途 |
| --- | --- |
| `protocol` | 必填，`tcp` 或 `h2` |
| `mode` | 必填，`dial` 或 `accept` |
| `peer` | dial 必填服务器 IPv4；accept 默认任意来源，可选固定来源 |
| `port` | 41000，qtcp 专用端口 |
| `services.NAME.listen` | dial 每个服务本地 TCP 监听地址 |
| `services.NAME.target` | 固定 accept 后端地址，任意目标模式不填 |
| `services.NAME.dynamic` | false，true 为 H2 CONNECT 任意目标 |
| `max_connections` | 8，底层 qtcp 连接数；H2 中不等于业务流数 |
| `services.NAME.reverse` | false，true 表示反向映射：accept 监听、dial 连接本地目标 |
| `services.NAME.reverse_pool` | 1，dial 端每个反向服务的待用连接（TCP）或待用流（H2）数量 |
| `interface` / `local_ip` | 可选，多网卡环境覆盖系统路由自动识别 |
| `manage_firewall` | true；false 表示调用方已自行隔离所选 TCP 流，程序不修改防火墙 |
| `[services.NAME.socks5]` | 可选本地认证，仅 H2 任意目标 dial 支持 |

每条服务的 `listen` / `target` / `dynamic` 放在自己的命名表，TLS 和最大并发数放在对应入口，共用同一个 qtcp 网络端口。旧单服务配置可以省略 `services` 表、直接在顶层填写这些映射字段。TLS 参数放入 `[tls]`。H2 默认启用、有 TLS 的 TCP 必须实际提供对应凭据。路径相对当前配置文件所在目录。

| 角色 | 必填 TLS 字段 | 双向认证追加 |
| --- | --- | --- |
| accept | `cert`、`key` | `client_ca` |
| dial | `ca`、`server_name` | `cert`、`key` |

`[tls] enabled = false` 只允许固定映射的明确明文模式。任意目标不接受 h2c 或仅服务端认证。

## 实验与兼容

旧的显式命令继续支持，用于已有自动化或隔离测试，旧命令模式不自动管理防火墙，调用方继续负责内核 TCP 的隔离：

```text
qtcp_tunnel tcp|h2 dial|accept interface local-ipv4 peer-ipv4 qtcp-port loopback-app:port [TLS_ARGS]
```

[独立网络命名空间实验步骤](TUNNELS-LAB.md)、模拟丢包、限速、延迟等只属于实验拓扑，不是实际部署的前置步骤。可在实验命名空间里以 TOML 启动，自动隔离该命名空间中的内核 TCP。旧命令的 `QTCP_BRUTAL_BPS` 环境变量仍支持；TOML 使用 `[tuning]` 中的 `rate_mbps`。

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

专用测试 Ethernet 链路可通过 `QTCP_NATIVE_LINK_GSO=1` 显式选择原生 GSO；库自动根据内核路由及邻居表识别源 MAC 和下一跳，不需手填，各种不适用路径或发送失败会回退原路由发送。它走 AF_PACKET 链路层发送而不是普通 IPv4 OUTPUT，必须确认链路和安全策略允许，不适合直接替换一般公网路由模式。默认仍是正常 IPv4 路由。设置 `QTCP_TX_STATS=1` 可以只读查看发送缓冲容量、批次、重试和丢弃等设备统计，不改变发送策略。Pacing 的 `idle_by_gate` 按进入空闲时的原因累计未使用微秒：发送队列空、两个窗口同时耗尽、拥塞窗口、接收窗口、重传记录空间不足、其他；其中 `rto_idle_us` 单独统计进入等待 RTO 队首确认时开始的空闲时间，属于上述空闲时间的子集；`rx_queue` 报告 Linux AF_PACKET 实际接收缓存及累积内核丢弃计数（不等同于 TCP 接收窗口）。诊断不改变发送预算。原有 `QTCP_NATIVE_LINK_GSO_NEXT_HOP=<下一跳MAC>` 仅用于明确指定专用链路。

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
