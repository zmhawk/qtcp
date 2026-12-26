# qtcp + EasyTier（Linux 示例）

使用 EasyTier 原生组网实例，直接将 qtcp 的异步字节流接入 EasyTier 自己的 TCP 帧协议和 PeerManager。无需修改或 fork EasyTier，也不通过本地内核 TCP 套接字中转。

`Cargo.toml` 使用固定 EasyTier Git 提交作为依赖。EasyTier 仍使用自身的原版 smoltcp；只有独立注册的 qtcp 连接使用本项目。此目录是独立 Cargo 工程，不增加 qtcp 库的依赖，也不影响原有隧道示例。

## 构建

需要 Linux、Rust 1.95 或更新版本、C 编译工具链、`protoc`、iproute2、iptables，以及 TUN 设备。运行需要 CAP_NET_RAW 与 CAP_NET_ADMIN（或在受控环境中使用 sudo）。

```bash
cd examples/easytier
cargo build --release --locked
```

## 两节点组网

从 `config/` 复制各自的 EasyTier 配置和 qtcp 链路配置。在两台设备的配置中：

- 将 `network_secret` 替换为同一高熵私密值，用于 EasyTier 的认证。启用 `secure_mode` 和加密。
- 将 `fec_key` 替换为两端相同的独立 32 字节密钥（`openssl rand -hex 32`）。默认使用传统 SACK、重传 FEC 和纯内存；也可两端显式设 `fec_enabled = false`。
- 将示例中的 `192.0.2.1` 替换为 A 的实际底层 IP（不是虚拟网 IP）。B 主动连接 A 的 qtcp 端口。
- EasyTier 虚拟网 IP 使用不同地址，例中为 `10.77.0.1/24`、`10.77.0.2/24`。

在 A 上运行：

```bash
sudo ./target/release/qtcp-easytier config/node-a.toml config/links-a.toml
```

在 B 上运行：

```bash
sudo ./target/release/qtcp-easytier config/node-b.toml config/links-b.toml
ping 10.77.0.1
```

如果项目的 Cargo 配置指定了外部 target-dir，请使用 Cargo 输出的实际二进制路径，或构建时指定 `--target-dir target`。

`[[listen]]` 和 `[[peers]]` 支持多条链路，可各自设置接口、源 IP、端口、连接数和 `[...tuning]` 覆盖。源地址与接口缺省使用 Linux 路由查询；IPv4、IPv6 可分别指定监听地址。程序管理限定 qtcp 元组的 INPUT 规则，正常退出时清理。请勿在已有内核 TCP 服务的相同端口上同时运行。

## 自动 NAT 打洞与中继回退

若 A、B 都在 NAT 后面，先运行一台两端均可访问的 qtcp 中继。三台使用同一 EasyTier 网络身份及 FEC 密钥：

- 中继：`node-relay.toml` + `links-punch-relay.toml`。
- A、B：分别使用 `node-a.toml` / `node-b.toml`，链路配置均使用 `links-punch-client.toml`。
- 将示例中的 `192.0.2.1` 换成中继真实底层地址；中继需要可达的 TCP 41000（qtcp）及 3478（TCP STUN）端口。也可使用已有可达的 TCP STUN 服务，省略中继配置中的 `stun_listen`。

示例从 EasyTier 路由表自动发现仅通过中继可达的节点，通过现有认证组网交换 TCP STUN 映射地址，两端在固定源端口上同时打开 qtcp。成功后由 EasyTier 路由选择直连；失败时保留原中继，不影响已有连接。打洞设置在 `[punch]`，未配置则不尝试。无需为每个新节点手动配置对端地址。

支持允许 TCP 同时打开且映射稳定的 NAT，不保证穿透对称 NAT、禁止 TCP 打洞的防火墙或所有运营商网络。自动发现和协调不要求修改 EasyTier 上游；独立 RPC 域避免与其原生 TCP 打洞混淆。

## 当前边界

EasyTier 上游目前未在通用 URL 校验器中开放任意自定义 scheme；这个示例通过公开的 `create_native_instance`、`TcpTunnelUpgrader`、`PeerManager::add_client_tunnel / add_tunnel_as_server` 接口显式注册连接，管理元数据标记为 `qtcp`。因此 qtcp 地址放在独立链路 TOML 中，而不是原生 EasyTier 的 `[[peer]]` 中。

示例中的 qtcp 链路负责可靠传输；EasyTier 的 Noise 握手、认证、加密、路由与组网照常工作，不额外叠加 TLS。主动端断开后自动重连。示例配置关闭原生 UDP/TCP 打洞，以便组网链路只使用 qtcp；需要时可通过 `[punch]` 启用 qtcp 自动直连。当前不注册 EasyTier CLI 的自定义 URL 协议。需要时仍可在 EasyTier 配置中显式使用它的原生传输。

## 验收

`cargo test --locked` 运行 Linux 单元测试。另有 `tests/nat-smoke.sh`，需在独立的、无外部网络的特权 Linux 容器中执行（容器预装 iproute2、iptables、iputils、Python 3，`QTCP_BIN` 指向 Linux 示例二进制）。分别执行 `direct`、`fallback` 两种模式，验证双 NAT 直连、中继断开后的数据完整性，以及打洞失败时的中继回退。脚本拒绝在已有网卡或网络命名空间的环境执行。

### Linux 发送路径

默认自动使用 Native GSO，按实际路由及邻居状态回退普通 IP 发送；无需额外配置。直接链路层发送绕过宿主 IP OUTPUT / POSTROUTING（含本机 NAT）。若依赖这些宿主规则，可在 qtcp 链路配置的 `[defaults]` 中设置 `native_gso = false`，也可按链路或打洞 tuning 覆盖。不会修改宿主路由或 qdisc。

### 对照测试

`qtcp-easytier <easytier.toml> --native-only` 启动同一版本的原生 EasyTier 实例，显式配置原生监听/对端，不创建 qtcp 链路。用于仅替换外层传输的[端到端性能对照](../../tools/benchmark/README.md)。`--print-default-buffers` 输出编译后二进制实际默认名义发送/接收容量，便于公平配置 Linux 对照。
