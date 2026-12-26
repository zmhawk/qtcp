# qtcp + EasyTier（Linux 示例）

使用 EasyTier 原生组网实例，直接将 qtcp 的异步字节流接入 EasyTier 自己的 TCP 帧协议和 PeerManager。无需修改或 fork EasyTier，也不通过本地内核 TCP 套接字中转。

`Cargo.toml` 使用固定 EasyTier Git 提交作为依赖。EasyTier 仍使用自身的原版 smoltcp；只有独立注册的 qtcp 连接使用本项目。此目录是独立 Cargo 工程，不增加 qtcp 库的依赖，也不影响原有隧道示例。

## 构建

需要 Linux、Rust 1.95 或更新版本、C 编译工具链、`protoc`、iproute2、iptables，以及 TUN 设备。运行需要 CAP_NET_RAW 与 CAP_NET_ADMIN（或在受控环境中使用 sudo）。

```bash
cd examples/easytier
cargo build --release --locked
```

## 使用 qtcp 链路

复用各节点现有的 EasyTier TOML（虚拟地址、网络身份、认证等保持原有配置）。本示例额外接收一份 qtcp 链路 TOML，启动命令如下：

```bash
sudo ./target/release/qtcp-easytier /path/to/easytier.toml /path/to/qtcp.toml
```

若只使用 qtcp 组网，移除原生 TCP/UDP 链路，并关闭 EasyTier 原生打洞；EasyTier 的安全模式与加密仍应启用。qtcp 端口不可与现有内核 TCP 服务冲突。

**监听端的 qtcp.toml：**

```toml
[defaults]
fec_key = "<openssl rand -hex 32 生成的密钥>"

[[listen]]
local_ip = "192.0.2.1"
port = 41000
```

**连接端的 qtcp.toml：**

```toml
[defaults]
fec_key = "<与监听端相同的密钥>"

[[peers]]
peer = "192.0.2.1"
port = 41000
```

地址须替换为实际底层网络地址，而非 EasyTier 虚拟 IP。两端使用相同的 FEC 密钥（独立于 EasyTier 网络密码）。默认自动探速、传统 SACK、重传 FEC 和纯内存；不需要额外调优。启动后使用原有 EasyTier 虚拟 IP 通信。

`[[listen]]` 与 `[[peers]]` 可以配置多条链路。可指定 `interface`、`local_ip`、`max_connections`，或通过 `tuning` 覆盖默认 qtcp 参数；连接端源地址与接口缺省按 Linux 路由选择。配置参数见 [qtcp 配置说明](../../CONFIGURATION.md)。程序管理限定 qtcp 元组的 INPUT 规则，正常退出时清理。

## 自动 NAT 打洞

两台 NAT 后节点都通过 `[[peers]]` 连接同一个可达的 qtcp 中继。各使用自己的 EasyTier 配置及相同网络身份，并在各自 qtcp TOML 增加：

```toml
[punch]
stun_server = "192.0.2.1:3478"
```

若由中继提供 TCP STUN 反射服务，在中继 qtcp TOML 最前面（任何 TOML 表之前）增加：

```toml
stun_listen = "192.0.2.1:3478"
```

中继的 qtcp 端口和 TCP STUN 端口须可达。也可复用已有可达的 TCP STUN 服务。省略 `[punch]` 则不尝试打洞。

示例通过 EasyTier 路由表发现仅经中继可达的节点，协商 TCP 映射并同时打开 qtcp 直连；成功后由 EasyTier 选择直连，失败则保留中继。无需逐个配置新节点地址。支持允许 TCP 同时打开、映射稳定的 NAT，不保证穿透所有 NAT 或防火墙。

## 当前边界

EasyTier 上游目前未在通用 URL 校验器中开放任意自定义 scheme；这个示例通过公开的 `create_native_instance`、`TcpTunnelUpgrader`、`PeerManager::add_client_tunnel / add_tunnel_as_server` 接口显式注册连接，管理元数据标记为 `qtcp`。因此 qtcp 地址放在独立链路 TOML 中，而不是原生 EasyTier 的 `[[peer]]` 中。

示例中的 qtcp 链路负责可靠传输；EasyTier 的 Noise 握手、认证、加密、路由与组网照常工作，不额外叠加 TLS。主动端断开后自动重连。仅使用 qtcp 链路时可关闭原生 UDP/TCP 打洞，通过 `[punch]` 启用 qtcp 自动直连。当前不注册 EasyTier CLI 的自定义 URL 协议。需要时仍可在 EasyTier 配置中显式使用它的原生传输。

## 验收

`cargo test --locked` 运行 Linux 单元测试。另有 `tests/nat-smoke.sh`，需在独立的、无外部网络的特权 Linux 容器中执行（容器预装 iproute2、iptables、iputils、Python 3，`QTCP_BIN` 指向 Linux 示例二进制）。分别执行 `direct`、`fallback` 两种模式，验证双 NAT 直连、中继断开后的数据完整性，以及打洞失败时的中继回退。脚本拒绝在已有网卡或网络命名空间的环境执行。

### Linux 发送路径

默认自动使用 Native GSO，按实际路由及邻居状态回退普通 IP 发送；无需额外配置。直接链路层发送绕过宿主 IP OUTPUT / POSTROUTING（含本机 NAT）。若依赖这些宿主规则，可在 qtcp 链路配置的 `[defaults]` 中设置 `native_gso = false`，也可按链路或打洞 tuning 覆盖。不会修改宿主路由或 qdisc。

### 对照测试

`qtcp-easytier <easytier.toml> --native-only` 启动同一版本的原生 EasyTier 实例，显式配置原生监听/对端，不创建 qtcp 链路。用于仅替换外层传输的[端到端性能对照](../../tools/benchmark/README.md)。`--print-default-buffers` 输出编译后二进制实际默认名义发送/接收容量，便于公平配置 Linux 对照。
