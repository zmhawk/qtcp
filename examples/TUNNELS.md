# qtcp Tunnel 示例

一个程序 `qtcp_tunnel`，两种固定目标转发模式：

| 模式 | 网络数据面 | 默认 TLS |
| --- | --- | --- |
| `tcp` | 透明字节流直接走 qtcp | 关闭，可用 `--tls` 启用 |
| `h2` | [HTTP/2 CONNECT](https://www.rfc-editor.org/rfc/rfc9113.html#section-8.5) → TLS → qtcp | TLS 1.3，ALPN 必须为 `h2`；仅显式 `--h2c` 时关闭 |

两种模式共用同一份 qtcp 数据面、收发缓存、Smart Brutal、TLS 配置与连接管理。H2 的 64 MiB 接收窗口属于 HTTP/2 流量控制，不是 qtcp 的窗口。两端之间不经过系统内核 TCP 转发，也不需要额外的中转程序。H2 示例为每条本地连接新建一条 H2 连接，不演示连接复用。

**仅用于可信隔离实验。** 示例的本地应用端与固定后端使用回环地址；不提供任意目标代理。未启用 TLS 时不加密，仅启用服务端证书时不认证客户端；不适合直接暴露在不可信网络。涉及身份认证的场景应使用双向 TLS 并按需限制访问。核心库不依赖 TLS 或 HTTP/2。

## 构建

两个模式都是同一可执行文件，数据面需要 Linux 和 CAP_NET_RAW：

```sh
SMOLTCP_ASSEMBLER_MAX_SEGMENT_COUNT=512 \
  cargo build --release --example qtcp_tunnel --features phy-linux-tcp
```

通用语法：

```text
qtcp_tunnel tcp|h2 dial|accept interface local-ipv4 peer-ipv4 qtcp-port loopback-app:port [TLS_ARGS]
```

`dial` 的最后一个地址是本地应用监听端口；`accept` 中则是固定后端地址。两端选择相同协议与 TLS 模式。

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
sudo ip netns exec qtcp-right target/release/examples/qtcp_tunnel tcp accept qtcp-vr 192.0.2.2 192.0.2.1 41000 127.0.0.1:8080
sudo ip netns exec qtcp-left target/release/examples/qtcp_tunnel tcp dial qtcp-vl 192.0.2.1 192.0.2.2 41000 127.0.0.1:18080
```

```sh
sudo ip netns exec qtcp-left curl --fail --max-time 10 http://127.0.0.1:18080/TUNNELS.md
```

如需 TCP 模式的 TLS，停止原来两个进程，在各自的命令末尾附上：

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

服务端证书参数后追加 `client-ca.pem`，客户端参数尾部追加 `client-chain.pem client-key.pem`。客户端证书须由该 CA 签发并允许客户端认证。证书或私钥不得提交至仓库。

## 代码结构

- `qtcp_tunnel.rs`：唯一入口，统一管理两端、TLS、固定后端和协议模式。
- `tunnel/qtcp_stream.rs`：唯一数据面，直接适配 qtcp socket 为 Tokio 的 `AsyncRead` / `AsyncWrite`。
- `tunnel/tls_config.rs`：共用 TLS 配置。
- `tunnel/http2.rs`：仅负责 HTTP/2 CONNECT 与流量控制。

退出两个隧道进程及本地后端后清理命名空间：`sudo ip netns del qtcp-left`、`sudo ip netns del qtcp-right`。
