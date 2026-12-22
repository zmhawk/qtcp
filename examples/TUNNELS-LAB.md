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

mTLS 使用 [TOML 配置](TUNNELS.md#客户端证书身份与逐服务权限)：服务端配置 `[listen.tls]` 和命名客户端 `[clients.NAME]`，客户端配置 `[peers.NAME.tls]`。仅信任客户端 CA 不自动授予任何服务权限。旧的显式命令不提供命名授权，不能用于 mTLS 服务端。证书私钥不得提交至仓库。


退出实验程序及本地后端后清理命名空间：

```sh
sudo ip netns del qtcp-left
sudo ip netns del qtcp-right
```
