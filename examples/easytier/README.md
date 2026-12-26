# qtcp + EasyTier（Linux）

## 构建

```bash
cd examples/easytier
./build.sh
```

构建时自动检出固定版本的 EasyTier 并应用本例补丁。

## 使用

在原 EasyTier 配置中，将需要使用 qtcp 的监听地址和 peer 地址的协议改为 `qtcp://`。

监听端：

```toml
listeners = ["qtcp://0.0.0.0:41000"]
```

连接端：

```toml
[[peer]]
uri = "qtcp://192.0.2.1:41000"
```

启动：

```bash
sudo ./target/release/qtcp-easytier /path/to/easytier.toml
```
