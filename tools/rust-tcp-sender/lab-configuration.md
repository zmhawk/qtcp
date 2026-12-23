# Linux 实验发送端配置

主分支的 qtcp 正式性能对照仅使用双端受控的 qtcp；标准 TCP 基线由 Linux 内核独立完成。旧的标准对端兼容、应用能力标记及 BBR 实验臂说明保留于 `experiments/rust-tcp-compat` 分支。

参见 [库接入与配置](../../CONFIGURATION.md) 和 [主分支对照脚本](brutal-lab/compare.sh)。

```sh
sudo env MODES='linux-bbr qtcp-dual-fixed' \
  bash tools/rust-tcp-sender/brutal-lab/compare.sh /path/to/smoltcp-cost /path/outside/repo/results
```

`qtcp-dual` 使用自动档；`qtcp-dual-fixed` 使用固定发包目标。两端都使用不可撤销 SACK，不插入能力标记。测试机已安装并加载 TCP Brutal 时可加入 `linux-brutal`。固定目标的口径是 IP 层总发包预算，并非实收速率；副本和重传消耗同一预算。

实验工具配置由环境变量读取，正式应用则只读自己的配置。旧标记开关和旧的 `controlled_sack` 开关不可继续使用。
