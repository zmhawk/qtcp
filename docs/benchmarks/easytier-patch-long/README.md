# EasyTier 自动探速对照

- 源码：`a9710a82a4b2639b026a4e975330cf098736d0a8`，同一二进制及本地 EasyTier 补丁。
- Linux 7.3.10，i3-8100，2 vCPU，双 veth，正向瓶颈 1 Gbps、RTT 300 ms、MTU 1500，逐包施加损伤。
- 两种传输均使用同一 EasyTier 默认安全模式、MTU 1352 的虚拟网卡和自动卸载选择；内层 TCP 为 CUBIC，外层分别为默认 qtcp（Smart Brutal）和 Linux BBR。发送/接收名义缓冲分别为 128/256 MiB，Linux 按内核双倍记账配置。
- 每轮预热 60 秒、测量 60 秒，种子 9271/9272；结束后完整排空、逐字节校验。12 轮共校验 35,482,697,728 bytes。
- BBR 初始 240 秒总超时，仅完成前三轮；剩余三轮以 900 秒总超时补测，测量窗口和其他条件未变。`bbr.json` 为三个原始记录中已完成的六个唯一场景/种子组合，汇总采用算术均值。原始数据为 `bbr-initial.json`、`bbr-loss-remain.json`、`bbr-harsh-remain.json`。

对照图由统一校验脚本生成：

```sh
python3 tools/benchmark/compare.py docs/benchmarks/easytier-patch-long/qtcp.json docs/benchmarks/easytier-patch-long/bbr.json --svg docs/benchmarks/easytier-patch-long/auto-rate-goodput.svg
```

组网内 TCP 吞吐受外层与内层拥塞控制、队列和虚拟网卡共同影响，不能作为裸协议性能上限。原始 JSON 还包含尾延迟、资源占用和队列计数。
