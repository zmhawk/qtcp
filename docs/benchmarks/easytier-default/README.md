# EasyTier 自动探速对照

源提交 `6193d52ef505842611b369e84f7305c4e34e4c5b`，EasyTier 固定 Git 版本 `f7d6fc8787a89407ea69a82c8570928bce96fc5f`。同一二进制和测试运行器，只切换外层默认 qtcp Smart Brutal 与 Linux TCP BBR；内层 TCP 均为 CUBIC，均使用 EasyTier 安全模式及加密。

2 vCPU Intel Core i3-8100，Linux 7.3.10，双 veth 逐包 netem；RTT 300 ms，物理 MTU 1500，正向瓶颈 1000 Mbps。名义发送 128 MiB / 接收 256 MiB，内核实际双倍计账核验通过。实际 EasyTier TUN MTU 1352、txqlen 500、fq_codel，均未调整。每个工况两种子（9271、9272），首个有效载荷后 10 秒预热 + 30 秒测量，排空后逐字节校验全部数据。输入以实际应用数据为准，不以外层发送量计吞吐。

- [qtcp 自动探速原始数据](qtcp-auto.json)
- [Linux BBR 自动探速原始数据](bbr-auto.json)
- [统一复测入口](../../../tools/benchmark/README.md#easytier-自动探速对照)

## 结果

所有 12 轮均通过完整数据校验（共 5,197,725,696 字节）；物理实验网卡无额外丢包，内核 TCP 无内存压力，丢包档实际正向损伤为约 9.91%–10.06%。qtcp Native GSO 实际聚合计数非零，未强制手工 MAC 或更改默认路径。Linux BBR 为真实外层拥塞算法，宿主默认 CUBIC 未改变。

| 链路条件 | qtcp 实收 Mbps | BBR 实收 Mbps | qtcp P99.9 交付间隔 ms | BBR P99.9 交付间隔 ms | qtcp 整机 CPU 秒/GiB | BBR 整机 CPU 秒/GiB |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 无损伤 | 117.9 | 59.8 | 33.2 | 307.2 | 83.3 | 28.5 |
| 10% 丢包 | 55.8 | 7.9 | 623.9 | 1302.7 | 96.3 | 48.6 |
| 10% 丢包 + 5 ms 抖动 + 1% 乱序 | 66.2 | 5.6 | 578.6 | 1784.6 | 94.4 | 65.3 |

每项为两轮指标的算术平均；整机 CPU 包含两端及模拟链路开销，非单进程 CPU，也不能与裸协议对比。P99.9 指应用连续交付间隔，不等同于 RTT。RSS 见逐轮 JSON；内核 TCP 的缓存不计入 BBR 用户态进程 RSS。

两种外层传输均出现真实 EasyTier TUN 发送丢包（包括物理无损档），这会使内层 TCP 再次重传。测试保留这些真实组网路径的丢包，不以扩大 TUN 队列或替换调度器来特调跑分。因此本表仅反映该默认组网路径实际可获得的吞吐，不代表两种裸协议的性能上限。

```bash
python3 tools/benchmark/compare.py docs/benchmarks/easytier-default/qtcp-auto.json docs/benchmarks/easytier-default/bbr-auto.json --svg docs/benchmarks/easytier-default/auto-rate-goodput.svg
```
