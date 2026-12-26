# Native GSO 默认路径验收记录

来源提交 `0d45e427`，2 vCPU i3-8100，RTT 300 ms，MTU 1500，三 veth、分段后逐包 netem。实际生产默认调优；两轮各预热 10 s、测量 30 s。固定有效实收目标 1,000 Mbps、瓶颈 2 Gbps；自动探速瓶颈 1,000 Mbps。

| 方案 | 无损伤 | 10% 丢包 | 10% 丢包 + 5 ms 抖动 + 1% 乱序 |
| --- | ---: | ---: | ---: |
| 裸 qtcp 固定 (Mbps) | 994.2 | 809.9 | 610.8 |
| 裸 qtcp 自动 (Mbps) | 964.2 | 727.5 | 531.2 |
| H2 + TLS 固定 (Mbps) | 992.8 | 636.9 | 584.0 |

18 轮均逐字节校验通过且实际发送 Native GSO 聚合，qtcp packet socket 接收队列丢包为零。JSON 中 `settings.native_gso=false` 表示未启用手工 MAC 实验覆盖，不代表自动 Native GSO 未使用；以实际 `runs[].native_gso_trains` 为准。

**环境限制：** 部分模拟 veth 方向出现超过 0.1% 的额外丢包，最高约 2.05%，因此不是正式公平对照成绩。GRO 64B 诊断只改中间模拟网卡，未改善有效吞吐且发生接收队列丢包，不采用。既有普通路由档的双 veth 对照保留，不混入本矩阵。

原始数据：[裸固定](bare-fixed.json) · [裸自动](bare-auto.json) · [H2 固定](h2-fixed.json) · [模拟网卡 GRO 诊断](h2-gro-cap-diag.json)。
