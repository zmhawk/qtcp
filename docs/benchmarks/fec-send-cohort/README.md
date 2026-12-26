# 固定速率裸协议对照

2 vCPU Intel Core i3-8100，Linux 7.3.10，1.85 GiB RAM；双 veth / 逐包 netem，RTT 300 ms，MTU 1500，正向瓶颈 2 Gbps；默认 qtcp 与 TCP Brutal v2.0.2 均配置 1,000 Mbps 有效实收目标，名义发送 128 MiB / 接收 256 MiB。每工况种子 9271/9272，10 秒预热 + 30 秒测量，全部数据逐字节校验。qdisc 损伤仅正向；修复 FEC 按实际链路自动估算。

- [qtcp 固定速率](fixed.json)（由 [无损与丢包](qtcp-cohort-fixed-clean-loss26.json) 和 [恶劣链路](qtcp-cohort-harsh26.json) 的同源、同二进制运行合并）
- [TCP Brutal 固定速率参考](../2026-12-26-tcp-brutal-fixed.json)
- [qtcp 裸自动探速诊断](qtcp-cohort-auto26.json)（非 EasyTier 对照）

两端网卡均关闭普通 GSO/TSO，GRO cap 64；qtcp Native GSO 实际聚合计数非零。实际正向损伤约 10%，虚拟网卡额外丢包为零；qtcp 恶劣档第二种子本地 packet socket 接收队列丢包 10944，作为真实协议接收行为计入结果，不剔除。

## 历史内核参考复用审核

独立 TCP Brutal 参考来自源提交 `69718f6ddc1f90f8e55a83c46c443b85e7a89cbb`，参考文件 SHA256 `38348880d11edcd33f3c5e07c41f520d6d3b21f1a4feaf7ac350081f6f4b4c23`。旧运行器源码 SHA256 `16f707418f72ac788967d5d61c8e277f337befbe1720b071604c3a5ef95135bd`；本次实际运行器 SHA256 `24683e5e84e88d67875326180705a23dfc0a28e082f6905e20e84a5f33ee7d0a`。审核差异：计时与最终 snapshot 完成之后新增末尾确认回显，新增 GSO 实际计数核验、命令默认拓扑和 JSON 指纹字段；实际两端均显式运行双 veth，拓扑搭建、损伤参数、内核缓冲设置、测量窗口、数据及校验算法未变化。参考的六轮内存压力、名义缓冲、实际窗口、虚拟网卡统计、拓扑和卸载均经比较脚本复核。保留原始参考文件不修改、不伪造指纹。自动探速主对照见 [EasyTier 端到端测试](../easytier-default/README.md)。
