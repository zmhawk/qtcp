# SSD Cache 上的 QTCP 重传 FEC

- updated: 2026-12-25T00:51:44+08:00
- updated_by: codex/gpt-6.2-sol

## 基线与边界

工作树 `~/Developer/homelab/smoltcp-ssd-repair-fec`，分支 `experiments/ssd-repair-fec` 从 `experiments/ssd-cache` 的 `8d82e07` 直接派生。旧树 `experiments/repair-fec` 的 `dec7edd:tools/repair-fec/HANDOFF.md` 仅作历史参考。保留传统可撤销 SACK，发送端未累计确认的字节仍可重读。磁盘读取挂起时仍允许有额度的驻留修复和新数据先行。接收端仅在真实数据已驻留且重组表确认覆盖时提供解码源，冷块按缺失处理，恢复和普通包共用接收存储与重组准入。

实验特性 `repair-fec-experiment` 需双端显式启用。只有成功发出的普通重传能进入保护队列。固定经典 GF8、W32、步长 8、累计目标 0.9999、共享随机密钥 HMAC-SHA256、计入 pacing 和在途预算。实验替换原额外副本策略，保留普通恢复。未提高冗余或放大重组表。v2 帧采用 64 位基址和有溢出检查的 32 位相对偏移。MTU 1400 时原格式的有效 MSS 上限仅 866，旧版结果不能用于同 MSS 对照。

## 先查接收路径

移植前在 SSD 基线加入时间戳，种子 9272，128 MiB，TX/RX 窗口 128/256 MiB。以下为同一组短诊断，含旧 veth 路径和观测开销。网卡指 Sandbox 接收端 veth。时延只统计能唯一匹配的事件，末尾抓包块可能不完整。

|重组槽|峰值区间|普通格式重复字节 / 新字节|网卡到 TCP P99 ms|TCP 到准入 P99 µs|ACK 构造到出接口 P99 ms|
|---:|---:|---:|---:|---:|---:|
|8192|3894|16.67%|96.26|35.72|1.43|
|16384|4739|25.38%|262.29|66.96|1.60|
|32768|4423|23.62%|162.90|59.51|1.66|

三档均无表满、存储拒绝或部分裁剪，窗口外数据均在累计 ACK 之前。抓包中未观察到接收网卡已见但接收端尚未发出覆盖 ACK/SACK 就重发的字节。普通格式可能含原副本策略。最大可见等待在进入 TCP 处理之前，短跟踪无法进一步拆分内核排队、CPU 调度和 reactor 工作量。没有证据把旧树的 8192 槽瓶颈直接套用到这里。旧拓扑即使注入 0% 丢包也有额外 veth 丢弃，原始吞吐作废。

## 无跟踪单流复测

Sandbox 两个 vCPU 内运行隔离网络命名空间。固定 1000 Mbps，H2 + mTLS，正向 130 ms 加 20 ms、5 ms 抖动、1% 乱序，反向 150 ms 无损。中间链路 2000 Mbps。veth 启用 NAPI 路径并把 GRO 上限降至 64 字节，禁用 TSO/GSO。两端核对 RX-PEER-MSS 960。重组表 8192，H2 窗口 256 MiB。Sandbox 根盘非保留可用空间约 184 MiB，早期大窗口运行曾耗尽非保留空间，临时文件释放后恢复。正式对照统一使用 TX/RX 各 80 MiB。两端 direct I/O 各 4 路，TX 热区和修复缓存各 16 MiB、块 1 MiB，RX 块 64 KiB、预读 1 MiB。所有组保留同一 SSD 异步重传读取策略。

每次 1 GiB，客户端校验完整长度及 SHA-256 `d43988f92a12c80b670168271244094059cd55f149b352930a519550c1136e2b`。base 使用传统副本，fec 配置固定丢包估计 0.1，包括 0% 对照。正文从首个 64 KiB 后计，稳态从首次满 10 秒的采样点至结束，CPU 是两个隧道进程整次传输的 CPU 秒之和除以实收 GiB。

以下为 `e503e53` 的完整对照。每个种子和配置各一次，反转两组的执行次序。8 次均通过 SHA，未观察到链路额外丢弃、GRO 合包、套接字队列丢弃、重组表满或发送日志回退。

|丢包|种子|组别|正文 Mbps|稳态 Mbps|CPU 秒/GiB|RX 冷队首等待 s|TX 读等待 s|
|---:|---:|---|---:|---:|---:|---:|---:|
|10%|9271|base|349.9|359.2|38.55|2.08|1.92|
|10%|9271|fec|328.9|341.9|39.46|2.73|2.03|
|10%|9272|base|341.8|359.9|38.84|2.33|2.33|
|10%|9272|fec|321.9|343.3|39.77|2.10|2.17|
|0%|9271|base|373.2|400.8|35.54|10.69|0.60|
|0%|9271|fec|377.7|403.7|35.36|11.86|0.69|
|0%|9272|base|372.0|399.1|35.76|11.00|0.76|
|0%|9272|fec|378.3|406.5|35.49|9.58|0.69|

10% 丢包时平均稳态从 359.55 降至 342.60 Mbps，降幅 4.7%。FEC-STAGING 周期快照显示两个种子分别捕获 135697429 和 127254460 字节普通重传，93.42% 和 92.82% 因可选队列满而放弃保护，进入规划的只有 8914310 和 9111978 字节。接收端分别报告恢复 1855797 和 1634902 字节。这些是最后可见累计值。可选队列满不丢普通重传，0.9999 只是规划目标。两组替换了副本策略，不能单独归因于编解码开销。

零注入仍有抖动和乱序。RX 冷队首等待表示连续数据已经到齐、应用在等驻留的累计时间，可与传输及其他工作重叠。此前 `ssdfec25-mtu-v2-9272-16-0-fec/run.log` 出现 fallback 原因 2，随后每约 10 秒只交付 64 KiB，人工中止，未计入结果。独立回归测试证实延迟快速重传能从 3 字节头记录跨入后续 5 字节。修复按当前 RACK 记录截断，保留原校验和普通重传。原停滞日志不足以唯一确定触发路径，需继续长跑观察。

## 修正 veth 后的接收路径复核

`e503e53` 的 8192 槽基线另做两次 128 MiB 短跟踪，日志为 `ssdfec25-mtu-head-{9271,9272}-2-10-trace/run.log`，本机 `/tmp/ssd25/ssd-mtu-head-*-2-10-trace/` 保留双向元数据和 events，均完成 SHA，抓包环丢弃为零。按种子 9271、9272 顺序，峰值区间 3568、3541，表满及存储拒绝均为零，重复字节占新字节 14.15%、15.37%。网卡至 TCP 的 P99 为 224.09、174.55 ms，TCP 至准入为 40.05、40.95 µs，构造 ACK 至出接口为 1.62、1.07 ms。

网卡已见且尚无接收端覆盖 ACK/SACK 的重发量为 0、320 字节。9272 的首包序号 2853587655，长度 960，接收窗口仅接纳前 640 字节，首个 SACK 右边界 2853588295。按抓包区间复核，重发的未确认部分恰为其后 320 字节，重传时整段获准入。这里不应提前确认被裁掉的后缀。跟踪会增加排队时延，不能把短跟踪的 P99 推广到无跟踪长传输。

## CPU 对照与下一步

同一网络条件、文件和种子，另做 4 次完整 1 GiB 校验。按正文实收匹配，QTCP + FEC 两组均为 198.4 Mbps，双端 CPU 为 56.27、57.72 秒/GiB。Hy2 为 201.1、196.8 Mbps，46.96、46.70 秒/GiB。QTCP 应用上限 200 Mbps，Hy2 下行配置 500 Mbps、应用上限 320 Mbps。两者的启动曲线、包格式、缓存路径和限速设置不同，只作相近正文吞吐下的进程 CPU 参考，不能推断纯 FEC 增量。

先保留 SSD 基线。下一轮分开统计 FEC 因普通修复优先、pacer、在途额度、存储未完成及空计划退避而等待的时间，尤其核查 `fec_next` 在没有可发包时推迟一个 RTT 的分支。限速到约 200 Mbps 后可选队列满比例降到 25.69% 和 17.08%，说明需要结合调度余量分析。不要直接加冗余。基础路径优先把 RX 冷队首等待与各秒应用停顿、预读完成时间对齐，并复核快速重传修复在更长传输下的稳定性。

## 复现与排障

Sandbox 目录 `/var/tmp/qtcp-perf-78fc0f1-20261223/hy2cpu24`。网络命名空间必须空闲，串行执行。目录中的 `mturun` 和 `mtumeasure` 设置上述参数、临时证书和临时 SSD 文件，使用已有的 `qtcp-layer-long-http.py` 与 `qtcp-layer-long-profile-client.py`。后者仅在长度和完整 SHA-256 断言均通过后写入 verified_bytes。原始文件为 `/dev/shm/rxlab25/blob`，64 MiB 乘 16 次并带周期标记。如 tmpfs 已清理，需重新生成一次随机文件并在所有组复用，SHA 会变化。二进制位于 `/tmp/ssdfec25/ssdfec-head`。不要将这些实验参数用于部署。

本机从仓库根目录运行以下检查。当前机器用 `bash /tmp/ssdtmpbuild 8192 head` 交叉编译 Linux musl 并复制到 Sandbox 的临时实验目录，依赖本机缓存。通用构建命令为 `SMOLTCP_ASSEMBLER_MAX_SEGMENT_COUNT=8192 cargo build --offline --release --features repair-fec-experiment --example qtcp_tunnel`。

```sh
cargo test --offline --features repair-fec-experiment --lib --test hosted_release_defaults --test irrevocable_sack
cargo test --offline --manifest-path tools/repair-fec/Cargo.toml --all-targets
python3 -B tools/repair-fec/tools/trace_analysis.py --test
python3 -B tools/repair-fec/tools/test_admission.py
python3 -B tools/repair-fec/tools/admission.py /tmp/ssd25/*-9272-2-10-trace1
```

Sandbox 中以下示例使用新后缀以保留原始日志。先检查根盘余量和现有命名空间。若测试中断，检查子进程及实验空间清理情况。

```sh
cd /var/tmp/qtcp-perf-78fc0f1-20261223/hy2cpu24
df -h .
ip netns list
for seed in 9271 9272; do
  for loss in 10 0; do
    sudo bash mturun head "$seed" 16 "$loss" base2
    sudo bash mturun head "$seed" 16 "$loss" fec2
  done
  sudo bash mturun head "$seed" 2 10 trace2
  sudo bash mturun head "$seed" 16 10 feccpu2 1000 200
  sudo bash mturun hy2 "$seed" 16 10 cpu2 500 320
done
```

原始日志相对路径为 `ssdfec25-mtu-head-{9271,9272}-16-{0,10}-{base,fec}/run.log`，另有 `ssdfec25-mtu-head-*-16-10-feccpu/run.log` 和 `ssdfec25-mtu-hy2-*-16-10-cpu/run.log`。移植前跟踪在 `ssdfec25-{8192,16384,32768}-9272-2-10-trace1/run.log`，本机 `/tmp/ssd25/` 下保留原始抓包、events 和 report.json。复查时分别检查两端 RX-PEER-MSS、链路丢弃、rx_queue、gro_records、rx_assembler_drops、fallback 和完整校验，勿把 netem 指定丢包与额外丢弃相加。

## Dot 接手（2026-12-25 01:03 +08）

- `cd79b48` 接收 Codex 的调度修复：flight credit 被 ACK 释放后不再固定等一 RTT；空的新批次不触发 idle 退避。1125 核心测试（3 ignored）+ 6 集成测试通过。原同拓扑 1GiB 两种子、无抓包：body 318.80 / 327.78 Mbps，稳态 331.05 / 338.36；普通重传 128.25 / 127.21MB、满队列 116.83 / 118.95MB（91.1% / 93.5%）。不是主因。
- `b783ab4` 增加 `FEC-SCHED`，顺序为 not due / storage / pacer / ordinary / ACK-control / flight credit / idle / no plan / ready-to-emit；数组第一项是 dispatch 次数，第二项是从上次观察到下一次 dispatch 的间隔累计微秒，不是排他 CPU 时间。两轮观察在有工作时 ordinary 阻塞 5.61/5.73s，storage 2.93/3.17s，pacer 0.47/0.43s，在途无观测；普通修复是主要门槛。控制台数据为最后可见累计快照。
- `3456aa3` 增加可配置 `QTCP_LAB_FEC_READY_BATCHES`、`QTCP_LAB_FEC_READY_AGE_US` 和队列年龄统计，默认 4 个批（32 个源）无 age 上限不变。独立 1GiB 2-seed A/B：默认 body 328.69/308.00，32批+30ms 新鲜度 305.97/311.26；steady 353.77/321.70 vs 314.64/337.63；双端 CPU s/GiB 39.98/42.51 vs 42.19/41.78。默认进入规划 8.68/9.47MB，平均年龄 31.1/27.5ms，最大 368.84/347.12ms；新鲜度试验 35.04/30.08MB，平均 11.2/11.4ms，最大 <30ms，过期丢弃 16.36/19.25MB，队列满仍丢 90.92/92.65MB。接收恢复 1.63/1.69→4.13/3.14MB，但吞吐无稳定收益，**不改默认**。全部长度及 SHA 通过。
- `4543772` 增加 `FEC-SOURCES`，按可用、已消费、真实缺口、已接收但非驻留、非法计数；同一源可能多次查询，不能当作独立丢包概率。真实 SSD 源非驻留被当作 erasure，当前不触发同步读取。新诊断先看此占比，再决定是否优化冷源供给；保留普通流和真实准入验证。不扩大默认冗余、不推送、不部署。
- 复现日志：既有 Sandbox 路径下 `ssdfec25-mtu-dot-sched-*-16-10-fec-dot`、`ssdfec25-mtu-dot-observe-*-16-10-fec-obs`、`ssdfec25-mtu-dot-age-*-16-10-fec-age4`/`fec-age32`、`ssdfec25-mtu-dot-source-*-16-10-fec-src*`。新增的实验脚本 `mturun-dot-rx` 仅增加 RX_DELAY_MS 参数，默认10；其它配置不变。25 项 FEC crate 测试、2 联合消元实验、1125 核心测试通过。

### 接收端 FEC 冷源验证和热缓存预研

`4543772` 同拓扑源查询计数：9271/32批+30ms age，1GiB，resident=29201、consumed=293、gap=39658、known-cold=9289，恢复3.58MB，body300.09/steady304.50；9272/4批默认，resident6431、consumed901、gap19093、known-cold9520，恢复1.56MB，body308.17/steady333.68。已知但非驻留分别占 resident+cold 的24.1%和59.7%，查询非独立包数（不能解释为实际丢包）。用 `mturun-dot-rx` 仅 RX delay 10→30ms：body320.18/317.09、steady336.39/341.57、双端 CPU s/GiB 42.67/41.59（10ms 为44.22/42.57），恢复4.09/1.63MB；接收进程 VmHWM 85,252→103,744 KiB /90,460→105,268 KiB；未采纳默认。

`f0f4251` 实验：只缓存已成功准入并写入存储的、此前高水位之前实际填洞的旧字节；绝对流偏移、限额4MiB/有效100ms，不缓存新高水位的初发，不碰 ACK/SACK/窗口、真实缺口不伪造、不发起同步 I/O。只在冷源或已消费的源查询时尝试缓存，源 CRC 和认证仍验证。默认关闭。实测 body322.72/325.31、steady337.17/343.66，恢复3.93/1.93MB；但 5ms 抖动使“早于当前最高”也覆盖接近全部1GiB，额外复制1.058/1.062GB，RX VmHWM108,604/97,280 KiB，不能直接采纳。`035e36f` 改以短期延迟高水位筛掉年轻乱序（1ms桶、保守时间戳），单独配置 `QTCP_LAB_FEC_RECENT_GAP_MIN_AGE_US=30000`；其它 knobs `QTCP_LAB_FEC_RECENT_GAP_KIB=4096 QTCP_LAB_FEC_RECENT_GAP_AGE_US=100000`。`cbe3925` `FEC-PENDING` 为实际发送包数/计划至发出累计微秒/最大微秒/已改变几何而未记入确认行数。该等待不等于 staging age，测完再考虑是否需要丢掉过龄 parity。

日志 `ssdfec25-mtu-dot-source-*-16-10-fec-rx30-*`、`ssdfec25-mtu-dot-gapcache-*-16-10-fec-gap4m-*`、`ssdfec25-mtu-dot-maturegap-*-16-10-fec-mature4m-*`。所有运行均完整 SHA；本地1127核心测试3 skipped，25 FEC crate + 2例子。实验都在 SSD 分支、未推送。

### 接收缓存与普通数据优先级续测

- 30ms 成熟缺口过滤：缓存累计复制 388/471MB（相比无过滤约1.06GB），峰值4MiB，body311.25/331.17、steady322.47/345.45，恢复4.10/2.01MB。100ms 成熟缺口过滤：复制121.32/130.85MB（11–12%正文），峰值3.59/4.19MB，body321.56/322.55，steady336.64/334.86，恢复4.19/1.87MB，RX VmHWM88,524/100,792KiB。与前述同配置10ms SSD、无额外热缓存的 body300.09/308.17 对照；两组队列配置分别32与4，因此仅逐种子比较。仍不采纳默认。
- `14a93bb` 新鲜候选优先、保留 SND.UNA 组的 opt-in（QTCP_LAB_FEC_FRESH_READY=1）在相同100ms 热缓存下 body319.98/318.49，未见稳定收益。`8a22637` 允许已备好 FEC 使用冷普通修复尚无法发送的空隙（仅 opt-in QTCP_LAB_FEC_STORAGE_IDLE=1，正常驻留修复/RTO/控包仍优先，pacing/flight 真实计费），body337.90/337.76，steady360.02/346.51，storage gate 从约3s降至0.40/0.35s，恢复4.49/2.67MB。两种子都改善，但仍须关注尾延迟而非只看吞吐。4MiB cache 配置不改 SSD delay。`2db0d83` 增加真 socket SSD 准入/冲突重叠/序号环绕/已消费后过期的测试；1128 core + 6 integration & 两种 no_std 检查通过。
- 相同拓扑关闭 FEC、保留旧副本，将 MSS 从960改到1360（`mturun-dot-mss`）的1GiB baseline body396.09/395.29，steady423.02/428.71，CPU s/GiB 31.28/32.02。这不是公平的 FEC 算法 A/B，却说明小 MSS 本身有约 13% body 代价。正式 FEC 对照仍用共同 MSS960。
- 01:12 用户明确：FEC 的主验收应是少等一次 RTT，而非多几个百分点吞吐。三路独立对照：旧二次重传副本、完全无副本、仅重传 FEC。`2f8e07c` 增加接收端真实 HOL 缺口寿命（出现乱序证据到实际连续准入，普通/恢复分计，不含无后续证据的尾包），和 64KiB 应用交付间隔 P95/P99/P99.9/max/≥300/450/600ms 次数及累计等待；每组同 MSS960、1GiB、相同种子反转顺序、完整 SHA。`4c3e6ce` 增加 RACK 已实际发出的首轮/第二轮/第三轮以上普通修复记录数和字节数（不把副本计作普通轮次；日志 fallback 非零则不能直接解读轮次比例）。下轮优先用第二轮/第一轮比例+真实 HOL/应用长停顿验证用户目标，区分时序证据与统计模型，不用单看吞吐。脚本 `mturun-dot-tail`/`mtumeasure-tail` 和 repo `tools/repair-fec/tools/tail_profile_client.py`（远端名 `qtcp-layer-long-profile-client-tail.py`）。

尾延迟首轮（1GiB、300ms nominal RTT、10% loss、5ms jitter、1% reorder、MSS960、SHA 全通过）：body old copy 354.0/346.8，no copy 299.7/294.9，FEC 327.2/338.4 Mbps；应用 P99.9 243.5/231.5、352.1/342.4、300.9/250.7 ms；≥300ms 停顿 10/11、23/24、17/11，≥600ms 0/1、3/6、3/0；max 443/749、721/1467、789/583ms。FEC 在当前覆盖率下优于完全无副本，但不能替换旧副本。记录见 `ssdfec25-mtu-dot-tail-*-16-10-{base,nocopy,fec}-tail/run.log`。

- `cd4a51b3` FEC 保留已有效的旧二次副本（opt-in `QTCP_LAB_FEC_KEEP_REPAIR_COPIES=1`）是第四组安全网对照，不改默认。`37d42b2c` 独立 opt-in `QTCP_LAB_FEC_INTERLEAVE=1`，一个已实际发出的普通修复后最多允许一个已就绪、预算充足的 FEC 槽，未凑成批次则普通修复立即继续，RTO/ACK/窗口等仍先。与历史在 main 上的 interleave 失败需分开评估；传统 SACK 单元测试通过。
- `ab37eda0` decoder 审计 `FEC-DECODER`：错误数组 auth/geometry/MTU/malformed/conflict/integrity/codec，receiver array fresh rows/duplicate/stale/limit reject/TTL expired groups/evicted groups/discarded basis rows/optional resets。`cf14bf3b` opt-in `QTCP_LAB_FEC_AUDIT=1` 对每个实际发出的已认证 parity 解析真实 descriptor（非独立保护保证），只对当前未 SACK、精确匹配且已第一次普通重传的 RACK record 计曝光，第二次重传按首次曝光分类；`FEC-FIRST-AUDIT` first exposed records/bytes, second despite exposure records/bytes, second without exposure records/bytes, source-row exposures, exposures after measured RTT。`FEC-RETIRED-EXPOSURE` 行：累计确认时仅首轮、第二轮以上普通重传；列：0、1–3、4–7、8–15、16+ 实际源曝光。曝光不是校验成功，也可能有自选择偏差；审计解析额外耗 CPU，仅作诊断。真实普通发送轮次记录不含可选副本，fallback 非零时不能直接解释。1130 core 3 ignored，6 regression passed。继续看真实保护覆盖和被保护仍重传是否超标，排查 decoder errors 和 stale/evictions，不靠盲目增加冗余。

### 确认保护路径内部丢弃，01:25–01:40

- 8轮 round-tail 四路 A/B（同参数1GiB、MSS960、全 SHA）：旧副本 body344.66/349.40，P99.9 242.7/248.5ms，第二轮/首轮11.00%/11.58%，第三轮以上918/740；无副本294.50/300.30，P99.9 383.6/347.3，第二轮11.43%/11.81%；FEC-only329.84/330.60，P99.9 273.6/233.7，第二轮8.45%/9.37%，第三轮675/538；FEC+旧二次副本340.14/342.45，P99.9 236.8/200.4，第二轮10.55%/9.00%，第三轮369/454。旧副本安全网暂时值得保留，FEC 本身远未达到 0.9999。路径 `ssdfec25-mtu-dot-hybrid-*-16-10-*-round`。
- `cf14bf3b` 审计两种子：严格 priority，实际首轮曝光率约21%–30%；开启公平交错后首轮曝光119951/120389、121515/121971（99.64%/99.63%），暂存 queue_full 零，约125/126MB进入规划，仍有第二轮9940/9565（8.25%/7.84%）。接收实际有效行 fresh27925/28880，stale20396/21128，limit reject10905/10534，内部丢弃52.85%/52.30%已收到行！错误数组全零，非 HMAC/GF8 Integrity 错；basis 被淘汰9282/9154行。原容量 32 groups / 128 sources 是核心实现问题。路径 `ssdfec25-mtu-dot-audit-*-16-10-fec-interleave-audit`。
- `15df42ed` 解码器活跃 source 引用计数与过期索引，不再每次新组扫描所有组；可调 `QTCP_LAB_FEC_RX_GROUPS=256 QTCP_LAB_FEC_RX_SOURCES=1024`（TTL默认1s）。两轮到达的全部70525/95227行接纳，stale/limit/error 全零，第一种子第三轮以上仅1次（原638），但 CPU 负担和 SSD 冷队首等待变高，body253.52/225.17Mbps，P99.9 449.8/438.1ms，max2419/2591ms；第二轮5.75%/10.69%。说明此前确实内部丢弃，不能仅放大限制。`3eebe7f4` 增量稀疏逆向索引按相关 source 找 pivot，后续长测反而发生 AF_PACKET rx_queue 663779 个以上本地丢弃，普通重传/FEC 放大陷入正反馈；9271 未完成1GiB，在107秒手动终止，自动清理4个隔离 netns、SSD 临时文件，9272未开始；这轮不作吞吐验收。路径 `ssdfec25-mtu-dot-rxlimits-*-fec-rx1024` / `ssdfec25-mtu-dot-sparsedec-9271-16-10-fec-sparse1024`。`439b7ab5` 修复批量恢复构造多次未实际发送 ACK 造成虚拟窗口推进的正确性问题，独立测试已通过。
- `9a5ec3d9` 可选接收延迟队列，HMAC先校验，普通 ingress 总先，FEC 在 egress 空隙服务；可配5ms 延迟、30ms 有效、512KiB，过期而非阻塞普通流；128MiB smoke SHA通过，rx_queue dropped=0，但每poll仅处理一行，队列full599、expire3397、接受5810中处理2412，吞吐299.3。`0f82508d` 改为可配置工作 quantum（默认200us），每次 cooperative poll 可处理多条，同时统一只发一个真实 ACK、不虚增接收窗口；仍保留严格真实字节预算和正常普通优先。`QTCP_LAB_FEC_RX_DEFER_US=5000 QTCP_LAB_FEC_RX_DEFER_AGE_US=30000 QTCP_LAB_FEC_RX_DEFER_KIB=512 QTCP_LAB_FEC_RX_DEFER_WORK_US=200`。恢复已存在的成功率和窗/步长实验配置 `QTCP_LAB_FEC_SUCCESS`/`QTCP_LAB_FEC_WINDOW_SOURCES`/`QTCP_LAB_FEC_STRIDE_SOURCES`/`QTCP_LAB_FEC_REFERENCE_SOURCES`。1132 core tests、27 FEC tests + 2 examples pass；继续短筛预防正反馈，再正式1GiB尾延迟 A/B，不改默认、不推送、不部署。

### 窗口大小、架构、异步解码（01:41–01:56）

- W16/d16（同MSS960、RX512 sources/128 groups、交错及storage-idle）短128MiB：首轮14192、第二轮107（0.75%）、第三轮0；两次1GiB：body317.75/330.08Mbps，首轮133488/123399、第二轮5032/4360（3.77/3.53%）、第三轮4/3，正常接收队列零丢弃，P99.9 283/243ms。W16/d8 全局联合消元尝试反而触发CPU负荷、AF_PACKET额外丢弃135254，271450046/1073741824字节时重置连接，**非有效测量**，仅确认跨窗解码架构问题。路径 `ssdfec25-mtu-dot-deferbatch-*-fec-w16*`。
- `80d726df` 引入 opt-in 快速 peeling（`QTCP_LAB_FEC_RX_PEELING=1`）：有足够独立校验的窗口直接复用经典 SIMD GF8 批恢复，CRC逐源校验后向关联窗口传播已知源；相较全局精确消元，有可能不能解出所有单独欠定但联合可解的方程，先做性能验证。W16/d8、W32/d8 均用RX1024 sources/256 groups，无 defer，2种子1GiB全通过：W16 body333.60/320.89、第二轮2.40%/2.82%、第三轮1/3，P99.9 228/253ms；W32 body319.04/320.19、第二轮2.60%/2.79%、第三轮0/17，P99.9 285/264ms。4轮解码内部拒收、错误和本地AF_PACKET丢弃均零；旧W16/d8超载连接断开的架构问题已解决。用户目标仍是第一次普通重传后尽量无第二轮，不能宣称0.9999实现。
- `6feab868` 按用户问的异步思路做真实 worker 原型（`QTCP_LAB_FEC_RX_ASYNC_JOBS=64`，需 peeling）。普通收包线程只在组可求解时创建不可变shards/geometry/缺片索引快照、nonblocking bounded queue，worker 使用原优化 GF8 批求解并逐源CRC/填充验证，返回候选；reactor 收结果时再检查当前 group nonce（防过期/重生）、已知字节一致、TCP实际窗口、仅缺口准入，统一一条真实ACK。过量job不阻塞普通收包，满则等待下一次服务，关闭连接旧worker取消且结果不能跨连接，暂每连接一 worker仅用于实验。`FEC-ASYNC` 计数 submitted/completed/full/stale/peak；队列、solve、完成至drain 的累计/最大 ns 六项，附 enqueue-to-drain <=100/250/500/1000/5000us/>5ms 桶及 in-flight/waiting。轮询200us并优先普通 ingress/egress；worker不能凭空增加CPU，需实测队列与尾延迟。29 FEC crate tests+2 examples、1132 core/3 skipped、6 integration passed，其中真实线程固定1深度异步传播两组恢复3源。未推送，未部署，旧 main/SSD 分支均未改。

### 异步与真实二次重传归因（02:00–02:15）

- `603acf92` 在普通包实际准入后，利用 worker ready 原子标志立即处理已完成job，不再只等空闲。旧异步 smoke mean result-to-drain 41/27ms（W16/W32），改后 W32 128MiB：1528 jobs、平均 queue0.202ms / solve0.059ms / drain0.141ms，80.7% ≤0.5ms，zero stale, zero local drops。两种子两窗1GiB成功，W16 second/first 2.08%/3.25%，W32 2.22%/2.76%；W16 P99.9 219.5/228.5ms，W32 220.5/228.3ms；实际负载下平均单次求解0.09–0.15ms、回收约0.23–0.33ms，线程队列1.38–2.57ms。`0f07700b` 去掉 tracing disabled 时仍调用的 assembler range count；守护后实测 W32 async body318.59/321.06、P99.9 216.0/222.2、second/first 2.85%/2.96%、third0/4，旧副本 body333.37/351.35、P99.9 274.3/259.5、second9.35%/10.28%、third758/637。因此尾部 P99.9 有改善但 max pause 不稳定；range count 的净性能收益未证实。
- 原先独立 fec 仓库 `results/README.md` 单核 Sandbox i3-8100纯GF8,1350B、IID 10%：12:3 encode13811/recover4109 MiB/s，24:6 7666/4672，24:9 5057/4279，48:12 3953/2880；纯 kernel 24片恢复约6.6µs，当前实时 worker 含初始化与调度，不等价。`a2fc47d1` 将离线模型对齐当前 MTU1400、outer72、真实frame成本 W8/16/32=1134/1214/1374；两seed各300k修复样本，fixed16额外6.829%原数据、IID residual0.006%；peeling matched W16 6.785%/residual1.25%，W32 6.718%/6.042%；exact online W16、W32同6.829%分别0.002%、0.00067%。仅模型，不代表实测，说明纯 peeling 不可兑现完整累计保护。`1a269570` 重用32个解码器profile，异步worker按需对小的实际关联窗口精确联合消元；`QTCP_LAB_FEC_RX_JOINT_SOURCES=128` optional，worker上限总 source 个数、只在独立解不足且合计方程≥未知数时提交。joint nonce保护group更新/过期，普通数据不等，完成结果再做 CRC/真实窗口准入。30 FEC crate tests + 2 examples、1132 core tests（3 ignored）。
- 真实逐包时间线 `tools/repair-fec/tools/repair_timeline.py` 用 `J` 实际普通发送 journal round、接收 `I`/`F` 准入（不是网卡到达），同一时钟。128MiB 隔离诊断两seed: second bytes 224693/576000，第二次发送前已入栈192053/525120（85.47%/91.17%），其中FEC恢复49973/237120；第二次发送前仍未准入32640/50880，仅首轮13882166/13423124字节的0.235%/0.379%，不等于统计独立失败率（含 ACK、RACK 时间、轨迹截尾）。已入栈的重复字节中190133/523200已经构造覆盖 ACK/SACK（99%），大多数在重传前150–300ms，故不是普遍缺 SACK 报告。尚需用 `44f5a530` 的 `K` 发送侧已验证ACK/SACK匹配，区分 receiver ACK排队与 sender 处理滞后/旧判丢。两份原始metadata Mac `/tmp/qtcp-round-admission-{9271,9272}/`，Sandbox `/dev/shm/rxlab25/round-mtu-dot-traceguard-...-fec-round-admission`。`mturun-dot-roundtrace` 使用相同 tail脚本、只采两端journal，不额外抓包。全长度SHA通过；诊断性能不用于验收。

### 最后长流对照与 ACK 入栈归因（12-25 深夜）
- 四次无审计 1GiB 全 SHA 对照，W32/d8 async、300ms RTT/10% loss/5ms jitter/1% reorder、同一双 vCPU Sandbox，两 seed 9271/9272 反转顺序。独立快速解+跨窗传播 body 309.80/311.48 Mbps，P99.9 197.1/204.0ms，≥300ms 8/9 次，第二轮/第一轮 1.826%/2.876%，第三轮以上18/2；async 小联合求解（128 source）body 293.00/292.85 Mbps，P99.9 235.3/204.8ms，≥300ms 14/7 次，第二轮3.309%/2.775%，第三轮以上2/16。联合额外恢复 1597/1040 source，worker 完成114/82组；但 RX CPU/GiB 22.40/22.98→25.75/25.58，吞吐均下降约5–6%，尾部不稳定。保留为 opt-in，不替换快速路径。c1a36227 对未变化组件签名去重，30 crate tests+2 examples 通过，尚未用新版本重新长测。路径 ssdfec25-mtu-dot-jointack-*-16-10-fec-{peel,joint}-noaudit/run.log。
- 97363454 增加原始 ACK 入口 L 区别已验证 K，128MiB seed9271 全 SHA，304.45Mbps（抓包诊断不作性能验收）。13734432 首轮修复 bytes，336960 第二轮，其中 333120（98.86%）已经准入，83520 经 FEC 准入；全部333120 已构造并在接收端网卡发出覆盖确认。第二次发出前仅29760 bytes 已看到相应 ACK 到达发送端网卡（其中14400 提前约50–150ms，15360 提前不到5ms），没有 L 或 K；余303360 尚无发送端 wire ACK，不能都归因于发送线程积压，可能是链路传播/ACK路径延迟。仍未准入仅3840 bytes，占首轮0.0280%，但不等价于独立的 FEC 成功率或达到0.9999。路径 ssdfec25-mtu-dot-rawack-9271-2-10-fec-raw-wire-off，原始 metadata Mac /tmp/qtcp-raw-wire-9271-off/。下一步：保持普通重传不受 FEC 阻塞，分析 receiver 真实 HOL 和发送端 RACK 证据/ACK 时序（不要通过盲目延长 RTO 降低报表）；对联合解仅在确有新证据时触发，避免主线程扫描；两 seed 同对照才能决定默认，目标是降低多等一个 RTT 的概率。
- 当前独立分支 experiments/ssd-repair-fec，main eabe12c、SSD 8d82e07 保持不动；不推远端、不部署。验证通过的本地代码检查点已提交，性能和 0.9999 目标尚未验收。

### 接收调度公平性（12-25 02:10–02:16）
- 7b5a2ad6 细分普通包 wire→准入、准入→ACK构造、ACK构造→接收端网卡→发送端网卡→raw L→validated K，独立 synthetic 两测试通过。原 raw-ack 9271 中 249600 字节普通已准入却二次发出，242880 字节的 wire→admission 50–100ms；ACK 构造至实际发出 95.1% <5ms，reverse path 都在150–200ms，L→K都 <1ms。303360 bytes 在二次发出后 0–50ms 才到发送网卡，不能单纯归咎发送端；相关 ACK 前向/后向延迟是范围最早观测的差，不是逐包身份匹配。同一字节的 first/second 普通发送间隔大部分 350–400ms。light trace 关闭全 assembler range count 和无关事件、关闭 per-parity audit，两个128MiB 全 SHA；9271 second223095 bytes，其中214455已准入、170295 ACK已到发送端网卡却未进入 L，第二种子 second19200、其中12480同样未处理，真正未准入比例分别8640/13967498=0.0619%、6720/14013834=0.0480%。该次试用128KiB trace buffer 被终止后尾部截尾360–566KB，正式代码保留原8KiB；元数据路径 /tmp/qtcp-light-wire-{9271,9272}/。仍仅诊断，不作吞吐验收。
- 仅 phase wall/CPU 计时（无 packet journal/capture/audit）256MiB 全 SHA：原 cooperative_poll 单次占锁最长 receiver450/916ms，CPU303/713ms，>50ms次数16/18；sender215/225ms，>50ms次数33/38。可见不仅是抓包/日志开销或系统调度，确有长时间在锁内工作，应用与存储结果唤醒不及时。fb174d04 opt-in QTCP_LAB_POLL_QUANTUM_US=2000 可配置时间片，不限速/包数，0保持原路径；到期发布已就绪数据并立刻继续，无睡眠，无延迟普通重传。相同两 seed 256MiB phase short body317.77/316.23→338.54/348.90Mbps，P99.9 313.0/183.1→177.6/175.1ms，max675.8/908.9→453.2/495.2ms；receiver最长单次19.62/23.69ms，>50ms零；sender剩余最大85.26/82.06ms，>50ms各2（CPU26.89/21.14ms）。仍不是硬实时上限，单次 dispatch 或外部调度可超。目录 ssdfec25-mtu-dot-lighttrace-*-4-10-fec-phase / ssdfec25-mtu-dot-quantum-*-4-10-fec-phase-q2ms。1133 core passed/3 ignored、7 native integration tests通过；已本地提交，待无诊断日志1GiB逆序AB完成决定。
- 无诊断 1GiB 同一 binary、两种子反转顺序、四轮全 SHA：q0→q2ms body325.80→310.37 / 320.10→317.45Mbps；RX CPU/GiB21.19→23.84 / 21.74→23.53；P99.9 254.4→243.3 / 246.0→270.6ms；≥300ms 11→16 / 11→16，max756.7→826.9 / 505.2→755.0ms，第二/第一轮1.332→2.102% / 1.881→1.782%。固定时间片不做默认，短测正收益未复现。路径 ssdfec25-mtu-dot-quantum-*-16-10-fec-phaseoff-q{0,2000}。下一实验从已有 Socket::register_recv_waker 一次性 signal 触发 cooperative yield，只在应用已有 pending read 且 core 有可能可读时打断并检查 stream_read_action，实际 app waker 仍由 Record 发布、处理 spurious 并重新注册；无固定时间片，配置 QTCP_LAB_SOCKET_READ_WAKE=1。正在同一新 binary 1GiB 两 seed 反转顺序验收。
- QTCP_LAB_SOCKET_READ_WAKE=1 vs 0 fresh four 1GiB SHA, QTCP_LAB_POLL_QUANTUM_US=0, reversed seed order: body317.16→320.00 / 317.09→323.88Mbps; second/first2.956→1.522% / 3.487→2.252%; third26→4 / 3→3. However P99.9 267.8→247.3 / 246.9→306.5ms, ≥300ms11→16 / 14→17, max561.4→768.2 / 797.8→599.8ms; receiver HOL ≥300ms28→25 /31→32。不同尾指标不一致，不做默认，保留机制实验。真实 core loopback pending reader waker 单测＋全部 Linux tunnel 57通过/2 ignored。路径 ssdfec25-mtu-dot-readwake-*-16-10-fec-readwake-{0,1}。
- 20019bcb 新实验 QTCP_LAB_EGRESS_RX_PROBE_US=1000：长 egress burst 每1ms只检查已有 ingress 是否就绪（Linux non-consuming poll(fd,0)＋已缓冲记录），无 ingress 不打断；有真实 readiness 才结束 egress、立即重新 ingress，保留原冻结 pacing epoch，无固定限速/额外重传延迟。disabled=0，通用 Device 默认不主动探测。新增 UDP mock 三包验证只在 readiness 时打断，native core 1133+新测试均通过、7 integration通过、Linux cross release build 通过。
- 同一 binary 两 seed 四次1GiB无诊断全SHA：probe off→1ms body327.82→324.96 / 322.29→325.28Mbps；TX CPU/GiB21.39→20.67 /21.26→20.68，RX20.90→21.48 /21.43→21.91；真实 RX HOL ≥300ms 33→25 /32→20（有价值的协议层信号，日志采样末尾可能截尾），但应用 P99.9 233.6→250.2 /220.4→247.5ms，≥300ms9→15 /9→13，max634.4→787.8 /565.8→687.1ms；二次/一次2.815→3.152% /1.931→1.543%，第三20→2 /2→5。仍不做默认，用户要的是最终尾延迟。完整路径 ssdfec25-mtu-dot-egressprobe-*-16-10-fec-egressprobe-{0,1000}/run.log。RX SSD head_wait 总/最大也方向不一（5.82s/538ms→7.21s/646ms，7.09s/560ms→5.35s/298ms），未证明存储或 wake 某单一因果。下一步先隔离 RAM 对照或使用独立端点，分辨协议真实 HOL、SSD head read、应用锁唤醒各自对交付尾部的贡献，再选最有证据的优化，不以减少二次重传数代替应用尾延迟验收。
- 02:25 测试后隔离 netns 已清理。历史 dot 生成的 16 个 /dev/shm/rxlab25/round-mtu-dot-* 与 ssd-mtu-dot-* 独立诊断目录约709MiB（40个 metadata 文件）全部归档至 Mac /tmp/qtcp-ssdfec-dec25-diagnostic-metadata.tar.gz（149275561 bytes），逐文件 SHA256 与 Sandbox 原件核对完全一致，才删除 Sandbox 的已验证重复暂存。tmpfs used709→64MiB、MemAvailable742→1162MiB、swap232→86MiB（空闲时）；磁盘仍210MiB。归档全部是已有测试元数据，不是生产文件。新一轮 RAM/SSD 比较使用释放后的相同环境，传统 SACK、FEC W32/d8 async 和所有优化探针关闭状态一致。
- 02:26–02:29 同一 binary RAM ring vs full SSD、传统 SACK 与 FEC 参数相同、探针均关闭、释放 tmpfs 后四次1GiB全SHA：RAM body359.3/374.1 vs SSD320.5/323.9Mbps；P99.9 RAM407.8/354.9 vs SSD219.3/208.1ms；≥300ms RAM25/19 vs SSD11/11、≥600ms11/9 vs0/1；最大 RAM1196.5/1097.1 vs SSD467.3/730.0ms。真实 RX HOL ≥300ms RAM27/29 vs SSD28/32，二次/首轮 RAM3.145%/1.826% vs SSD2.431%/2.465%。初步说明应用长尾不一定来自 SSD；RAM普通流传输呈大块爆发，且发现配置同一 recent gap cache 只在 tiered admission 调用，RAM cache 统计全零；SSD consumed lookup hit数31/2，不能假定是全部长尾的原因。路径 ssdfec25-mtu-dot-egressprobe-*-16-10-{ram-fec-backend,fec-ssd-backend}。aa9f8907 将同一已准入缺口策略用于 RAM 与 tiered 后端，RAM 向前推进时不需暂存 missing list；两后端跨回绕/重叠/消费/到期测试通过，core 1135 passed/3 ignored、7 integration、no_std check 通过。再同一新 binary 复核两个后端。
- 02:29–02:32 aa9f8907 后同一新 binary 四轮1GiB全SHA：RAM body357.36/340.21 vs SSD324.62/320.74；P99.9 RAM487.6/436.8 vs SSD225.1/246.9ms；≥300ms RAM25/23 vs SSD10/12，≥600ms11/10 vs0/0；max1481.0/1424.8 vs529.5/514.6ms。真实 RX HOL ≥300ms RAM34/28 vs SSD34/33；普通发送方第二/首轮 RAM3.109%/7.907% vs SSD2.230%/2.391%，第三以上9/106 vs34/1（必须按 server diagnostics 段提取，不能误用 client 控制流 J 记录）。统一后 RAM recent cache 已插入96.7/98.6MB累计，peak2.33/3.93MB，consumed hits39/63；此前均为0，功能差异消除但 RAM 尾部仍差。路径 ssdfec25-mtu-dot-unifiedgap-*-16-10-{ram-fec-backend,fec-ssd-backend}。RAM 数据呈80MiB级成批交付，SSD 的异步存储完成可能自然打断长期轮询；测试事件驱动 read wake 仅在 RAM backend 的效果，随后决定是否进一步内存路径优化。另一个有证据的 CPU 优化候选：每次 parity 行重复对实际已知缺口调用 receive assembler/source lookup（每GiB约70万–80万 gap misses）；只缓存明确 Gap 负结果至实际覆盖准入，冷SSD Nonresident/已消费/unknown 保持可继续尝试；绑定活跃 source_refs 生命期，无新硬上限，先做可证明不遗漏 refresh 的单测。
- 最后 RAM event-driven read wake 仅开此开关，两种子1GiB全SHA（同一 aa9f8907 binary 和前述 RAM base，baseline 两次先跑，非完全逆序 AB）：body357.4→336.9 /340.2→367.4Mbps，P99.9 487.6→456.7 /436.8→376.8ms，≥300ms25→25 /23→21，≥600ms11→9 /10→8，max1481→1704 /1425→1177ms；second/first3.109→4.472% /7.907→1.725%、third9→2 /106→1，真实 HOL≥300ms34→30 /28→27。读事件唤醒仅有一定尾部改善、仍未消除 RAM 大块突发、不可断言是唯一原因；不启用默认。路径 ssdfec25-mtu-dot-unifiedgap-*-16-10-ram-fec-readwake/run.log。下一项优先针对重复已知缺口 lookups（约70–80万/GiB）的低风险去重，同时保留真实 admission 驱动失效；另外需要独立的低干扰逻辑连续准入/实际可读/应用消费阶段时间线，分清协议 HOL 与应用尾暂停。当前 FEC target 0.9999 未验收，不改 main、不推实验。隔离测试已全部退出、netns清空，SSD根盘仍208MiB空闲，tmpfs 64MiB，不能进行无界跟踪。
- 02:46–02:49 后续独立回合：QTCP_LAB_FEC_CONFIRMED_GAP_CACHE=1（默认0）仅记住 assembler 明确缺口的活跃 source descriptor，普通重叠准入 refresh 失效并重新查，FEC recovered/known、group expiry/eviction/reset 回收；已消费、冷 SSD、unknown、CRC mismatch 不记作确认缺口。不改变普通 TCP、无新增硬上限、legacy exact API 行为保留。FEC crate 33 passed（新增跨窗重复 parity、部分准入、retryable/CRC、过期与清理），真实 socket auth 两 parity 后普通分段准入并恢复16B、完整24B校验通过；core 1136 passed/3 ignored、7 integration，no_std check 与 Linux cross release 编译通过。
- 同一新 binary 两 seed 逆序 AB、四次 256MiB full SHA，SSD backend 300ms RTT/10% loss/5ms jitter/1% reorder/MSS960，其他配置不动。off→cache：实际 Gap queries 158362→20508 /150364→23436（减少87.1%/84.4%，按接收端末次采样，cache skips122465/138567）；body344.66→324.26 /368.36→314.73 Mbps，RX CPU/GiB20.20→20.81 /18.68→21.33，P99.9 188.3→182.3 /195.5→282.6ms，max519.0→424.4 /553.6→401.9ms，≥300ms1→1 /3→3，真实 RX HOL≥300ms8→8 /5→8，第二/首次3.004→1.262% /1.478→1.376%，第三以上6→1 /1→1。重复查询确实大幅减少，但 CPU/GiB、吞吐与 P99.9 未一致改善；不启用默认，也不把减少查询或二次重传当作0.9999验收，不做额外长测。路径 ssdfec25-mtu-dot-gapdedup-*-4-10-fec-gapdedup-{0,1}/run.log。下一次若继续，优先对真实 app 消费-可读-准入阶段和 decoder 主线程开销做低干扰归因，避免继续堆缓存。隔离 netns 清空、根盘208MiB、tmpfs64MiB、所有改动仅本地实验分支。
- 12-25 08:45–08:50 真实 CPU sample（同一 dot-gapdedup binary, full SSD, 300ms/10% loss/5ms jitter/1% reorder, MSS960, 1GiB SHA ×4，seed反序，old-copy base vs FEC-only，profile sample 99Hz cpu-clock 两 endpoint，所有记录零lost）：base body323.0/322.5，FEC307.2/316.3Mbps；RX CPU/GiB19.75/19.05→22.28/22.33，TX20.06/20.14→21.43/21.13。FEC RX 样本 kernel63.44/64.53%、qtcp-device user28.17/27.31%、decoder worker总3.05/2.75%（纯用户态1.29/1.09%），主线程有明确 FEC symbol 的6.01/6.54%，source BTree 1.86/1.71%、source matches CRC0.95/1.47%、fec_rx_source_detailed assembler 1.00/0.62%、HMAC SHA256 1.10/0.90%。FEC TX kernel62.38/62.58%、主线程FEC named5.71/5.84%、encode_group_inner 5.21/4.98%、HMAC SHA256 1.54/1.46%。关键进一步用 perf sample symoff + 同 build 的 unstripped ELF llvm-symbolizer: encode_group_inner 102/104 与98/99 样本映射到 wire.rs CRC32 scalar loop（而非 GF8），领跑热点是每重叠窗重复逐字节 CRC。故不要先将编码线程异步化，先用等价加速 CRC。raw /dev/shm/qtcp-fecprofile25，demangle 前完整 report /tmp/qtcp-fecprofile25 on Mac；logs ssdfec25-mtu-dot-gapdedup-*-16-10-{base,fec}-cpuprof。诊断样本仅归因，非无扰动验收。
- Sandbox 根盘清晨只176MiB；先归档10个自己创建的旧实验 binary 到 Mac /tmp/qtcp-ssdfec-dec25-older-test-binaries.tar.gz（tmpfs释放81MiB，不影响根盘），又归档10个旧隔离测试 executable 到 /tmp/qtcp-dec25-archived-older-test-executables.tar.gz，逐文件 SHA核对后仅删除远端重复件，根盘176→312MiB。没有删除测试报告或用户数据。
- CRC 优化采用本地缓存 crc32fast 1.5.6（IEEE 同多项式，x86 PCLMUL runtime detect、无支持则 portable；非 HMAC/认证替代）。原 scalar 留作 QTCP_LAB_FEC_FAST_CRC=0 对照，默认不需开关。测试 34 FEC cases 两实现；随机输入32种对齐、0–1500各长度及2048/4096/8000，逐项完全一致；1136 core/3 ignored、7 native integration、no_std、Linux cross release passed。4×1GiB 同 binary profile 反序 AB/全SHA：scalar→fast body305.12→319.92 /309.82→326.19，TX CPU/GiB22.11→20.25 /21.65→19.96，RX22.26→21.86 /21.67→21.56；TX CRC self samples 120/2097=5.72%→6/1899=0.32% /105/2043=5.14%→6/1888=0.32%，fast sample 确认 pclmulqdq::calculate；RX CRC self2.27%→0 samples /2.50→0.20%。P99.9 255.6→211.3 /329.6→252.2ms, ≥300ms14→12 /17→12, max1046.5→765.5 /732.3→894.5, true HOL≥300ms37→22 /32→29；二次率4.095→3.211% /2.127→3.299%，third6→1 /1→36。logs ssdfec25-mtu-dot-fastcrc-*-16-10-fec-fastcrc-{0,1}，raw /dev/shm/qtcp-fastcrc25，reports /tmp/qtcp-fastcrc25 (Mac)。
- 无采样真实默认（env var完全unset）vs显式scalar，同新 binary 两 seed反序1GiB全SHA：scalar→default body329.39→337.59 /315.80→320.61Mbps；TX CPU/GiB21.36→19.30 /22.00→20.57，RX20.53→21.31 /20.55→21.90；P99.9 226.0→239.9 /260.5→221.8ms，≥300ms11→13 /10→8，max469.7→798.7 /619.0→948.6，RX HOL≥300ms29→28 /26→28；second/first1.375→3.222% /1.624→2.764%，third5→286 /0→98（不代表实际未准入）。没有RTO或本地ring drop；FEC worker mean solve 和queue time降约一半，线上的真实额外 RTT仍需归因。CRC wire完全等价，CPU成本和吞吐两套AB均正向，实验分支默认启用，不宣称尾延迟稳降或0.9999验收。路径 ssdfec25-mtu-dot-crcdefault-*-16-10-fec-crc-{default,scalar}。
- 09:00–09:02 sparse repair-only timeline QTCP_LAB_RX_TRACE_REPAIR_ONLY=1 单流：只记 J 首新发序号 origin、J round>=1、真实 socket I/F 准入，不抓网卡、无 ACK/全扫描/无 per-source audit；修复 sparse tail 裁剪，区分无 ACK trace 与 ACK缺失；新增 round>=3 已/未准入统计，Python 3 synthetic tests通过，1136 core+7 integration通过。两 seed 反序 scalar vs 默认 fast CRC，同 1GiB SHA×4。body scalar317.1/322.8→fast321.0/325.7Mbps（仅诊断）；P99.9 235.4→298.1 /260.1→225.1，勿作吞吐验收。
- **真正的 1GiB 重传归因**（逐字节实际 J/I/F 时间，不把每个二次发出都当真丢失）：scalar first bytes119023618/115535353，second3235136/2863232（2.718%/2.478%），second发出前已经准入2056384/1695616（63.6%/59.2%），仍未准入1178752/1167616（占首轮0.990%/1.011%）。fast first124374237/115342750，second2776832/3756864（2.233%/3.257%），已准入2041920/3006144（73.5%/80.0%），真尚未准入734912/750720（首轮0.591%/0.651%，改善约40%/36%）。third+ scalar2880/960 bytes（真尚未准入1920/960），fast51840/0 bytes（真尚未准入6720/0；seed1 87.0% 已准入）。尾部可能有日志 buffer 截尾，first admission censored0/40320 fast vs90240/32640 scalar；无证据达成0.9999；早期128MiB短诊断0.028%不可外推。实收 true failure 仍约0.6%，下一优先独立 fixed group 对照，判断滑窗 peeling 累计保护不足，而非继续优化已经很小的 GF8/CRC。raw meta 与 logs/analysis.json Mac /tmp/qtcp-repaironly25/{9271,9272}-{scalar,fast}；远端 ssdfec25-mtu-dot-repaironly-*-16-10-fec-repaironly-{scalar,fast}，raw /dev/shm/rxlab25/round-mtu-dot-repaironly-*（~190MiB）。所有测试隔离退出、无部署推送，main/SSD 原分支不动。
- 09:03 核对8个 repair-only metadata 文件 Mac 副本 SHA256 与 Sandbox 完全一致后，删除仅这些隔离实验的远端重复暂存（tmpfs254→66MiB；原文/events 与 analysis.json、run.log 都在 Mac /tmp/qtcp-repaironly25），两套 perf 原始记录另有 Mac /tmp/{qtcp-fecprofile25,qtcp-fastcrc25}/raw.tar（各16文件）及 report。无活动 netns，根盘302MiB。CRC 默认改动 35568dc4，trace 4316d08f；后续重点 fixed独立分组 vs W32/d8 的真实首次恢复与相同实际冗余开销，结合低干扰 trace，不以发送方重复次数代替真实接纳。
- 12-25 09:09–09:13 independent actual sealed cohort comparison: new opt-in QTCP_LAB_FEC_INDEPENDENT_BATCHES=1 with stride16 uses each fresh batch's exact geometry (including time-limited partial batch), never carries earlier sources, parity credit or idle tail; shares exact plan cache and GF8 encoder cache; no ordinary retry changes. Default rolling W32/d8 unchanged. Commit f52ad958; 35 FEC tests (including fixed16/partial5/fixed16 actual decoding, no cross-cohort, no idle, insufficient budget), 1136 core/3 ignored, 7 integration, Linux cross release pass. Both ends use same receiver (async peeling), fast CRC, same full SSD. Four 1GiB SHA verified, seed9271 rolling→fixed, seed9272 fixed→rolling, 300ms/10%/5ms jitter/1% reorder/MSS960/1000M send. Rolling→fixed respectively:
  - body Mbps 327.85→316.33 /309.99→310.17; TX CPU/GiB19.72→20.69 /20.70→20.87; RX22.78→22.60 /23.59→23.07. Optional wire bytes84.688→90.661 MB /86.487→83.380MB (7.887→8.443% /8.055→7.765% of GiB). Not identical extra budgets but close, second seed fixed actually used less. First repair bytes115731953→125267243 /118724113→117699588; actual first FEC admissions25.537→39.047MB /25.432→34.014MB; 22.07→31.17% /21.42→28.90% of first repair. This includes FEC beating ordinary delivery, not proof the ordinary packet was lost.
  - second-before-real-admission bytes277568→423360 /1244160→603840 =0.2398→0.3380% /1.0479→0.5130% of first repair. Second already-admitted88.93→80.50% /64.41→76.61%. Third+ before admission0→1920 /3840→0 bytes. Trace censor 0→56640 /24960→40054 bytes; this is observed timing not pure iid loss probability.
  - application P99.9 217.5→212.6 /240.8→237.8ms, max657.6→965.3 /823.8→1084.2ms; stalls≥300ms11→10 /10→13; ≥600ms1→3 /6→3. true RX HOL≥300ms28→28 /26→31. No consistent tail improvement despite independent FEC admitting substantially more bytes; no default switch, still fails target 0.9999. No normal retransmission blocking added.
  - Staging queue_full=0 all; expired bytes404416→706232 /329452→649504; pending optional packet mean delay0.250→0.306 /0.312→0.341ms but **maximum 197.373→139.699 /178.838→150.461ms**, asynchronous queue max ~30–46ms (check exact field definitions before interpreting). Rare pending delay near half RTT interesting; next step attribute genuinely late unrepaired ranges to actual emitted parity timing, uncovered/expired source, early group retirement, or decoder scheduling; use existing first audit / retired exposure instruments or add lightweight per-group timing, not changing FEC algorithm blindly. First goal: explain persistent residual and actual HOL, not increase FEC recovery count.
  - Raw logs under Sandbox ssdfec25-mtu-dot-independent25-*-16-10-fec-{rolling,fixed}/run.log; Mac /tmp/qtcp-independent25/{9271,9272}-{rolling,fixed}/ events, sender-events, analysis.json, run.log. Remote metadata SHA256 verified all 8 files against Mac copy; only remote duplicates removed. No external traffic, main eabe12c0 & SSD base 8d82e07d untouched. Sandbox 301MiB root free and 66MiB /dev/shm, no netns.
