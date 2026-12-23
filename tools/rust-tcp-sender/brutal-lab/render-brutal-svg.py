from pathlib import Path
import sys,json,html
source=Path(sys.argv[1])
out=Path(sys.argv[2])
data=json.loads(source.read_text())
bbr_data=json.loads(Path(sys.argv[3]).read_text()) if len(sys.argv)>3 else None

def median(section,mode):
    return section["medians"][mode]["steady_mbps"]

groups=[
    ("无损伤","15 秒 · 单轮","clean_control"),
    ("10% 丢包，无抖动","15 秒 · 单轮","loss_only_control"),
    ("10% 丢包 + 5 ms 抖动","1% 乱序 · 30 秒 · 3 轮中位数","formal"),
]
series=[
    ("linux-brutal","Linux TCP Brutal v2.0.2","#B45309",data),
    ("qtcp-dual-fixed","qtcp 固定 Brutal","#2563EB",data),
]
if bbr_data:
    series=[
        ("linux-bbr","Linux BBR（自动）","#64748b",bbr_data),
        ("qtcp-dual-fixed","qtcp（BBR 配对组）","#60A5FA",bbr_data),
        ("linux-brutal","Linux TCP Brutal v2.0.2","#B45309",data),
        ("qtcp-dual-fixed","qtcp（Brutal 配对组）","#1D4ED8",data),
    ]
values=[median(d[key],m) for _,_,key in groups for m,_,_,d in series]
axis=max(1000,250*((int(max(values))+249)//250))
left=253
chart_w=685
width=1030
height=534 if bbr_data else 405
stride=118 if bbr_data else 82
grid_top=110 if bbr_data else 91
row_start=119 if bbr_data else 101
grid_bottom=height-63
axis_y=height-41
title="Linux BBR、TCP Brutal 与 qtcp 有效吞吐" if bbr_data else "TCP Brutal 与 qtcp 有效吞吐"
desc="三种 300 毫秒 RTT 条件下的有效吞吐，单位 Mbps。无损伤固定档目标 1000 Mbps；10% 丢包时 Linux Brutal 实收目标 900 Mbps，qtcp 发包目标 1000 Mbps。"
if bbr_data:
    desc+=" Linux BBR 自动控速，两种 Linux 基线分别与 qtcp 配对；每一对都展示对应的 qtcp 实收。"
parts=[
    f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}" role="img" aria-labelledby="title desc">',
    f'<title id="title">{html.escape(title)}</title>',f'<desc id="desc">{html.escape(desc)}</desc>',
    f'<rect width="{width}" height="{height}" rx="14" fill="#fff" stroke="#d1d5db"/>',
    '<g font-family="system-ui,-apple-system,BlinkMacSystemFont,Noto Sans CJK SC,sans-serif" fill="#1f2937">',
    f'<text x="24" y="34" font-size="21" font-weight="700">{html.escape(title)}</text>',
    '<text x="24" y="57" font-size="13" fill="#4b5563">2 Gbps 链路 · 300 ms RTT · 单连接</text>',
]
legend=[(left,69),(left+265,69),(left,91),(left+265,91)] if bbr_data else [(left,69),(left+250,69)]
for (x,y),(m,label,color,d) in zip(legend,series):
    parts += [f'<rect x="{x}" y="{y}" width="13" height="13" rx="2" fill="{color}"/>',f'<text x="{x+20}" y="{y+11}" font-size="13">{html.escape(label)}</text>']
for tick in range(0,axis+1,250):
    x=left+chart_w*tick/axis
    parts += [f'<line x1="{x:.2f}" y1="{grid_top}" x2="{x:.2f}" y2="{grid_bottom}" stroke="#e5e7eb"/>',f'<text x="{x:.2f}" y="{axis_y}" font-size="12" text-anchor="middle" fill="#4b5563">{tick:,}</text>']
for i,(label,sub,key) in enumerate(groups):
    y=row_start+stride*i
    parts += [f'<text x="24" y="{y+17}" font-size="15" font-weight="600">{html.escape(label)}</text>',f'<text x="24" y="{y+36}" font-size="12" fill="#64748b">{html.escape(sub)}</text>']
    for j,(m,_,color,d) in enumerate(series):
        value=median(d[key],m);w=value/axis*chart_w;yy=y+23*j
        parts += [f'<rect x="{left}" y="{yy}" width="{w:.2f}" height="18" rx="3" fill="{color}"/>',f'<text x="{left+w+7:.2f}" y="{yy+14}" font-size="13" font-weight="600">{value:.1f}</text>']
parts += [f'<text x="997" y="{axis_y}" font-size="12" text-anchor="end" fill="#4b5563">Mbps</text>']
if bbr_data:
    parts += [
         '<text x="24" y="514" font-size="12" fill="#4b5563">丢包组：Brutal 实收目标 900 Mbps；qtcp 发包目标 1,000 Mbps；BBR 自动控速。</text>',
        '<text x="24" y="529" font-size="11" fill="#64748b">两种 Linux 基线分别与 qtcp 配对，不合并 qtcp 的实测结果。</text>',
    ]
else:
    parts += ['<text x="24" y="389" font-size="12" fill="#4b5563">丢包组：Linux 实收目标 900 Mbps；qtcp 发包目标 1,000 Mbps（按标称 10% 丢包换算）。</text>']
parts += ['</g>','</svg>']
out.parent.mkdir(parents=True,exist_ok=True)
out.write_text('\n'.join(parts)+'\n')
