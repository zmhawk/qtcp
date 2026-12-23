"""Summarize paired local benchmark legs, keeping unsuccessful legs visible."""

import json
import os
import statistics
import sys
from pathlib import Path

root = Path(sys.argv[1])
rows = []
config_path = root / "benchmark-config.json"
config = json.loads(config_path.read_text()) if config_path.exists() else None


def read_cpu(path):
    lines = path.read_text().splitlines()
    values = list(map(int, lines[0].split()[1:9]))
    cores = sum(
        line.split()[0].removeprefix("cpu").isdigit()
        for line in lines[1:]
        if line.startswith("cpu")
    )
    return sum(values), sum(values) - values[3] - values[4] - values[7], cores


def read_qdisc(path):
    return json.loads(path.read_text())[0]


for status_file in sorted(root.glob("*.status")):
    prefix = status_file.with_suffix("")
    status = json.loads(status_file.read_text())
    row = {"trial": prefix.name, **status}
    total_before, busy_before, cores_before = read_cpu(Path(f"{prefix}.cpu-before"))
    total_after, busy_after, cores_after = read_cpu(Path(f"{prefix}.cpu-after"))
    wall_ticks = total_after - total_before
    row["host_cpu_pct"] = 100 * (busy_after - busy_before) / wall_ticks
    assert cores_before == cores_after and cores_before > 0
    tick_hz = os.sysconf("SC_CLK_TCK")
    row["trial_seconds"] = wall_ticks / (tick_hz * cores_before)
    row["host_busy_cpu_seconds"] = (busy_after - busy_before) / tick_hz
    for side in ("tx", "rx"):
        cpu = dict(
            line.split()
            for line in Path(f"{prefix}.{side}.cpu").read_text().splitlines()
        )
        row[f"{side}_cpu_seconds"] = int(cpu["usage_usec"]) / 1e6
        row[f"{side}_cpu_pct_one_core"] = (
            100 * row[f"{side}_cpu_seconds"] / row["trial_seconds"]
        )
        peak = int(Path(f"{prefix}.{side}.memory-peak").read_text())
        row[f"{side}_peak_mib"] = peak / 2**20
    shaper = read_qdisc(Path(f"{prefix}.tc"))
    impairment = read_qdisc(Path(f"{prefix}.jitter.tc"))
    reverse = read_qdisc(Path(f"{prefix}.reverse.tc"))
    row["shaper_drops"] = shaper["drops"]
    row["shaper_bytes"] = shaper["bytes"]
    row["reverse_drops"] = reverse["drops"]
    row["link"] = {
        "shaper": shaper["options"],
        "impairment": impairment["options"],
        "reverse": reverse["options"],
    }
    row["impairment_drops"] = impairment["drops"]
    packets = impairment["packets"] + impairment["drops"]
    row["impairment_drop_pct"] = (
        100 * impairment["drops"] / packets if packets else None
    )
    if not any(status.values()):
        rx = json.loads(Path(f"{prefix}.rx").read_text())
        tx = json.loads(Path(f"{prefix}.tx").read_text())
        row.update(
            steady_mbps=rx["steady_mbps"],
            checked_bytes=rx["checked_bytes"],
            rx_window_clamp_bytes=rx["rx_window_clamp_bytes"],
            rx_socket_buffer_bytes=rx["rx_socket_buffer_bytes"],
            tx_buffer_bytes=tx.get(
                "tx_socket_buffer_bytes", tx.get("tx_mib", 0) * 2**20
            ),
            packet_socket_drops=tx.get("packet_socket_drops", 0) + rx.get("packet_socket_drops", 0),
            qtcp_irrevocable=bool(rx.get("controlled_irrevocable",rx.get("negotiated_irrevocable"))) and bool((tx.get("sparse_tx") or [False])[0]),
            delivery_gaps=rx["delivery_gaps"],
            tcp_congestion=tx.get("tcp_congestion"),
            tcp_brutal_version=tx.get("tcp_brutal_version"),
            tcp_brutal_params=tx.get("tcp_brutal_params"),
            qtcp_fixed_mbps=tx.get("qtcp_fixed_mbps"),
            qtcp_target_bps=(tx.get("brutal") or [None])[0],
            qtcp_delivery_guard=tx.get("delivery_guard"),
            qtcp_rack_first_fallback=tx.get("rack_first_fallback"),
            qtcp_rack_first_rto_refusal=tx.get("rack_first_rto_refusal"),
        )
    rows.append(row)

qtcp_mode = config["qtcp_mode"] if config else (
    "qtcp-dual" if any(r["trial"].startswith("qtcp-dual-") for r in rows) else "qtcp-auto"
)
linux_mode = config["linux_mode"] if config else "linux-bbr"
modes = (linux_mode, qtcp_mode)
success = {
    row["trial"]: row
    for row in rows
    if "steady_mbps" in row
    and not row["shaper_drops"]
    and not row["reverse_drops"]
    and not row["packet_socket_drops"]
    and row["tx_buffer_bytes"] == 128 * 2**20
    and (
        not config or config["linux_mode"] != "linux-brutal"
        or (
            row["tcp_congestion"] == "brutal"
            and row["tcp_brutal_version"] == 0x020002
            and row["tcp_brutal_params"] == [config.get("linux_target_mbps", config["target_mbps"]) * 125000, config["window_gain_tenths"], 0]
            if row["trial"].startswith("linux-brutal-")
            else (
                row["qtcp_fixed_mbps"] == config.get("qtcp_target_mbps", config["target_mbps"])
                and row["qtcp_target_bps"] == config.get("qtcp_target_mbps", config["target_mbps"]) * 1_000_000
                and (row["qtcp_delivery_guard"] or [1])[0] == 0
                and row["qtcp_rack_first_fallback"] is None
            )
        )
    )
    and (
        row["rx_socket_buffer_bytes"] == 128 * 2**20 and row["qtcp_irrevocable"]
        if row["trial"].startswith("qtcp-dual-")
        else row["rx_socket_buffer_bytes"] == 256 * 2**20
    )
}
seeds = sorted({row["trial"].rsplit("-", 1)[-1] for row in rows})
loss = config.get("loss_pct", 10) if config else 10
paired = [
    seed for seed in seeds if all(f"{mode}-{loss}-{seed}" in success for mode in modes)
]
metrics = (
    "steady_mbps",
    "host_cpu_pct",
    "host_busy_cpu_seconds",
    "tx_cpu_seconds",
    "rx_cpu_seconds",
    "tx_cpu_pct_one_core",
    "rx_cpu_pct_one_core",
    "tx_peak_mib",
    "rx_peak_mib",
)
medians = {}
for mode in modes:
    valid = [success[f"{mode}-{loss}-{seed}"] for seed in paired]
    if valid:
        medians[mode] = {
            metric: statistics.median(row[metric] for row in valid)
            for metric in metrics
        }
print(
    json.dumps(
        {
            "benchmark_config": config,
            "tcp_mem_pages": list(map(int, (root / "tcp-mem.txt").read_text().split())) if (root / "tcp-mem.txt").exists() else None,
            "kernel": (root / "kernel.txt").read_text().strip(),
            "cpu": (root / "cpu.txt").read_text().strip(),
            "sender_sha256": (root / "sender.sha256").read_text().split()[0],
            "paired_seeds": paired,
            "medians": medians,
            "trials": rows,
        },
        indent=2,
    )
)
if not paired or len(paired) != len(seeds):
    sys.exit(1)
