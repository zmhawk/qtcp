#!/usr/bin/env bash
# Run as root on an isolated Linux test host. Only new network namespaces are changed.
set -euo pipefail
d=$(cd "$(dirname "$0")" && pwd)
sender=$(realpath "${1:?usage: compare.sh SENDER OUTPUT_DIR}")
mkdir -p "${2:?output directory required}"
out=$(cd "$2" && pwd)
ethtool=${ETHTOOL:-ethtool}
seed=${SEED:-9271}
rate=${RATE:-100}
linux_rate=${LINUX_RATE:-$rate}
qtcp_rate=${QTCP_RATE:-$rate}
gain=${GAIN:-15}
link_rate=${LINK_MBIT:-120}
queue=${QUEUE_PACKETS:-6000}
[[ "$link_rate" =~ ^[1-9][0-9]*$ && "$queue" =~ ^[1-9][0-9]*$ ]]
a=brtx-$$; r=brrt-$$; b=brrx-$$; j=brjit-$$
jitter=${BBR_TEST_FORWARD_JITTER_MS:-0}
[[ "$jitter" =~ ^([0-9]|10)$ ]] || { echo "forward jitter must be an integer 0–10 ms" >&2; exit 2; }
post_shaper=${BENCH_POST_SHAPER_LOSS:-0}
[[ "$post_shaper" =~ ^[01]$ ]]
bridge_stage=$((jitter > 0 || post_shaper == 1))
rtt_ms=${BBR_TEST_RTT_MS:-300}
if ! [[ "$rtt_ms" =~ ^[1-9][0-9]{0,2}$ ]] || (( rtt_ms < 20 || rtt_ms % 2 != 0 )); then
    echo 'BBR_TEST_RTT_MS requires an even integer from 20 to 998' >&2
    exit 2
fi
forward_delay=$((rtt_ms / 2))
reverse_delay=$forward_delay
if (( bridge_stage && forward_delay < 20 )); then echo 'jitter path requires RTT >=40 ms' >&2; exit 2; fi
if [[ -n "${BBR_TEST_MEASURE_SECS:-}" ]]; then
    [[ "$BBR_TEST_MEASURE_SECS" =~ ^([4-9]|[1-3][0-9]|4[0-8])$ ]]
    export BBR_TEST_MEASURE_SECS
fi
duplicate_pct=${BBR_TEST_FORWARD_DUPLICATE_PCT:-0}
[[ "$duplicate_pct" =~ ^(0|[1-9]|[1-9][0-9]|100)$ ]]
duplicate=()
if ((duplicate_pct)); then duplicate=(duplicate "$duplicate_pct%"); fi
slow_first_seq=${BBR_TEST_SLOW_FIRST_SEQ:-}
if [[ -n "$slow_first_seq" ]]; then
    [[ "$slow_first_seq" =~ ^(0|[1-9][0-9]{0,9})$ && "$slow_first_seq" -le 4294967295 && "$jitter" != 0 ]]
fi
drop_data_ordinal=${BBR_TEST_DROP_DATA_ORDINAL:-0}
drop_data_repair=${BBR_TEST_DROP_DATA_REPAIR:-0}
drop_initial_syn=${BBR_TEST_DROP_INITIAL_SYN:-0}
[[ "$drop_initial_syn" =~ ^[01]$ ]]
[[ "$drop_data_ordinal" =~ ^(0|[1-9]|1[0-9]|20)$ && "$drop_data_repair" =~ ^[01]$ ]]
[[ "$drop_data_ordinal" != 0 || "$drop_data_repair" == 0 ]]
measure=${BBR_TEST_MEASURE_SECS:-8}
rx_timeout=$((measure + 14))
tx_timeout=$((measure + 10))
resource_root=${BENCH_RESOURCE_ROOT:-}
run_endpoint() {
    local side=$1 ns=$2
    shift 2
    if [[ -n "$resource_root" ]]; then
        local group="$resource_root/$tag-$side"
        mkdir -- "$group"
        # exec is required so the measured command and its children enter the cgroup.
        bash -ec 'echo "$$" > "$1/cgroup.procs"; shift; exec "$@"' _ "$group" ip netns exec "$ns" "$@"
    else
        ip netns exec "$ns" "$@"
    fi
}
made=()
cleanup() {
    for n in "${made[@]}"; do
        ip netns pids "$n" | xargs -r kill 2>/dev/null || :
        ip netns del "$n" || :
    done
}
trap cleanup EXIT
trap 'exit 130' INT TERM
for n in "$a" "$b" "$r"; do
    ip netns add "$n"
    made+=("$n")
    ip -n "$n" link set lo up
done
ip -n "$a" link add eth0 type veth peer name af netns "$r"
extra_ports=()
if ((bridge_stage)); then
    # Separate L2 stage: leave the rate/forward-loss queue and the
    # sender's fq unchanged, and vary transit time after serialization.
    ip netns add "$j"
    made+=("$j")
    ip -n "$j" link add br0 type bridge
    ip -n "$j" link set br0 up
    ip -n "$j" link add ja type veth peer name bf netns "$r"
    ip -n "$b" link add eth0 type veth peer name jb netns "$j"
    for v in ja jb; do
        ip -n "$j" link set "$v" master br0
        extra_ports+=("$j $v")
    done
    forward_delay=$((forward_delay - 20))
else
    ip -n "$b" link add eth0 type veth peer name bf netns "$r"
fi
ip -n "$r" addr add 198.18.135.2/30 dev af
ip -n "$r" addr add 198.18.136.1/30 dev bf
ip -n "$b" addr add 198.18.136.2/30 dev eth0
for pair in "$a eth0" "$b eth0" "$r af" "$r bf" "${extra_ports[@]}"; do
    read -r n dev <<< "$pair"
    ip -n "$n" link set "$dev" up
    ip netns exec "$n" "$ethtool" -K "$dev" tso off gso off gro off tx off >/dev/null
done
ip -n "$b" route add 198.18.135.0/30 via 198.18.136.1
ip netns exec "$r" sysctl -qw net.ipv4.ip_forward=1
for n in "$a" "$b"; do
    ip netns exec "$n" sysctl -qw 'net.ipv4.tcp_rmem=4096 131072 16777216' 'net.ipv4.tcp_wmem=4096 65536 16777216'
    ip netns exec "$n" tc qdisc add dev eth0 root fq
done
mac=$(ip -n "$a" -o link show eth0 | sed -n 's/.*link\/ether \([^ ]*\).*/\1/p')
ip netns exec "$r" tc qdisc add dev af root netem limit "${BENCH_REVERSE_QUEUE_PACKETS:-6000}" delay "${reverse_delay}ms"

# Don't load or install a kernel module. Include kernel Brutal only when available.
for loss in ${LOSSES:-0 2 10}; do
    for mode in ${MODES:-linux-bbr rust-bbr rust-brutal}; do
        tag="$mode-$loss-$seed"
        [ ! -e "$out/$tag.rx" ] || { echo "Results exist for $tag" >&2; exit 1; }
        # Do not give the Linux stack the userspace sender's IP: its RST would kill the flow.
        ip -n "$a" addr flush scope global dev eth0
        ip -n "$r" neigh flush dev af
        if [[ "${BBR_TEST_STATIC_NEIGH:-0}" == 1 ]]; then
            # Router-side ARP resolution can queue the first SYN behind the
            # router's reverse-delay qdisc. Keep startup comparable in this
            # synthetic fixture; these neighbors live only in its namespace.
            rx_mac=$(ip -n "$b" -o link show eth0 | sed -n 's/.*link\/ether \([^ ]*\).*/\1/p')
            [[ -n "$mac" && -n "$rx_mac" ]]
            ip -n "$r" neigh replace 198.18.135.1 lladdr "$mac" nud permanent dev af
            ip -n "$r" neigh replace 198.18.136.2 lladdr "$rx_mac" nud permanent dev bf
        fi
        if [[ "$mode" == linux-* ]]; then
            ip -n "$a" addr add 198.18.135.1/30 dev eth0
            ip -n "$a" route replace 198.18.136.0/30 via 198.18.135.2
        fi
        ip netns exec "$r" tc qdisc del dev bf root 2>/dev/null || :
        drop=(random "$loss%")
        if [[ "${TEST_BURST_MODEL:-0}" == 1 ]]; then
            # Nominal 10% loss in bursts: 0.04% enter bad / 0.36% leave bad
            # per packet. Bad always drops, good never drops.
            [[ "$loss" == 10 && -z "${BURST_MS:-}" ]]
            drop=(gemodel 0.04% 0.36% 100% 0%)
        fi
        if [[ "$post_shaper" == 1 ]]; then
            ((bridge_stage))
            ip netns exec "$j" tc qdisc del dev jb root 2>/dev/null || :
            ip netns exec "$r" tc qdisc del dev af root
            ip netns exec "$r" tc qdisc add dev af root netem limit "${BENCH_REVERSE_QUEUE_PACKETS:-6000}" delay "${reverse_delay}ms"
            ip netns exec "$r" tc qdisc replace dev bf root netem limit "$queue" delay "${forward_delay}ms" rate "${link_rate}mbit"
        else
            ip netns exec "$r" tc qdisc replace dev bf root netem limit "$queue" delay "${forward_delay}ms" rate "${link_rate}mbit" loss "${drop[@]}" seed "$seed" "${duplicate[@]}"
        fi
        if ((bridge_stage)); then
            if [[ -n "$slow_first_seq" && "$mode" != linux-* ]]; then
                # Keep the link shaper ahead of this bridge. Delay the
                # selected full-sized data segment, not its small neighbor.
                ip netns exec "$j" tc qdisc del dev jb root 2>/dev/null || :
                ip netns exec "$j" tc qdisc add dev jb root handle 1: prio bands 2 \
                    priomap 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1
                ip netns exec "$j" tc qdisc add dev jb parent 1:1 handle 11: netem limit 6000 delay 35ms
                ip netns exec "$j" tc qdisc add dev jb parent 1:2 handle 12: netem limit 6000 delay 20ms "${jitter}ms" seed "$seed"
                ip netns exec "$j" tc filter add dev jb parent 1: protocol ip prio 1 u32 \
                    match ip protocol 6 0xff match ip dport 39325 0xffff \
                    match u16 0x0400 0xfc00 at 2 match u32 "$slow_first_seq" 0xffffffff at 24 flowid 1:1
            else
                impairment=()
                jitter_queue=6000
                if [[ "${BENCH_POST_SHAPER_LOSS:-0}" == 1 ]]; then
                    impairment=(loss "${drop[@]}")
                    if [[ "${BENCH_REORDER_PCT:-1}" != 0 ]]; then
                        impairment+=(reorder "${BENCH_REORDER_PCT:-1}%" 0%)
                    fi
                    jitter_queue=$queue
                fi
                variation=()
                if ((jitter)); then variation+=("${jitter}ms"); fi
                ip netns exec "$j" tc qdisc replace dev jb root netem limit "$jitter_queue" delay 20ms "${variation[@]}" seed "$seed" "${impairment[@]}"
            fi
        fi
        if ((drop_data_ordinal || drop_initial_syn)); then
            # Match only this fixture's forward TCP data. "ordinal" counts
            # packets of at least 1 KiB, not handshake/ACK traffic.
            ip netns exec "$r" nft delete table ip bbr_start_drop 2>/dev/null || :
            startup_repair_rule=
            startup_orig_rule=
            startup_syn_rule=
            if ((drop_data_ordinal)); then
                startup_orig_rule="ip length >= 1024 numgen inc mod 2147483647 == $((drop_data_ordinal - 1)) add @early_seq { tcp sequence } counter drop comment \"original\""
            fi
            if ((drop_initial_syn)); then
                startup_syn_rule='tcp flags & (syn | ack) == syn numgen inc mod 2147483647 == 0 counter drop comment "initial_syn"'
            fi
            if ((drop_data_repair)); then
                startup_repair_rule='ip length >= 1024 tcp sequence @early_seq numgen inc mod 2147483647 == 0 counter drop comment "first_repair"'
            fi
            ip netns exec "$r" nft -f - <<EOF
table ip bbr_start_drop {
    set early_seq { typeof tcp sequence; flags dynamic; size 1; }
    chain selected {
        $startup_repair_rule
        $startup_orig_rule
        $startup_syn_rule
    }
    chain forward {
        type filter hook forward priority 0; policy accept;
        oifname "bf" ip daddr 198.18.136.2 tcp dport 39325 jump selected
    }
}
EOF
        fi
        captures=()
        trace_opts=()
        if [[ "${TRACE_IMMEDIATE:-0}" == 1 ]]; then trace_opts+=(--immediate-mode -U); fi
        if [[ -n "${TRACE_TCPDUMP:-}" ]]; then
            for tap in "tx:$a" "rx:$b"; do
                side=${tap%:*}; ns=${tap#*:}
                ip netns exec "$ns" env LD_LIBRARY_PATH="${TRACE_LIBRARY_PATH:-}"                     "$TRACE_TCPDUMP" "${trace_opts[@]}" -n -Z root -i eth0 -B 8192 -s 128                     -w "$out/$tag.$side.pcap" 'tcp port 39325 and host 198.18.136.2'                     2> "$out/$tag.$side.capture" &
                captures+=("$!")
            done
            sleep .25
            for pid in "${captures[@]}"; do kill -0 "$pid"; done
        fi
        if [[ "$mode" == qtcp-dual || "$mode" == qtcp-dual-fixed ]]; then
            ip -n "$b" addr flush scope global dev eth0
            fixed=()
            if [[ "$mode" == qtcp-dual-fixed ]]; then fixed+=(SMOL_BRUTAL_MBPS="$qtcp_rate" SMOL_BRUTAL_GAIN="$gain"); fi
            rx_mac=$(ip -n "$b" -o link show eth0 | sed -n 's/.*link\/ether \([^ ]*\).*/\1/p')
            run_endpoint rx "$b" env SMOL_QTCP_DUAL=1 SMOL_LAB_RX_INGRESS_ONLY=1 SMOL_PC_RECEIVER=qtcp SMOL_PC_RX_MIB="${RX_WINDOW_MIB:-128}" "${fixed[@]}" \
                timeout "$rx_timeout" "$sender" eth0 "$rx_mac" "rx-$tag" 0 > "$out/$tag.rx" &
        elif [[ ( "$mode" == linux-bbr && "${BBR_CONTROLLED_BASELINE:-0}" == 1 ) || "$mode" == bbr-controlled-* || ( "$mode" == rust-brutal-sparse-* && "$mode" != rust-brutal-sparse-stock ) ]]; then
            ip -n "$b" addr flush scope global dev eth0
            rx_mac=$(ip -n "$b" -o link show eth0 | sed -n 's/.*link\/ether \([^ ]*\).*/\1/p')
            offer=standard
            if [[ "$mode" == bbr-controlled-sack || "$mode" == bbr-controlled-both || "$mode" == bbr-controlled-next-sack* || "$mode" == bbr-controlled-next-both || "$mode" == bbr-controlled-next-spare* || ( "$mode" == rust-brutal-sparse-* && "$mode" != rust-brutal-sparse-control ) ]]; then offer=irrevocable; fi
            if [[ "$mode" == bbr-controlled-next-clock-negotiated || "$mode" == bbr-controlled-next-clock-combined ]]; then offer=irrevocable; fi
            pattern=(); if [[ "$mode" != linux-bbr ]]; then pattern+=(SMOL_PC_CHECK_PATTERN=1); fi
            ip netns exec "$b" env SMOL_PC_RECEIVER="$offer" "${pattern[@]}" SMOL_PC_RX_MIB="${PC_RX_MIB-}" \
                timeout "$rx_timeout" "$sender" eth0 "$rx_mac" "rx-$tag" 0 > "$out/$tag.rx" &
        else
            ip -n "$b" addr replace 198.18.136.2/30 dev eth0
            ip -n "$b" route replace 198.18.135.0/30 via 198.18.136.1
            run_endpoint rx "$b" env RX_SOCKET_MIB="${RX_SOCKET_MIB:-0}" timeout "$rx_timeout" python3 "$d/probe.py" receive > "$out/$tag.rx" &
        fi
        rx=$!
        sleep .25
        if [[ -n "$resource_root" ]]; then
            cat /proc/stat > "$out/$tag.cpu-before"
        fi
        case "$mode" in
          linux-bbr|linux-brutal)
            run_endpoint tx "$a" timeout "$tx_timeout" python3 "$d/probe.py" "${mode#linux-}" "$linux_rate" "$gain" > "$out/$tag.tx" &
            ;;
          bbr-controlled-*)
            extra=()
            if [[ -n "${BBR_TEST_FLOW_SEED:-}" ]]; then
                extra+=(SMOL_LAB_FLOW_SEED="$BBR_TEST_FLOW_SEED")
            fi
            # Keep the ACK processing clock fresh during long ingress batches.
            # The drain clock is retained only to reproduce older results.
            case "${BBR_CONTROLLED_FRESH_CLOCK:-1}" in
              1) extra+=(SMOL_LAB_FRESH_CLOCK=1);;
              0) ;;
              *) echo "BBR_CONTROLLED_FRESH_CLOCK must be 0 or 1" >&2; exit 2;;
            esac
            if [[ "$mode" == bbr-controlled-sack || "$mode" == bbr-controlled-both || "$mode" == bbr-controlled-next-sack* || "$mode" == bbr-controlled-next-both || "$mode" == bbr-controlled-next-spare* ]]; then extra+=(SMOL_PC_ALLOW_IRREVOCABLE=1); fi
            if [[ "$mode" == bbr-controlled-copies || "$mode" == bbr-controlled-both || "$mode" == bbr-controlled-next-both || "$mode" == bbr-controlled-next-spare* ]]; then extra+=(SMOL_BBR_REPAIR_FEEDBACK=1); fi
            if [[ "$mode" == bbr-controlled-next-spare* ]]; then extra+=(SMOL_BBR_REPAIR_SPARE_ONLY=1); fi
            case "$mode" in
              bbr-controlled-next-spare-delivery|bbr-controlled-next-sack-delivery) extra+=(SMOL_BBR_STARTUP_DELIVERY_WATERMARK=1);;
              bbr-controlled-next-spare-conserve) extra+=(SMOL_BBR_CONSERVE=1);;
              bbr-controlled-next-spare-headcredit) extra+=(SMOL_BBR_HEAD_CREDIT=1);;
              bbr-controlled-next-spare-headcredit-evidence) extra+=(SMOL_BBR_HEAD_CREDIT=1 SMOL_RACK_RETRANS_EVIDENCE=1);;
              bbr-controlled-next-spare-headcredit-evidence-keepreo) extra+=(SMOL_BBR_HEAD_CREDIT=1 SMOL_RACK_RETRANS_EVIDENCE=1 SMOL_RACK_KEEP_REO=1);;
              bbr-controlled-next-spare-headcredit-evidence-keepreo-rackonly) extra+=(SMOL_BBR_HEAD_CREDIT=1 SMOL_RACK_RETRANS_EVIDENCE=1 SMOL_RACK_KEEP_REO=1 SMOL_BBR_RACK_ONLY_FAST_HEAD=1);;
              bbr-controlled-next-spare-headcredit-evidence-keepreo-rackonly-oldclock) extra+=(SMOL_BBR_HEAD_CREDIT=1 SMOL_RACK_RETRANS_EVIDENCE=1 SMOL_RACK_KEEP_REO=1 SMOL_BBR_RACK_ONLY_FAST_HEAD=1 SMOL_BBR_ACK_RETIME=0);;
              bbr-controlled-next-spare-headcredit-evidence-keepreo-startuphead) extra+=(SMOL_BBR_HEAD_CREDIT=1 SMOL_RACK_RETRANS_EVIDENCE=1 SMOL_RACK_KEEP_REO=1 SMOL_BBR_RACK_ONLY_FAST_HEAD=after-startup);;
              bbr-controlled-next-spare-recheck0) extra+=(SMOL_BBR_STARTUP_RECHECK_BUDGET=0);;
              bbr-controlled-next-spare-recheck2) extra+=(SMOL_BBR_STARTUP_RECHECK_BUDGET=2);;
            esac
            if [[ "$mode" == bbr-controlled-next* ]]; then extra+=(SMOL_BBR_NEXT=1)
            else extra+=(SMOL_BBR_V1=1); fi
            phase=1; quantum=400; tx_mib=4
            case "$mode" in
              bbr-controlled-next-clock-stock) phase=0; quantum=0;;
              bbr-controlled-next-clock-bounded) phase=1; quantum=0;;
              bbr-controlled-next-clock-negotiated|bbr-controlled-next-clock-fallback|bbr-controlled-next-clock-combined|bbr-controlled-next-clock-fallback-copies)
                phase=1; quantum=0
                tx_mib=${BBR_TEST_TX_MIB:-8}
                [[ "$tx_mib" == 4 || "$tx_mib" == 8 ]] || { echo "BBR_TEST_TX_MIB must be 4 or 8" >&2; exit 2; }
                expected_irrevocable=0
                if [[ "$mode" == bbr-controlled-next-clock-negotiated || "$mode" == bbr-controlled-next-clock-combined ]]; then expected_irrevocable=1; fi
                if [[ "$mode" == bbr-controlled-next-clock-combined || "$mode" == bbr-controlled-next-clock-fallback-copies ]]; then extra+=(SMOL_BBR_REPAIR_FEEDBACK=1); fi
                extra+=(SMOL_PC_ALLOW_IRREVOCABLE=1 SMOL_PC_EXPECT_IRREVOCABLE="$expected_irrevocable");;
              bbr-controlled-next-clock-bounded-8mib) phase=1; quantum=0; tx_mib=8;;
              bbr-controlled-next-clock-batch) phase=1; quantum=400;;
            esac
            if [[ "$mode" == bbr-controlled-next-clock-* ]]; then extra+=(SMOL_PACE_TRACE=1); fi
            ip netns exec "$a" env -u SMOL_PC_ALLOW_IRREVOCABLE -u SMOL_PC_EXPECT_IRREVOCABLE -u SMOL_LAB_FRESH_CLOCK -u SMOL_LAB_BOUNDED_POLL -u SMOL_BBR_REPAIR_SPARE_ONLY -u SMOL_BBR_REPAIR_FEEDBACK -u SMOL_BBR_STARTUP_RECHECK_BUDGET -u SMOL_BBR_STARTUP_DELIVERY_WATERMARK -u SMOL_BBR_CONSERVE -u SMOL_BBR_HEAD_CREDIT -u SMOL_RACK_RETRANS_EVIDENCE -u SMOL_RACK_KEEP_REO -u SMOL_BBR_RACK_ONLY_FAST_HEAD -u SMOL_LAB_FLOW_SEED -u SMOL_BBR_ACK_RETIME "${extra[@]}" SMOL_PC_CHECK_PATTERN=1 SMOL_LAB_TX_MIB="$tx_mib" SMOL_PC_TX_SPAN_MIB=24 \
                SMOL_RACK_SACK_THRESHOLD=1 SMOL_BBR_RACK_RTO_TEST=1 SMOL_BBR_MULTI=1 SMOL_TLP=1 SMOL_BBR_WIRE_RATE=1 \
                SMOL_RING=1 SMOL_PACE_PHASE="$phase" SMOL_PACE_QUANTUM_US="$quantum" \
                timeout "$tx_timeout" "$sender" eth0 "$mac" "$tag" 0 > "$out/$tag.tx" &
            ;;
          qtcp-dual|qtcp-dual-fixed)
            if [[ "$mode" == qtcp-dual-fixed ]]; then brutal=(SMOL_BRUTAL_MBPS="$qtcp_rate" SMOL_BRUTAL_GAIN="$gain")
            else brutal=(SMOL_BRUTAL_AUTO=1); fi
            run_endpoint tx "$a" env SMOL_QTCP_DUAL=1 SMOL_LAB_RX_INGRESS_ONLY=1 "${brutal[@]}" SMOL_PC_EXPECT_IRREVOCABLE=1 \
                SMOL_RING=1 SMOL_LAB_FRESH_CLOCK=1 \
                timeout "$tx_timeout" "$sender" eth0 "$mac" "$tag" 0 > "$out/$tag.tx" &
            ;;
          qtcp-auto)
            run_endpoint tx "$a" env SMOL_BRUTAL_AUTO=1 SMOL_BRUTAL_CONTROLLED_SACK=0 \
                SMOL_RING=1 SMOL_LAB_FRESH_CLOCK=1 \
                timeout "$tx_timeout" "$sender" eth0 "$mac" "$tag" 0 > "$out/$tag.tx" &
            ;;
          rust-bbr)
            ip netns exec "$a" env SMOL_BBR_V1=1 SMOL_BBR_MULTI=1 SMOL_TLP=1 SMOL_BBR_WIRE_RATE=1 \
                SMOL_RING=1 SMOL_PACE_PHASE=1 SMOL_PACE_QUANTUM_US=400 \
                timeout "$tx_timeout" "$sender" eth0 "$mac" "$tag" 0 > "$out/$tag.tx" &
            ;;
          rust-brutal|rust-brutal-rack|rust-brutal-rack-copy|rust-brutal-rack-preserve|rust-brutal-rack-head|rust-brutal-rack-bounded|rust-brutal-rack-rto-age|rust-brutal-rack-rto-age-copy|rust-brutal-rack-rto-age-zero-reo|rust-brutal-rack-rto-age-zero-reo-stall-copy|rust-brutal-rack-rto-age-zero-reo-stall-copy-first-send|rust-brutal-profile-base|rust-brutal-profile-pc-4|rust-brutal-profile-pc-8|rust-brutal-profile-pc-16|rust-brutal-sparse-control|rust-brutal-sparse-enabled|rust-brutal-sparse-stock|rust-brutal-sparse-retain|rust-brutal-sparse-pipe-cache)
            extra=()
            if [[ "$mode" == rust-brutal-rack* ]]; then
                extra=(SMOL_RACK_SACK_THRESHOLD=1)
            fi
            if [[ "$mode" == rust-brutal-rack-copy || "$mode" == rust-brutal-rack-rto-age-copy ]]; then extra+=(SMOL_BRUTAL_HEAD_COPY=1); fi
            if [[ "$mode" == rust-brutal-rack-preserve ]]; then extra+=(SMOL_BRUTAL_PRESERVE_RTO=1); fi
            if [[ "$mode" == rust-brutal-rack-head ]]; then extra+=(SMOL_BRUTAL_RTO_HEAD_ONLY=1); fi
            if [[ "$mode" == rust-brutal-rack-bounded ]]; then extra+=(SMOL_BRUTAL_RTO_HEAD_BOUNDED=1); fi
            if [[ "$mode" == rust-brutal-rack-rto-age* ]]; then extra+=(SMOL_BRUTAL_RACK_RTO=1); fi
            if [[ "$mode" == rust-brutal-rack-rto-age-zero-reo* ]]; then extra+=(SMOL_BRUTAL_RACK_RTO_ZERO_REO=1); fi
            if [[ "$mode" == *-stall-copy* ]]; then extra+=(SMOL_BRUTAL_STALLED_HEAD_COPY=1); fi
            if [[ "$mode" == *-stall-copy-first-send ]]; then extra+=(SMOL_BRUTAL_COPY_FIRST_SEND=1); fi
            if [[ "$mode" == rust-brutal-profile-* ]]; then
                extra+=(SMOL_RACK_SACK_THRESHOLD=1 SMOL_BRUTAL_RACK_RTO=1 SMOL_BRUTAL_RACK_RTO_ZERO_REO=1)
                case "$mode" in
                  rust-brutal-profile-pc-4) extra+=(SMOL_LAB_TX_MIB=4);;
                  rust-brutal-profile-pc-8) extra+=(SMOL_LAB_TX_MIB=8);;
                  rust-brutal-profile-pc-16) extra+=(SMOL_LAB_TX_MIB=16);;
                esac
            fi
            if [[ "$mode" == rust-brutal-sparse-* ]]; then
                extra+=(SMOL_RACK_SACK_THRESHOLD=1 SMOL_BRUTAL_RACK_RTO=1 SMOL_BRUTAL_RACK_RTO_ZERO_REO=1                         SMOL_PC_ALLOW_IRREVOCABLE=1 SMOL_LAB_TX_MIB="${PC_TX_MIB:-4}" SMOL_PC_TX_SPAN_MIB="${PC_TX_SPAN_MIB:-10}")
            fi
            if [[ "$mode" == rust-brutal-sparse-* && "$mode" != rust-brutal-sparse-stock ]]; then extra+=(SMOL_PC_CHECK_PATTERN=1); fi
            if [[ "$mode" == rust-brutal-sparse-retain ]]; then extra+=(SMOL_PC_RETAIN_SACKED=1); fi
            if [[ "$mode" == rust-brutal-sparse-pipe-cache ]]; then extra+=(SMOL_RACK_CACHE_PIPE=1); fi
            ip netns exec "$a" env "${extra[@]}" SMOL_BRUTAL_MBPS="$rate" SMOL_BRUTAL_GAIN="$gain" \
                SMOL_RING=1 SMOL_PACE_PHASE=1 SMOL_PACE_QUANTUM_US="${BRUTAL_PACE_QUANTUM_US:-400}" \
                timeout "$tx_timeout" "$sender" eth0 "$mac" "$tag" 0 > "$out/$tag.tx" &
            ;;
          *) exit 2 ;;
        esac
        tx=$!
        diag_pid=
        if [[ "${BENCH_TCP_DIAG:-0}" == 1 && "$mode" == linux-* ]]; then
            (
                for delay in 1 2 4 6; do
                    sleep "$delay"
                    date -Ins
                    cat /proc/net/sockstat
                    for endpoint in "$a" "$b"; do
                        echo "$endpoint"
                        ip netns exec "$endpoint" ss -tinmO
                        ip netns exec "$endpoint" nstat -az TcpExtTCPMemoryPressures TcpExtTCPToZeroWindowAdv TcpExtTCPFromZeroWindowAdv TcpExtTCPRcvQDrop
                    done
                done
            ) > "$out/$tag.tcp-diag" 2>&1 &
            diag_pid=$!
        fi
        burst_pid=
        if [[ "${FEEDBACK_STEPS:-0}" == 1 ]]; then
            [[ "$loss" == 0 && -z "${BURST_MS:-}" && "${TEST_BURST_MODEL:-0}" != 1 ]]
            (
                sleep 3
                ip netns exec "$r" tc qdisc change dev bf root netem limit "$queue" delay "${forward_delay}ms" rate "${link_rate}mbit" loss random 10% seed "$seed"
                printf '10%% '; date -u +%FT%T.%NZ
                sleep 4
                ip netns exec "$r" tc qdisc change dev bf root netem limit "$queue" delay "${forward_delay}ms" rate "${link_rate}mbit" loss random 2% seed "$seed"
                printf '2%% '; date -u +%FT%T.%NZ
            ) > "$out/$tag.steps" &
            burst_pid=$!
        fi
        if [[ -n "${BURST_MS:-}" ]]; then
            [[ "$BURST_MS" =~ ^[0-9]+$ ]] && ((BURST_MS > 0))
            (
                sleep "${BURST_AT_S:-4}"
                ip netns exec "$r" tc qdisc change dev bf root netem limit "$queue" delay "${forward_delay}ms" rate "${link_rate}mbit" loss random 100%
                date -u +%FT%T.%NZ
                sleep "$(awk -v ms="$BURST_MS" 'BEGIN {printf "%.3f", ms/1000}')"
                ip netns exec "$r" tc qdisc change dev bf root netem limit "$queue" delay "${forward_delay}ms" rate "${link_rate}mbit" loss random "$loss%" seed "$seed"
                date -u +%FT%T.%NZ
            ) > "$out/$tag.burst" &
            burst_pid=$!
        fi
        rx_status=0; tx_status=0
        wait "$rx" || rx_status=$?
        wait "$tx" || tx_status=$?
        if [[ -n "$diag_pid" ]]; then wait "$diag_pid" || :; fi
        if [[ -n "$resource_root" ]]; then
            cat /proc/stat > "$out/$tag.cpu-after"
            for side in tx rx; do
                group="$resource_root/$tag-$side"
                cat "$group/cpu.stat" > "$out/$tag.$side.cpu"
                cat "$group/memory.peak" > "$out/$tag.$side.memory-peak"
                rmdir "$group"
            done
        fi
        if [[ -n "$burst_pid" ]]; then wait "$burst_pid"; fi
        for pid in "${captures[@]}"; do kill -INT "$pid" 2>/dev/null || :; done
        for pid in "${captures[@]}"; do wait "$pid" || :; done
        printf '{"receiver_exit":%d,"sender_exit":%d}\n' "$rx_status" "$tx_status" > "$out/$tag.status"
        if [[ "$rx_status" != 0 || "$tx_status" != 0 ]]; then
            printf '%s receive=%s send=%s (incomplete)\n' "$tag" "$rx_status" "$tx_status"
            if [[ "${KEEP_FAILED:-0}" != 1 ]]; then exit 1; fi
        fi
        ip netns exec "$r" tc -j -s qdisc show dev bf > "$out/$tag.tc"
        if [[ "${BENCH_POST_SHAPER_LOSS:-0}" == 1 ]]; then
            ip netns exec "$r" tc -j -s qdisc show dev af > "$out/$tag.reverse.tc"
        fi
        if ((bridge_stage)); then
            ip netns exec "$j" tc -j -s qdisc show dev jb > "$out/$tag.jitter.tc"
        fi
        if ((drop_data_ordinal || drop_initial_syn)); then
            ip netns exec "$r" nft -j list table ip bbr_start_drop > "$out/$tag.start-drop.json"
        fi
        printf '%s ' "$tag"; cat "$out/$tag.rx"
    done
done

python3 - "$out" "$seed" "${LOSSES:-0 2 10}" "${MODES:-linux-bbr rust-bbr rust-brutal}" <<'PY'
import json
import sys
from pathlib import Path

root, seed, losses, modes = sys.argv[1:]
rows = []
for loss in losses.split():
    raw = {}
    for mode in modes.split():
        path = Path(root, f"{mode}-{loss}-{seed}.rx")
        status = json.loads(path.with_suffix(".status").read_text())
        raw[mode] = json.loads(path.read_text())["steady_mbps"] if not any(status.values()) else None
    baseline = raw.get("linux-bbr")
    rust_before = raw.get("rust-brutal")
    rack_before = raw.get("rust-brutal-rack")
    preserve = raw.get("rust-brutal-rack-preserve")
    age_rto = raw.get("rust-brutal-rack-rto-age")
    head_clock = raw.get("rust-brutal-rack-rto-age-zero-reo-stall-copy")
    first_send = raw.get("rust-brutal-rack-rto-age-zero-reo-stall-copy-first-send")
    rows.append({
        "forward_loss_percent": float(loss),
        "steady_mbps": raw,
        "percent_of_paired_linux_bbr": {
            mode: round(100 * mbps / baseline, 1) if mbps is not None else None for mode, mbps in raw.items()
        } if baseline else None,
        "rack_change_percent": round(100 * (raw["rust-brutal-rack"] / rust_before - 1), 1)
        if rust_before and raw.get("rust-brutal-rack") is not None else None,
        "head_copy_change_percent": round(100 * (raw["rust-brutal-rack-copy"] / rack_before - 1), 1)
        if rack_before and raw.get("rust-brutal-rack-copy") is not None else None,
        "rto_preserve_change_percent": round(100 * (raw["rust-brutal-rack-preserve"] / rack_before - 1), 1)
        if rack_before and raw.get("rust-brutal-rack-preserve") is not None else None,
        "rto_age_change_vs_preserve_percent": round(100 * (age_rto / preserve - 1), 1)
        if preserve and age_rto is not None else None,
        "rto_age_copy_change_percent": round(100 * (raw["rust-brutal-rack-rto-age-copy"] / age_rto - 1), 1)
        if age_rto and raw.get("rust-brutal-rack-rto-age-copy") is not None else None,
        "rto_zero_reo_change_percent": round(100 * (raw["rust-brutal-rack-rto-age-zero-reo"] / age_rto - 1), 1)
        if age_rto and raw.get("rust-brutal-rack-rto-age-zero-reo") is not None else None,
        "first_send_clock_change_percent": round(100 * (first_send / head_clock - 1), 1)
        if head_clock and first_send is not None else None,
        "rto_head_change_percent": round(100 * (raw["rust-brutal-rack-head"] / rack_before - 1), 1)
        if rack_before and raw.get("rust-brutal-rack-head") is not None else None,
    })
print(json.dumps(rows, indent=2))
PY
