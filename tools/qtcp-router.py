#!/usr/bin/env python3
"""Create a dedicated qtcp transport link and install scoped host routing policy."""

import argparse
import ipaddress
import os
from pathlib import Path
import re
import subprocess
import sys


def run(*args, input_text=None):
    subprocess.run(args, input=input_text, text=True, check=True)


def name(value):
    if not re.fullmatch(r"[A-Za-z0-9_.-]+", value) or value in {".", ".."}:
        raise argparse.ArgumentTypeError("invalid namespace/interface name")
    return value


def interface(value):
    if len(value) > 15 or value == "lo":
        raise argparse.ArgumentTypeError("invalid dedicated interface name")
    return name(value)


def table_name(value):
    if not re.fullmatch(r"qtcp_[A-Za-z0-9_]+", value):
        raise argparse.ArgumentTypeError("table name must start with qtcp_")
    return value


def port(value):
    number = int(value)
    if not 1 <= number <= 65535:
        raise ValueError("port must be in 1–65535")
    return number


def split_address(value):
    # Brackets distinguish IPv6 addresses from optional port suffixes.
    if value.startswith("["):
        address, separator, suffix = value[1:].partition("]")
        if not separator or (suffix and not suffix.startswith(":")):
            raise ValueError("invalid bracketed IP address")
        return ipaddress.ip_address(address), suffix.removeprefix(":")
    try:
        return ipaddress.ip_address(value), ""
    except ValueError:
        address, sep, suffix = value.partition(":")
        if not sep:
            raise
        return ipaddress.IPv4Address(address), suffix


def peer_spec(value):
    address, suffix = split_address(value)
    return address, port(suffix)


def publish_spec(value):
    address, suffix = split_address(value)
    external, internal = suffix.split(":")
    return address, port(external), port(internal)


def nat_endpoint(address, suffix):
    if not suffix:
        return str(address)
    host = f"[{address}]" if address.version == 6 else str(address)
    return f"{host}:{suffix}"


def snat_spec(value):
    address, ports = split_address(value)
    if not ports:
        return address, ""
    start, sep, end = ports.partition("-")
    first, last = port(start), port(end if sep else start)
    if first > last:
        raise ValueError("SNAT port range is reversed")
    return address, f"{first}-{last}"


def create(args):
    gateway, transport = args.host_address, args.transport_address
    if gateway.network != transport.network or gateway.ip == transport.ip:
        raise ValueError(
            "link addresses must be different addresses in the same IP subnet"
        )
    if args.host_if == args.transport_if:
        raise ValueError("veth ends must have different names")
    if Path("/run/netns", args.namespace).exists():
        raise ValueError("namespace already exists")
    family = f"-{gateway.version}"
    address_flags = ["nodad"] if gateway.version == 6 else []
    run("ip", "netns", "add", args.namespace)
    link_created = False
    try:
        run(
            "ip",
            "link",
            "add",
            args.host_if,
            "type",
            "veth",
            "peer",
            "name",
            args.transport_if,
            "netns",
            args.namespace,
        )
        link_created = True
        run(
            "ip",
            family,
            "addr",
            "add",
            str(gateway),
            "dev",
            args.host_if,
            *address_flags,
        )
        run("ip", "link", "set", args.host_if, "up")
        run(
            "ip",
            "-n",
            args.namespace,
            "addr",
            "add",
            str(transport),
            "dev",
            args.transport_if,
            *address_flags,
        )
        run("ip", "-n", args.namespace, "link", "set", args.transport_if, "up")
        run("ip", "-n", args.namespace, "link", "set", "lo", "up")
        run(
            "ip",
            "-n",
            args.namespace,
            family,
            "route",
            "add",
            "default",
            "via",
            str(gateway.ip),
            "dev",
            args.transport_if,
        )
        run(
            "ip",
            "netns",
            "exec",
            args.namespace,
            "tc",
            "qdisc",
            "replace",
            "dev",
            args.transport_if,
            "root",
            "fq",
        )
    except BaseException:
        if link_created:
            subprocess.run(["ip", "link", "del", args.host_if], check=False)
        subprocess.run(["ip", "netns", "del", args.namespace], check=False)
        raise


def policy(args):
    if args.host_if == args.wan_if or not (
        args.peer or args.publish or args.listen_port
    ):
        raise ValueError(
            "policy needs a distinct WAN interface and at least one peer or published port"
        )
    addr = args.transport_ip
    ipv6 = addr.version == 6
    family = "ip6" if ipv6 else "ip"
    forwarding = "ipv6/conf/all/forwarding" if ipv6 else "ipv4/ip_forward"
    if Path("/proc/sys/net", forwarding).read_text().strip() != "1":
        raise ValueError(
            f"enable IPv{addr.version} forwarding before installing policy"
        )
    if (
        any(peer.version != addr.version for peer, _ in args.peer)
        or any(public.version != addr.version for public, _, _ in args.publish)
        or (args.snat and args.snat[0].version != addr.version)
    ):
        raise ValueError("policy addresses must use the same IP family")
    link = subprocess.check_output(
        ["ip", "-d", "-o", "link", "show", "dev", args.host_if], text=True
    ).split()
    if "veth" not in link or not ({"link-netns", "link-netnsid"} & set(link)):
        raise ValueError(
            "host-if must be a veth connected to another network namespace"
        )
    route = subprocess.check_output(
        ["ip", f"-{addr.version}", "route", "get", str(addr)], text=True
    ).split()
    if "dev" not in route or route[route.index("dev") + 1] != args.host_if:
        raise ValueError("transport IP must route through host-if")
    run("ip", "link", "show", "dev", args.wan_if)
    table = args.table
    host, wan = f'"{args.host_if}"', f'"{args.wan_if}"'
    forward = f"add rule inet {table} forward"
    outgoing = f"iifname {host} oifname {wan} {family} saddr {addr}"
    incoming = f"iifname {wan} oifname {host} {family} daddr {addr}"
    commands = [
        f"create table inet {table}",
        f"add chain inet {table} input {{ type filter hook input priority filter; policy accept; }}",
        f"add chain inet {table} forward {{ type filter hook forward priority filter; policy accept; }}",
    ]
    if ipv6:
        # Neighbor discovery is link-local control traffic, including DAD.
        commands.append(
            f"add rule inet {table} input iifname {host} ip6 hoplimit 255 icmpv6 type {{ nd-neighbor-solicit, nd-neighbor-advert }} counter accept"
        )
    commands.append(f"add rule inet {table} input iifname {host} counter drop")
    for wire_port in args.listen_port:
        original = (
            f"ct original {family} daddr {addr} ct original proto-dst {wire_port}"
        )
        commands.extend(
            [
                f"{forward} {incoming} tcp dport {wire_port} ct direction original {original} ct state new,established counter accept",
                f"{forward} {outgoing} tcp sport {wire_port} ct direction reply {original} ct state established counter accept",
            ]
        )
    for peer, wire_port in args.peer:
        original = f"ct original {family} saddr {addr} ct original {family} daddr {peer} ct original proto-src 24000-24999 ct original proto-dst {wire_port}"
        commands.extend(
            [
                f"{forward} {outgoing} meta l4proto tcp ct direction original {original} ct state new,established counter accept",
                f"{forward} {incoming} meta l4proto tcp ct direction reply {original} ct state established counter accept",
            ]
        )
    for public, external, internal in args.publish:
        original = f"ct original {family} daddr {public} ct original proto-dst {external} ct status dnat"
        commands.extend(
            [
                f"{forward} {incoming} tcp dport {internal} ct direction original {original} ct state new,established counter accept",
                f"{forward} {outgoing} tcp sport {internal} ct direction reply {original} ct state established counter accept",
            ]
        )
    icmp = "ipv6-icmp" if ipv6 else "icmp"
    commands.extend(
        [
            f"{forward} {incoming} meta l4proto {icmp} ct state related counter accept",
            f"{forward} {outgoing} meta l4proto {icmp} ct state related counter accept",
            f"{forward} iifname {host} counter drop",
            f"{forward} oifname {host} counter drop",
        ]
    )
    if args.publish or args.snat or args.masquerade:
        commands.extend(
            [
                f"create table {family} {table}",
                f"add chain {family} {table} prerouting {{ type nat hook prerouting priority dstnat; policy accept; }}",
                f"add chain {family} {table} postrouting {{ type nat hook postrouting priority srcnat; policy accept; }}",
            ]
        )
        for public, external, internal in args.publish:
            commands.append(
                f"add rule {family} {table} prerouting iifname {wan} {family} daddr {public} tcp dport {external} counter dnat to {nat_endpoint(addr, str(internal))}"
            )
        if args.snat or args.masquerade:
            translation = (
                f"snat to {nat_endpoint(*args.snat)}" if args.snat else "masquerade"
            )
            commands.append(
                f"add rule {family} {table} postrouting {outgoing} meta l4proto tcp counter {translation}"
            )
    # nft executes one atomic transaction. Existing tables are never replaced.
    run("nft", "-f", "-", input_text="\n".join(commands) + "\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    link = commands.add_parser(
        "create", help="create a dedicated veth and transport namespace"
    )
    link.add_argument("--namespace", required=True, type=name)
    link.add_argument("--host-if", required=True, type=interface)
    link.add_argument("--transport-if", required=True, type=interface)
    link.add_argument("--host-address", required=True, type=ipaddress.ip_interface)
    link.add_argument("--transport-address", required=True, type=ipaddress.ip_interface)
    link.set_defaults(action=create)
    rules = commands.add_parser(
        "policy", help="install a dedicated nftables filter and optional NAT table"
    )
    rules.add_argument("--table", required=True, type=table_name)
    rules.add_argument("--host-if", required=True, type=interface)
    rules.add_argument("--wan-if", required=True, type=interface)
    rules.add_argument("--transport-ip", required=True, type=ipaddress.ip_address)
    rules.add_argument(
        "--peer", action="append", default=[], type=peer_spec, metavar="IP:PORT"
    )
    rules.add_argument(
        "--publish",
        action="append",
        default=[],
        type=publish_spec,
        metavar="PUBLIC_IP:PORT:TRANSPORT_PORT",
    )
    rules.add_argument(
        "--listen-port", action="append", default=[], type=port, metavar="PORT"
    )
    nat = rules.add_mutually_exclusive_group()
    nat.add_argument("--snat", type=snat_spec, metavar="IP[:FIRST-LAST]")
    nat.add_argument("--masquerade", action="store_true")
    rules.set_defaults(action=policy)
    args = parser.parse_args()
    try:
        if os.geteuid() != 0:
            raise PermissionError("run as root in the routing network namespace")
        args.action(args)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"qtcp-router: {error}\n")


if __name__ == "__main__":
    main()
