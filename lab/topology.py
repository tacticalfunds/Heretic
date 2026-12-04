"""Load and validate lab/topology.yaml."""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parent.parent
DEFAULT_PATH = REPO / "lab" / "topology.yaml"

# Every lab address must sit inside one of these. This is the scope boundary
# that the probes and the pen-test runner enforce.
LAB_RANGES = [ipaddress.ip_network(n) for n in (
    "198.51.100.0/24", "203.0.113.0/24", "172.16.10.0/24", "10.10.20.0/24",
)]
IFNAME_MAX = 15  # Linux IFNAMSIZ - 1


@dataclass(frozen=True)
class Link:
    a: str          # host or switch name (without prefix)
    a_if: str
    b: str
    b_if: str
    bridged: bool   # True when b is a switch and b_if must join its br0


class Topology:
    def __init__(self, data: dict):
        self.prefix: str = data.get("prefix", "hx-")
        self.switches: list[str] = list(data.get("switches", []))
        self.hosts: dict[str, dict] = dict(data.get("hosts", {}))
        self.services: list[dict] = list(data.get("services", []))

    # --- naming ----------------------------------------------------------
    def ns(self, name: str) -> str:
        return self.prefix + name

    def all_nodes(self) -> list[str]:
        return self.switches + list(self.hosts)

    # --- links -----------------------------------------------------------
    def links(self) -> list[Link]:
        out: list[Link] = []
        seen: set[frozenset] = set()
        for host, spec in self.hosts.items():
            for ifname, ifspec in spec.get("ifaces", {}).items():
                peer = ifspec["peer"]
                if peer in self.switches:
                    out.append(Link(host, ifname, peer, f"p-{host}", True))
                    continue
                peer_host, peer_if = peer.split(":", 1)
                key = frozenset({(host, ifname), (peer_host, peer_if)})
                if key in seen:
                    continue
                seen.add(key)
                out.append(Link(host, ifname, peer_host, peer_if, False))
        return out

    # --- addressing ------------------------------------------------------
    def addresses(self, host: str) -> list[tuple[str, ipaddress.IPv4Interface]]:
        out = []
        for ifname, ifspec in self.hosts[host].get("ifaces", {}).items():
            for a in ifspec.get("addrs", []):
                out.append((ifname, ipaddress.ip_interface(a)))
        return out

    def primary_ip(self, host: str) -> str:
        return str(self.addresses(host)[0][1].ip)

    def service_targets(self) -> list[dict]:
        """One entry per (service, address, port) the probes should try."""
        out = []
        for svc in self.services:
            if svc.get("probe", True) is False:
                continue
            for listen in svc["listen"]:
                proto, port = listen.split("/")
                for _ifname, iface in self.addresses(svc["host"]):
                    out.append({"service": svc["name"], "host": svc["host"],
                                "ip": str(iface.ip), "proto": proto, "port": int(port)})
        return out

    # --- validation ------------------------------------------------------
    def validate(self) -> list[str]:
        errors: list[str] = []
        names = self.all_nodes()
        if len(names) != len(set(names)):
            errors.append("duplicate host/switch names")
        seen_ips: dict[str, str] = {}
        switch_members: dict[str, set] = {s: set() for s in self.switches}
        for host, spec in self.hosts.items():
            for ifname, ifspec in spec.get("ifaces", {}).items():
                if len(ifname) > IFNAME_MAX:
                    errors.append(f"{host}:{ifname} interface name too long")
                peer = ifspec.get("peer")
                if peer in self.switches:
                    if host in switch_members[peer]:
                        errors.append(f"{host} has two interfaces on switch {peer}")
                    switch_members[peer].add(host)
                    if len(f"p-{host}") > IFNAME_MAX:
                        errors.append(f"switch port name p-{host} too long")
                elif peer and ":" in peer:
                    ph, pi = peer.split(":", 1)
                    back = self.hosts.get(ph, {}).get("ifaces", {}).get(pi, {}).get("peer")
                    if back != f"{host}:{ifname}":
                        errors.append(f"{host}:{ifname} -> {peer} is not reciprocal (got {back})")
                else:
                    errors.append(f"{host}:{ifname} has invalid peer {peer!r}")
                for a in ifspec.get("addrs", []):
                    try:
                        iface = ipaddress.ip_interface(a)
                    except ValueError as e:
                        errors.append(f"{host}:{ifname} bad address {a}: {e}")
                        continue
                    if iface.version != 4:
                        errors.append(f"{host}:{ifname} {a}: lab is IPv4-only")
                    if not any(iface.ip in r for r in LAB_RANGES):
                        errors.append(f"{host}:{ifname} {a} is outside the lab ranges")
                    ip = str(iface.ip)
                    if ip in seen_ips:
                        errors.append(f"{ip} used by both {seen_ips[ip]} and {host}")
                    seen_ips[ip] = host
        for svc in self.services:
            if svc.get("host") not in self.hosts:
                errors.append(f"service {svc.get('name')} on unknown host {svc.get('host')}")
            if "argv" in svc and not (REPO / svc["argv"][0]).exists():
                errors.append(f"service {svc['name']}: {svc['argv'][0]} not found")
            if "argv" not in svc and "cmd" not in svc:
                errors.append(f"service {svc['name']}: needs argv (python script) or cmd")
            for listen in svc.get("listen", []):
                proto, _, port = listen.partition("/")
                if proto not in ("tcp", "udp") or not port.isdigit():
                    errors.append(f"service {svc['name']}: bad listen {listen}")
        return errors


def in_lab_scope(ip: str) -> bool:
    addr = ipaddress.ip_address(ip)
    return any(addr in r for r in LAB_RANGES)


def load(path: Path | str | None = None) -> Topology:
    with open(path or DEFAULT_PATH) as f:
        return Topology(yaml.safe_load(f))
