"""Load firewall/policy.yaml, compute the expected result of any flow, and lint the policy.

The oracle answers: "if host S tries to reach (ip, proto, port), what SHOULD
happen?" using the same result classes as lab/probe.py:

    open         allowed and something is listening
    closed       allowed, but nothing listening (TCP RST / ICMP port-unreachable)
    unreachable  denied with reject (ICMP admin-prohibited)
    filtered     denied with drop (silence)
"""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from lab.topology import REPO, Topology, in_lab_scope

DEFAULT_PATH = REPO / "firewall" / "policy.yaml"
ZONES = ("wan", "dmz", "lan", "fw")
ACTIONS = ("drop", "reject", "accept")
PROTOS = ("tcp", "udp", "icmp")
DENY_RESULT = {"drop": "filtered", "reject": "unreachable"}


@dataclass
class Rule:
    id: str
    frm: str
    to: str
    proto: str
    src: list[str] | None = None
    dst: list[str] | None = None
    ports: list[int] | None = None
    note: str = ""


@dataclass
class Publish:
    id: str
    public: str
    proto: str
    port: int
    to_host: str
    to_port: int
    src: list[str] | None = None
    note: str = ""


@dataclass
class Policy:
    topo: Topology
    defaults: dict[str, str]
    groups: dict[str, list[str]]
    rules: list[Rule]
    publish: list[Publish]
    masquerade: list[str] = field(default_factory=list)

    # ------------------------------------------------------------ resolution
    def zone(self, host: str) -> str:
        return self.topo.hosts[host]["zone"]

    def host_of_ip(self, ip: str) -> str | None:
        for host in self.topo.hosts:
            if any(str(i.ip) == ip for _n, i in self.topo.addresses(host)):
                return host
        return None

    def resolve(self, names: list[str] | None) -> tuple[set[str], set[str]] | None:
        """Expand group/host/IP names into (hosts, ips). None means 'any'."""
        if names is None:
            return None
        hosts, ips = set(), set()
        stack = list(names)
        while stack:
            n = stack.pop()
            if n in self.groups:
                stack.extend(self.groups[n])
            elif n in self.topo.hosts:
                hosts.add(n)
                ips.update(str(i.ip) for _x, i in self.topo.addresses(n))
            else:
                ips.add(str(ipaddress.ip_address(n)))
        return hosts, ips

    def _src_ok(self, names, src_host) -> bool:
        r = self.resolve(names)
        return r is None or src_host in r[0] or self.topo.primary_ip(src_host) in r[1]

    def _dst_ok(self, names, dst_ip) -> bool:
        r = self.resolve(names)
        return r is None or dst_ip in r[1]

    def listening(self, host: str, proto: str, port: int) -> bool:
        return any(s["host"] == host and f"{proto}/{port}" in s["listen"] for s in self.topo.services)

    def service_state(self, host: str, proto: str, port: int) -> str:
        if proto == "icmp":
            return "open"
        return "open" if self.listening(host, proto, port) else "closed"

    # ---------------------------------------------------------------- oracle
    def expected(self, src_host: str, ip: str, proto: str, port: int) -> tuple[str, str]:
        """Return (result, reason) for src_host -> ip:proto/port."""
        dst_host = self.host_of_ip(ip)
        if dst_host is None:
            raise ValueError(f"{ip} is not a lab address")
        sz, dz = self.zone(src_host), self.zone(dst_host)

        # 1. Firewall's own outbound traffic
        if sz == "fw":
            action = self.defaults[f"fw->{dz}"]
            if action == "accept":
                return self.service_state(dst_host, proto, port), f"default fw->{dz} accept"
            return DENY_RESULT[action], f"default fw->{dz} {action}"

        # 2. Published services (DNAT on the WAN interface only)
        if dz == "fw" and sz == "wan" and proto != "icmp":
            for p in self.publish:
                if p.public == ip and p.proto == proto and p.port == port and self._src_ok(p.src, src_host):
                    return self.service_state(p.to_host, proto, p.to_port), p.id

        # 3. Same zone, not through the firewall (same L2 segment)
        if sz == dz:
            return self.service_state(dst_host, proto, port), f"intra-zone {sz} (not via firewall)"

        # 4. Allow rules (input when dz == fw, forward otherwise)
        for r in self.rules:
            if r.frm != sz or r.to != dz or r.proto != proto:
                continue
            if r.ports is not None and port not in r.ports:
                continue
            if self._src_ok(r.src, src_host) and self._dst_ok(r.dst, ip):
                return self.service_state(dst_host, proto, port), r.id

        # 5. Default for the zone pair
        action = self.defaults[f"{sz}->{dz}"]
        if action == "accept":
            return self.service_state(dst_host, proto, port), f"default {sz}->{dz} accept"
        return DENY_RESULT[action], f"default {sz}->{dz} {action}"

    # ------------------------------------------------------------------ lint
    def lint(self) -> list[str]:
        errs: list[str] = []
        pairs = {f"{a}->{b}" for a in ZONES for b in ZONES if a != b}
        missing = pairs - set(self.defaults)
        if missing:
            errs.append(f"defaults missing for zone pairs: {sorted(missing)}")
        for pair, action in self.defaults.items():
            if pair not in pairs:
                errs.append(f"defaults: unknown zone pair {pair}")
            if action not in ACTIONS:
                errs.append(f"defaults: {pair} has invalid action {action}")
        for pair in ("wan->dmz", "wan->lan", "wan->fw"):
            if self.defaults.get(pair) != "drop":
                errs.append(f"defaults: {pair} must be drop (default-deny, stealth on the internet side)")
        for pair in ("dmz->wan", "dmz->lan", "dmz->fw", "lan->wan", "lan->dmz", "lan->fw"):
            if self.defaults.get(pair) == "accept":
                errs.append(f"defaults: {pair} must not be accept (default-deny)")

        for g, members in self.groups.items():
            for m in members:
                if m in self.groups or m in self.topo.hosts:
                    continue
                try:
                    if not in_lab_scope(m):
                        errs.append(f"group {g}: {m} is outside the lab ranges")
                except ValueError:
                    errs.append(f"group {g}: unknown member {m}")

        ids = [r.id for r in self.rules] + [p.id for p in self.publish]
        dupes = {i for i in ids if ids.count(i) > 1}
        if dupes:
            errs.append(f"duplicate rule ids: {sorted(dupes)}")

        for r in self.rules:
            where = f"rule {r.id}"
            if r.frm not in ZONES or r.to not in ZONES or r.frm == r.to:
                errs.append(f"{where}: bad zones {r.frm}->{r.to}")
                continue
            if r.proto not in PROTOS:
                errs.append(f"{where}: bad proto {r.proto}")
            if r.proto in ("tcp", "udp") and not r.ports:
                errs.append(f"{where}: {r.proto} rule without ports (any-port allow)")
            if r.proto == "icmp" and r.ports:
                errs.append(f"{where}: icmp rule cannot have ports")
            if r.frm == "wan" and r.to in ("dmz", "lan"):
                errs.append(f"{where}: WAN may reach internal zones only through `publish` (DNAT)")
            if r.frm == "fw":
                errs.append(f"{where}: firewall output is governed by defaults fw->*")
            for names, zone, label in ((r.src, r.frm, "src"), (r.dst, r.to, "dst")):
                try:
                    res = self.resolve(names)
                except ValueError as e:
                    errs.append(f"{where}: bad {label}: {e}")
                    continue
                if res is None:
                    continue
                for h in res[0]:
                    if self.zone(h) != zone:
                        errs.append(f"{where}: {label} host {h} is in zone {self.zone(h)}, not {zone}")

        # Shadowing: a later rule fully covered by an earlier one is dead weight.
        def covers(a: Rule, b: Rule) -> bool:
            if (a.frm, a.to, a.proto) != (b.frm, b.to, b.proto):
                return False
            if a.ports is not None and (b.ports is None or not set(b.ports) <= set(a.ports)):
                return False
            for x, y in ((a.src, b.src), (a.dst, b.dst)):
                rx, ry = self.resolve(x), self.resolve(y)
                if rx is None:
                    continue
                if ry is None or not (ry[0] <= rx[0] and ry[1] <= rx[1]):
                    return False
            return True

        for i, b in enumerate(self.rules):
            for a in self.rules[:i]:
                if covers(a, b):
                    errs.append(f"rule {b.id} is shadowed by earlier rule {a.id}")

        fw_ips = {str(i.ip) for _n, i in self.topo.addresses("fw")}
        for p in self.publish:
            if p.public not in fw_ips:
                errs.append(f"publish {p.id}: {p.public} is not a firewall address")
            if p.to_host not in self.topo.hosts:
                errs.append(f"publish {p.id}: unknown host {p.to_host}")
            elif not self.listening(p.to_host, p.proto, p.to_port):
                errs.append(f"publish {p.id}: nothing listens on {p.to_host} {p.proto}/{p.to_port}")
        for z in self.masquerade:
            if z not in ("dmz", "lan"):
                errs.append(f"masquerade: unexpected zone {z}")
        return errs


def load(topo: Topology, path: Path | str | None = None) -> Policy:
    with open(path or DEFAULT_PATH) as f:
        d = yaml.safe_load(f)
    rules = [Rule(id=r["id"], frm=r["from"], to=r["to"], proto=r["proto"], src=r.get("src"),
                  dst=r.get("dst"), ports=r.get("ports"), note=r.get("note", "")) for r in d.get("rules", [])]
    pubs = [Publish(id=p["id"], public=p["public"], proto=p["proto"], port=p["port"],
                    to_host=p["to_host"], to_port=p["to_port"], src=p.get("src"), note=p.get("note", ""))
            for p in d.get("publish", [])]
    return Policy(topo=topo, defaults=d["defaults"], groups=d.get("groups", {}),
                  rules=rules, publish=pubs, masquerade=d.get("masquerade", []))
