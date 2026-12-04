"""Policy lint and oracle spot-checks (no privileges needed)."""
import copy

import pytest

from fwmodel.matrix import expected_rows
from fwmodel.policy import Rule, load as load_policy
from lab.topology import load as load_topo


@pytest.fixture(scope="module")
def pol():
    return load_policy(load_topo())


def test_policy_lints_clean(pol):
    assert pol.lint() == []


# (src, dst ip, proto, port, expected) taken from the zone matrix in docs/PLAN.md
CASES = [
    # WAN -> published services via the public IP
    ("attacker", "203.0.113.1", "tcp", 80, "open"),
    ("admin", "203.0.113.1", "tcp", 2222, "open"),
    ("attacker", "203.0.113.1", "tcp", 2222, "filtered"),     # not on the admin allow-list
    ("attacker", "203.0.113.1", "icmp", 0, "open"),           # rate-limited echo
    ("attacker", "203.0.113.1", "tcp", 22, "filtered"),       # firewall's own SSH hidden from WAN
    # WAN -> internal addresses directly (NAT is not the control; the policy is)
    ("attacker", "172.16.10.10", "tcp", 80, "filtered"),
    ("attacker", "172.16.10.10", "tcp", 8081, "filtered"),
    ("admin", "172.16.10.10", "tcp", 22, "filtered"),
    ("attacker", "10.10.20.30", "tcp", 5432, "filtered"),
    ("extsrv", "10.10.20.20", "icmp", 0, "filtered"),
    # DMZ egress: only DNS and the update mirror
    ("dmz-web", "198.51.100.10", "udp", 53, "open"),
    ("dmz-web", "198.51.100.10", "tcp", 443, "open"),
    ("dmz-web", "198.51.100.10", "tcp", 4444, "unreachable"),  # reverse shell blocked
    ("dmz-web", "198.51.100.10", "tcp", 80, "unreachable"),
    # DMZ -> LAN pinhole
    ("dmz-web", "10.10.20.30", "tcp", 5432, "open"),
    ("dmz-web", "10.10.20.30", "tcp", 8443, "unreachable"),
    ("dmz-web", "10.10.20.20", "icmp", 0, "unreachable"),
    # LAN egress
    ("lan-ws", "198.51.100.10", "tcp", 443, "open"),
    ("lan-ws", "198.51.100.10", "tcp", 25, "unreachable"),
    ("lan-ws", "198.51.100.10", "tcp", 6667, "unreachable"),
    ("lan-ws", "198.51.100.10", "udp", 53, "open"),
    # LAN -> DMZ and LAN -> firewall
    ("lan-ws", "172.16.10.10", "tcp", 22, "open"),
    ("lan-ws", "172.16.10.10", "tcp", 8081, "unreachable"),
    ("lan-ws", "203.0.113.1", "tcp", 22, "closed"),            # allowed, but no sshd on fw yet
    ("lan-db", "203.0.113.1", "tcp", 22, "unreachable"),       # only the admin workstation
    # Same segment: firewall not involved
    ("lan-ws", "10.10.20.30", "tcp", 8443, "open"),
    ("attacker", "198.51.100.10", "tcp", 4444, "open"),
    # Firewall's own output (decision 7 pending: currently accept)
    ("fw", "10.10.20.30", "tcp", 5432, "open"),
]


@pytest.mark.parametrize("src,ip,proto,port,want", CASES)
def test_oracle(pol, src, ip, proto, port, want):
    got, reason = pol.expected(src, ip, proto, port)
    assert got == want, f"{src} -> {ip} {proto}/{port}: {got} via {reason}"


def test_no_wan_flow_reaches_inside_except_published(pol):
    topo = pol.topo
    for row in expected_rows(topo, pol, sources=["attacker", "extsrv", "isp"]):
        if row["result"] in ("open", "closed") and pol.zone(row["host"]) in ("dmz", "lan"):
            pytest.fail(f"WAN reaches inside directly: {row}")


def test_lint_catches_any_port_rule(pol):
    bad = copy.copy(pol)
    bad.rules = pol.rules + [Rule(id="R-BAD", frm="lan", to="wan", proto="tcp")]
    assert any("without ports" in e for e in bad.lint())


def test_lint_catches_wan_to_lan_rule(pol):
    bad = copy.copy(pol)
    bad.rules = pol.rules + [Rule(id="R-BAD", frm="wan", to="lan", proto="tcp", ports=[22])]
    assert any("only through `publish`" in e for e in bad.lint())


def test_lint_catches_shadowed_rule(pol):
    bad = copy.copy(pol)
    bad.rules = pol.rules + [Rule(id="R-DUP", frm="lan", to="wan", proto="tcp", ports=[443])]
    assert any("R-DUP is shadowed by earlier rule R-LAN-WEB" in e for e in bad.lint())


def test_lint_catches_open_default(pol):
    bad = copy.copy(pol)
    bad.defaults = {**pol.defaults, "wan->lan": "accept"}
    assert any("wan->lan must be drop" in e for e in bad.lint())
