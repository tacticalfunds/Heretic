"""Phase 4: hardening controls, each checked from the attacker's side.

Each test sends crafted packets from the attacker namespace with scapy, then
checks three things: no reply / nothing reaches the inside, the expected
control's counter moved, and (where relevant) the event was logged.
"""
import json
import subprocess
import time

import pytest

from lab import rootcheck
from lab.cli import LOG_DIR, RUN_DIR, nsexec

pytestmark = pytest.mark.integration

PUBLIC = "203.0.113.1"
WEB = "172.16.10.10"


# ----------------------------------------------------------------- helpers
def counters(lab) -> dict[str, int]:
    """Packet counters keyed by the control ID at the start of each rule comment."""
    out = {}
    for table in ("netdev edge", "inet fw"):
        fam, name = table.split()
        rs = json.loads(nsexec(lab.ns("fw"), "nft", "-j", "list", "table", fam, name).stdout)["nftables"]
        for item in rs:
            rule = item.get("rule")
            if rule and "comment" in rule:
                for e in rule["expr"]:
                    if "counter" in e:
                        out[rule["comment"].split()[0]] = e["counter"]["packets"]
    return out


def scapy(lab, host: str, code: str) -> str:
    prog = "from scapy.all import *\nconf.verb = 0\n" + code
    return nsexec(lab.ns(host), "python3", "-c", prog).stdout.strip()


class Capture:
    """tcpdump inside a lab host while a block of code runs."""

    def __init__(self, lab, host: str, iface: str = "eth0"):
        self.path = RUN_DIR / f"cap-{host}-{time.time_ns()}.pcap"
        self.cmd = ["ip", "netns", "exec", lab.ns(host), "tcpdump", "-i", iface, "-n", "-U", "-w", str(self.path)]

    def __enter__(self):
        self.proc = subprocess.Popen(self.cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(1.0)
        return self

    def __exit__(self, *exc):
        time.sleep(1.0)
        self.proc.terminate()
        self.proc.wait(timeout=5)

    def sources(self) -> set[str]:
        from scapy.all import IP, rdpcap
        return {p[IP].src for p in rdpcap(str(self.path)) if IP in p}


def no_reply(lab, packets: str) -> bool:
    """Send a list of packets (scapy expression) and report whether nothing answered."""
    out = scapy(lab, "attacker", f"ans, _ = sr({packets}, timeout=2, retry=0)\nprint(len(ans))")
    return out == "0"


# ------------------------------------------------------------------- tests
def test_kernel_hardening_applied(firewall):
    want = {"net.ipv4.conf.all.rp_filter": "1", "net.ipv4.conf.all.accept_redirects": "0",
            "net.ipv4.conf.all.send_redirects": "0", "net.ipv4.conf.all.accept_source_route": "0",
            "net.ipv4.tcp_syncookies": "1", "net.netfilter.nf_conntrack_tcp_loose": "0"}
    for key, val in want.items():
        assert nsexec(firewall.ns("fw"), "sysctl", "-n", key).stdout.strip() == val, key


def test_spoofed_internal_and_bogon_sources_never_reach_inside(firewall):
    spoofed = ["10.10.20.30", "172.16.10.10", "192.168.1.1", "100.64.0.1"]
    before = counters(firewall)
    with Capture(firewall, "dmz-web") as cap:
        scapy(firewall, "attacker", f"send([IP(src=s, dst='{PUBLIC}')/TCP(sport=40000, dport=80, flags='S') "
                                    f"for s in {spoofed}])")
    assert not cap.sources() & set(spoofed), "spoofed packet reached the DMZ"
    assert counters(firewall)["E-BOGON"] - before["E-BOGON"] == len(spoofed)


def test_packets_claiming_the_firewalls_own_address_are_dropped(firewall):
    before = counters(firewall)["E-SPOOF-SELF"]
    with Capture(firewall, "dmz-web") as cap:
        scapy(firewall, "attacker", f"send(IP(src='{PUBLIC}', dst='{PUBLIC}')/TCP(dport=80, flags='S'))")
    assert PUBLIC not in cap.sources()
    assert counters(firewall)["E-SPOOF-SELF"] == before + 1


@pytest.mark.parametrize("flags,control", [("", "E-TCP-NULL"), ("FPU", "E-TCP-XMAS"),
                                           ("SF", "E-TCP-SYNFIN"), ("SR", "E-TCP-SYNRST")])
def test_scanner_flag_combinations_dropped_at_edge(firewall, flags, control):
    before = counters(firewall)[control]
    assert no_reply(firewall, f"IP(dst='{PUBLIC}')/TCP(dport=80, flags='{flags}')")
    assert counters(firewall)[control] == before + 1


def test_fragments_dropped_at_edge(firewall):
    before = counters(firewall)
    assert no_reply(firewall, f"fragment(IP(dst='{PUBLIC}')/TCP(dport=80, flags='S')/(b'x'*64), fragsize=16)")
    after = counters(firewall)
    assert after["E-FRAG-MORE"] > before["E-FRAG-MORE"]
    assert after["E-FRAG-OFFSET"] > before["E-FRAG-OFFSET"]


@pytest.mark.parametrize("dst", [PUBLIC, WEB])
def test_ack_without_handshake_gets_nothing(firewall, dst):
    """ACK scans map firewall rules by watching for RSTs. Nothing may answer."""
    with Capture(firewall, "dmz-web") as cap:
        assert no_reply(firewall, f"IP(dst='{dst}')/TCP(sport=41000, dport=80, flags='A', seq=1000, ack=2000)")
    assert "198.51.100.66" not in cap.sources()


def test_port_scan_bans_the_source(firewall):
    scanner = "198.51.100.67"  # attacker alias, so the main address stays usable
    fw = firewall.ns("fw")
    try:
        scapy(firewall, "attacker", f"send([IP(src='{scanner}', dst='{PUBLIC}')/TCP(sport=42000, dport=p, flags='S') "
                                    f"for p in range(1000, 1030)])")
        banned = nsexec(fw, "nft", "-j", "list", "set", "inet", "fw", "scanners").stdout
        assert scanner in banned
        # Banned source can no longer reach even the public website...
        code = ("import socket; s=socket.socket(); s.bind(('{}', 0)); s.settimeout(2)\n"
                "try:\n s.connect(('{}', 80)); print('open')\nexcept OSError: print('blocked')")
        assert nsexec(firewall.ns("attacker"), "python3", "-c", code.format(scanner, PUBLIC)).stdout.strip() == "blocked"
        # ...while other sources are unaffected.
        assert nsexec(firewall.ns("attacker"), "python3", "-c",
                      code.format("198.51.100.66", PUBLIC)).stdout.strip() == "open"
        assert "FW scanner-banned" in (LOG_DIR / "nflog.json").read_text()
    finally:
        nsexec(fw, "nft", "delete", "element", "inet", "fw", "scanners", "{", scanner, "}", check=False)


def test_admin_ssh_is_rate_limited(firewall):
    """P-SSH-ADMIN allows 6 new sessions a minute (burst 6) from the admin host."""
    code = ("import socket\nok = 0\nfor _ in range(10):\n"
            " s = socket.socket(); s.settimeout(1.5)\n"
            " try: s.connect(('203.0.113.1', 2222)); ok += 1\n"
            " except OSError: pass\n"
            " s.close()\nprint(ok)")
    opened = int(nsexec(firewall.ns("admin"), "python3", "-c", code).stdout.strip())
    assert 1 <= opened <= 7, f"{opened} of 10 rapid admin SSH connections opened"


def test_drops_are_logged_with_zone_pair(firewall):
    nsexec(firewall.ns("attacker"), "python3", "-c",
           "import socket; s=socket.socket(); s.settimeout(1)\n"
           "try: s.connect(('10.10.20.30', 5432))\nexcept OSError: pass")
    time.sleep(0.5)
    records = [json.loads(l) for l in (LOG_DIR / "nflog.json").read_text().splitlines()]
    assert any(r.get("oob.prefix") == "FW wan->lan drop " and r.get("src_ip") == "198.51.100.66"
               and r.get("dest_ip") == "10.10.20.30" for r in records)


def test_root_namespace_untouched(firewall):
    assert rootcheck.verify() == []
