"""Phase 3: the stateful firewall must match the policy oracle exactly."""
import json
import socket
import time

import pytest

from fwmodel.matrix import all_targets, diff, expected_rows
from fwmodel.policy import load as load_policy
from lab import rootcheck
from lab.cli import LOG_DIR, nsexec
from lab.probe import probe_all

pytestmark = pytest.mark.integration


def test_live_lab_matches_policy(firewall):
    pol = load_policy(firewall)
    actual = probe_all(firewall, targets=all_targets(firewall, pol))
    mismatches = diff(expected_rows(firewall, pol), actual)
    assert not mismatches, mismatches[:10]


def test_default_policies_are_drop(firewall):
    rs = json.loads(nsexec(firewall.ns("fw"), "nft", "-j", "list", "ruleset").stdout)["nftables"]
    chains = {c["chain"]["name"]: c["chain"] for c in rs if "chain" in c}
    assert chains["input"]["policy"] == "drop"
    assert chains["forward"]["policy"] == "drop"


def _sink_sources(port: int) -> list[str]:
    path = LOG_DIR / "extsrv-sink.log"
    out = []
    for line in path.read_text().splitlines():
        rec = json.loads(line)
        if rec.get("event") == "conn" and rec.get("port") == port:
            out.append(rec["src"])
    return out


def _connect(lab, src, ip, port):
    code = (f"import socket; s=socket.create_connection(('{ip}', {port}), timeout=3); "
            f"s.sendall(b'heretic'); s.close()")
    nsexec(lab.ns(src), "python3", "-c", code)


@pytest.mark.parametrize("src", ["lan-ws", "dmz-web"])
def test_outbound_is_masqueraded(firewall, src):
    before = len(_sink_sources(443))
    _connect(firewall, src, "198.51.100.10", 443)
    for _ in range(30):  # sink logs when the connection closes
        srcs = _sink_sources(443)
        if len(srcs) > before:
            break
        time.sleep(0.2)
    assert srcs[before:] == ["203.0.113.1"], "internal address leaked to the internet"


def test_published_web_reaches_dmz_server(firewall):
    code = ("import urllib.request; print(urllib.request.urlopen('http://203.0.113.1/', timeout=3).status)")
    out = nsexec(firewall.ns("attacker"), "python3", "-c", code).stdout.strip()
    assert out == "200"


def test_every_rule_has_a_counter(firewall):
    """Every rule that decides something counts; log-only rules just record."""
    rs = json.loads(nsexec(firewall.ns("fw"), "nft", "-j", "list", "ruleset").stdout)["nftables"]
    for item in rs:
        rule = item.get("rule")
        if not rule:
            continue
        has_counter = any("counter" in e for e in rule["expr"])
        has_jump_vmap = any("vmap" in e or "jump" in e for e in rule["expr"])
        log_only = any("log" in e for e in rule["expr"]) and not any(
            k in e for e in rule["expr"] for k in ("accept", "drop", "reject"))
        if not has_jump_vmap and not log_only:
            assert has_counter, f"rule without counter in {rule['chain']}: {rule.get('comment', rule['expr'])}"


def test_root_namespace_untouched(firewall):
    assert rootcheck.verify() == []
