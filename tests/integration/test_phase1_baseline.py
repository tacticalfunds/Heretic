"""Phase 1: with no firewall loaded, every flow must be reachable.

This proves the probes can see an open path. Phase 3 replaces "everything
open" with the policy oracle's expected matrix.
"""
import pytest

from lab import rootcheck
from lab.cli import nsexec
from lab.probe import probe_all

pytestmark = pytest.mark.integration


def test_no_firewall_rules_loaded(lab):
    out = nsexec(lab.ns("fw"), "nft", "list", "ruleset").stdout
    assert out.strip() == "", "phase 1 expects an empty ruleset in the fw namespace"


def test_everything_reachable_without_firewall(lab):
    results = probe_all(lab)
    not_open = [r for r in results if r["result"] != "open"]
    assert not not_open, not_open[:10]


def test_ipv4_forwarding_only_on_routers(lab):
    for host, spec in lab.hosts.items():
        val = nsexec(lab.ns(host), "sysctl", "-n", "net.ipv4.ip_forward").stdout.strip()
        assert val == ("1" if spec.get("forwarding") else "0"), host


def test_root_namespace_untouched(lab):
    assert rootcheck.verify() == []
