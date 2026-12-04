"""Render the nftables ruleset and load it into the firewall namespace.

    python3 -m firewall.render              # render to .run/ruleset.nft and syntax-check
    python3 -m firewall.render --apply      # ...and load it atomically into hx-fw
    python3 -m firewall.render --flush      # remove all rules from hx-fw (back to no firewall)

The ruleset is one file loaded with `nft -f`, which nftables applies as a
single transaction: either the whole new ruleset is live or the old one stays.

Safety: rules are only ever loaded with `ip netns exec <prefix>fw`, never into
the root namespace, and the root namespace is verified afterwards.
"""
from __future__ import annotations

import argparse
import ipaddress
import subprocess
import sys

from jinja2 import Environment, StrictUndefined

from fwmodel.policy import load as load_policy
from lab import rootcheck
from lab.topology import REPO, Topology, load as load_topo

RULESET_DIR = REPO / "firewall" / "ruleset"
OUT = REPO / ".run" / "ruleset.nft"
PARTS = ["30-filter.nft", "40-nat.nft"]


def context(topo: Topology) -> dict:
    pol = load_policy(topo)
    fw = topo.hosts["fw"]["ifaces"]
    ifaces = {spec["zone"]: name for name, spec in fw.items()}
    nets = {}
    for name, spec in fw.items():
        nets[spec["zone"]] = str(ipaddress.ip_interface(spec["addrs"][0]).network)
    hosts = {h: topo.primary_ip(h) for h in topo.hosts}
    groups = {g: sorted(pol.resolve([g])[1]) for g in pol.groups}
    # Groups of single-address hosts: use primary IPs only (not attacker aliases).
    for g in pol.groups:
        hs, _ips = pol.resolve([g])
        groups[g] = sorted(topo.primary_ip(h) for h in hs) or groups[g]
    return {"ifaces": ifaces, "nets": nets, "hosts": hosts, "groups": groups,
            "fw_public": str(ipaddress.ip_interface(fw[ifaces["wan"]]["addrs"][0]).ip)}


def render(topo: Topology | None = None) -> str:
    topo = topo or load_topo()
    env = Environment(undefined=StrictUndefined, keep_trailing_newline=True)
    defines = env.from_string((RULESET_DIR / "00-defines.nft.j2").read_text()).render(**context(topo))
    body = "\n".join((RULESET_DIR / p).read_text() for p in PARTS)
    text = ("#!/usr/sbin/nft -f\n# Heretic firewall ruleset (rendered). Loaded atomically.\n\n"
            "flush ruleset\n\n" + defines + "\n" + body)
    OUT.parent.mkdir(exist_ok=True)
    OUT.write_text(text)
    return text


def check(text: str) -> None:
    """Syntax/semantic check in a throwaway network namespace (never the root one)."""
    r = subprocess.run(["unshare", "-n", "nft", "-c", "-f", "-"], input=text, capture_output=True, text=True)
    if r.returncode != 0:
        raise SystemExit(f"ruleset check failed:\n{r.stderr}")


def fw_ns(topo: Topology) -> str:
    ns = topo.ns("fw")
    present = subprocess.run(["ip", "netns", "list"], capture_output=True, text=True).stdout.split()
    if ns not in present:
        raise SystemExit(f"{ns} does not exist (run make lab-up)")
    return ns


def apply(topo: Topology | None = None) -> None:
    topo = topo or load_topo()
    text = render(topo)
    check(text)
    ns = fw_ns(topo)
    r = subprocess.run(["ip", "netns", "exec", ns, "nft", "-f", "-"], input=text, capture_output=True, text=True)
    if r.returncode != 0:
        raise SystemExit(f"loading ruleset into {ns} failed:\n{r.stderr}")
    diffs = rootcheck.verify()
    if diffs:
        raise SystemExit("ROOT NAMESPACE CHANGED: " + "; ".join(diffs))


def flush(topo: Topology | None = None) -> None:
    topo = topo or load_topo()
    subprocess.run(["ip", "netns", "exec", fw_ns(topo), "nft", "flush", "ruleset"], check=True)


def main() -> None:
    ap = argparse.ArgumentParser()
    g = ap.add_mutually_exclusive_group()
    g.add_argument("--apply", action="store_true")
    g.add_argument("--flush", action="store_true")
    a = ap.parse_args()
    if a.flush:
        flush()
        print("firewall rules flushed (no firewall)")
        return
    text = render()
    check(text)
    print(f"rendered {OUT.relative_to(REPO)} ({len(text.splitlines())} lines), syntax OK")
    if a.apply:
        apply()
        print("ruleset loaded into firewall namespace; root namespace untouched")


if __name__ == "__main__":
    sys.exit(main())
