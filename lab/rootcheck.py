"""Read-only snapshot of the container's real (root) network namespace.

The lab must never change the root namespace: a bad firewall rule there could
cut off this session. Every lab-up/lab-down compares against a saved baseline.
"""
from __future__ import annotations

import hashlib
import json
import subprocess

from .topology import REPO

BASELINE = REPO / ".run" / "root_baseline.json"


def snapshot() -> dict:
    nft = subprocess.run(["nft", "list", "ruleset"], capture_output=True, text=True, check=True).stdout
    links = subprocess.run(["ip", "-o", "link", "show"], capture_output=True, text=True, check=True).stdout
    names = sorted(line.split(":")[1].strip().split("@")[0] for line in links.splitlines() if line.strip())
    return {"nft_sha256": hashlib.sha256(nft.encode()).hexdigest(), "links": names}


def save_baseline(force: bool = False) -> dict:
    if BASELINE.exists() and not force:
        return json.loads(BASELINE.read_text())
    BASELINE.parent.mkdir(exist_ok=True)
    snap = snapshot()
    BASELINE.write_text(json.dumps(snap, indent=2) + "\n")
    return snap


def verify() -> list[str]:
    """Return a list of differences from the baseline (empty = untouched)."""
    if not BASELINE.exists():
        return ["no root-namespace baseline recorded (run make preflight)"]
    base = json.loads(BASELINE.read_text())
    now = snapshot()
    diffs = []
    if now["nft_sha256"] != base["nft_sha256"]:
        diffs.append("root-namespace nftables ruleset changed")
    if now["links"] != base["links"]:
        diffs.append(f"root-namespace interfaces changed: {base['links']} -> {now['links']}")
    return diffs
