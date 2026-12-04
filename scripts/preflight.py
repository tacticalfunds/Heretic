#!/usr/bin/env python3
"""Preflight: confirm this machine can run the lab, and record the root-namespace baseline.

Checks privileges, tools, Python modules and kernel features (by actually
creating a throwaway namespace and loading a test nftables ruleset into it).
Never changes the root namespace.
"""
import importlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))
from lab import rootcheck  # noqa: E402

TEST_NS = "hx-preflight"
CAPS = {12: "CAP_NET_ADMIN", 13: "CAP_NET_RAW", 21: "CAP_SYS_ADMIN"}
TOOLS = ["ip", "nft", "nmap", "hping3", "tcpdump", "conntrack", "ethtool", "ping", "ss"]
OPTIONAL_TOOLS = ["ulogd", "traceroute"]
MODULES = ["yaml", "jinja2", "scapy", "pyroute2", "pytest"]

# Exercises the nftables features the firewall design relies on.
NFT_TEST = """
table netdev edge {
  chain ingress { type filter hook ingress device "v0" priority -500; policy accept;
    tcp flags & (fin|syn|rst|psh|ack|urg) == 0x0 drop
    ip frag-off & 0x1fff != 0 drop
  }
}
table inet t {
  set scanners { type ipv4_addr; flags dynamic, timeout; timeout 10m; }
  set syn_meter { type ipv4_addr; flags dynamic; }
  set ct_per_src { type ipv4_addr; flags dynamic; }
  chain t_pre { type filter hook prerouting priority -150; policy accept;
    fib saddr . iif oif missing drop
    ct state invalid drop
  }
  chain t_forward { type filter hook forward priority 0; policy drop;
    ct state established,related accept
    tcp flags syn update @syn_meter { ip saddr limit rate over 20/second burst 40 packets } drop
    ct state new add @ct_per_src { ip saddr ct count over 64 } drop
    meta iifname . oifname vmap { "v0" . "v0" : accept }
    limit rate 10/second log group 1 prefix "FW drop " drop
  }
  chain t_dnat { type nat hook prerouting priority -100;
    tcp dport 2222 dnat ip to 172.16.10.10:22
    tcp dport 80 redirect to :8080
  }
  chain t_snat { type nat hook postrouting priority 100;
    oifname "v0" masquerade
  }
}
"""

results = []


def check(name, ok, detail=""):
    results.append({"check": name, "ok": bool(ok), "detail": detail})
    print(f"[{'PASS' if ok else 'FAIL'}] {name}{' - ' + detail if detail else ''}")


def run(args, **kw):
    return subprocess.run(args, capture_output=True, text=True, **kw)


def main():
    check("running as root", os.geteuid() == 0)
    capeff = int(next(l for l in open("/proc/self/status") if l.startswith("CapEff")).split()[1], 16)
    for bit, name in CAPS.items():
        check(name, capeff & (1 << bit))
    for t in TOOLS:
        check(f"tool {t}", shutil.which(t), shutil.which(t) or "missing (run make bootstrap)")
    for t in OPTIONAL_TOOLS:
        print(f"[ -- ] optional tool {t}: {shutil.which(t) or 'missing'}")
    for m in MODULES:
        try:
            importlib.import_module(m)
            check(f"python module {m}", True)
        except ImportError:
            check(f"python module {m}", False, "missing (run make bootstrap)")

    # Throwaway namespace: veth + full feature ruleset
    run(["ip", "netns", "del", TEST_NS])
    try:
        r = run(["ip", "netns", "add", TEST_NS])
        check("create network namespace", r.returncode == 0, r.stderr.strip())
        r = run(["ip", "-n", TEST_NS, "link", "add", "v0", "type", "veth", "peer", "name", "v1"])
        check("create veth pair inside namespace", r.returncode == 0, r.stderr.strip())
        r = run(["ip", "netns", "exec", TEST_NS, "nft", "-f", "-"], input=NFT_TEST)
        check("nftables feature ruleset loads (netdev, fib, ct, meters, ct count, vmap, NFLOG, NAT)",
              r.returncode == 0, r.stderr.strip()[:300])
        r = run(["ip", "netns", "exec", TEST_NS, "sysctl", "-n", "net.netfilter.nf_conntrack_tcp_loose"])
        check("per-namespace conntrack sysctls", r.returncode == 0, f"tcp_loose={r.stdout.strip()}")
    finally:
        run(["ip", "netns", "del", TEST_NS])

    nf_log = Path("/proc/sys/net/netfilter/nf_log_all_netns")
    if nf_log.exists():
        print(f"[ -- ] nf_log_all_netns={nf_log.read_text().strip()} "
              "(0 means use NFLOG 'log group N', not plain 'log', inside namespaces)")

    # Root-namespace baseline (written once; later runs compare against it)
    base = rootcheck.save_baseline()
    diffs = rootcheck.verify()
    check("root namespace matches baseline", not diffs,
          f"nft sha256 {base['nft_sha256'][:12]}…, links {base['links']}" if not diffs else "; ".join(diffs))

    (REPO / ".run").mkdir(exist_ok=True)
    (REPO / ".run" / "preflight.json").write_text(json.dumps(results, indent=2) + "\n")
    failed = [r for r in results if not r["ok"]]
    print(f"\npreflight: {len(results) - len(failed)}/{len(results)} checks passed")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
