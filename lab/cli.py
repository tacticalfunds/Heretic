"""Build, inspect and tear down the lab.

    python3 -m lab.cli up          # (re)build topology and start services
    python3 -m lab.cli down        # stop services, delete lab namespaces
    python3 -m lab.cli status
    python3 -m lab.cli exec <host> -- <command...>

Safety: every network change is made with `ip -n <lab-ns>` or
`ip netns exec <lab-ns>`. Veth pairs are created directly inside lab
namespaces, so the root namespace never gains or loses an interface.
"""
from __future__ import annotations

import argparse
import json
import os
import signal
import subprocess
import sys
import time

from . import flags, rootcheck
from .topology import REPO, Topology, load

RUN_DIR = REPO / ".run"
STATE = RUN_DIR / "state.json"
LOG_DIR = RUN_DIR / "logs"
ALERTS = RUN_DIR / "alerts.jsonl"


def sh(args: list[str], check: bool = True) -> subprocess.CompletedProcess:
    res = subprocess.run(args, capture_output=True, text=True)
    if check and res.returncode != 0:
        raise RuntimeError(f"command failed ({res.returncode}): {' '.join(args)}\n{res.stderr.strip()}")
    return res


def existing_ns() -> list[str]:
    out = sh(["ip", "netns", "list"]).stdout
    return [line.split()[0] for line in out.splitlines() if line.strip()]


def nsexec(ns: str, *cmd: str, check: bool = True) -> subprocess.CompletedProcess:
    return sh(["ip", "netns", "exec", ns, *cmd], check=check)


# --------------------------------------------------------------------------
def up(topo: Topology, start_services: bool = True) -> None:
    errors = topo.validate()
    if errors:
        raise SystemExit("topology invalid:\n  " + "\n  ".join(errors))
    rootcheck.save_baseline()
    down(topo, quiet=True)

    # 1. namespaces: loopback up, IPv6 off. The lab is IPv4-only (decision 4);
    #    on kernels built without IPv6 there is nothing to switch off.
    ipv6_present = os.path.exists("/proc/sys/net/ipv6")
    for node in topo.all_nodes():
        ns = topo.ns(node)
        sh(["ip", "netns", "add", ns])
        sh(["ip", "-n", ns, "link", "set", "lo", "up"])
        if ipv6_present:
            nsexec(ns, "sysctl", "-qw", "net.ipv6.conf.all.disable_ipv6=1",
                   "net.ipv6.conf.default.disable_ipv6=1", "net.ipv6.conf.lo.disable_ipv6=1")

    # 2. switches
    for sw in topo.switches:
        sh(["ip", "-n", topo.ns(sw), "link", "add", "br0", "type", "bridge"])
        sh(["ip", "-n", topo.ns(sw), "link", "set", "br0", "up"])

    # 3. veth links, created inside the lab namespaces
    for l in topo.links():
        a_ns, b_ns = topo.ns(l.a), topo.ns(l.b)
        sh(["ip", "-n", a_ns, "link", "add", l.a_if, "type", "veth", "peer", "name", l.b_if, "netns", b_ns])
        if l.bridged:
            sh(["ip", "-n", b_ns, "link", "set", l.b_if, "master", "br0"])
        for ns, ifname in ((a_ns, l.a_if), (b_ns, l.b_if)):
            sh(["ip", "-n", ns, "link", "set", ifname, "up"])
            # Disable checksum offload so pcaps and scapy see real checksums.
            nsexec(ns, "ethtool", "-K", ifname, "tx", "off", "rx", "off", check=False)

    # 4. addresses, forwarding, routes
    for host, spec in topo.hosts.items():
        ns = topo.ns(host)
        for ifname, iface in topo.addresses(host):
            sh(["ip", "-n", ns, "addr", "add", str(iface), "dev", ifname])
        nsexec(ns, "sysctl", "-qw", f"net.ipv4.ip_forward={1 if spec.get('forwarding') else 0}")
        for route in spec.get("routes", []):
            sh(["ip", "-n", ns, "route", "add", *route.split()])
        for setting in spec.get("sysctls", []):
            nsexec(ns, "sysctl", "-qw", setting)

    state = {"started": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "services": []}
    if start_services:
        state["services"] = start_all_services(topo)
    RUN_DIR.mkdir(exist_ok=True)
    STATE.write_text(json.dumps(state, indent=2) + "\n")

    diffs = rootcheck.verify()
    if diffs:
        raise SystemExit("ROOT NAMESPACE CHANGED: " + "; ".join(diffs))
    print(f"lab up: {len(topo.all_nodes())} namespaces, {len(topo.links())} links, "
          f"{len(state['services'])} services; root namespace untouched")


def start_all_services(topo: Topology) -> list[dict]:
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    flags.generate()  # fresh flags and secrets for every build
    ALERTS.unlink(missing_ok=True)
    env = {**os.environ, "HX_ALERT_FILE": str(ALERTS)}
    started = []
    for svc in topo.services:
        ns = topo.ns(svc["host"])
        log = open(LOG_DIR / f"{svc['host']}-{svc['name']}.log", "ab")
        fill = {"repo": str(REPO), "run": str(RUN_DIR)}
        if "template" in svc:
            src, dst = REPO / svc["template"]["src"], REPO / svc["template"]["dst"]
            dst.write_text(src.read_text().format(**fill))
        if "cmd" in svc:
            command = [part.format(**fill) for part in svc["cmd"]]
        else:
            command = [sys.executable, "-u", *(part.format(**fill) for part in svc["argv"])]
        proc = subprocess.Popen(
            ["ip", "netns", "exec", ns, *command],
            cwd=REPO, stdout=log, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
            start_new_session=True, env=env)
        started.append({"name": svc["name"], "host": svc["host"], "pid": proc.pid})
    wait_for_listeners(topo)
    return started


def wait_for_listeners(topo: Topology, timeout: float = 10.0) -> None:
    pending = {(s["host"], l) for s in topo.services for l in s["listen"]}
    deadline = time.time() + timeout
    while pending and time.time() < deadline:
        for host, listen in list(pending):
            proto, port = listen.split("/")
            flag = "-Hltn" if proto == "tcp" else "-Hlun"
            out = nsexec(topo.ns(host), "ss", flag, check=False).stdout
            if any(line.split()[3].endswith(f":{port}") for line in out.splitlines() if len(line.split()) > 3):
                pending.discard((host, listen))
        if pending:
            time.sleep(0.2)
    if pending:
        raise SystemExit(f"services did not start listening: {sorted(pending)} (see .run/logs/)")


def down(topo: Topology, quiet: bool = False) -> None:
    lab_ns = [ns for ns in existing_ns() if ns.startswith(topo.prefix)]
    for ns in lab_ns:
        pids = sh(["ip", "netns", "pids", ns], check=False).stdout.split()
        for sig in (signal.SIGTERM, signal.SIGKILL):
            for pid in pids:
                try:
                    os.kill(int(pid), sig)
                except ProcessLookupError:
                    pass
            if sig == signal.SIGTERM and pids:
                time.sleep(0.3)
    for ns in lab_ns:
        sh(["ip", "netns", "del", ns], check=False)
    STATE.unlink(missing_ok=True)
    diffs = rootcheck.verify() if rootcheck.BASELINE.exists() else []
    if diffs:
        raise SystemExit("ROOT NAMESPACE CHANGED: " + "; ".join(diffs))
    if not quiet:
        print(f"lab down: removed {len(lab_ns)} namespaces; root namespace untouched")


def status(topo: Topology) -> None:
    present = set(existing_ns())
    for node in topo.all_nodes():
        ns = topo.ns(node)
        if ns not in present:
            print(f"{ns:12} MISSING")
            continue
        addrs = sh(["ip", "-n", ns, "-br", "addr"]).stdout.strip().replace("\n", " | ")
        print(f"{ns:12} {addrs}")
    if STATE.exists():
        st = json.loads(STATE.read_text())
        print(f"\nservices (started {st['started']}):")
        for s in st["services"]:
            alive = os.path.exists(f"/proc/{s['pid']}")
            print(f"  {s['host']:9} {s['name']:15} pid {s['pid']:<7} {'running' if alive else 'DEAD'}")
    diffs = rootcheck.verify()
    print("\nroot namespace:", "untouched" if not diffs else "; ".join(diffs))


def main(argv: list[str] | None = None) -> None:
    p = argparse.ArgumentParser(prog="lab")
    sub = p.add_subparsers(dest="cmd", required=True)
    up_p = sub.add_parser("up")
    up_p.add_argument("--no-services", action="store_true")
    sub.add_parser("down")
    sub.add_parser("status")
    ex = sub.add_parser("exec")
    ex.add_argument("host")
    ex.add_argument("command", nargs=argparse.REMAINDER)
    args = p.parse_args(argv)
    if os.geteuid() != 0:
        raise SystemExit("must run as root (network namespaces need CAP_NET_ADMIN)")
    topo = load()
    if args.cmd == "up":
        up(topo, start_services=not args.no_services)
    elif args.cmd == "down":
        down(topo)
    elif args.cmd == "status":
        status(topo)
    elif args.cmd == "exec":
        if args.host not in topo.all_nodes():
            raise SystemExit(f"unknown host {args.host}; choose from {topo.all_nodes()}")
        cmd = args.command[1:] if args.command[:1] == ["--"] else args.command
        os.execvp("ip", ["ip", "netns", "exec", topo.ns(args.host), *cmd])


if __name__ == "__main__":
    main()
