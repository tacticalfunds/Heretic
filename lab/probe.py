"""Reachability probe: try every (source host -> service) flow and record the result.

    python3 -m lab.probe                    # print the matrix
    python3 -m lab.probe --save baseline    # also write evidence/<run-id>/baseline/

Result classes:
    open         TCP handshake completed / UDP got a reply / ICMP echo replied
    closed       TCP RST or ICMP port-unreachable (something answered "no")
    unreachable  ICMP host/net/admin-prohibited (typical of a firewall reject)
    filtered     no answer before the timeout (typical of a firewall drop)

The worker half runs inside each source namespace (`--worker`), so packets
really leave from that host.
"""
from __future__ import annotations

import argparse
import errno
import json
import os
import random
import socket
import struct
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor

from .topology import REPO, Topology, in_lab_scope, load

TIMEOUT = 1.5


# ----------------------------------------------------------------- worker side
def _tcp(ip: str, port: int) -> str:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(TIMEOUT)
    try:
        s.connect((ip, port))
        return "open"
    except ConnectionRefusedError:
        return "closed"
    except socket.timeout:
        return "filtered"
    except OSError as e:
        if e.errno in (errno.EHOSTUNREACH, errno.ENETUNREACH, errno.EACCES, errno.EPERM):
            return "unreachable"
        return f"error:{e.errno}"
    finally:
        s.close()


def _dns_query() -> bytes:
    qname = b"".join(bytes([len(p)]) + p for p in b"update.example".split(b".")) + b"\x00"
    return struct.pack("!HHHHHH", random.randint(0, 0xFFFF), 0x0100, 1, 0, 0, 0) + qname + struct.pack("!HH", 1, 1)


def _udp(ip: str, port: int) -> str:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(TIMEOUT)
    try:
        s.connect((ip, port))
        s.send(_dns_query() if port == 53 else b"heretic-probe")
        s.recv(2048)
        return "open"
    except ConnectionRefusedError:
        return "closed"
    except socket.timeout:
        return "filtered"
    except OSError as e:
        if e.errno in (errno.EHOSTUNREACH, errno.ENETUNREACH, errno.EACCES, errno.EPERM):
            return "unreachable"
        return f"error:{e.errno}"
    finally:
        s.close()


def _icmp(ip: str) -> str:
    r = subprocess.run(["ping", "-n", "-c", "1", "-W", str(int(TIMEOUT + 0.5)), ip],
                       capture_output=True, text=True)
    if r.returncode == 0:
        return "open"
    out = r.stdout + r.stderr
    if any(m in out for m in ("Unreachable", "Prohibited", "Packet filtered")):
        return "unreachable"
    return "filtered"


def run_worker() -> None:
    targets = json.load(sys.stdin)
    for t in targets:  # defence in depth: never probe outside the lab
        if not in_lab_scope(t["ip"]):
            raise SystemExit(f"refusing out-of-scope target {t['ip']}")

    def one(t):
        if t["proto"] == "tcp":
            res = _tcp(t["ip"], t["port"])
        elif t["proto"] == "udp":
            res = _udp(t["ip"], t["port"])
        else:
            res = _icmp(t["ip"])
        return {**t, "result": res}

    with ThreadPoolExecutor(max_workers=32) as pool:
        results = list(pool.map(one, targets))

    # The kernel rate-limits ICMP errors per destination (net.ipv4.icmp_ratelimit,
    # ~1/s after a burst of 6). A burst of rejected probes therefore gets some
    # admin-prohibited replies suppressed and they look like silent drops.
    # Retry "filtered" results one at a time, spaced out, before believing them.
    for i, r in enumerate(results):
        if r["result"] == "filtered":
            time.sleep(1.0)
            again = one(targets[i])
            results[i] = {**again, "attempts": 2, "first_result": "filtered"}
    json.dump(results, sys.stdout)


# ----------------------------------------------------------- controller side
def build_targets(topo: Topology) -> list[dict]:
    targets = topo.service_targets()
    for host in topo.hosts:
        targets.append({"service": "ping", "host": host, "ip": topo.primary_ip(host), "proto": "icmp", "port": 0})
    return targets


def probe_all(topo: Topology, sources: list[str] | None = None,
              targets: list[dict] | None = None) -> list[dict]:
    sources = sources or list(topo.hosts)
    targets = targets if targets is not None else build_targets(topo)

    def from_source(src: str) -> list[dict]:
        mine = [t for t in targets if t["host"] != src]
        r = subprocess.run(
            ["ip", "netns", "exec", topo.ns(src), sys.executable, "-m", "lab.probe", "--worker"],
            input=json.dumps(mine), capture_output=True, text=True, cwd=REPO, timeout=120)
        if r.returncode != 0:
            raise RuntimeError(f"probe worker in {src} failed: {r.stderr.strip()}")
        return [{"src": src, **row} for row in json.loads(r.stdout)]

    with ThreadPoolExecutor(max_workers=len(sources)) as pool:
        return [row for rows in pool.map(from_source, sources) for row in rows]


def to_markdown(results: list[dict]) -> str:
    # one column per (host, service, proto, port); multi-address hosts collapse
    cols = sorted({(r["host"], r["service"], r["proto"], r["port"]) for r in results},
                  key=lambda c: (c[0], c[2], c[3]))
    srcs = sorted({r["src"] for r in results})
    cell = {}
    for r in results:
        key = (r["src"], (r["host"], r["service"], r["proto"], r["port"]))
        cell.setdefault(key, set()).add(r["result"])
    def label(h, svc, p, port):
        if p == "icmp":
            return f"{h} ping"
        return f"{svc} (public) {p}/{port}" if svc.startswith("P-") else f"{h} {p}/{port}"

    head = "| from \\ to | " + " | ".join(label(*c) for c in cols) + " |"
    sep = "|---" * (len(cols) + 1) + "|"
    lines = [head, sep]
    for s in srcs:
        row = []
        for c in cols:
            v = cell.get((s, c))
            row.append("—" if v is None else "/".join(sorted(v)))
        lines.append(f"| **{s}** | " + " | ".join(row) + " |")
    return "\n".join(lines)


def summarize(results: list[dict]) -> dict:
    counts: dict[str, int] = {}
    for r in results:
        counts[r["result"]] = counts.get(r["result"], 0) + 1
    return counts


def save(results: list[dict], label: str) -> str:
    run_id = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    out = REPO / "evidence" / run_id / label
    out.mkdir(parents=True, exist_ok=True)
    commit = subprocess.run(["git", "rev-parse", "--short", "HEAD"], capture_output=True, text=True, cwd=REPO).stdout.strip()
    meta = {"run_id": run_id, "label": label, "git_commit": commit, "probe_timeout_s": TIMEOUT,
            "summary": summarize(results)}
    (out / "reachability.json").write_text(json.dumps({"meta": meta, "results": results}, indent=1) + "\n")
    (out / "reachability.md").write_text(
        f"# Reachability: {label}\n\nRun `{run_id}`, commit `{commit}`. Summary: {meta['summary']}\n\n"
        + to_markdown(results) + "\n")
    return str(out.relative_to(REPO))


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--worker", action="store_true", help=argparse.SUPPRESS)
    p.add_argument("--save", metavar="LABEL", help="write evidence/<run-id>/<LABEL>/")
    p.add_argument("--from", dest="sources", nargs="*", help="limit to these source hosts")
    a = p.parse_args()
    if a.worker:
        run_worker()
        return
    if os.geteuid() != 0:
        raise SystemExit("must run as root")
    topo = load()
    results = probe_all(topo, a.sources)
    print(to_markdown(results))
    print("\nsummary:", summarize(results))
    if a.save:
        print("evidence saved to", save(results, a.save))


if __name__ == "__main__":
    main()
