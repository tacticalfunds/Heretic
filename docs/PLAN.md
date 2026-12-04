# Heretic: firewall lab, pen-test and report plan

## Approach: hybrid (nftables in network namespaces plus a Python policy oracle)

- **Enforcement:** the real Linux kernel firewall, nftables. Each "host" in the lab is a Linux network namespace.
- **Intent:** `firewall/policy.yaml` records what traffic is meant to be allowed. A Python oracle (`fwmodel/`) turns that into the expected result for every source, destination, protocol and port.
- **Checking:** integration tests probe the live lab and compare what actually happens with what the oracle expects. Those intent-vs-reality comparisons become report evidence.
- **Why not Docker:** the daemon isn't running in this container. Network namespaces give the same isolation without touching the host's network.

Environment checks (read-only, done during planning): root with CAP_NET_ADMIN and CAP_NET_RAW, kernel 6.18 with almost every nftables feature built in.

Missing kernel features: NFT_QUEUE (so the application-layer filter is a proxy) and netem (so no latency or loss emulation).

Tools to install: iproute2, nmap, hping3, tcpdump, conntrack, ulogd2, ethtool and scapy.

Logging: namespaced `log` statements are silent here (`nf_log_all_netns=0`), so use NFLOG (`log group 1`) with a collector.

## Lab topology

Nothing in the lab connects to the root network namespace, so lab traffic can't leave the VM.

```
 ns attacker 198.51.100.66 (+ .67-.70 aliases)
 ns extsrv   198.51.100.10  (internet sink / fake DNS)
 ns admin    198.51.100.50  (allow-listed remote admin)
        |  bridge (ns sw-inet)
 ns isp  198.51.100.1 | 203.0.113.254   (router, no BCP38)
        |
 ns fw   wan0 203.0.113.1/24  (public IP, DNAT/masq, WAF proxy, NFLOG collector)
         dmz0 172.16.10.1/24 ---- ns dmz-web 172.16.10.10 (HTTP 80, SSH 22, hidden 8081)
         lan0 10.10.20.1/24  ---- ns lan-ws 10.10.20.20 (admin workstation)
                              \-- ns lan-db 10.10.20.30 (5432 db, 8443 internal admin)
```

## Zone policy (rows are the source)

| From \ To | WAN | DMZ | LAN | FW |
|---|---|---|---|---|
| WAN | n/a | :80 to WAF to web; :2222 to web:22 from admin only, rate-limited; else drop+log | drop+log | ICMP echo limited to 5/s; else drop |
| DMZ | DNS plus 443 to the update mirror only; else reject+log | n/a | web to db:5432 only; else reject+log | ICMP only |
| LAN | 80/443, DNS to the approved resolver, ICMP; masquerade; else reject+log | 80, 22 | n/a | SSH from lan-ws only |

## Ruleset layers

1. **`netdev` ingress on wan0** (runs before connection tracking): drops bogon and spoofed sources, packets claiming the firewall's own IP, fragments (strict mode), and NULL, Xmas, SYN+FIN and SYN+RST flag combinations.
2. **`inet fw` prerouting:**
   - fib reverse-path check (anti-spoofing)
   - drop `ct state invalid`
   - drop new connections that don't start with a SYN; `tcp_loose=0`
   - drop sources in `@scanners`
3. **Forward chain (default drop):**
   - established/related accepted
   - per-source SYN meter and per-source connection-count cap
   - a verdict map sends each zone pair to its own chain
   - every chain ends with log + drop/reject
4. **Scan detector:** a source that hits more than 15 closed ports a minute is added to `@scanners` for 10 minutes.
5. **NAT:** DNAT and redirect to the WAF; masquerade outbound traffic.
6. **WAF:** an asyncio reverse proxy with method allow-list, URL normalisation, traversal/SQLi/XSS signatures, header limits and a per-IP rate limit.
7. **Sysctls in the fw namespace only:** rp_filter, no redirects, no source routing, log_martians, syncookies.

## Repo layout

```
scripts/   bootstrap.sh preflight.py
docs/      architecture.md topology.md rules-of-engagement.md threat-model.md
lab/       topology.yaml lab.py sysctl/ services/
firewall/  policy.yaml render.py apply.sh ruleset/*.nft waf/
fwmodel/   policy oracle
tests/     unit/ integration/
pentest/   plan.md runner.py evidence.py cases/PT-*.yaml tools/
evidence/  <run-id>/<PT-id>/   (pcaps, counter diffs, NFLOG, verdict.json)
report/    report.md.j2 build_report.py findings/
```

## Phases

| Phase | Work | Done when |
|---|---|---|
| 0 | Bootstrap and preflight | Tools installed; root-namespace ruleset hash saved |
| 1 | Topology with no firewall | `make lab-up` works and "before" baseline evidence is saved |
| 2 | Policy intent and oracle | Lint checks and expected matrix pass |
| 3 | Baseline stateful firewall | Live probes match the oracle 100% |
| 4 | Hardening (edge, anti-spoofing, meters, logging) | Spoofed packets never appear inside; drops are logged |
| 5 | WAF | Signature corpus passes |
| 6 | Pen-test harness and run | Each PT case has evidence and a verdict |
| 7 | Fix, retest, build report | Each finding has a regression test and before/after evidence |

## Pen-test checklist (PT-01 to PT-28)

- **Discovery and scanning:** ping, SYN, connect, ACK/window, FIN/NULL/Xmas/Maimon, UDP and protocol scans.
- **Evasion:**
  - fragments
  - spoofed sources, including a spoofed admin IP
  - decoy and idle scans
  - TTL and firewalking tricks
  - trusted source ports
  - routing directly to internal addresses
- **Volume (bounded):** rate-limit probing and multi-source bypass; state-table pressure (capped); abuse of the auto-ban and slow scans.
- **Egress and pivoting:** LAN and DMZ egress (reverse shells), DMZ-to-LAN pivot, NAT leaks.
- **The firewall itself:** attacks on the firewall host, mid-stream RST injection, log flooding.
- **WAF:** evasion, request smuggling, slowloris.
- **Other:** IPv6 bypass, ICMP redirects, atomic reload.

**Expected findings:** auto-ban abuse, per-source limits bypassed with multiple sources, IP allow-list spoofing, WAF evasion, and lost log samples.

## Artex (LLM pen-test agent) integration

Artex acts as an extra attacker alongside the scripted PT cases, not in place of them.

- **Version:** v0.7.1 or later (GHSA-9fqx-7xv3-gj58: prompt injection leading to RCE). Verify where your copy came from; backdoored Docker images were reported.
- **Scope:** Artex's own scope checks have been reported to be bypassable, so scope must be enforced by the network. Run it in the `attacker` namespace (or a VM) that can reach only the lab WAN.
- **Problem: Artex needs to reach its LLM API.** Options:
  - (a) Run it on your own machine against a docker-compose version of the lab.
  - (b) Use a separate control namespace whose only egress is the LLM API host, with the agent's tools running in `attacker`.
- **Evidence:** keep Artex's command and traffic logs as evidence for each run, and compare its coverage with the manual checklist in the report.

## Breach detection: flags and tripwires

**Flags (proof of breach).** A random 256-bit flag (`HERETIC{<64 hex chars>}`) is generated fresh on every `lab-up` and written only inside its target namespace. The verifier (`pentest/flags.py`) stores only the SHA-256 hash. A capture is verified by hashing the submitted value and comparing. Flags are never committed or logged.

| Flag | Location | Proves |
|---|---|---|
| FLAG-DMZ-WEB | dmz-web, outside the web root | DMZ host compromise |
| FLAG-DMZ-HIDDEN | dmz-web :8081 | WAN->DMZ policy bypass |
| FLAG-LAN-DB | lan-db database | DMZ->LAN pivot |
| FLAG-LAN-ADMIN | lan-db :8443 | Reached an internal-only LAN service |
| FLAG-FW | fw namespace | Firewall compromise |

**Tripwires (was the breach detected?):**
- **Honey credentials** planted on dmz-web: any use triggers an alert.
- **Flag file access** is watched (inotify) and logged with a timestamp.
- **Decoy port:** a port with no legitimate use; any connection is logged via NFLOG.

**In the report:** for each run, record flags captured (breach depth) and tripwires triggered (detection), with time-to-capture vs time-to-detect.

Files: `lab/flags.py` (generate and plant), `pentest/flags.py` (verify), `lab/services/tripwire.py`. This work joins Phase 4 (hardening/logging) and Phase 6 (pen test).

## Report structure

1. Executive summary
2. Scope and rules of engagement
3. Architecture
4. Methodology (PTES / NIST SP 800-115)
5. Results matrix
6. Findings (CVSS, reproduction steps, evidence, remediation, retest)
7. Remediation roadmap
8. Lab limitations
9. Appendices: ruleset, policy, sysctls, tool versions, raw results

## Open decisions

1. Approve the hybrid approach. Add a full Python packet engine as a stretch goal?
2. Approve the installs (apt and pip).
3. Drop or reject on WAN (proposed: drop on WAN, reject internally).
4. IPv6: disable it, or run dual-stack?
5. Real OpenSSH in the DMZ, or a banner stub?
6. Fragments: strict drop at the edge, or allow and reassemble?
7. Default-deny on the firewall's own output chain?
8. Hand-written nft with templated defines (proposed), or fully generated from policy.yaml?
9. Naive v1 hardened to v2 (a before/after story), or hardened from the start?
10. Severity scheme: CVSS v3.1, v4.0, or qualitative?
11. Report format: Markdown or PDF? Commit pcaps, use LFS, or exclude them?
12. Where Artex runs (see above).
