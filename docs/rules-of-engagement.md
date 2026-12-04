# Rules of engagement

## Scope

In scope: only the Heretic lab, i.e. the network namespaces named `hx-*` created
by `lab/cli.py`, and only these address ranges:

| Range | Use |
|---|---|
| 198.51.100.0/24 | Simulated internet (attacker, extsrv, admin, ISP) |
| 203.0.113.0/24 | ISP-to-firewall link; 203.0.113.1 is the firewall's public IP |
| 172.16.10.0/24 | DMZ |
| 10.10.20.0/24 | LAN |

The two public-looking ranges are RFC 5737 documentation ranges, which are
never routed on the internet.

Out of scope: everything else, including the host machine's own network
namespace, any real internet host, and any third-party system.

## Controls that enforce scope

1. **Network isolation:** no lab namespace connects to the root namespace, so
   lab traffic has no path off the machine.
2. **Tool checks:** probes and the pen-test runner refuse any target outside the
   lab ranges (`lab.topology.in_lab_scope`).
3. **Root-namespace guard:** every lab build and teardown compares the root
   namespace's interfaces and nftables ruleset against a saved baseline and
   fails loudly on any change.

## Limits on disruptive tests

- Flood and state-table tests have hard packet-count and rate budgets. No
  unbounded `--flood`.
- The kernel's connection-tracking table is shared with the host, so tests
  never try to fill it. They target the firewall's own per-source caps instead.
- Slowloris-style tests are capped at 200 connections.

## AI attacker (Artex)

- Artex is used only against this lab, and only from a position whose network
  can reach the lab's WAN side and nothing else. Its built-in scope checks are
  not relied on.
- Use v0.7.1 or later (GHSA-9fqx-7xv3-gj58), built from verified source.
- Keep Artex's command and traffic logs as evidence for each run.
- No assessment is started without an explicit target and scope from the owner.

## Evidence handling

Each run is stored under `evidence/<UTC run-id>/<label>/` with the git commit it
ran against. Large packet captures are not committed (see `.gitignore`).
Flags are generated per run and are never committed or logged; only their
hashes are kept.
