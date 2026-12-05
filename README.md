# Heretic: firewall lab

A stateful Linux firewall (nftables) built in an isolated lab of network
namespaces, then penetration-tested, then written up as a report.

- **Plan:** [docs/PLAN.md](docs/PLAN.md)
- **Rules of engagement:** [docs/rules-of-engagement.md](docs/rules-of-engagement.md)
- **Intended policy:** [firewall/policy.yaml](firewall/policy.yaml); expected result of every flow in [docs/policy-matrix.md](docs/policy-matrix.md)
- **Evidence:** `evidence/<run-id>/<label>/`
- **Visual explainer:** [docs/visuals/index.html](docs/visuals/index.html)

## Status

| Phase | Status |
|---|---|
| 0. Bootstrap and preflight | Done: 23/23 checks |
| 1. Lab topology, no firewall | Done: 10 namespaces, 7 services; baseline 147/147 flows open |
| 2. Policy intent and oracle | Done: policy lints clean; no-firewall lab matches 93/161 expected flows |
| 3. Baseline stateful firewall | Done: nftables, default drop, NAT; live lab matches policy 161/161 |
| 4. Hardening, flags, tripwires | Done: edge filter, anti-spoofing, scan ban, rate limits, NFLOG; 5 breach flags, 4 tripwires; 77 tests |
| 5. WAF proxy | Done: reverse proxy in fw; signatures, normalisation, anti-smuggling, rate and slowloris limits; 131 tests |
| 6. Pen test (scripted + Artex) | Next |
| 7. Fix, retest, report | Planned |

## Quick start (Linux, root)

```bash
make bootstrap         # install tools (apt + pip)
make preflight         # check privileges and kernel features; record root-namespace baseline
make lab-up            # build the lab and start services
make fw-apply          # load the firewall (make fw-flush removes it)
python3 -m fwmodel.matrix --live   # diff the live lab against the policy
make lab-down
make test              # unit tests (no root)
make test-integration  # builds, probes and tears down the lab (root)
```

Check a captured flag: `python3 -m pentest.flags check 'HERETIC{...}'`; list tripwire alerts: `python3 -m pentest.flags alerts`

Run a command inside a lab host: `python3 -m lab.cli exec attacker -- nmap -sS 203.0.113.1`

## Layout

```
scripts/   bootstrap.sh, preflight.py
lab/       topology.yaml, cli.py (up/down/status/exec), probe.py, rootcheck.py, services/
firewall/  policy.yaml (intent); ruleset/ (nftables); render.py (render, check, load); waf/ (proxy + rules)
fwmodel/   policy oracle: expected result of every flow, lint, live diff
tests/     unit/ (no root), integration/ (root, builds the lab)
evidence/  probe results and diffs per run
docs/      plan, rules of engagement, generated policy matrix, visuals
```

## Safety

The lab never touches the machine's real network namespace. All interfaces are
created directly inside lab namespaces, and every `lab up`/`lab down` checks
the root namespace's interfaces and nftables ruleset against a saved baseline.
All probes refuse targets outside the lab address ranges.
