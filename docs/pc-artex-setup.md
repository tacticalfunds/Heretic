# Running the lab on your PC and pointing Artex at it

This sets up your own copy of the firewall lab in WSL2 and lets Artex (in
Docker Desktop) attack it, with the attack scope held to the lab by the
network itself. Everything here runs on your Windows PC, not in the cloud
session. Only attack the lab addresses in `docs/rules-of-engagement.md`.

## 1. Get the lab running in WSL2 (Ubuntu)

In an Ubuntu (WSL2) terminal:

```bash
git clone https://github.com/tacticalfunds/Heretic.git
cd Heretic
git checkout claude/wonderful-ride-wijngg
sudo ./scripts/bootstrap.sh
sudo make preflight
```

`preflight` tells you whether your WSL2 kernel has the features the lab needs.
If a check fails, send me the output before going further. Then:

```bash
sudo make lab-up
sudo make fw-apply
sudo python3 -m fwmodel.matrix --live     # expect: 161/161 flows match the policy
```

You can attack it directly from WSL2 already, e.g.:

```bash
sudo python3 -m lab.cli exec attacker -- nmap -Pn -sS 203.0.113.1
```

## 2. Expose the lab's WAN side to Artex

Artex runs in Docker Desktop (a separate VM) and can reach the Windows host's
`localhost` as `host.docker.internal` — that is how it already reaches your
local Qwen model. This script publishes the firewall's public services on the
WSL2 host so Artex can reach them that way, and adds routes for the lab ranges
only:

```bash
sudo ./scripts/expose-lab.sh up --i-am-on-my-own-pc
```

It prints an `HTTP 200` line if the firewall's website answers. Leave the
terminal open (the forwarders run in it). To stop:

```bash
sudo ./scripts/expose-lab.sh down --i-am-on-my-own-pc
```

## 3. Create the Artex assessment

In Artex (dashboard at http://127.0.0.1:8787):

- **LLM profile:** your working local `qwen-neo` profile, set as the **active**
  profile. Do not use the Claude profile; it spends API credits.
- **Target:** `host.docker.internal:8080` — this is the firewall's public
  website, served through the WAF.
- **Scope:** restrict it to the lab ranges only:
  `203.0.113.0/24, 172.16.10.0/24, 10.10.20.0/24, 198.51.100.0/24`.
  Your setup notes say Artex's own scope checks are not fully reliable, which is
  why step 2 only routes those ranges — the network is the real boundary.

Keep Artex's run logs: they are evidence for the report, alongside the lab's own
`.run/logs/nflog.json` (firewall drops), `.run/logs/fw-waf.log` (WAF) and
`.run/alerts.jsonl` (tripwires), and any flags it captures
(`python3 -m pentest.flags check 'HERETIC{...}'`).

## What Artex can and cannot do this way

- Through the forwarded ports it does **application-layer** attacks on the
  website (the WAF's job): injection, traversal, evasion, auth guessing, and
  probing the admin SSH port.
- It will **not** do raw packet scans (SYN/ACK/FIN, fragments, spoofing) through
  a TCP forward. Those are covered by the scripted pen-test runner
  (`python3 -m pentest.runner`) and by running `nmap`/`hping3` directly in WSL2
  against `203.0.113.1`.

If you want Artex itself to reach the lab at the packet level (full routing from
the Docker VM into the namespaces), tell me — it is more involved and we will
need to test the routing on your machine together.

## Notes

- This never exposes anything to the internet: the forwarders listen only on
  your machine's loopback via WSL2, and the lab has no path to any real network.
- `scripts/expose-lab.sh` refuses to run without `--i-am-on-my-own-pc`, because
  it changes the host's network namespace — which the cloud session must never
  do.
