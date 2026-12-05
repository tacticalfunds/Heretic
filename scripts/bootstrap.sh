#!/usr/bin/env bash
# Install the tools and Python libraries the lab needs. Safe to re-run.
# Works on Ubuntu 24.04 (incl. WSL2), where the system Python is
# "externally managed" and plain `pip install` is refused.
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
  echo "run as root: sudo ./scripts/bootstrap.sh" >&2
  exit 1
fi

export DEBIAN_FRONTEND=noninteractive
apt-get update -qq

# Network/pen-test tools, plus the Python libraries from apt so we avoid pip
# on externally-managed systems. socat is used by scripts/expose-lab.sh.
apt-get install -y -qq \
  iproute2 nftables nmap hping3 tcpdump conntrack ethtool \
  ulogd2 ulogd2-json iputils-ping traceroute netcat-openbsd socat \
  python3 python3-pip \
  python3-scapy python3-pyroute2 python3-pytest python3-yaml python3-jinja2 \
  || true

# Fall back to pip only for modules apt could not supply.
missing=""
for mod in scapy pyroute2 pytest yaml jinja2; do
  python3 -c "import $mod" 2>/dev/null || missing="$missing $mod"
done
if [ -n "$missing" ]; then
  echo "installing via pip:$missing"
  # Map import names to package names.
  pkgs=$(echo "$missing" | sed 's/\byaml\b/pyyaml/')
  pip install --break-system-packages -q $pkgs
fi

echo "bootstrap complete"
python3 -c "import scapy, pyroute2, pytest, yaml, jinja2; print('python libraries OK')"
