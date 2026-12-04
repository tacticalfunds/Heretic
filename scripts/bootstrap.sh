#!/usr/bin/env bash
# Install the tools the lab and pen test need. Safe to re-run.
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq iproute2 nftables nmap hping3 tcpdump conntrack ethtool \
  ulogd2 ulogd2-json iputils-ping traceroute netcat-openbsd
python3 -m pip install -q scapy pyroute2 pytest pyyaml jinja2
echo "bootstrap complete"
