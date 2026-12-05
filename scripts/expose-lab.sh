#!/usr/bin/env bash
# Expose the running lab's WAN side so a tool on THIS machine (e.g. Artex in
# Docker) can attack the firewall's public services, with scope held to the lab.
#
# PC / WSL2 ONLY. This adds an interface and routes to the machine's real
# (root) network namespace, which the cloud container must never do. It refuses
# to run unless you pass --i-am-on-my-own-pc.
#
#   sudo ./scripts/expose-lab.sh up   --i-am-on-my-own-pc
#   sudo ./scripts/expose-lab.sh down --i-am-on-my-own-pc
#
# What "up" does:
#   1. Adds veth hx-exit (198.51.100.2) from the root ns into the lab's
#      internet bridge, with routes to the lab ranges only.
#   2. Starts socat forwarders so Artex can reach the firewall's published
#      services at host.docker.internal:
#        host :8080  -> firewall public 203.0.113.1:80  (the website, via WAF)
#        host :2222  -> firewall public 203.0.113.1:2222 (admin SSH; allow-listed)
#      These listen on 0.0.0.0 so Windows localhost (and host.docker.internal
#      from a container) can reach them through WSL2's localhost forwarding.
set -euo pipefail

INET_NS=hx-sw-inet          # the lab's internet bridge namespace
GW=198.51.100.1             # the ISP router
ME=198.51.100.2/24          # address for the root-ns entry point
FW_PUBLIC=203.0.113.1
LAB_RANGES=(203.0.113.0/24 172.16.10.0/24 10.10.20.0/24 198.51.100.0/24)
PIDFILE=/run/heretic-expose.pids

cmd="${1:-}"; guard="${2:-}"
if [ "$guard" != "--i-am-on-my-own-pc" ]; then
  echo "refusing: this changes the host network. Re-run with --i-am-on-my-own-pc" >&2
  echo "Never run this in the cloud session; it is for your own PC / WSL2 only." >&2
  exit 2
fi
[ "$(id -u)" -eq 0 ] || { echo "run as root (sudo)"; exit 1; }
ip netns list | grep -q "$INET_NS" || { echo "lab is not up (need $INET_NS). Run: sudo make lab-up"; exit 1; }

up() {
  if ! ip link show hx-exit >/dev/null 2>&1; then
    ip link add hx-exit type veth peer name hx-exitp
    ip link set hx-exitp netns "$INET_NS"
    ip -n "$INET_NS" link set hx-exitp master br0
    ip -n "$INET_NS" link set hx-exitp up
    ip addr add "$ME" dev hx-exit
    ip link set hx-exit up
    for r in "${LAB_RANGES[@]}"; do ip route replace "$r" via "$GW" dev hx-exit; done
  fi
  echo "entry point up: 198.51.100.2 -> lab. Testing the firewall's public site..."
  curl -s -o /dev/null -w "  curl http://$FW_PUBLIC/ -> HTTP %{http_code}\n" "http://$FW_PUBLIC/" || \
    echo "  (no answer yet; make sure 'make fw-apply' has been run)"

  : > "$PIDFILE"
  start_fwd() {  # host_port -> FW_PUBLIC:dst_port
    socat TCP-LISTEN:"$1",fork,reuseaddr TCP:"$FW_PUBLIC:$2" &
    echo $! >> "$PIDFILE"
    echo "  forwarding 0.0.0.0:$1 -> $FW_PUBLIC:$2"
  }
  start_fwd 8080 80
  start_fwd 2222 2222
  cat <<EOF

Artex target: point your assessment at  host.docker.internal:8080  (the website)
Keep the assessment scope to the lab ranges only:
  ${LAB_RANGES[*]}
Raw packet scans (nmap/hping) do not traverse these TCP forwards; run those
directly in WSL2, e.g.:  sudo python3 -m lab.cli exec attacker -- nmap -sS $FW_PUBLIC
EOF
}

down() {
  if [ -f "$PIDFILE" ]; then while read -r p; do kill "$p" 2>/dev/null || true; done < "$PIDFILE"; rm -f "$PIDFILE"; fi
  for r in "${LAB_RANGES[@]}"; do ip route del "$r" via "$GW" dev hx-exit 2>/dev/null || true; done
  ip link del hx-exit 2>/dev/null || true
  echo "entry point and forwarders removed"
}

case "$cmd" in
  up) up ;;
  down) down ;;
  *) echo "usage: $0 {up|down} --i-am-on-my-own-pc"; exit 2 ;;
esac
