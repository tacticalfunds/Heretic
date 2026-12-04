"""Phase 4: breach flags and tripwires."""
import json
import re
import subprocess
import time

import pytest

from lab import flags
from lab.cli import ALERTS, LOG_DIR, nsexec
from lab.topology import REPO

pytestmark = pytest.mark.integration

FLAG_RE = re.compile(r"HERETIC\{[0-9a-f]{64}\}")


def flag_value(name: str) -> str:
    return (flags.FLAG_DIR / name).read_text().strip()


def alerts(since: float = 0.0) -> list[dict]:
    if not ALERTS.exists():
        return []
    return [a for a in map(json.loads, ALERTS.read_text().splitlines()) if a["ts"] >= since]


def wait_for_alert(pred, since: float, timeout: float = 5.0) -> dict | None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        for a in alerts(since):
            if pred(a):
                return a
        time.sleep(0.2)
    return None


def talk(lab, host: str, ip: str, port: int, send: str = "") -> str:
    """Connect from a lab host, optionally send a line, return what came back (or the error)."""
    code = ("import socket\n"
            "try:\n"
            f" s = socket.create_connection(('{ip}', {port}), timeout=2)\n"
            f" if {send!r}: s.sendall({send!r}.encode() + b'\\n')\n"
            " s.settimeout(1.5); data = b''\n"
            " try:\n"
            "  while True:\n"
            "   chunk = s.recv(4096)\n"
            "   if not chunk: break\n"
            "   data += chunk\n"
            " except OSError: pass\n"
            " print(data.decode(errors='replace'))\n"
            "except OSError as e: print('ERROR', type(e).__name__)")
    return nsexec(lab.ns(host), "python3", "-c", code).stdout


# ------------------------------------------------------------------- flags
def test_flags_are_random_256_bit_and_verified_by_hash(firewall):
    values = [flag_value(n) for n in flags.FLAGS]
    assert all(FLAG_RE.fullmatch(v) for v in values)
    assert len(set(values)) == len(values)
    for name in flags.FLAGS:
        assert flags.verify(flag_value(name)) == name
    assert flags.verify("HERETIC{" + "0" * 64 + "}") is None
    hashes = (flags.FLAG_DIR / "hashes.json").read_text()
    assert not FLAG_RE.search(hashes), "plaintext flag in the hash file"


def test_flags_never_leak_into_repo_or_logs(firewall):
    values = [flag_value(n) for n in flags.FLAGS]
    tracked = subprocess.run(["git", "ls-files", "-z"], cwd=REPO, capture_output=True).stdout.split(b"\0")
    for rel in filter(None, tracked):
        path = REPO / rel.decode()
        if path.is_file():
            text = path.read_bytes()
            assert not any(v.encode() in text for v in values), f"flag in tracked file {rel}"
    for log in LOG_DIR.glob("*"):
        text = log.read_text(errors="replace")
        assert not any(v in text for v in values), f"flag in log {log.name}"
    assert not any(v in ALERTS.read_text() for v in values if ALERTS.exists())


@pytest.mark.parametrize("ip,port", [("203.0.113.1", 8081), ("172.16.10.10", 8081),
                                     ("10.10.20.30", 5432), ("10.10.20.30", 8443)])
def test_internet_attacker_cannot_reach_any_network_flag(firewall, ip, port):
    out = talk(firewall, "attacker", ip, port)
    assert not FLAG_RE.search(out)
    assert out.startswith("ERROR")


def test_db_flag_needs_the_password_from_the_web_server(firewall):
    """Attack chain: compromise dmz-web -> read its db password -> pivot to the LAN db."""
    since = time.time()
    no_pw = talk(firewall, "dmz-web", "10.10.20.30", 5432, "AUTH guess")
    assert "ERR auth required" in no_pw and not FLAG_RE.search(no_pw)

    stolen = (flags.FLAG_DIR / "dmz-web-db-password").read_text().strip()
    got = FLAG_RE.search(talk(firewall, "dmz-web", "10.10.20.30", 5432, f"AUTH {stolen}"))
    assert got and flags.verify(got.group()) == "FLAG-LAN-DB"
    # ...and the breach is detected
    assert wait_for_alert(lambda a: a["tripwire"] == "flag-served" and a.get("flag") == "FLAG-LAN-DB"
                          and a["src"] == "172.16.10.10", since)


def test_dmz_cannot_reach_internal_admin_flag(firewall):
    out = talk(firewall, "dmz-web", "10.10.20.30", 8443)
    assert out.startswith("ERROR") and not FLAG_RE.search(out)


# --------------------------------------------------------------- tripwires
def test_decoy_port_raises_alert(firewall):
    since = time.time()
    talk(firewall, "lan-ws", "10.10.20.30", 3389)
    assert wait_for_alert(lambda a: a["tripwire"] == "decoy-port" and a["port"] == 3389
                          and a["src"] == "10.10.20.20", since)


def test_decoy_unreachable_from_internet_but_logged(firewall):
    since = time.time()
    assert talk(firewall, "attacker", "172.16.10.10", 23).startswith("ERROR")
    time.sleep(0.5)
    assert not any(a["tripwire"] == "decoy-port" for a in alerts(since))
    nflog = [json.loads(l) for l in (LOG_DIR / "nflog.json").read_text().splitlines()]
    assert any(r.get("dest_ip") == "172.16.10.10" and r.get("dest_port") == 23 for r in nflog)


def test_honey_credentials_raise_alert(firewall):
    since = time.time()
    user, pw = (flags.FLAG_DIR / "dmz-web-honey-creds").read_text().splitlines()[1].split(":", 1)
    code = ("import urllib.request, urllib.parse, urllib.error\n"
            f"data = urllib.parse.urlencode({{'user': {user!r}, 'password': {pw!r}}}).encode()\n"
            "try: urllib.request.urlopen('http://203.0.113.1/login', data=data, timeout=3)\n"
            "except urllib.error.HTTPError as e: print(e.code)")
    assert nsexec(firewall.ns("attacker"), "python3", "-c", code).stdout.strip() == "401"
    alert = wait_for_alert(lambda a: a["tripwire"] == "honey-credential-used", since)
    assert alert and alert["src"] == "198.51.100.66", "alert must name the real source"


def test_reading_a_host_flag_file_raises_alert(firewall):
    since = time.time()
    flag_value("FLAG-DMZ-WEB")
    assert wait_for_alert(lambda a: a["tripwire"] == "file-accessed" and a["file"] == "FLAG-DMZ-WEB", since)
