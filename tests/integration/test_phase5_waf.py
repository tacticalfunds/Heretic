"""Phase 5: the WAF in front of the public website, tested from the internet side."""
import json
import time

import pytest

from lab.cli import LOG_DIR, nsexec

pytestmark = pytest.mark.integration

PUBLIC = "203.0.113.1"


def http(lab, host: str, path: str, method: str = "GET", src: str = "", body: str = "",
         headers: dict | None = None) -> tuple[int, str]:
    """One HTTP request from a lab host; returns (status, body)."""
    hdrs = headers or {}
    code = ("import http.client\n"
            f"c = http.client.HTTPConnection('{PUBLIC}', 80, timeout=5, "
            f"source_address=(({src!r}, 0) if {src!r} else None))\n"
            f"c.request({method!r}, {path!r}, body={body!r} or None, headers={hdrs!r})\n"
            "r = c.getresponse(); print(r.status); print(r.read().decode(errors='replace'))")
    out = nsexec(lab.ns(host), "python3", "-c", code).stdout
    status, _, text = out.partition("\n")
    return int(status), text


def waf_log() -> list[dict]:
    return [json.loads(l) for l in (LOG_DIR / "fw-waf.log").read_text().splitlines()]


def web_log() -> list[dict]:
    return [json.loads(l) for l in (LOG_DIR / "dmz-web-web.log").read_text().splitlines() if '"method"' in l]


def test_ordinary_request_passes_through_waf(firewall):
    status, body = http(firewall, "attacker", "/")
    assert status == 200 and "Heretic public site" in body
    last = web_log()[-1]
    assert last["peer"] == "172.16.10.1", "web server should only hear from the WAF"
    assert last["src"] == "198.51.100.66", "real client address must survive the proxy"


@pytest.mark.parametrize("path,rule", [
    ("/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E", "W-XSS-1"),
    ("/item?id=1+UNION+SELECT+1,2", "W-SQLI-2"),
    ("/static/%252e%252e/%252e%252e/etc/passwd", "W-TRAV-1"),
    ("/admin", "W-PATH"),
])
def test_attacks_blocked_before_reaching_web_server(firewall, path, rule):
    before = len(web_log())
    status, body = http(firewall, "attacker", path)
    assert status in (403, 400) and rule in body
    assert len(web_log()) == before, "blocked request reached the web server"
    assert any(r.get("rule") == rule and r.get("src") == "198.51.100.66" for r in waf_log())


def test_trace_method_refused(firewall):
    assert http(firewall, "attacker", "/", method="TRACE")[0] == 405


def test_waf_port_not_reachable_directly(firewall):
    code = ("import socket; s=socket.socket(); s.settimeout(2)\n"
            f"try: s.connect(('{PUBLIC}', 8080)); print('open')\nexcept OSError: print('blocked')")
    assert nsexec(firewall.ns("attacker"), "python3", "-c", code).stdout.strip() == "blocked"


def test_per_ip_rate_limit(firewall):
    src = "198.51.100.68"
    code = ("import http.client, collections\nc = collections.Counter()\n"
            "for _ in range(80):\n"
            f" h = http.client.HTTPConnection('{PUBLIC}', 80, timeout=5, source_address=('{src}', 0))\n"
            " h.request('GET', '/health'); c[h.getresponse().status] += 1; h.close()\n"
            "print(c[200], c[429])")
    ok, limited = map(int, nsexec(firewall.ns("attacker"), "python3", "-c", code).stdout.split())
    assert limited > 0 and 40 <= ok < 80, (ok, limited)
    # Another source is unaffected
    assert http(firewall, "attacker", "/health")[0] == 200


def test_slowloris_capped_per_ip_and_others_still_served(firewall):
    src = "198.51.100.69"
    code = ("import socket, time\nsocks, refused = [], 0\n"
            "for _ in range(30):\n"
            " s = socket.socket(); s.bind(('" + src + "', 0)); s.settimeout(3)\n"
            f" s.connect(('{PUBLIC}', 80)); s.sendall(b'GET / HTTP/1.1\\r\\nHost: x\\r\\n'); socks.append(s)\n"
            "time.sleep(0.5)\n"
            "for s in socks:\n"
            " s.setblocking(False)\n"
            " try:\n"
            "  if s.recv(100).startswith(b'HTTP/1.1 429'): refused += 1\n"
            " except OSError: pass\n"
            "print(refused)\n"
            "time.sleep(6)\n")
    proc = nsexec(firewall.ns("attacker"), "python3", "-c", code)
    assert int(proc.stdout.strip()) >= 10, "connections beyond the per-IP cap should be refused"
    assert http(firewall, "attacker", "/health")[0] == 200


def test_incomplete_request_head_times_out(firewall):
    code = ("import socket, time\n"
            f"s = socket.create_connection(('{PUBLIC}', 80), timeout=15)\n"
            "s.sendall(b'GET / HTTP/1.1\\r\\nHost: x\\r\\n')\n"
            "print(s.recv(100).split(b'\\r\\n')[0].decode())")
    t0 = time.time()
    first_line = nsexec(firewall.ns("attacker"), "python3", "-c", code).stdout.strip()
    assert first_line.startswith("HTTP/1.1 408") and time.time() - t0 >= 9
