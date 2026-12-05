#!/usr/bin/env python3
"""Minimal web app for the lab (DMZ public site, LAN internal admin page).

Standard library only. Logs one JSON line per request to stdout.
"""
import argparse
import html
import json
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

from alert import raise_alert

MAX_BODY = 64 * 1024


def make_handler(title: str, flag: str | None, flag_name: str | None, honey_pw: str | None,
                 trusted_proxy: str | None = None):
    extra = f"<p>Maintenance token: <code>{html.escape(flag)}</code></p>" if flag else ""
    page = (f"<!doctype html><html><head><title>{html.escape(title)}</title></head>"
            f"<body><h1>{html.escape(title)}</h1><p>Heretic firewall lab service.</p>{extra}"
            f"<form method=post action=/contact><input name=msg><button>Send</button></form>"
            f"</body></html>").encode()

    class Handler(BaseHTTPRequestHandler):
        server_version = "HereticWeb/0.1"
        sys_version = ""

        def log_message(self, fmt, *args):  # replace default stderr logging
            pass

        def client_ip(self) -> str:
            """The real client: X-Forwarded-For, but only when the WAF sent the request."""
            peer = self.client_address[0]
            xff = self.headers.get("X-Forwarded-For")
            if trusted_proxy and peer == trusted_proxy and xff:
                return xff.split(",")[-1].strip()
            return peer

        def _log(self, status: int, extra: dict | None = None):
            rec = {"ts": time.time(), "src": self.client_ip(), "peer": self.client_address[0],
                   "method": self.command, "path": self.path, "status": status,
                   "ua": self.headers.get("User-Agent", "")}
            rec.update(extra or {})
            print(json.dumps(rec), flush=True)

        def _send(self, status: int, body: bytes, ctype: str = "text/html; charset=utf-8"):
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)
            self._log(status)

        def do_GET(self):
            if self.path == "/":
                self._send(200, page)
                if flag:
                    raise_alert("flag-served", flag=flag_name, port=self.server.server_port,
                                src=self.client_ip())
            elif self.path == "/health":
                self._send(200, b"ok\n", "text/plain")
            else:
                self._send(404, b"not found\n", "text/plain")

        do_HEAD = do_GET

        def do_POST(self):
            length = int(self.headers.get("Content-Length") or 0)
            if length > MAX_BODY:
                self._send(413, b"too large\n", "text/plain")
                return
            body = self.rfile.read(length)
            if self.path == "/login":
                form = parse_qs(body.decode(errors="replace"))
                if honey_pw and form.get("password", [""])[0] == honey_pw:
                    raise_alert("honey-credential-used", src=self.client_ip(),
                                user=form.get("user", [""])[0][:64])
                self._send(401, b"invalid credentials\n", "text/plain")
            elif self.path == "/contact":
                self._send(200, b"thanks\n", "text/plain")
            else:
                self._send(404, b"not found\n", "text/plain")

    return Handler


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--port", type=int, default=80)
    p.add_argument("--bind", default="0.0.0.0")
    p.add_argument("--title", default="Heretic lab")
    p.add_argument("--flag-file", help="show this breach flag on the front page")
    p.add_argument("--honey-file", help="file with 'user:password'; using it raises an alert")
    p.add_argument("--trusted-proxy", help="accept X-Forwarded-For only from this address")
    a = p.parse_args()
    flag = flag_name = honey_pw = None
    if a.flag_file:
        flag = open(a.flag_file).readline().strip()
        flag_name = a.flag_file.rsplit("/", 1)[-1]
    if a.honey_file:
        line = next(l for l in open(a.honey_file) if ":" in l and not l.startswith("#"))
        honey_pw = line.strip().split(":", 1)[1]
    srv = ThreadingHTTPServer((a.bind, a.port), make_handler(a.title, flag, flag_name, honey_pw, a.trusted_proxy))
    srv.daemon_threads = True
    print(json.dumps({"ts": time.time(), "event": "listening", "port": a.port}), flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
