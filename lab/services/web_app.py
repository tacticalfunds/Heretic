#!/usr/bin/env python3
"""Minimal web app for the lab (DMZ public site, LAN internal admin page).

Standard library only. Logs one JSON line per request to stdout.
"""
import argparse
import html
import json
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

MAX_BODY = 64 * 1024


def make_handler(title: str):
    page = (f"<!doctype html><html><head><title>{html.escape(title)}</title></head>"
            f"<body><h1>{html.escape(title)}</h1><p>Heretic firewall lab service.</p>"
            f"<form method=post action=/contact><input name=msg><button>Send</button></form>"
            f"</body></html>").encode()

    class Handler(BaseHTTPRequestHandler):
        server_version = "HereticWeb/0.1"
        sys_version = ""

        def log_message(self, fmt, *args):  # replace default stderr logging
            pass

        def _log(self, status: int, extra: dict | None = None):
            rec = {"ts": time.time(), "src": self.client_address[0], "sport": self.client_address[1],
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
            self.rfile.read(length)
            if self.path == "/contact":
                self._send(200, b"thanks\n", "text/plain")
            else:
                self._send(404, b"not found\n", "text/plain")

    return Handler


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--port", type=int, default=80)
    p.add_argument("--bind", default="0.0.0.0")
    p.add_argument("--title", default="Heretic lab")
    a = p.parse_args()
    srv = ThreadingHTTPServer((a.bind, a.port), make_handler(a.title))
    srv.daemon_threads = True
    print(json.dumps({"ts": time.time(), "event": "listening", "port": a.port}), flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
