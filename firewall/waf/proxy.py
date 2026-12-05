#!/usr/bin/env python3
"""Heretic WAF: a small HTTP reverse proxy that inspects every request.

Runs in the firewall namespace. The firewall redirects public port 80 to it;
it forwards allowed requests to the DMZ web server.

Design choices (each one is something the pen test probes):
- Strict framing: one request per connection, Content-Length bodies only.
  Transfer-Encoding is refused, so request smuggling has nothing to desync.
- The URL is decoded repeatedly (double encoding) and normalised before the
  signatures run; the original request is forwarded unchanged.
- Per-IP token-bucket rate limit and concurrent-connection cap; the whole
  request head must arrive within a deadline (slowloris).
- Every decision is logged as JSON with the rule that made it.

Standard library + PyYAML only.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import re
import time
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import unquote_plus

import yaml

HOP_BY_HOP = {"connection", "keep-alive", "proxy-connection", "te", "trailer", "upgrade",
              "transfer-encoding", "x-forwarded-for", "proxy-authorization"}
TOKEN = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")


# ------------------------------------------------------------------ rules
@dataclass
class Rules:
    methods: set[str]
    blocked_paths: list[str]
    limits: dict
    signatures: list[tuple[str, str, re.Pattern]]

    @classmethod
    def load(cls, path: str | Path) -> "Rules":
        d = yaml.safe_load(Path(path).read_text())
        sigs = [(s["id"], s["class"], re.compile(s["pattern"], re.I | re.S)) for s in d["signatures"]]
        return cls(set(d["methods"]), [p.lower() for p in d["blocked_paths"]], d["limits"], sigs)


@dataclass
class Verdict:
    allowed: bool
    rule: str = ""
    status: int = 200
    detail: str = ""


def decode(text: str, rounds: int) -> str:
    """URL-decode until stable (max `rounds`), so %252e%252e becomes ..."""
    for _ in range(rounds):
        nxt = unquote_plus(text)
        if nxt == text:
            break
        text = nxt
    return text


def normalise_path(path: str) -> str:
    path = path.replace("\\", "/")
    path = re.sub(r"/{2,}", "/", path)
    parts: list[str] = []
    for seg in path.split("/"):
        if seg in ("", "."):
            continue
        if seg == "..":
            if parts:
                parts.pop()
            continue
        parts.append(seg)
    return "/" + "/".join(parts).lower()


def inspect(method: str, target: str, headers: list[tuple[str, str]], body: bytes, rules: Rules) -> Verdict:
    """Pure decision function (unit-tested without a network)."""
    lim = rules.limits
    if method not in rules.methods:
        return Verdict(False, "W-METHOD", 405, method)
    if not target.startswith("/"):
        return Verdict(False, "W-TARGET", 400, "absolute-form or bad target")
    names = [k.lower() for k, _ in headers]
    if len(headers) > lim["max_headers"]:
        return Verdict(False, "W-HDR-COUNT", 431)
    if any(not TOKEN.match(k) for k, _ in headers):
        return Verdict(False, "W-HDR-NAME", 400, "invalid header name")
    if "transfer-encoding" in names:
        return Verdict(False, "W-SMUGGLE-TE", 400, "Transfer-Encoding not accepted")
    if names.count("content-length") > 1:
        return Verdict(False, "W-SMUGGLE-CL", 400, "duplicate Content-Length")
    if names.count("host") != 1:
        return Verdict(False, "W-HOST", 400, "need exactly one Host")

    rounds = lim["decode_rounds"]
    raw_path, _, raw_query = target.partition("?")
    decoded_path = decode(raw_path, rounds)
    if "\x00" in decoded_path or "\x00" in raw_query:
        return Verdict(False, "W-NUL", 400)
    norm = normalise_path(decoded_path)
    for bp in rules.blocked_paths:
        if norm == bp or norm.startswith(bp + "/"):
            return Verdict(False, "W-PATH", 403, bp)

    haystacks = {"url": decoded_path.replace("\\", "/") + "?" + decode(raw_query, rounds)}
    if body:
        haystacks["body"] = decode(body.decode("utf-8", errors="replace"), rounds)
    for where, text in haystacks.items():
        for sig_id, cls, rx in rules.signatures:
            if rx.search(text):
                return Verdict(False, sig_id, 403, f"{cls} in {where}")
    return Verdict(True)


# ------------------------------------------------------------- the proxy
class Bucket:
    def __init__(self, rate: float, burst: float):
        self.rate, self.burst = rate, burst
        self.tokens: dict[str, float] = defaultdict(lambda: burst)
        self.stamp: dict[str, float] = defaultdict(time.monotonic)

    def take(self, ip: str) -> bool:
        now = time.monotonic()
        self.tokens[ip] = min(self.burst, self.tokens[ip] + (now - self.stamp[ip]) * self.rate)
        self.stamp[ip] = now
        if self.tokens[ip] >= 1:
            self.tokens[ip] -= 1
            return True
        return False


def log(**rec) -> None:
    rec["ts"] = time.time()
    print(json.dumps(rec), flush=True)


def reply(status: int, text: str) -> bytes:
    reason = {400: "Bad Request", 403: "Forbidden", 405: "Method Not Allowed", 408: "Request Timeout",
              413: "Payload Too Large", 429: "Too Many Requests", 431: "Request Header Fields Too Large",
              502: "Bad Gateway"}.get(status, "Error")
    body = f"{status} {reason}: {text}\n".encode()
    return (f"HTTP/1.1 {status} {reason}\r\nContent-Type: text/plain\r\nContent-Length: {len(body)}\r\n"
            f"Connection: close\r\nServer: HereticWAF\r\n\r\n").encode() + body


class WAF:
    def __init__(self, rules: Rules, upstream: tuple[str, int]):
        self.rules, self.upstream = rules, upstream
        lim = rules.limits
        self.bucket = Bucket(lim["rate_per_s"], lim["burst"])
        self.conns: dict[str, int] = defaultdict(int)

    async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        ip = (writer.get_extra_info("peername") or ("?", 0))[0]
        lim = self.rules.limits
        if self.conns[ip] >= lim["max_conns_per_ip"]:
            log(src=ip, status=429, rule="W-CONN-CAP")
            writer.write(reply(429, "too many connections"))
            await self._close(writer)
            return
        self.conns[ip] += 1
        try:
            await self._serve(ip, reader, writer)
        finally:
            self.conns[ip] -= 1
            await self._close(writer)

    async def _serve(self, ip, reader, writer) -> None:
        lim = self.rules.limits
        try:
            head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), lim["header_timeout_s"])
        except asyncio.TimeoutError:
            log(src=ip, status=408, rule="W-SLOW-HEADERS")
            writer.write(reply(408, "request head too slow"))
            return
        except asyncio.LimitOverrunError:
            log(src=ip, status=431, rule="W-HDR-SIZE")
            writer.write(reply(431, "request head too large"))
            return
        except (asyncio.IncompleteReadError, ConnectionError):
            return

        try:
            lines = head.decode("iso-8859-1").split("\r\n")
            method, target, version = lines[0].split(" ")
            headers = []
            for line in lines[1:]:
                if not line:
                    continue
                if line[0] in " \t" or ":" not in line:
                    raise ValueError("obsolete folding or malformed header")
                k, v = line.split(":", 1)
                headers.append((k, v.strip()))
            if version not in ("HTTP/1.0", "HTTP/1.1"):
                raise ValueError("version")
        except ValueError as e:
            log(src=ip, status=400, rule="W-PARSE", detail=str(e))
            writer.write(reply(400, "malformed request"))
            return

        if not self.bucket.take(ip):
            log(src=ip, method=method, path=target[:200], status=429, rule="W-RATE")
            writer.write(reply(429, "rate limit"))
            return

        body = b""
        cl = [v for k, v in headers if k.lower() == "content-length"]
        if cl:
            if not cl[0].isdigit() or int(cl[0]) > lim["max_body"]:
                log(src=ip, method=method, path=target[:200], status=413, rule="W-BODY-SIZE")
                writer.write(reply(413, "body too large"))
                return
            try:
                body = await asyncio.wait_for(reader.readexactly(int(cl[0])), lim["body_timeout_s"])
            except (asyncio.TimeoutError, asyncio.IncompleteReadError):
                log(src=ip, method=method, path=target[:200], status=408, rule="W-SLOW-BODY")
                writer.write(reply(408, "body too slow"))
                return

        verdict = inspect(method, target, headers, body, self.rules)
        if not verdict.allowed:
            log(src=ip, method=method, path=target[:200], status=verdict.status, rule=verdict.rule,
                detail=verdict.detail)
            writer.write(reply(verdict.status, f"blocked by {verdict.rule}"))
            return

        status = await self._forward(ip, method, target, headers, body, writer)
        log(src=ip, method=method, path=target[:200], status=status, rule="allow")

    async def _forward(self, ip, method, target, headers, body, writer) -> int:
        try:
            up_r, up_w = await asyncio.wait_for(asyncio.open_connection(*self.upstream), 5)
        except (OSError, asyncio.TimeoutError):
            writer.write(reply(502, "upstream unavailable"))
            return 502
        out = [f"{method} {target} HTTP/1.1"]
        out += [f"{k}: {v}" for k, v in headers if k.lower() not in HOP_BY_HOP]
        out += [f"X-Forwarded-For: {ip}", "Connection: close", "", ""]
        up_w.write("\r\n".join(out).encode("iso-8859-1") + body)
        await up_w.drain()
        status = 502
        first = True
        try:
            while True:
                chunk = await asyncio.wait_for(up_r.read(65536), 15)
                if not chunk:
                    break
                if first:
                    try:
                        status = int(chunk.split(b" ", 2)[1])
                    except (IndexError, ValueError):
                        pass
                    first = False
                writer.write(chunk)
                await writer.drain()
        except (asyncio.TimeoutError, ConnectionError):
            pass
        finally:
            up_w.close()
        return status

    @staticmethod
    async def _close(writer) -> None:
        try:
            await writer.drain()
        except ConnectionError:
            pass
        writer.close()


async def main_async(a) -> None:
    rules = Rules.load(a.rules)
    host, port = a.listen.rsplit(":", 1)
    up_host, up_port = a.upstream.rsplit(":", 1)
    waf = WAF(rules, (up_host, int(up_port)))
    srv = await asyncio.start_server(waf.handle, host, int(port), limit=rules.limits["max_header_bytes"],
                                     reuse_address=True)
    log(event="listening", listen=a.listen, upstream=a.upstream, signatures=len(rules.signatures))
    await srv.serve_forever()


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--listen", default="0.0.0.0:8080")
    p.add_argument("--upstream", required=True)
    p.add_argument("--rules", default=str(Path(__file__).with_name("rules.yaml")))
    asyncio.run(main_async(p.parse_args()))


if __name__ == "__main__":
    main()
