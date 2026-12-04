#!/usr/bin/env python3
"""Tiny DNS responder for the simulated internet (UDP and TCP port 53).

Answers every A query with one fixed address; other types get an empty answer.
Logs each query as JSON.
"""
import argparse
import asyncio
import json
import socket
import struct
import time


def log(rec: dict) -> None:
    rec["ts"] = time.time()
    print(json.dumps(rec), flush=True)


def parse_question(msg: bytes):
    """Return (qname, qtype, end_offset) or None if malformed."""
    if len(msg) < 12:
        return None
    off, labels = 12, []
    while True:
        if off >= len(msg):
            return None
        n = msg[off]
        if n == 0:
            off += 1
            break
        if n & 0xC0 or off + 1 + n > len(msg):
            return None
        labels.append(msg[off + 1:off + 1 + n].decode(errors="replace"))
        off += 1 + n
    if off + 4 > len(msg):
        return None
    qtype, _qclass = struct.unpack("!HH", msg[off:off + 4])
    return ".".join(labels), qtype, off + 4


def build_response(query: bytes, answer_ip: bytes) -> bytes | None:
    q = parse_question(query)
    if q is None:
        return None
    qname, qtype, end = q
    (qid,) = struct.unpack("!H", query[:2])
    an = 1 if qtype == 1 else 0
    header = struct.pack("!HHHHHH", qid, 0x8180, 1, an, 0, 0)
    body = query[12:end]
    if an:
        body += struct.pack("!HHHIH", 0xC00C, 1, 1, 60, 4) + answer_ip
    return header + body


class UDPProto(asyncio.DatagramProtocol):
    def __init__(self, answer_ip: bytes):
        self.answer_ip = answer_ip

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        q = parse_question(data)
        log({"event": "query", "proto": "udp", "src": addr[0], "qname": q[0] if q else None})
        resp = build_response(data, self.answer_ip)
        if resp:
            self.transport.sendto(resp, addr)


def make_tcp_handler(answer_ip: bytes):
    async def handle(reader, writer):
        peer = writer.get_extra_info("peername") or ("?", 0)
        try:
            (length,) = struct.unpack("!H", await asyncio.wait_for(reader.readexactly(2), 5))
            data = await asyncio.wait_for(reader.readexactly(length), 5)
            q = parse_question(data)
            log({"event": "query", "proto": "tcp", "src": peer[0], "qname": q[0] if q else None})
            resp = build_response(data, answer_ip)
            if resp:
                writer.write(struct.pack("!H", len(resp)) + resp)
                await writer.drain()
        except (asyncio.TimeoutError, asyncio.IncompleteReadError, ConnectionError):
            pass
        finally:
            writer.close()
    return handle


async def main_async(answer: str, bind: str, port: int):
    ip = socket.inet_aton(answer)
    loop = asyncio.get_running_loop()
    await loop.create_datagram_endpoint(lambda: UDPProto(ip), local_addr=(bind, port))
    srv = await asyncio.start_server(make_tcp_handler(ip), bind, port, reuse_address=True)
    log({"event": "listening", "port": port})
    await srv.serve_forever()


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--answer", required=True)
    p.add_argument("--bind", default="0.0.0.0")
    p.add_argument("--port", type=int, default=53)
    a = p.parse_args()
    asyncio.run(main_async(a.answer, a.bind, a.port))


if __name__ == "__main__":
    main()
