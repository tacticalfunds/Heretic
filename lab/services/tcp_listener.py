#!/usr/bin/env python3
"""Generic TCP listener: optional banner, logs every connection as JSON.

Used for service stubs (SSH banner, hidden port, db) and for the internet-side
sink that records egress attempts.
"""
import argparse
import asyncio
import json
import time

IDLE_TIMEOUT = 5.0


def log(rec: dict) -> None:
    rec["ts"] = time.time()
    print(json.dumps(rec), flush=True)


def make_handler(port: int, banner: str | None):
    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        peer = writer.get_extra_info("peername") or ("?", 0)
        received = 0
        try:
            if banner:
                writer.write(banner.encode() + b"\r\n")
                await writer.drain()
            while True:
                data = await asyncio.wait_for(reader.read(4096), IDLE_TIMEOUT)
                if not data:
                    break
                received += len(data)
        except (asyncio.TimeoutError, ConnectionError):
            pass
        finally:
            log({"event": "conn", "port": port, "src": peer[0], "sport": peer[1], "bytes_in": received})
            writer.close()
    return handle


async def main_async(ports: list[int], banner: str | None, bind: str) -> None:
    servers = [await asyncio.start_server(make_handler(p, banner), bind, p, reuse_address=True) for p in ports]
    log({"event": "listening", "ports": ports})
    await asyncio.gather(*(s.serve_forever() for s in servers))


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--ports", required=True, help="comma-separated TCP ports")
    p.add_argument("--banner")
    p.add_argument("--bind", default="0.0.0.0")
    a = p.parse_args()
    asyncio.run(main_async([int(x) for x in a.ports.split(",")], a.banner, a.bind))


if __name__ == "__main__":
    main()
