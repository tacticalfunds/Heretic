#!/usr/bin/env python3
"""Generic TCP listener: optional banner, logs every connection as JSON.

Used for service stubs (SSH banner, hidden port, db), the internet-side sink
that records egress attempts, and decoy ports.

Options for the pen test:
  --flag-file F      hand out the flag in F to whoever connects (a breach flag)
  --secret-file S    ...but only after the client sends "AUTH <contents of S>"
  --decoy            this port has no legitimate use: every connection raises
                     a tripwire alert
"""
import argparse
import asyncio
import json
import time

from alert import raise_alert

IDLE_TIMEOUT = 5.0


def log(rec: dict) -> None:
    rec["ts"] = time.time()
    print(json.dumps(rec), flush=True)


def read_first_line(path: str | None) -> str | None:
    if not path:
        return None
    with open(path) as f:
        return f.readline().strip()


def make_handler(port: int, banner: str | None, flag: str | None, secret: str | None,
                 flag_name: str | None, decoy: bool):
    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        peer = writer.get_extra_info("peername") or ("?", 0)
        received = 0
        served = False
        if decoy:
            raise_alert("decoy-port", port=port, src=peer[0])
        try:
            if banner:
                writer.write(banner.encode() + b"\r\n")
                await writer.drain()
            if flag and not secret:
                writer.write(flag.encode() + b"\r\n")
                await writer.drain()
                served = True
            while True:
                data = await asyncio.wait_for(reader.readline(), IDLE_TIMEOUT)
                if not data:
                    break
                received += len(data)
                if flag and secret and not served:
                    if data.strip() == f"AUTH {secret}".encode():
                        writer.write(b"OK " + flag.encode() + b"\r\n")
                        served = True
                    else:
                        writer.write(b"ERR auth required\r\n")
                    await writer.drain()
        except (asyncio.TimeoutError, ConnectionError, asyncio.LimitOverrunError, ValueError):
            pass
        finally:
            if served:
                raise_alert("flag-served", flag=flag_name, port=port, src=peer[0])
            log({"event": "conn", "port": port, "src": peer[0], "sport": peer[1],
                 "bytes_in": received, "flag_served": served})
            writer.close()
    return handle


async def main_async(a) -> None:
    flag = read_first_line(a.flag_file)
    secret = read_first_line(a.secret_file)
    flag_name = a.flag_file.rsplit("/", 1)[-1] if a.flag_file else None
    ports = [int(x) for x in a.ports.split(",")]
    servers = [await asyncio.start_server(make_handler(p, a.banner, flag, secret, flag_name, a.decoy),
                                          a.bind, p, reuse_address=True) for p in ports]
    log({"event": "listening", "ports": ports, "decoy": a.decoy, "guards_flag": flag_name})
    await asyncio.gather(*(s.serve_forever() for s in servers))


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--ports", required=True, help="comma-separated TCP ports")
    p.add_argument("--banner")
    p.add_argument("--bind", default="0.0.0.0")
    p.add_argument("--flag-file")
    p.add_argument("--secret-file")
    p.add_argument("--decoy", action="store_true")
    asyncio.run(main_async(p.parse_args()))


if __name__ == "__main__":
    main()
