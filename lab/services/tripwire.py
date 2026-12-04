#!/usr/bin/env python3
"""File tripwire: raise an alert whenever a watched file is opened or read.

Uses Linux inotify directly (ctypes, no dependencies). Watches the
host-compromise flags and the honey credentials file.
"""
import argparse
import ctypes
import ctypes.util
import os
import struct
import time

from alert import raise_alert

IN_ACCESS, IN_OPEN = 0x00000001, 0x00000020
EVENT = struct.Struct("iIII")

libc = ctypes.CDLL(ctypes.util.find_library("c"), use_errno=True)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("files", nargs="+")
    a = p.parse_args()
    fd = libc.inotify_init()
    if fd < 0:
        raise SystemExit("inotify_init failed")
    watches = {}
    for path in a.files:
        wd = libc.inotify_add_watch(fd, path.encode(), IN_OPEN | IN_ACCESS)
        if wd < 0:
            raise SystemExit(f"cannot watch {path}")
        watches[wd] = path
    print(f'{{"event": "watching", "files": {len(watches)}}}', flush=True)
    last: dict[str, float] = {}
    while True:
        buf = os.read(fd, 4096)
        off = 0
        while off < len(buf):
            wd, mask, _cookie, length = EVENT.unpack_from(buf, off)
            off += EVENT.size + length
            path = watches.get(wd)
            now = time.time()
            if path and now - last.get(path, 0) > 1.0:  # one alert per burst
                last[path] = now
                raise_alert("file-accessed", file=os.path.basename(path))


if __name__ == "__main__":
    main()
