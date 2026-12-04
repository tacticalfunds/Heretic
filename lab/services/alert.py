"""Shared tripwire alert writer for lab services.

Alerts go to the file named by $HX_ALERT_FILE (set by lab/cli.py), one JSON
object per line. Alerts never contain flag values.
"""
import json
import os
import time


def raise_alert(tripwire: str, **detail) -> None:
    path = os.environ.get("HX_ALERT_FILE")
    rec = {"ts": time.time(), "tripwire": tripwire, **detail}
    line = json.dumps(rec)
    print(json.dumps({"event": "ALERT", **rec}), flush=True)
    if path:
        with open(path, "a") as f:
            f.write(line + "\n")
