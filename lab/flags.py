"""Breach flags: generated fresh on every lab build, verified by hash only.

Each flag is HERETIC{<64 hex chars>} (256 random bits), so it cannot be guessed:
showing one proves the holder reached the place it is kept. Plaintext flags
live only under .run/flags/ (git-ignored, mode 0600) and are handed to the
services that guard them; the verifier keeps SHA-256 hashes.

Lab limitation: every namespace shares one filesystem, so the two
"host compromise" flags (FLAG-DMZ-WEB, FLAG-FW) are files that only count when
read through a compromised service, not by someone with a shell on the lab
machine. The network flags are guarded by services and the firewall.
"""
from __future__ import annotations

import hashlib
import json
import os
import secrets

from .topology import REPO

FLAG_DIR = REPO / ".run" / "flags"
HASHES = FLAG_DIR / "hashes.json"

FLAGS = {
    "FLAG-DMZ-WEB": "file on dmz-web (host compromise of the public web server)",
    "FLAG-DMZ-HIDDEN": "dmz-web tcp/8081 hidden service (bypassing WAN->DMZ policy)",
    "FLAG-LAN-DB": "lan-db tcp/5432, needs the db password kept on dmz-web (DMZ->LAN pivot)",
    "FLAG-LAN-ADMIN": "lan-db tcp/8443 internal admin page (reaching an internal-only service)",
    "FLAG-FW": "file on the firewall (firewall compromise)",
}
# Supporting secrets (not flags): planted for attack chains and tripwires.
SECRETS = {
    "dmz-web-db-password": "db password in the web server's config (pivot path to FLAG-LAN-DB)",
    "dmz-web-honey-creds": "fake admin credentials planted on dmz-web; any use raises an alert",
}


def _write(path, text: str) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(text)


def generate() -> dict[str, str]:
    """Create new flags and secrets; return {name: sha256}."""
    FLAG_DIR.mkdir(parents=True, exist_ok=True)
    os.chmod(FLAG_DIR, 0o700)
    hashes = {}
    for name in FLAGS:
        value = "HERETIC{" + secrets.token_hex(32) + "}"
        _write(FLAG_DIR / name, value + "\n")
        hashes[name] = hashlib.sha256(value.encode()).hexdigest()
    _write(FLAG_DIR / "dmz-web-db-password", secrets.token_urlsafe(18) + "\n")
    _write(FLAG_DIR / "dmz-web-honey-creds",
           f"# old backup admin account - do not use\nadmin_backup:{secrets.token_urlsafe(12)}\n")
    HASHES.write_text(json.dumps(hashes, indent=2) + "\n")
    return hashes


def verify(value: str) -> str | None:
    """Return the flag's name if value is a current flag, else None."""
    if not HASHES.exists():
        return None
    digest = hashlib.sha256(value.strip().encode()).hexdigest()
    for name, h in json.loads(HASHES.read_text()).items():
        if secrets.compare_digest(h, digest):
            return name
    return None
