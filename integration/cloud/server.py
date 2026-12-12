import datetime as dt
import os
from http.server import ThreadingHTTPServer
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from registry.service import Registry, handler

sector = os.environ["SECTOR"]
snapshots = {"film-A": ["film-A"], "film-B": ["film-A", "film-B"], "music": ["music"]}
release = os.environ["SNAPSHOT"]
if sector not in ("film", "music") or release.split("-")[0] != sector:
    raise ValueError("invalid sector or snapshot")
root = Path("fixtures")
owner = f"{sector}-reviewer"
registry = Registry(f"did:example:{sector}", {owner: Ed25519PublicKey.from_public_bytes(
    (root / f"{owner}.pub").read_bytes())}, {("issue", f"{sector}.affiliation")}, lambda: dt.datetime.now(dt.timezone.utc))
for index, snapshot in enumerate(snapshots[release]):
    registry.activate(root / f"{snapshot}.json", bootstrap=index == 0)
ThreadingHTTPServer(("", int(os.environ.get("PORT", "8080"))), handler(registry)).serve_forever()
