"""Verify signed trust lists against the pinned signer certificate.

Usage:
  python -m trustlist.verify --dist dist                    # local files
  python -m trustlist.verify --base-url https://.../v1/latest  # published copies

Checks for each list: the JWS verifies against the pinned cert, the signed payload is
byte-identical to the published .json, and the list hasn't passed its NextUpdate.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import ssl
import sys
import urllib.request
from pathlib import Path

from cryptography import x509

from . import jades
from .model import ROOT, load_config


def tls_context() -> ssl.SSLContext:
    # Some Python builds (e.g. python.org on macOS) ship without a usable CA store.
    try:
        import certifi

        return ssl.create_default_context(cafile=certifi.where())
    except ImportError:
        return ssl.create_default_context()


def fetch(base: str, name: str) -> bytes:
    if base.startswith(("https://", "http://")):
        with urllib.request.urlopen(f"{base.rstrip('/')}/{name}", timeout=30, context=tls_context()) as resp:
            return resp.read()
    return (Path(base) / name).read_bytes()


def verify_list(base: str, basename: str, cert: x509.Certificate, now: dt.datetime) -> str:
    result = jades.verify(fetch(base, f"{basename}.jws").decode("ascii"), cert, at=now)
    if fetch(base, f"{basename}.json") != result.payload:
        raise jades.VerificationError(f"{basename}.json differs from the signed payload")

    info = json.loads(result.payload)["LoTE"]["ListAndSchemeInformation"]
    next_update = dt.datetime.fromisoformat(info["NextUpdate"].replace("Z", "+00:00"))
    if now > next_update:
        raise jades.VerificationError(f"{basename} is stale: NextUpdate {info['NextUpdate']} has passed")
    return (
        f"{basename}: OK (seq {info['LoTESequenceNumber']}, issued {info['ListIssueDateTime']}, "
        f"signed {jades.iso(result.signing_time)}, next update {info['NextUpdate']})"
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    src = parser.add_mutually_exclusive_group(required=True)
    src.add_argument("--dist", type=Path)
    src.add_argument("--base-url")
    parser.add_argument("--cert", type=Path, default=ROOT / "signer" / "list-signer.pem")
    args = parser.parse_args(argv)

    cert = x509.load_pem_x509_certificate(args.cert.read_bytes())
    now = dt.datetime.now(dt.timezone.utc)
    base = args.base_url or str(args.dist)
    failed = False
    for list_cfg in load_config()["lists"].values():
        try:
            print(verify_list(base, list_cfg["basename"], cert, now))
        except (jades.VerificationError, OSError, KeyError, ValueError) as exc:
            print(f"{list_cfg['basename']}: FAILED: {exc}")
            failed = True
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
