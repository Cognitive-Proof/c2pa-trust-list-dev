"""Sign each built list JSON in a directory, writing <basename>.jws next to it.

Usage: python -m trustlist.sign --dist dist --kms-key-version projects/.../cryptoKeyVersions/1

The signer certificate defaults to signer/list-signer.pem and must match the KMS key.
"""

from __future__ import annotations

import argparse
import datetime as dt
import sys
from pathlib import Path

from cryptography import x509

from . import jades
from .model import ROOT, load_config

MIN_CERT_REMAINING = dt.timedelta(days=30)


def sign_dist(dist: Path, cert: x509.Certificate, signer: jades.Signer, now: dt.datetime, root: Path = ROOT) -> list[Path]:
    remaining = cert.not_valid_after_utc - now
    if remaining < MIN_CERT_REMAINING:
        raise SystemExit(
            f"signer certificate expires {cert.not_valid_after_utc:%Y-%m-%d} "
            f"({remaining.days} days left; minimum {MIN_CERT_REMAINING.days}). Renew it before publishing."
        )
    written = []
    for list_cfg in load_config(root)["lists"].values():
        json_path = dist / f"{list_cfg['basename']}.json"
        jws_path = dist / f"{list_cfg['basename']}.jws"
        jws_path.write_text(jades.sign(json_path.read_bytes(), cert, signer, now) + "\n", encoding="ascii")
        written.append(jws_path)
    return written


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--dist", type=Path, default=ROOT / "dist")
    parser.add_argument("--kms-key-version", required=True)
    parser.add_argument("--cert", type=Path, default=ROOT / "signer" / "list-signer.pem")
    args = parser.parse_args(argv)

    cert = x509.load_pem_x509_certificate(args.cert.read_bytes())
    now = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
    for path in sign_dist(args.dist, cert, jades.KmsSigner(args.kms_key_version), now):
        print(f"signed {path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
