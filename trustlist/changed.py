"""Decide whether built lists differ in content from the last published lists.

Usage: python -m trustlist.changed --dist DIR --previous BASE_URL_OR_DIR

Prints "changed=true" or "changed=false" (for $GITHUB_OUTPUT); reasons go to stderr. Sequence number,
issue time and NextUpdate are ignored, so an unchanged list is not re-signed on every push. A list
that is missing from, or fails to verify at, the published location counts as changed.
"""

from __future__ import annotations

import argparse
import datetime as dt
import sys
from pathlib import Path

from cryptography import x509

from . import jades
from .canonical import content_fingerprint, strict_loads
from .model import ROOT, load_config
from .verify import load_signed_list


def changed_lists(dist: Path, previous: str, cert: x509.Certificate, now: dt.datetime, root: Path = ROOT) -> list[str]:
    """Reasons (one per list) why the built lists need publishing; empty if content is unchanged."""
    reasons = []
    for list_cfg in load_config(root)["lists"].values():
        name = list_cfg["basename"]
        try:
            prev = load_signed_list(previous, list_cfg, cert, now, require_fresh=False)
        except (jades.VerificationError, OSError, KeyError, ValueError) as exc:
            reasons.append(f"{name}: no verified published list to compare with ({exc})")
            continue
        new = strict_loads((dist / f"{name}.json").read_bytes())
        if content_fingerprint(new) != content_fingerprint(prev.lote):
            reasons.append(f"{name}: content differs from published sequence {prev.sequence}")
    return reasons


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--dist", type=Path, required=True)
    parser.add_argument("--previous", required=True)
    parser.add_argument("--cert", type=Path, default=ROOT / "signer" / "list-signer.pem")
    args = parser.parse_args(argv)

    cert = x509.load_pem_x509_certificate(args.cert.read_bytes())
    reasons = changed_lists(args.dist.resolve(), args.previous, cert, dt.datetime.now(dt.timezone.utc))
    for reason in reasons:
        print(reason, file=sys.stderr)
    print(f"changed={'true' if reasons else 'false'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
