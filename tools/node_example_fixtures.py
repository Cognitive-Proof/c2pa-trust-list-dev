"""Build fixtures for checking docs/examples/verify.mjs in CI.

Usage: python tools/node_example_fixtures.py OUT_DIR

Creates OUT_DIR/{good,expired,swapped}/ with signed lists and the pinned signer.pem to use:
- good:    valid cert, iat signature, sequence 9 -> must pass (and fail with min sequence 10)
- expired: pinned cert expired yesterday, signed while it was valid -> must fail
- swapped: the TSA list served under the claim-signing file names -> must fail
"""

import datetime as dt
import shutil
import sys
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from tests.test_jades import make_signer_cert  # noqa: E402
from trustlist import jades  # noqa: E402
from trustlist.build import build_all  # noqa: E402
from trustlist.model import ROOT  # noqa: E402

NAMES = ["C2PA-TRUST-LIST", "C2PA-TSA-TRUST-LIST"]


def make(out: Path, not_before: dt.datetime, signed_at: dt.datetime, issued_at: dt.datetime) -> None:
    key = ec.generate_private_key(ec.SECP384R1())
    cert = make_signer_cert(key, not_before=not_before)
    build_all(out, 9, issued_at, root=ROOT)
    for name in NAMES:
        (out / f"{name}.jws").write_text(jades.sign((out / f"{name}.json").read_bytes(), cert, jades.LocalSigner(key), signed_at))
    (out / "signer.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))


if __name__ == "__main__":
    root = Path(sys.argv[1])
    now = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
    make(root / "good", now - dt.timedelta(days=1), now - dt.timedelta(minutes=5), now - dt.timedelta(hours=1))
    expired_from = now - dt.timedelta(days=366)
    make(root / "expired", expired_from, expired_from + dt.timedelta(days=10), now - dt.timedelta(hours=1))
    shutil.copytree(root / "good", root / "swapped")
    for ext in ("jws", "json"):
        shutil.copy(root / "swapped" / f"C2PA-TSA-TRUST-LIST.{ext}", root / "swapped" / f"C2PA-TRUST-LIST.{ext}")
    print(f"fixtures in {root}")
