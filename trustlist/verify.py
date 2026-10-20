"""Verify signed trust lists against the pinned signer certificate.

Usage:
  python -m trustlist.verify --dist dist                    # local files
  python -m trustlist.verify --base-url https://.../v1/latest  # published copies

Checks for each list:
- the JWS verifies against the pinned cert;
- the signed payload IS the expected list (its SchemeName must match; both lists share one
  signing key, so without this a valid TSA list could be served as the claim-signing list);
- the published .json is byte-identical to the signed payload;
- the list hasn't passed its NextUpdate.

Options for consumers:
  --write-pem DIR     write <basename>.pem with the currently trusted anchors, taken from the
                      verified signed payload (the published .pem files are not signed themselves)
  --min-sequence N    reject lists older than one you've already accepted (rollback protection)
"""

from __future__ import annotations

import argparse
import base64
import datetime as dt
import json
import ssl
import sys
import urllib.request
from dataclasses import dataclass
from pathlib import Path

from cryptography import x509

from . import jades
from .model import ROOT, STATUS_URIS, load_config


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


def trusted_pem(lote: dict) -> str:
    """PEM bundle of anchors whose current ServiceStatus is trusted."""
    blocks = []
    for te in lote["LoTE"].get("TrustedEntitiesList", []):
        for svc in te["TrustedEntityServices"]:
            info = svc["ServiceInformation"]
            if info.get("ServiceStatus") != STATUS_URIS["trusted"]:
                continue
            for c in info["ServiceDigitalIdentity"].get("X509Certificates", []):
                b64 = base64.b64encode(base64.b64decode(c["val"])).decode("ascii")
                body = "\n".join(b64[i : i + 64] for i in range(0, len(b64), 64))
                blocks.append(f"-----BEGIN CERTIFICATE-----\n{body}\n-----END CERTIFICATE-----\n")
    return "".join(blocks)


@dataclass
class SignedList:
    lote: dict
    info: dict
    signing_time: dt.datetime

    @property
    def sequence(self) -> int:
        return self.info["LoTESequenceNumber"]

    @property
    def next_update(self) -> dt.datetime:
        return dt.datetime.fromisoformat(self.info["NextUpdate"].replace("Z", "+00:00"))


def load_signed_list(
    base: str, list_cfg: dict, cert: x509.Certificate, now: dt.datetime, require_fresh: bool = True
) -> SignedList:
    """Fetch <basename>.jws and .json from `base`, verify them, and check the list's identity.

    Raises jades.VerificationError (or OSError for fetch problems).
    """
    basename = list_cfg["basename"]
    result = jades.verify(fetch(base, f"{basename}.jws").decode("ascii"), cert, at=now)
    if fetch(base, f"{basename}.json") != result.payload:
        raise jades.VerificationError(f"{basename}.json differs from the signed payload")

    lote = json.loads(result.payload)
    info = lote["LoTE"]["ListAndSchemeInformation"]
    names = {n.get("value") for n in info.get("SchemeName", []) if n.get("lang") == "en"}
    if names != {list_cfg["scheme_name"]}:
        raise jades.VerificationError(
            f"{basename} holds the wrong list: SchemeName {sorted(names)}, expected {list_cfg['scheme_name']!r}"
        )
    signed = SignedList(lote=lote, info=info, signing_time=result.signing_time)
    if require_fresh and now > signed.next_update:
        raise jades.VerificationError(f"{basename} is stale: NextUpdate {info['NextUpdate']} has passed")
    return signed


def verify_list(
    base: str,
    list_cfg: dict,
    cert: x509.Certificate,
    now: dt.datetime,
    min_sequence: int = 0,
    write_pem: Path | None = None,
) -> str:
    basename = list_cfg["basename"]
    signed = load_signed_list(base, list_cfg, cert, now)
    if signed.sequence < min_sequence:
        raise jades.VerificationError(f"{basename} sequence {signed.sequence} is older than {min_sequence} (rollback?)")
    if write_pem:
        write_pem.mkdir(parents=True, exist_ok=True)
        (write_pem / f"{basename}.pem").write_text(trusted_pem(signed.lote), encoding="ascii")
    return (
        f"{basename}: OK (seq {signed.sequence}, issued {signed.info['ListIssueDateTime']}, "
        f"signed {jades.iso(signed.signing_time)}, next update {signed.info['NextUpdate']})"
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    src = parser.add_mutually_exclusive_group(required=True)
    src.add_argument("--dist", type=Path)
    src.add_argument("--base-url")
    parser.add_argument("--cert", type=Path, default=ROOT / "signer" / "list-signer.pem")
    parser.add_argument("--write-pem", type=Path, metavar="DIR")
    parser.add_argument("--min-sequence", type=int, default=0)
    args = parser.parse_args(argv)

    cert = x509.load_pem_x509_certificate(args.cert.read_bytes())
    now = dt.datetime.now(dt.timezone.utc)
    base = args.base_url or str(args.dist)
    failed = False
    for list_cfg in load_config()["lists"].values():
        try:
            print(verify_list(base, list_cfg, cert, now, args.min_sequence, args.write_pem))
        except (jades.VerificationError, OSError, KeyError, ValueError) as exc:
            print(f"{list_cfg['basename']}: FAILED: {exc}")
            failed = True
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
