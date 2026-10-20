"""JAdES (ETSI TS 119 182-1) baseline B-B compact JWS over a trust list, ES384.

Header: alg, typ, cty, x5c (signer cert), x5t#S256, sigT (claimed signing time), crit=["sigT"].
The exact header set ETSI TS 119 602 expects for JSON lists is still an open question for C2PA.
"""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import json
from dataclasses import dataclass
from typing import Protocol

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature

ALG = "ES384"
COORD_BYTES = 48  # P-384
UNDERSTOOD_CRIT = {"sigT"}


class VerificationError(Exception):
    pass


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def iso(t: dt.datetime) -> str:
    return t.astimezone(dt.timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


class Signer(Protocol):
    def sign_digest(self, sha384_digest: bytes) -> bytes:
        """Return a DER-encoded ECDSA P-384 signature over a SHA-384 digest."""


class KmsSigner:
    """Signs through Cloud KMS asymmetricSign; the private key never leaves the HSM."""

    def __init__(self, key_version: str) -> None:
        from google.cloud import kms

        self.key_version = key_version
        self.client = kms.KeyManagementServiceClient()

    def sign_digest(self, sha384_digest: bytes) -> bytes:
        resp = self.client.asymmetric_sign(request={"name": self.key_version, "digest": {"sha384": sha384_digest}})
        return resp.signature


class LocalSigner:
    """For tests and local experiments only."""

    def __init__(self, key: ec.EllipticCurvePrivateKey) -> None:
        self.key = key

    def sign_digest(self, sha384_digest: bytes) -> bytes:
        from cryptography.hazmat.primitives.asymmetric.utils import Prehashed

        return self.key.sign(sha384_digest, ec.ECDSA(Prehashed(hashes.SHA384())))


def der_to_raw(sig: bytes) -> bytes:
    r, s = decode_dss_signature(sig)
    return r.to_bytes(COORD_BYTES, "big") + s.to_bytes(COORD_BYTES, "big")


def raw_to_der(sig: bytes) -> bytes:
    if len(sig) != 2 * COORD_BYTES:
        raise VerificationError(f"ES384 signature must be {2 * COORD_BYTES} bytes, got {len(sig)}")
    return encode_dss_signature(int.from_bytes(sig[:COORD_BYTES], "big"), int.from_bytes(sig[COORD_BYTES:], "big"))


def sign(payload: bytes, cert: x509.Certificate, signer: Signer, signing_time: dt.datetime) -> str:
    """Return a compact JWS (attached payload) over `payload`."""
    der = cert.public_bytes(serialization.Encoding.DER)
    header = {
        "alg": ALG,
        "typ": "jose",
        "cty": "json",
        "x5c": [base64.b64encode(der).decode("ascii")],
        "x5t#S256": b64url(hashlib.sha256(der).digest()),
        "sigT": iso(signing_time),
        "crit": ["sigT"],
    }
    signing_input = f"{b64url(json.dumps(header, separators=(',', ':')).encode())}.{b64url(payload)}"
    der_sig = signer.sign_digest(hashlib.sha384(signing_input.encode("ascii")).digest())
    jws = f"{signing_input}.{b64url(der_to_raw(der_sig))}"

    # Never emit a signature we can't verify (e.g. wrong KMS key for this cert).
    verify(jws, cert, at=signing_time)
    return jws


@dataclass
class Verified:
    header: dict
    payload: bytes
    signing_time: dt.datetime


def verify(jws: str, pinned_cert: x509.Certificate, at: dt.datetime | None = None) -> Verified:
    """Verify a compact JWS against a pinned signer certificate.

    The certificate in x5c must be byte-identical to the pinned one; trust comes from the pin,
    never from the certificate carried in the signature.
    """
    parts = jws.strip().split(".")
    if len(parts) != 3:
        raise VerificationError("not a compact JWS (expected 3 parts)")
    h64, p64, s64 = parts
    try:
        header = json.loads(b64url_decode(h64))
    except ValueError as exc:
        raise VerificationError(f"bad protected header: {exc}") from exc

    if header.get("alg") != ALG:
        raise VerificationError(f"unexpected alg {header.get('alg')!r}, expected {ALG}")
    crit = header.get("crit", [])
    if not isinstance(crit, list) or set(crit) - UNDERSTOOD_CRIT:
        raise VerificationError(f"unsupported critical headers: {crit}")
    if "sigT" not in crit or "sigT" not in header:
        raise VerificationError("sigT must be present and listed in crit")

    pinned_der = pinned_cert.public_bytes(serialization.Encoding.DER)
    x5c = header.get("x5c") or []
    if not x5c or base64.b64decode(x5c[0]) != pinned_der:
        raise VerificationError("x5c[0] does not match the pinned signer certificate")
    if header.get("x5t#S256") != b64url(hashlib.sha256(pinned_der).digest()):
        raise VerificationError("x5t#S256 does not match the pinned signer certificate")

    try:
        signing_time = dt.datetime.fromisoformat(header["sigT"].replace("Z", "+00:00"))
    except (ValueError, AttributeError) as exc:
        raise VerificationError(f"bad sigT: {header.get('sigT')!r}") from exc
    when = at or signing_time
    if not (pinned_cert.not_valid_before_utc <= signing_time <= pinned_cert.not_valid_after_utc):
        raise VerificationError(f"sigT {iso(signing_time)} is outside the signer certificate validity")
    if not (pinned_cert.not_valid_before_utc <= when <= pinned_cert.not_valid_after_utc):
        raise VerificationError(f"signer certificate is not valid at {iso(when)}")
    ku = pinned_cert.extensions.get_extension_for_class(x509.KeyUsage).value
    if not ku.digital_signature:
        raise VerificationError("signer certificate lacks digitalSignature key usage")

    try:
        pinned_cert.public_key().verify(
            raw_to_der(b64url_decode(s64)), f"{h64}.{p64}".encode("ascii"), ec.ECDSA(hashes.SHA384())
        )
    except InvalidSignature as exc:
        raise VerificationError("signature does not verify") from exc

    return Verified(header=header, payload=b64url_decode(p64), signing_time=signing_time)
