"""Compact JWS over a trust list, ES384, with JAdES (ETSI TS 119 182-1 V1.2.1) signed header parameters.

New signatures carry: alg, typ, cty, x5c (signer cert), x5t#S256, iat (claimed signing time,
integer seconds; clause 5.1.11). Since 2025-07-15, JAdES forbids sigT in new signatures
(clause 5.2.1), but validators must still process it, so verification accepts a legacy
sigT (RFC 3339 string, listed in crit) on lists signed before this change.

The full header profile ETSI TS 119 602 expects for JSON lists is still an open question for C2PA.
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
UNDERSTOOD_CRIT = {"sigT"}  # legacy signatures only


class VerificationError(Exception):
    pass


class SigningError(Exception):
    pass


def crc32c(data: bytes) -> int:
    import google_crc32c

    return google_crc32c.value(data)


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

    def __init__(self, key_version: str, client=None) -> None:
        self.key_version = key_version
        if client is None:
            from google.cloud import kms

            client = kms.KeyManagementServiceClient()
        self.client = client

    def sign_digest(self, sha384_digest: bytes) -> bytes:
        # CRC32C both ways (https://cloud.google.com/kms/docs/data-integrity-guidelines) so corruption
        # between us and KMS is an error rather than a bad signature.
        resp = self.client.asymmetric_sign(
            request={
                "name": self.key_version,
                "digest": {"sha384": sha384_digest},
                "digest_crc32c": crc32c(sha384_digest),
            }
        )
        if not resp.verified_digest_crc32c:
            raise SigningError("KMS did not receive the digest intact (digest CRC32C mismatch)")
        if resp.name != self.key_version:
            raise SigningError(f"KMS signed with {resp.name!r}, expected {self.key_version!r}")
        # proto-plus returns an int; older client versions return an Int64Value wrapper.
        expected = getattr(resp.signature_crc32c, "value", resp.signature_crc32c)
        if expected != crc32c(resp.signature):
            raise SigningError("KMS signature was corrupted in transit (signature CRC32C mismatch)")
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
        "iat": int(signing_time.timestamp()),
    }
    signing_input = f"{b64url(json.dumps(header, separators=(',', ':')).encode())}.{b64url(payload)}"
    der_sig = signer.sign_digest(hashlib.sha384(signing_input.encode("ascii")).digest())
    jws = f"{signing_input}.{b64url(der_to_raw(der_sig))}"

    # Never emit a signature we can't verify (e.g. wrong KMS key for this cert).
    verify(jws, cert, at=signing_time)
    return jws


def claimed_signing_time(header: dict) -> dt.datetime:
    """iat (integer seconds, current JAdES) or, for legacy signatures only, sigT (RFC 3339)."""
    has_iat, has_sigt = "iat" in header, "sigT" in header
    if has_iat == has_sigt:
        raise VerificationError("exactly one of iat or sigT (legacy) must be present")
    if has_iat:
        iat = header["iat"]
        if type(iat) is not int:  # rejects floats, strings and booleans
            raise VerificationError(f"iat must be an integer, got {iat!r}")
        return dt.datetime.fromtimestamp(iat, dt.timezone.utc)
    if "sigT" not in header.get("crit", []):
        raise VerificationError("legacy sigT must be listed in crit")
    try:
        t = dt.datetime.fromisoformat(header["sigT"].replace("Z", "+00:00"))
    except (ValueError, AttributeError) as exc:
        raise VerificationError(f"bad sigT: {header['sigT']!r}") from exc
    if t.tzinfo is None:
        raise VerificationError(f"sigT must be UTC: {header['sigT']!r}")
    return t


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
    if any(name not in header for name in crit):
        raise VerificationError(f"critical header listed in crit but missing: {crit}")

    pinned_der = pinned_cert.public_bytes(serialization.Encoding.DER)
    x5c = header.get("x5c") or []
    if not x5c or base64.b64decode(x5c[0]) != pinned_der:
        raise VerificationError("x5c[0] does not match the pinned signer certificate")
    if header.get("x5t#S256") != b64url(hashlib.sha256(pinned_der).digest()):
        raise VerificationError("x5t#S256 does not match the pinned signer certificate")

    signing_time = claimed_signing_time(header)
    when = at or signing_time
    if not (pinned_cert.not_valid_before_utc <= signing_time <= pinned_cert.not_valid_after_utc):
        raise VerificationError(f"signing time {iso(signing_time)} is outside the signer certificate validity")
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
