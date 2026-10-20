"""Create the self-signed dev list-signing certificate for the Cloud KMS HSM key.

The private key never leaves KMS. The certificate's TBS bytes are built locally with
`cryptography`, signed through KMS asymmetricSign, and assembled into DER here.

Usage:
  python tools/devcert.py --key-version projects/.../cryptoKeyVersions/1 [--out signer/list-signer.pem]

Authenticates with Application Default Credentials (`gcloud auth application-default login`).
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import sys
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

VALIDITY = dt.timedelta(days=365)
SUBJECT = x509.Name(
    [
        x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Cognitive Proof"),
        x509.NameAttribute(NameOID.COMMON_NAME, "C2PA Trust List Signer DEV"),
    ]
)
# AlgorithmIdentifier { ecdsa-with-SHA384 } (RFC 5758), no parameters.
ECDSA_SHA384_ALG_ID = bytes.fromhex("300a06082a8648ce3d040303")


def der_length(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    body = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(body)]) + body


def der_tlv(tag: int, content: bytes) -> bytes:
    return bytes([tag]) + der_length(len(content)) + content


def assemble_certificate(tbs: bytes, signature_der: bytes) -> bytes:
    """Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue BIT STRING }"""
    bit_string = der_tlv(0x03, b"\x00" + signature_der)
    return der_tlv(0x30, tbs + ECDSA_SHA384_ALG_ID + bit_string)


def build_tbs(public_key: ec.EllipticCurvePublicKey, now: dt.datetime) -> bytes:
    """TBS bytes for a self-signed leaf certificate over `public_key`.

    `cryptography` only exposes TBS bytes from a signed certificate, so sign once with a throwaway
    P-384 key (same signature algorithm, so the TBS signature field matches) and keep only the TBS.
    """
    ski = x509.SubjectKeyIdentifier.from_public_key(public_key)
    placeholder = ec.generate_private_key(ec.SECP384R1())
    cert = (
        x509.CertificateBuilder()
        .subject_name(SUBJECT)
        .issuer_name(SUBJECT)
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + VALIDITY)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True, content_commitment=False, key_encipherment=False,
                data_encipherment=False, key_agreement=False, key_cert_sign=False,
                crl_sign=False, encipher_only=False, decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(ski, critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ski), critical=False)
        .sign(placeholder, hashes.SHA384())
    )
    return cert.tbs_certificate_bytes


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--key-version", required=True, help="full KMS cryptoKeyVersion resource name")
    parser.add_argument("--out", type=Path, default=Path("signer/list-signer.pem"))
    args = parser.parse_args(argv)

    from google.cloud import kms

    client = kms.KeyManagementServiceClient()
    pub = client.get_public_key(name=args.key_version)
    if pub.algorithm != kms.CryptoKeyVersion.CryptoKeyVersionAlgorithm.EC_SIGN_P384_SHA384:
        sys.exit(f"expected EC_SIGN_P384_SHA384, key is {pub.algorithm.name}")
    if pub.protection_level != kms.ProtectionLevel.HSM:
        sys.exit(f"expected HSM protection level, key is {pub.protection_level.name}")
    public_key = serialization.load_pem_public_key(pub.pem.encode())

    now = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
    tbs = build_tbs(public_key, now)
    resp = client.asymmetric_sign(
        request={"name": args.key_version, "digest": {"sha384": hashlib.sha384(tbs).digest()}}
    )
    cert = x509.load_der_x509_certificate(assemble_certificate(tbs, resp.signature))
    cert.verify_directly_issued_by(cert)  # raises if the KMS signature doesn't check out

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    print(f"wrote {args.out}: {cert.subject.rfc4514_string()}, valid until {cert.not_valid_after_utc:%Y-%m-%d}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
