"""Issue a throwaway C2PA claim-signing certificate under a test CA whose key you hold.

Writes <out>/signer.key and <out>/signer-chain.pem (leaf + CA). Use only for end-to-end
validator checks against the dev trust list; keep <out> outside the repository.

Usage: python tools/make_test_signer.py --ca-cert certs/claim-signing/example-ca-gamma/root-g1.pem \
           --ca-key /path/outside/repo/gamma-root.key --out /path/outside/repo
"""

import argparse
import datetime as dt
import sys
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

C2PA_CLAIM_SIGNING = x509.ObjectIdentifier("1.3.6.1.4.1.62558.2.1")


def make_signer(ca_cert: x509.Certificate, ca_key, days: int = 90):
    key = ec.generate_private_key(ec.SECP256R1())
    now = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
    cert = (
        x509.CertificateBuilder()
        .subject_name(
            x509.Name(
                [
                    x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
                    x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Example Generator (TEST)"),
                    x509.NameAttribute(NameOID.COMMON_NAME, "Example Generator Claim Signer (TEST)"),
                ]
            )
        )
        .issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=days))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True, content_commitment=False, key_encipherment=False,
                data_encipherment=False, key_agreement=False, key_cert_sign=False,
                crl_sign=False, encipher_only=False, decipher_only=False,
            ),
            critical=True,
        )
        # c2pa-kp-claimSigning, plus emailProtection for older validators (spec Trust Model note).
        .add_extension(x509.ExtendedKeyUsage([C2PA_CLAIM_SIGNING, ExtendedKeyUsageOID.EMAIL_PROTECTION]), critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_cert.public_key()), critical=False
        )
        .sign(ca_key, hashes.SHA384())
    )
    return key, cert


if __name__ == "__main__":
    parser = argparse.ArgumentParser(usage=__doc__)
    parser.add_argument("--ca-cert", type=Path, required=True)
    parser.add_argument("--ca-key", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()

    if args.out.resolve().is_relative_to(Path(__file__).resolve().parent.parent):
        sys.exit("refusing to write a private key inside the repository")
    ca_cert = x509.load_pem_x509_certificate(args.ca_cert.read_bytes())
    ca_key = serialization.load_pem_private_key(args.ca_key.read_bytes(), password=None)
    key, cert = make_signer(ca_cert, ca_key)

    args.out.mkdir(parents=True, exist_ok=True)
    key_path = args.out / "signer.key"
    key_path.write_bytes(
        key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    )
    key_path.chmod(0o600)
    (args.out / "signer-chain.pem").write_bytes(
        cert.public_bytes(serialization.Encoding.PEM) + ca_cert.public_bytes(serialization.Encoding.PEM)
    )
    print(f"wrote {key_path} and {args.out / 'signer-chain.pem'}")
