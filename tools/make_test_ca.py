"""Generate a throwaway self-signed ECC P-384 CA certificate for test entries.

The private key is discarded unless --keep-key is given (e.g. to issue test signing certs for an
end-to-end validator check). Never commit a kept key.

Usage: python tools/make_test_ca.py "Example CA Alpha Root" "Example CA Alpha" certs/claim-signing/example-ca-alpha/root.pem [--keep-key /path/outside/repo.key]
"""

import datetime as dt
import sys
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID


def make_ca(common_name: str, org: str, years: int = 25, key: ec.EllipticCurvePrivateKey | None = None) -> x509.Certificate:
    key = key or ec.generate_private_key(ec.SECP384R1())
    name = x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, org),
            x509.NameAttribute(NameOID.COMMON_NAME, common_name),
        ]
    )
    now = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
    ski = x509.SubjectKeyIdentifier.from_public_key(key.public_key())
    return (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + dt.timedelta(days=365 * years))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=False, content_commitment=False, key_encipherment=False,
                data_encipherment=False, key_agreement=False, key_cert_sign=True,
                crl_sign=True, encipher_only=False, decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(ski, critical=False)
        .sign(key, hashes.SHA384())
    )


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(usage=__doc__)
    parser.add_argument("common_name")
    parser.add_argument("org")
    parser.add_argument("out", type=Path)
    parser.add_argument("--keep-key", type=Path)
    args = parser.parse_args()

    key = ec.generate_private_key(ec.SECP384R1())
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_bytes(make_ca(args.common_name, args.org, key=key).public_bytes(serialization.Encoding.PEM))
    print(f"wrote {args.out}")
    if args.keep_key:
        if args.keep_key.resolve().is_relative_to(Path(__file__).resolve().parent.parent):
            sys.exit("refusing to write a private key inside the repository")
        args.keep_key.write_bytes(
            key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
        )
        args.keep_key.chmod(0o600)
        print(f"kept key at {args.keep_key}")
