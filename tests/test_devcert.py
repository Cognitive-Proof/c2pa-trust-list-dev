import datetime as dt

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from tools.devcert import VALIDITY, assemble_certificate, build_tbs


def test_assembled_certificate_verifies_and_matches_profile():
    """Stand-in for KMS: sign the TBS with a local key the same way asymmetricSign would."""
    key = ec.generate_private_key(ec.SECP384R1())
    now = dt.datetime(2026, 10, 20, tzinfo=dt.timezone.utc)
    tbs = build_tbs(key.public_key(), now)
    signature = key.sign(tbs, ec.ECDSA(hashes.SHA384()))

    cert = x509.load_der_x509_certificate(assemble_certificate(tbs, signature))
    cert.verify_directly_issued_by(cert)

    assert cert.public_key().public_numbers() == key.public_key().public_numbers()
    assert cert.not_valid_after_utc - cert.not_valid_before_utc == VALIDITY
    assert cert.signature_hash_algorithm.name == "sha384"
    assert not cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    ku = cert.extensions.get_extension_for_class(x509.KeyUsage).value
    assert ku.digital_signature and not ku.key_cert_sign
    assert not any(isinstance(e.value, x509.ExtendedKeyUsage) for e in cert.extensions)  # EKU left open
