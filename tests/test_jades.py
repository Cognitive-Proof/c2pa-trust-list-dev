import base64
import datetime as dt
import json

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from joserfc import jws as joserfc_jws
from joserfc.errors import UnsupportedHeaderError
from joserfc.jwk import ECKey
from joserfc.registry import HeaderParameter

from tests.test_trustlist import repo  # noqa: F401  (fixture)
from tools.devcert import assemble_certificate, build_tbs
from trustlist import jades
from trustlist.build import build_all
from trustlist.sign import sign_dist
from trustlist.verify import verify_list

ISSUED = dt.datetime(2026, 10, 20, tzinfo=dt.timezone.utc)
SIGNED = ISSUED + dt.timedelta(hours=1)
PAYLOAD = b'{"LoTE":{"ListAndSchemeInformation":{"LoTESequenceNumber":1}}}'


def make_signer_cert(key: ec.EllipticCurvePrivateKey, not_before: dt.datetime = ISSUED) -> x509.Certificate:
    tbs = build_tbs(key.public_key(), not_before)
    return x509.load_der_x509_certificate(assemble_certificate(tbs, key.sign(tbs, ec.ECDSA(hashes.SHA384()))))


@pytest.fixture
def key():
    return ec.generate_private_key(ec.SECP384R1())


@pytest.fixture
def cert(key):
    return make_signer_cert(key)


@pytest.fixture
def token(key, cert):
    return jades.sign(PAYLOAD, cert, jades.LocalSigner(key), SIGNED)


def tamper_header(token: str, **changes) -> str:
    h, p, s = token.split(".")
    header = json.loads(jades.b64url_decode(h))
    header.update(changes)
    return f"{jades.b64url(json.dumps(header).encode())}.{p}.{s}"


def test_roundtrip(token, cert):
    result = jades.verify(token, cert)
    assert result.payload == PAYLOAD
    assert result.signing_time == SIGNED
    assert result.header["crit"] == ["sigT"]
    assert len(jades.b64url_decode(token.split(".")[2])) == 96  # raw r||s for P-384


def test_independent_jose_library_verifies(token, key):
    public = ECKey.import_key(key.public_key())
    registry = joserfc_jws.JWSRegistry(
        header_registry={"sigT": HeaderParameter("Claimed signing time", "str", True)}, algorithms=["ES384"]
    )
    # The x5c certificate makes the header ~1 KB, over joserfc's 512-byte default.
    registry.max_header_length = 4096
    assert joserfc_jws.deserialize_compact(token, public, registry=registry).payload == PAYLOAD

    # A JOSE library that doesn't understand sigT must reject the token because it is critical.
    plain = joserfc_jws.JWSRegistry(algorithms=["ES384"])
    plain.max_header_length = 4096
    with pytest.raises(UnsupportedHeaderError):
        joserfc_jws.deserialize_compact(token, public, registry=plain)


def test_x5c_carries_pinned_cert(token, cert):
    header = jades.verify(token, cert).header
    assert x509.load_der_x509_certificate(base64.b64decode(header["x5c"][0])) == cert


def test_tampered_payload_rejected(token, cert):
    h, _, s = token.split(".")
    forged = f"{h}.{jades.b64url(PAYLOAD.replace(b'1', b'2'))}.{s}"
    with pytest.raises(jades.VerificationError, match="signature does not verify"):
        jades.verify(forged, cert)


def test_tampered_header_rejected(token, cert):
    with pytest.raises(jades.VerificationError, match="signature does not verify"):
        jades.verify(tamper_header(token, sigT="2026-10-20T02:00:00Z"), cert)


def test_other_pinned_cert_rejected(token):
    other = make_signer_cert(ec.generate_private_key(ec.SECP384R1()))
    with pytest.raises(jades.VerificationError, match="x5c"):
        jades.verify(token, other)


@pytest.mark.parametrize(
    "changes, message",
    [
        ({"alg": "none"}, "unexpected alg"),
        ({"alg": "ES256"}, "unexpected alg"),
        ({"crit": ["sigT", "b64"]}, "unsupported critical"),
        ({"crit": []}, "sigT must be present"),
    ],
)
def test_bad_headers_rejected(token, cert, changes, message):
    with pytest.raises(jades.VerificationError, match=message):
        jades.verify(tamper_header(token, **changes), cert)


def test_sign_refuses_key_that_does_not_match_cert(cert):
    wrong = jades.LocalSigner(ec.generate_private_key(ec.SECP384R1()))
    with pytest.raises(jades.VerificationError):
        jades.sign(PAYLOAD, cert, wrong, SIGNED)


def test_signing_outside_cert_validity_rejected(key, cert):
    with pytest.raises(jades.VerificationError, match="outside the signer certificate validity"):
        jades.sign(PAYLOAD, cert, jades.LocalSigner(key), ISSUED - dt.timedelta(days=1))


def test_verify_after_cert_expiry_rejected(token, cert):
    with pytest.raises(jades.VerificationError, match="not valid at"):
        jades.verify(token, cert, at=cert.not_valid_after_utc + dt.timedelta(days=1))


def test_sign_dist_and_verify_list(repo, key, cert):  # noqa: F811
    dist = repo / "dist"
    build_all(dist, sequence=3, issued_at=ISSUED, root=repo)
    paths = sign_dist(dist, cert, jades.LocalSigner(key), SIGNED, root=repo)
    assert sorted(p.name for p in paths) == ["C2PA-TRUST-LIST.jws", "C2PA-TSA-TRUST-LIST.jws"]

    assert "OK (seq 3" in verify_list(str(dist), "C2PA-TRUST-LIST", cert, SIGNED)

    # The .json served next to the .jws must be exactly what was signed.
    (dist / "C2PA-TRUST-LIST.json").write_text((dist / "C2PA-TRUST-LIST.json").read_text() + " ")
    with pytest.raises(jades.VerificationError, match="differs from the signed payload"):
        verify_list(str(dist), "C2PA-TRUST-LIST", cert, SIGNED)


def test_stale_list_rejected(repo, key, cert):  # noqa: F811
    dist = repo / "dist"
    build_all(dist, sequence=1, issued_at=ISSUED, root=repo)
    sign_dist(dist, cert, jades.LocalSigner(key), SIGNED, root=repo)
    with pytest.raises(jades.VerificationError, match="stale"):
        verify_list(str(dist), "C2PA-TSA-TRUST-LIST", cert, ISSUED + dt.timedelta(days=31))


def test_sign_dist_refuses_nearly_expired_cert(repo, key):  # noqa: F811
    cert = make_signer_cert(key, not_before=ISSUED - dt.timedelta(days=340))
    build_all(repo / "dist", sequence=1, issued_at=ISSUED, root=repo)
    with pytest.raises(SystemExit, match="Renew it"):
        sign_dist(repo / "dist", cert, jades.LocalSigner(key), ISSUED, root=repo)


def test_write_pem_and_min_sequence(repo, key, cert, tmp_path):  # noqa: F811
    dist = repo / "dist"
    build_all(dist, sequence=4, issued_at=ISSUED, root=repo)
    sign_dist(dist, cert, jades.LocalSigner(key), SIGNED, root=repo)

    out = tmp_path / "anchors"
    verify_list(str(dist), "C2PA-TRUST-LIST", cert, SIGNED, min_sequence=4, write_pem=out)
    derived = x509.load_pem_x509_certificates((out / "C2PA-TRUST-LIST.pem").read_bytes())
    published = x509.load_pem_x509_certificates((dist / "C2PA-TRUST-LIST.pem").read_bytes())
    assert derived == published

    with pytest.raises(jades.VerificationError, match="rollback"):
        verify_list(str(dist), "C2PA-TRUST-LIST", cert, SIGNED, min_sequence=5)
