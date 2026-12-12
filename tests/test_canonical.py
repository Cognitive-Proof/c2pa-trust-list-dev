import json
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives.asymmetric import ec

from tests.test_jades import ISSUED, SIGNED, make_signer_cert
from tests.test_trustlist import NOW, repo, write_entry, write_pem  # noqa: F401  (fixture)
from tools.make_test_ca import make_ca
from trustlist import jades
from trustlist.build import build_all
from trustlist.canonical import content_fingerprint, strict_loads
from trustlist.changed import changed_lists
from trustlist.sign import sign_dist
from trustlist.validate import Report, validate_dist


def test_strict_loads_accepts_plain_json():
    assert strict_loads('{"a": [1, 2, {"b": "c"}], "n": -3}') == {"a": [1, 2, {"b": "c"}], "n": -3}


@pytest.mark.parametrize(
    "text, message",
    [
        ('{"a": 1, "a": 2}', "duplicate object key 'a'"),
        ('{"x": {"a": 1, "b": 2, "a": 3}}', "duplicate object key 'a'"),
        ('{"a": 1.5}', "floating-point"),
        ('{"a": 1e3}', "floating-point"),
        ('{"a": NaN}', "non-finite"),
    ],
)
def test_strict_loads_rejects(text, message):
    with pytest.raises(ValueError, match=message):
        strict_loads(text)


@pytest.mark.parametrize("text, message", [('{"LoTE": {"a": 1, "a": 2}}', "duplicate"), ('{"LoTE": {"a": 1.5}}', "floating")])
def test_validate_dist_rejects_non_ijson(repo, text, message):  # noqa: F811
    dist = repo / "dist"
    build_all(dist, sequence=1, issued_at=NOW, root=repo)
    (dist / "C2PA-TRUST-LIST.json").write_text(text)
    report = Report()
    validate_dist(report, dist, repo)
    assert any(message in e for e in report.errors), report.errors


def test_fingerprint_ignores_volatile_fields_and_order(repo):  # noqa: F811
    a, b = repo / "a", repo / "b"
    build_all(a, sequence=1, issued_at=NOW, root=repo)
    build_all(b, sequence=9, issued_at=ISSUED, root=repo)
    la = json.loads((a / "C2PA-TRUST-LIST.json").read_text())
    lb = json.loads((b / "C2PA-TRUST-LIST.json").read_text())
    assert la != lb
    assert content_fingerprint(la) == content_fingerprint(lb)

    lb["LoTE"]["TrustedEntitiesList"].reverse()
    assert content_fingerprint(la) == content_fingerprint(lb)

    lb["LoTE"]["TrustedEntitiesList"][0]["TrustedEntityInformation"]["TEName"][0]["value"] = "Other"
    assert content_fingerprint(la) != content_fingerprint(lb)


@pytest.fixture
def published(repo):  # noqa: F811
    key = ec.generate_private_key(ec.SECP384R1())
    cert = make_signer_cert(key)
    pub = repo / "published"
    build_all(pub, sequence=5, issued_at=ISSUED, root=repo)
    sign_dist(pub, cert, jades.LocalSigner(key), SIGNED, root=repo)
    return repo, pub, cert


def test_unchanged_content_is_not_changed(published):
    repo, pub, cert = published
    new = repo / "new"
    build_all(new, sequence=6, issued_at=NOW, root=repo)  # new sequence and times only
    assert changed_lists(new, str(pub), cert, SIGNED, root=repo) == []


def test_new_anchor_is_changed(published):
    repo, pub, cert = published
    write_pem(repo / "certs/claim-signing/c/root.pem", make_ca("C Root", "C"))
    write_entry(
        repo, "claim-signing", "c",
        """\
        - cert: certs/claim-signing/c/root.pem
          status_history:
            - status: trusted
              since: "2026-01-01T00:00:00Z"
        """,
    )
    new = repo / "new"
    build_all(new, sequence=6, issued_at=NOW, root=repo)
    reasons = changed_lists(new, str(pub), cert, SIGNED, root=repo)
    assert len(reasons) == 1 and reasons[0].startswith("C2PA-TRUST-LIST: content differs from published sequence 5")


def test_missing_or_unverifiable_previous_is_changed(published):
    repo, pub, cert = published
    new = repo / "new"
    build_all(new, sequence=6, issued_at=NOW, root=repo)
    assert len(changed_lists(new, str(repo / "nowhere"), cert, SIGNED, root=repo)) == 2
    (pub / "C2PA-TSA-TRUST-LIST.jws").write_text("not.a.jws\n")
    reasons = changed_lists(new, str(pub), cert, SIGNED, root=repo)
    assert len(reasons) == 1 and reasons[0].startswith("C2PA-TSA-TRUST-LIST: no verified published list")


# --- Cloud KMS CRC32C checks ---

KEY = "projects/p/locations/global/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1"


class FakeKms:
    def __init__(self, key, **overrides):
        self.key, self.overrides, self.request = key, overrides, None

    def asymmetric_sign(self, request):
        from trustlist.jades import crc32c
        from cryptography.hazmat.primitives.asymmetric.utils import Prehashed
        from cryptography.hazmat.primitives import hashes

        self.request = request
        sig = self.key.sign(request["digest"]["sha384"], ec.ECDSA(Prehashed(hashes.SHA384())))
        fields = dict(name=KEY, verified_digest_crc32c=True, signature=sig, signature_crc32c=crc32c(sig))
        fields.update(self.overrides)
        return SimpleNamespace(**fields)


@pytest.fixture
def ec_key():
    return ec.generate_private_key(ec.SECP384R1())


def test_kms_signer_sends_and_checks_crc32c(ec_key):
    client = FakeKms(ec_key)
    cert = make_signer_cert(ec_key)
    token = jades.sign(b"{}", cert, jades.KmsSigner(KEY, client=client), SIGNED)
    jades.verify(token, cert, at=SIGNED)
    assert client.request["name"] == KEY
    assert client.request["digest_crc32c"] == jades.crc32c(client.request["digest"]["sha384"])


@pytest.mark.parametrize(
    "overrides, message",
    [
        ({"verified_digest_crc32c": False}, "digest CRC32C mismatch"),
        ({"name": KEY + "2"}, "expected"),
        ({"signature_crc32c": 12345}, "signature CRC32C mismatch"),
        ({"signature_crc32c": SimpleNamespace(value=12345)}, "signature CRC32C mismatch"),
    ],
)
def test_kms_signer_rejects_corruption(ec_key, overrides, message):
    signer = jades.KmsSigner(KEY, client=FakeKms(ec_key, **overrides))
    with pytest.raises(jades.SigningError, match=message):
        signer.sign_digest(b"\x01" * 48)


def test_kms_signer_accepts_wrapped_int64(ec_key):
    from trustlist.jades import crc32c

    client = FakeKms(ec_key)
    real = client.asymmetric_sign

    def wrapped(request):
        resp = real(request)
        resp.signature_crc32c = SimpleNamespace(value=crc32c(resp.signature))
        return resp

    client.asymmetric_sign = wrapped
    assert jades.KmsSigner(KEY, client=client).sign_digest(b"\x01" * 48)
