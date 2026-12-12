import datetime as dt

import pytest
from cryptography.hazmat.primitives.asymmetric import ec

from tests.test_jades import ISSUED, SIGNED, make_signer_cert
from tests.test_trustlist import repo  # noqa: F401  (fixture)
from trustlist import jades
from trustlist.build import build_all
from trustlist.monitor import check, reissue_due, report
from trustlist.sign import sign_dist

DAY = dt.timedelta(days=1)


@pytest.fixture
def published(repo):  # noqa: F811
    """A signed dist/ issued at ISSUED with the default 30-day NextUpdate."""
    key = ec.generate_private_key(ec.SECP384R1())
    cert = make_signer_cert(key)
    dist = repo / "dist"
    build_all(dist, sequence=5, issued_at=ISSUED, root=repo)
    sign_dist(dist, cert, jades.LocalSigner(key), SIGNED, root=repo)
    return repo, dist, cert


def test_healthy(published):
    repo, dist, cert = published
    health = check(str(dist), cert, SIGNED + DAY, root=repo)
    assert health.ok, health.problems
    assert [s.sequence for s in health.lists] == [5, 5, 5]
    assert not reissue_due(health, SIGNED + DAY, 10 * DAY)
    assert "No problems." in report(health, str(dist), SIGNED)


def test_reissue_due_inside_window(published):
    repo, dist, cert = published
    now = ISSUED + 21 * DAY  # 9 days left
    health = check(str(dist), cert, now, root=repo)
    assert health.ok  # not yet an alert (alert is at 7 days)
    assert reissue_due(health, now, 10 * DAY)


def test_alert_when_close_to_next_update(published):
    repo, dist, cert = published
    health = check(str(dist), cert, ISSUED + 25 * DAY, root=repo)
    assert any("re-issue is not keeping it fresh" in p for p in health.problems)


def test_alert_and_reissue_when_tampered(published):
    repo, dist, cert = published
    (dist / "C2PA-TSA-TRUST-LIST.json").write_text("{}")
    health = check(str(dist), cert, SIGNED, root=repo)
    assert any("C2PA-TSA-TRUST-LIST: verification failed" in p for p in health.problems)
    assert reissue_due(health, SIGNED, 10 * DAY)


def test_alert_and_reissue_when_missing(published):
    repo, dist, cert = published
    (dist / "C2PA-TRUST-LIST.jws").unlink()
    health = check(str(dist), cert, SIGNED, root=repo)
    assert not health.ok
    assert reissue_due(health, SIGNED, 10 * DAY)


def test_alert_when_signer_cert_near_expiry(published):
    repo, dist, cert = published
    near_expiry = cert.not_valid_after_utc - 59 * DAY
    health = check(str(dist), cert, near_expiry, root=repo)
    assert any("signer certificate expires" in p for p in health.problems)
