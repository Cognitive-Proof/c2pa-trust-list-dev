import shutil

import pytest
from cryptography.hazmat.primitives.asymmetric import ec

from tests.test_jades import ISSUED, SIGNED, make_signer_cert
from tests.test_trustlist import NOW, make_ca, repo, source_errors, write_entry, write_pem  # noqa: F401
from trustlist import jades
from trustlist.build import build_all
from trustlist.sign import sign_dist
from trustlist.validate import Report, validate_history


@pytest.fixture
def published(repo, tmp_path):  # noqa: F811
    """repo + a signed 'previous' publish of it (sequence 1) in its own directory."""
    key = ec.generate_private_key(ec.SECP384R1())
    cert = make_signer_cert(key)
    prev = tmp_path / "previous"
    build_all(prev, sequence=1, issued_at=ISSUED, root=repo)
    sign_dist(prev, cert, jades.LocalSigner(key), SIGNED, root=repo)
    return repo, prev, cert


def history_report(repo, prev, cert) -> Report:  # noqa: F811
    dist = repo / "dist"
    build_all(dist, sequence=2, issued_at=NOW, root=repo)
    report = Report()
    validate_history(report, dist, str(prev), cert, NOW, root=repo)
    return report


def append_status(repo, list_id, slug, status, since):  # noqa: F811
    path = repo / f"entries/{list_id}/{slug}.yaml"
    path.write_text(path.read_text() + f'      - status: {status}\n        since: "{since}"\n')


def test_unchanged_passes(published):
    assert history_report(*published).errors == []


def test_appending_a_status_passes(published):
    repo, prev, cert = published
    append_status(repo, "claim-signing", "a", "untrusted", "2026-10-20T06:00:00Z")
    assert history_report(repo, prev, cert).errors == []


def test_adding_an_anchor_passes(published):
    repo, prev, cert = published
    write_pem(repo / "certs/claim-signing/b/root.pem", make_ca("B Root", "B"))
    write_entry(repo, "claim-signing", "b", '- cert: certs/claim-signing/b/root.pem\n  status_history:\n    - status: trusted\n      since: "2026-10-20T06:00:00Z"\n')
    assert history_report(repo, prev, cert).errors == []


def test_deleting_an_anchor_rejected(published):
    """Reviewer repro: deleting a CA's YAML and certs together used to pass and drop its history."""
    repo, prev, cert = published
    (repo / "entries/tsa/a.yaml").unlink()
    shutil.rmtree(repo / "certs/tsa/a")
    assert source_errors(repo) == []  # sources alone still look fine...
    errors = history_report(repo, prev, cert).errors
    assert any("C2PA-TSA-TRUST-LIST" in e and "is missing" in e for e in errors), errors  # ...history catches it


def test_rewriting_history_rejected(published):
    repo, prev, cert = published
    path = repo / "entries/claim-signing/a.yaml"
    path.write_text(path.read_text().replace("2026-01-01T00:00:00Z", "2025-06-01T00:00:00Z"))
    errors = history_report(repo, prev, cert).errors
    assert any("was rewritten" in e for e in errors), errors


def test_previous_signed_by_other_key_fails_closed(published):
    repo, prev, _ = published
    other = make_signer_cert(ec.generate_private_key(ec.SECP384R1()))
    errors = history_report(repo, prev, other).errors
    assert any("did not verify" in e for e in errors), errors


def test_no_previous_list_is_a_warning(repo, tmp_path):  # noqa: F811
    cert = make_signer_cert(ec.generate_private_key(ec.SECP384R1()))
    dist = repo / "dist"
    build_all(dist, sequence=1, issued_at=NOW, root=repo)
    report = Report()
    validate_history(report, dist, str(tmp_path / "nothing-here"), cert, NOW, root=repo)
    assert report.errors == []
    assert any("history check skipped" in w for w in report.warnings)


def test_future_dated_status_rejected(repo):  # noqa: F811
    """Reviewer repro: a change dated in the future used to take effect at the next publish."""
    append_status(repo, "claim-signing", "a", "untrusted", "2026-11-01T00:00:00Z")
    errors = source_errors(repo)
    assert any("is in the future" in e for e in errors), errors
