import datetime as dt
import json
import shutil
import textwrap
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from tools.make_test_ca import make_ca
from trustlist.build import build_all
from trustlist.model import ROOT, STATUS_URIS, load_config
from trustlist.validate import Report, validate_dist, validate_sources

NOW = dt.datetime(2026, 10, 20, 12, 0, tzinfo=dt.timezone.utc)


def write_pem(path: Path, cert: x509.Certificate) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))


def write_entry(root: Path, list_id: str, slug: str, services: str) -> None:
    path = root / "entries" / list_id / f"{slug}.yaml"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        textwrap.dedent(
            f"""\
            name: {slug}
            info_uri: https://{slug}.example.com
            contact: mailto:pki@{slug}.example.com
            address:
              street: 1 Test St
              country: US
            services:
            """
        )
        + textwrap.indent(textwrap.dedent(services), "  ")
    )


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    """Minimal repo: one trusted CA in each list."""
    (tmp_path / "config").mkdir()
    shutil.copy(ROOT / "config" / "lists.yaml", tmp_path / "config" / "lists.yaml")
    for list_id in load_config(tmp_path)["lists"]:
        write_pem(tmp_path / f"certs/{list_id}/a/root.pem", make_ca(f"A {list_id} Root", "A"))
        write_entry(
            tmp_path, list_id, "a",
            f"""\
            - cert: certs/{list_id}/a/root.pem
              status_history:
                - status: trusted
                  since: "2026-01-01T00:00:00Z"
            """,
        )
    return tmp_path


def source_errors(root: Path) -> list[str]:
    report = Report()
    validate_sources(report, NOW, root)
    return report.errors


def test_valid_repo_has_no_errors(repo):
    assert source_errors(repo) == []


def test_built_lists_validate_against_etsi_and_c2pa_schemas(repo):
    dist = repo / "dist"
    build_all(dist, sequence=7, issued_at=NOW, root=repo)
    report = Report()
    validate_dist(report, dist, repo)
    assert report.errors == []

    lote = json.loads((dist / "C2PA-TRUST-LIST.json").read_text())["LoTE"]
    info = lote["ListAndSchemeInformation"]
    assert info["LoTESequenceNumber"] == 7
    assert info["ListIssueDateTime"] == "2026-10-20T12:00:00Z"
    assert info["NextUpdate"] == "2026-11-19T12:00:00Z"


def test_history_and_pem_exclude_untrusted(repo):
    write_pem(repo / "certs/claim-signing/b/old.pem", make_ca("B Old Root", "B"))
    write_entry(
        repo, "claim-signing", "b",
        """\
        - cert: certs/claim-signing/b/old.pem
          status_history:
            - status: trusted
              since: "2026-01-01T00:00:00Z"
            - status: untrusted
              since: "2026-06-01T00:00:00Z"
        """,
    )
    dist = repo / "dist"
    build_all(dist, sequence=1, issued_at=NOW, root=repo)

    lote = json.loads((dist / "C2PA-TRUST-LIST.json").read_text())["LoTE"]
    svc = lote["TrustedEntitiesList"][1]["TrustedEntityServices"][0]
    assert svc["ServiceInformation"]["ServiceStatus"] == STATUS_URIS["untrusted"]
    assert svc["ServiceInformation"]["StatusStartingTime"] == "2026-06-01T00:00:00Z"
    assert [h["ServiceStatus"] for h in svc["ServiceHistory"]] == [STATUS_URIS["trusted"]]

    pem = (dist / "C2PA-TRUST-LIST.pem").read_text()
    assert pem.count("BEGIN CERTIFICATE") == 1
    assert "B Old Root" not in pem


def test_duplicate_certificate_rejected(repo):
    shutil.copy(repo / "certs/claim-signing/a/root.pem", repo / "certs/claim-signing/a/copy.pem")
    write_entry(
        repo, "claim-signing", "dup",
        """\
        - cert: certs/claim-signing/a/copy.pem
          status_history:
            - status: trusted
              since: "2026-01-01T00:00:00Z"
        """,
    )
    assert any("same certificate already listed" in e for e in source_errors(repo))


def test_unreferenced_certificate_rejected(repo):
    write_pem(repo / "certs/claim-signing/stray/root.pem", make_ca("Stray", "Stray"))
    assert any("not referenced" in e for e in source_errors(repo))


def test_cert_outside_list_directory_rejected(repo):
    write_entry(
        repo, "claim-signing", "cross",
        """\
        - cert: certs/tsa/a/root.pem
          status_history:
            - status: trusted
              since: "2026-01-01T00:00:00Z"
        """,
    )
    assert any("is not under certs/claim-signing/" in e for e in source_errors(repo))


def test_non_ca_certificate_rejected(repo):
    key = ec.generate_private_key(ec.SECP384R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Leaf")])
    leaf = (
        x509.CertificateBuilder().subject_name(name).issuer_name(name)
        .public_key(key.public_key()).serial_number(1)
        .not_valid_before(NOW - dt.timedelta(days=1)).not_valid_after(NOW + dt.timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(key, hashes.SHA384())
    )
    write_pem(repo / "certs/claim-signing/leaf/leaf.pem", leaf)
    write_entry(
        repo, "claim-signing", "leaf",
        """\
        - cert: certs/claim-signing/leaf/leaf.pem
          status_history:
            - status: trusted
              since: "2026-01-01T00:00:00Z"
        """,
    )
    errors = source_errors(repo)
    assert any("not a CA" in e for e in errors)
    assert any("no keyUsage" in e for e in errors)


@pytest.mark.parametrize(
    "history, message",
    [
        (
            """\
            - status: trusted
              since: "2026-06-01T00:00:00Z"
            - status: untrusted
              since: "2026-01-01T00:00:00Z"
            """,
            "strictly increasing",
        ),
        (
            """\
            - status: trusted
              since: "2026-01-01T00:00:00Z"
            - status: trusted
              since: "2026-06-01T00:00:00Z"
            """,
            "consecutive",
        ),
        (
            """\
            - status: untrusted
              since: "2026-01-01T00:00:00Z"
            """,
            "must start with 'trusted'",
        ),
        (
            """\
            - status: revoked
              since: "2026-01-01T00:00:00Z"
            """,
            "is not one of",
        ),
        (
            """\
            - status: trusted
              since: ""
            """,
            "is not a 'date-time'",
        ),
    ],
)
def test_bad_status_history_rejected(repo, history, message):
    write_pem(repo / "certs/claim-signing/h/root.pem", make_ca("H Root", "H"))
    write_entry(
        repo, "claim-signing", "h",
        "- cert: certs/claim-signing/h/root.pem\n  status_history:\n"
        + textwrap.indent(textwrap.dedent(history), "    "),
    )
    assert any(message in e for e in source_errors(repo)), source_errors(repo)


def test_invalid_status_uri_in_dist_rejected(repo):
    dist = repo / "dist"
    build_all(dist, sequence=1, issued_at=NOW, root=repo)
    path = dist / "C2PA-TRUST-LIST.json"
    lote = json.loads(path.read_text())
    lote["LoTE"]["TrustedEntitiesList"][0]["TrustedEntityServices"][0]["ServiceInformation"]["ServiceStatus"] = (
        "http://example.com/granted"
    )
    path.write_text(json.dumps(lote))
    report = Report()
    validate_dist(report, dist, repo)
    assert any("invalid ServiceStatus" in e for e in report.errors)
