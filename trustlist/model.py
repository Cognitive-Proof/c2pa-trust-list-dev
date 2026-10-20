"""Load list configuration, trusted-entity entries and their certificates."""

from __future__ import annotations

import datetime as dt
from dataclasses import dataclass, field
from pathlib import Path

import yaml
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.x509.oid import NameOID

ROOT = Path(__file__).resolve().parent.parent

STATUS_URIS = {
    "trusted": "http://c2pa.org/conformance/trust-list/trusted",
    "untrusted": "http://c2pa.org/conformance/trust-list/untrusted",
}


@dataclass
class StatusChange:
    status: str  # "trusted" | "untrusted"
    since: dt.datetime


@dataclass
class Service:
    name: str
    cert_path: Path
    cert: x509.Certificate
    history: list[StatusChange]  # oldest first

    @property
    def current(self) -> StatusChange:
        return self.history[-1]

    @property
    def der(self) -> bytes:
        return self.cert.public_bytes(serialization.Encoding.DER)


@dataclass
class Entity:
    source: Path
    name: str
    info_uri: str
    contact: str
    address: dict
    services: list[Service] = field(default_factory=list)


def load_config(root: Path = ROOT) -> dict:
    return yaml.safe_load((root / "config" / "lists.yaml").read_text())


def load_raw_entries(list_id: str, root: Path = ROOT) -> list[tuple[Path, dict]]:
    """Entry YAML files for a list, sorted by filename, without interpretation."""
    entry_dir = root / "entries" / list_id
    return [(p, yaml.safe_load(p.read_text())) for p in sorted(entry_dir.glob("*.yaml"))]


def load_cert(path: Path) -> x509.Certificate:
    certs = x509.load_pem_x509_certificates(path.read_bytes())
    if len(certs) != 1:
        raise ValueError(f"{path}: expected exactly one certificate, found {len(certs)}")
    return certs[0]


def common_name(cert: x509.Certificate) -> str | None:
    attrs = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    return str(attrs[0].value) if attrs else None


def _as_utc(value) -> dt.datetime:
    if isinstance(value, dt.datetime):
        return value if value.tzinfo else value.replace(tzinfo=dt.timezone.utc)
    return dt.datetime.fromisoformat(str(value).replace("Z", "+00:00"))


def parse_entity(path: Path, raw: dict, root: Path = ROOT) -> Entity:
    """Turn a validated entry dict into an Entity, loading its certificates."""
    entity = Entity(
        source=path,
        name=raw["name"],
        info_uri=raw["info_uri"],
        contact=raw["contact"],
        address=raw["address"],
    )
    for svc in raw["services"]:
        cert_path = root / svc["cert"]
        cert = load_cert(cert_path)
        history = [StatusChange(h["status"], _as_utc(h["since"])) for h in svc["status_history"]]
        entity.services.append(
            Service(
                name=svc.get("name") or common_name(cert) or cert_path.stem,
                cert_path=cert_path,
                cert=cert,
                history=history,
            )
        )
    return entity


def load_entities(list_id: str, root: Path = ROOT) -> list[Entity]:
    return [parse_entity(p, raw, root) for p, raw in load_raw_entries(list_id, root)]
