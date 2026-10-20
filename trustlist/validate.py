"""Validate source entries and, optionally, built lists.

Usage: python -m trustlist.validate [--dist dist]

Exit status is non-zero if any error is found. Warnings are printed but do not fail.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import sys
from pathlib import Path

import jsonschema
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from referencing import Registry, Resource

from .model import ROOT, STATUS_URIS, load_config, load_raw_entries, parse_entity

SCHEMAS = ROOT / "schemas"
ETSI_SCHEMA = SCHEMAS / "trust-list/ETSI-TS-119-602-schemas/v1.1.1/1960201_json_schema/1960201_json_schema.json"
C2PA_EXT_SCHEMA = SCHEMAS / "trust-list/c2pa-trust-list-extensions.schema.json"
ENTRY_SCHEMA = SCHEMAS / "entry.schema.json"

EXPIRY_WARNING = dt.timedelta(days=90)


class Report:
    def __init__(self) -> None:
        self.errors: list[str] = []
        self.warnings: list[str] = []

    def error(self, msg: str) -> None:
        self.errors.append(msg)

    def warn(self, msg: str) -> None:
        self.warnings.append(msg)

    def print(self) -> None:
        for w in self.warnings:
            print(f"warning: {w}")
        for e in self.errors:
            print(f"error: {e}")
        print(f"{len(self.errors)} error(s), {len(self.warnings)} warning(s)")


def rel(path: Path) -> str:
    return str(path.relative_to(ROOT)) if path.is_relative_to(ROOT) else str(path)


def lote_validator() -> jsonschema.Validator:
    """ETSI TS 119 602 schema plus the C2PA extension, resolved from the vendored copies."""
    etsi = json.loads(ETSI_SCHEMA.read_text())
    ext = json.loads(C2PA_EXT_SCHEMA.read_text())
    ext["$id"] = C2PA_EXT_SCHEMA.as_uri()
    registry = Registry().with_resource(ETSI_SCHEMA.as_uri(), Resource.from_contents(etsi))
    cls = jsonschema.validators.validator_for(ext)
    return cls(ext, registry=registry, format_checker=cls.FORMAT_CHECKER)


def entry_validator() -> jsonschema.Validator:
    schema = json.loads(ENTRY_SCHEMA.read_text())
    cls = jsonschema.validators.validator_for(schema)
    return cls(schema, format_checker=cls.FORMAT_CHECKER)


def check_cert(report: Report, where: str, cert: x509.Certificate, currently_trusted: bool, now: dt.datetime) -> None:
    try:
        bc = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
        if not bc.ca:
            report.error(f"{where}: certificate is not a CA (basicConstraints CA:FALSE)")
    except x509.ExtensionNotFound:
        report.error(f"{where}: certificate has no basicConstraints extension")
    try:
        ku = cert.extensions.get_extension_for_class(x509.KeyUsage).value
        if not ku.key_cert_sign:
            report.error(f"{where}: keyUsage lacks keyCertSign")
    except x509.ExtensionNotFound:
        report.error(f"{where}: certificate has no keyUsage extension")

    if currently_trusted:
        if cert.not_valid_after_utc <= now:
            report.error(f"{where}: certificate expired {cert.not_valid_after_utc:%Y-%m-%d} but is still trusted")
        elif cert.not_valid_after_utc - now < EXPIRY_WARNING:
            report.warn(f"{where}: certificate expires {cert.not_valid_after_utc:%Y-%m-%d}")


def validate_sources(report: Report, now: dt.datetime, root: Path = ROOT) -> None:
    config = load_config(root)
    validator = entry_validator()

    for list_id in config["lists"]:
        seen: dict[bytes, str] = {}
        referenced: set[Path] = set()

        for path, raw in load_raw_entries(list_id, root):
            where = rel(path)
            errors = sorted(validator.iter_errors(raw), key=lambda e: list(e.path))
            for e in errors:
                loc = "/".join(str(p) for p in e.path) or "(root)"
                report.error(f"{where}: {loc}: {e.message}")
            if errors:
                continue

            for svc in raw["services"]:
                cert_path = root / svc["cert"]
                if not cert_path.is_relative_to(root / "certs" / list_id):
                    report.error(f"{where}: {svc['cert']} is not under certs/{list_id}/")
                if not cert_path.is_file():
                    report.error(f"{where}: missing certificate file {svc['cert']}")
            if any(not (root / s["cert"]).is_file() for s in raw["services"]):
                continue

            try:
                entity = parse_entity(path, raw, root)
            except ValueError as exc:
                report.error(f"{where}: {exc}")
                continue

            for svc in entity.services:
                svc_where = f"{where} [{svc.name}]"
                referenced.add(svc.cert_path.resolve())

                fp = svc.cert.fingerprint(hashes.SHA256())
                if fp in seen:
                    report.error(f"{svc_where}: same certificate already listed in {seen[fp]}")
                seen[fp] = svc_where

                times = [h.since for h in svc.history]
                if times != sorted(times) or len(set(times)) != len(times):
                    report.error(f"{svc_where}: status_history must be in strictly increasing time order")
                for prev, cur in zip(svc.history, svc.history[1:]):
                    if prev.status == cur.status:
                        report.error(f"{svc_where}: consecutive '{cur.status}' entries in status_history")
                if svc.history[0].status != "trusted":
                    report.error(f"{svc_where}: status_history must start with 'trusted'")
                if svc.current.since > now:
                    report.warn(f"{svc_where}: current status starts in the future ({svc.current.since:%Y-%m-%d})")

                check_cert(report, svc_where, svc.cert, svc.current.status == "trusted", now)

        cert_dir = root / "certs" / list_id
        for pem in sorted(cert_dir.rglob("*.pem")):
            if pem.resolve() not in referenced:
                report.error(f"{rel(pem)}: not referenced by any entry in entries/{list_id}/")


def validate_dist(report: Report, dist: Path, root: Path = ROOT) -> None:
    config = load_config(root)
    validator = lote_validator()
    allowed_status = set(STATUS_URIS.values())

    for list_id, list_cfg in config["lists"].items():
        json_path = dist / f"{list_cfg['basename']}.json"
        pem_path = dist / f"{list_cfg['basename']}.pem"
        if not json_path.is_file():
            report.error(f"{rel(json_path)}: missing")
            continue
        lote = json.loads(json_path.read_text())

        for e in sorted(validator.iter_errors(lote), key=lambda e: list(e.path)):
            loc = "/".join(str(p) for p in e.path) or "(root)"
            report.error(f"{rel(json_path)}: {loc}: {e.message}")

        # The C2PA extension schema nests its ServiceStatus constraint one level too
        # deep (ServiceInformation.ServiceInformation), so enforce it here as well.
        trusted = 0
        for te in lote["LoTE"].get("TrustedEntitiesList", []):
            for svc in te["TrustedEntityServices"]:
                info = svc["ServiceInformation"]
                statuses = [info.get("ServiceStatus")] + [h["ServiceStatus"] for h in svc.get("ServiceHistory", [])]
                for s in statuses:
                    if s not in allowed_status:
                        report.error(f"{rel(json_path)}: invalid ServiceStatus {s!r} for {info['ServiceName'][0]['value']}")
                if info.get("ServiceStatus") == STATUS_URIS["trusted"]:
                    trusted += 1

        if not pem_path.is_file():
            report.error(f"{rel(pem_path)}: missing")
            continue
        pem_count = pem_path.read_text().count("-----BEGIN CERTIFICATE-----")
        if pem_count != trusted:
            report.error(f"{rel(pem_path)}: has {pem_count} certificates but {rel(json_path)} has {trusted} trusted")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--dist", type=Path, help="also validate built lists in this directory")
    args = parser.parse_args(argv)

    report = Report()
    now = dt.datetime.now(dt.timezone.utc)
    validate_sources(report, now)
    if args.dist:
        validate_dist(report, args.dist.resolve())
    report.print()
    return 1 if report.errors else 0


if __name__ == "__main__":
    sys.exit(main())
