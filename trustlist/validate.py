"""Validate source entries and, optionally, built lists.

Usage: python -m trustlist.validate [--dist dist [--previous BASE_URL_OR_DIR]]

--previous compares the built lists with the last published (signed) lists and fails if any
anchor that was published before is missing, or if its trust history was rewritten rather than
appended to. Historical trust windows are needed for long-term validation, so they may only grow.

Exit status is non-zero if any error is found. Warnings are printed but do not fail.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import sys
import urllib.error
from pathlib import Path

import jsonschema
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from referencing import Registry, Resource

from .canonical import strict_loads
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
                # The last history entry is what gets published, so a future-dated change would take
                # effect at the next publish, not on its date. Merge such changes on or after their date.
                for h in svc.history:
                    if h.since > now:
                        report.error(
                            f"{svc_where}: '{h.status}' since {h.since:%Y-%m-%dT%H:%M:%SZ} is in the future; "
                            "merge it on or after that time"
                        )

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
        try:
            lote = strict_loads(json_path.read_text())
        except ValueError as exc:
            report.error(f"{rel(json_path)}: {exc}")
            continue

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


def anchor_histories(lote: dict) -> dict[str, tuple[str, list[tuple[str, str]]]]:
    """Map each anchor certificate (base64 DER) to (service name, [(status, since), ...] oldest first)."""
    out = {}
    for te in lote["LoTE"].get("TrustedEntitiesList", []):
        for svc in te["TrustedEntityServices"]:
            info = svc["ServiceInformation"]
            history = [(h["ServiceStatus"], h["StatusStartingTime"]) for h in reversed(svc.get("ServiceHistory", []))]
            history.append((info.get("ServiceStatus"), info.get("StatusStartingTime")))
            for c in info["ServiceDigitalIdentity"].get("X509Certificates", []):
                out[c["val"]] = (info["ServiceName"][0]["value"], history)
    return out


def validate_history(
    report: Report, dist: Path, previous: str, cert: x509.Certificate, now: dt.datetime, root: Path = ROOT
) -> None:
    from . import jades
    from .verify import load_signed_list

    for list_cfg in load_config(root)["lists"].values():
        name = list_cfg["basename"]
        try:
            prev = load_signed_list(previous, list_cfg, cert, now, require_fresh=False)
        except (FileNotFoundError, urllib.error.HTTPError) as exc:
            if isinstance(exc, urllib.error.HTTPError) and exc.code != 404:
                report.error(f"{name}: cannot fetch previous list from {previous}: {exc}")
            else:
                report.warn(f"{name}: no previous list at {previous}; history check skipped (first publish?)")
            continue
        except (jades.VerificationError, OSError, KeyError, ValueError) as exc:
            # Fail closed: without a verified baseline we cannot tell what is being removed.
            report.error(f"{name}: previous list at {previous} did not verify: {exc}")
            continue

        new = anchor_histories(json.loads((dist / f"{name}.json").read_text()))
        for val, (svc_name, old_hist) in anchor_histories(prev.lote).items():
            if val not in new:
                report.error(
                    f"{name}: '{svc_name}' (published in sequence {prev.sequence}) is missing. "
                    "Anchors are never deleted; append an 'untrusted' status instead"
                )
                continue
            new_hist = new[val][1]
            if new_hist[: len(old_hist)] != old_hist:
                report.error(
                    f"{name}: trust history of '{svc_name}' was rewritten: published {old_hist}, now {new_hist}. "
                    "History may only be appended to"
                )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--dist", type=Path, help="also validate built lists in this directory")
    parser.add_argument("--previous", help="URL or directory of the last published lists (needs --dist)")
    parser.add_argument("--cert", type=Path, default=ROOT / "signer" / "list-signer.pem",
                        help="pinned certificate the previous lists were signed with")
    args = parser.parse_args(argv)
    if args.previous and not args.dist:
        parser.error("--previous needs --dist")

    report = Report()
    now = dt.datetime.now(dt.timezone.utc)
    validate_sources(report, now)
    if args.dist:
        validate_dist(report, args.dist.resolve())
    if args.previous:
        cert = x509.load_pem_x509_certificate(args.cert.read_bytes())
        validate_history(report, args.dist.resolve(), args.previous, cert, now)
    report.print()
    return 1 if report.errors else 0


if __name__ == "__main__":
    sys.exit(main())
