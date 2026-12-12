"""Build ETSI TS 119 602 LoTE JSON and legacy PEM bundles from entries/ and certs/.

Usage: python -m trustlist.build [--out dist] [--sequence N] [--issued-at ISO8601]
"""

from __future__ import annotations

import argparse
import base64
import datetime as dt
import json
import sys
from pathlib import Path

from .model import ROOT, STATUS_URIS, Entity, Service, load_config, load_entities


def iso(t: dt.datetime) -> str:
    return t.astimezone(dt.timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def ml_value(value: str) -> dict:
    return {"lang": "en", "value": value}


def ml_uri(uri: str) -> dict:
    return {"lang": "en", "uriValue": uri}


def postal_address(addr: dict) -> dict:
    out = {"lang": "en", "StreetAddress": addr["street"], "Country": addr["country"]}
    if addr.get("locality"):
        out["Locality"] = addr["locality"]
    if addr.get("state"):
        out["StateOrProvince"] = addr["state"]
    if addr.get("postal_code"):
        out["PostalCode"] = addr["postal_code"]
    return out


def service_json(svc: Service) -> dict:
    identity = {"X509Certificates": [{"val": base64.b64encode(svc.der).decode("ascii")}]}
    current = svc.current
    out = {
        "ServiceInformation": {
            "ServiceName": [ml_value(svc.name)],
            "ServiceDigitalIdentity": identity,
            "ServiceStatus": STATUS_URIS[current.status],
            "StatusStartingTime": iso(current.since),
        }
    }
    # ETSI convention: ServiceHistory lists previous statuses, newest first.
    previous = list(reversed(svc.history[:-1]))
    if previous:
        out["ServiceHistory"] = [
            {
                "ServiceName": [ml_value(svc.name)],
                "ServiceDigitalIdentity": identity,
                "ServiceStatus": STATUS_URIS[h.status],
                "StatusStartingTime": iso(h.since),
            }
            for h in previous
        ]
    return out


def entity_json(entity: Entity) -> dict:
    return {
        "TrustedEntityInformation": {
            "TEName": [ml_value(entity.name)],
            "TEAddress": {
                "TEPostalAddress": [postal_address(entity.address)],
                "TEElectronicAddress": [ml_uri(entity.contact)],
            },
            "TEInformationURI": [ml_uri(entity.info_uri)],
        },
        "TrustedEntityServices": [service_json(s) for s in entity.services],
    }


def build_lote(
    config: dict, list_id: str, entities: list[Entity], sequence: int, issued_at: dt.datetime
) -> dict:
    op = config["lists"][list_id].get("scheme_operator", config["scheme_operator"])
    next_update = issued_at + dt.timedelta(days=config["next_update_days"])
    return {
        "LoTE": {
            "ListAndSchemeInformation": {
                "LoTEVersionIdentifier": 1,
                "LoTESequenceNumber": sequence,
                "SchemeName": [ml_value(config["lists"][list_id]["scheme_name"])],
                "SchemeOperatorName": [ml_value(op["name"])],
                "SchemeOperatorAddress": {
                    "SchemeOperatorPostalAddress": [postal_address(op["address"])],
                    "SchemeOperatorElectronicAddress": [ml_uri(op["email"])],
                },
                "SchemeInformationURI": [ml_uri(op["information_uri"])],
                "ListIssueDateTime": iso(issued_at),
                "NextUpdate": iso(next_update),
            },
            "TrustedEntitiesList": [entity_json(e) for e in entities],
        }
    }


def build_pem(entities: list[Entity]) -> str:
    """Legacy PEM bundle: only anchors whose current status is trusted.

    Same layout as conformance-public: a 'Subject' line before each certificate.
    """
    blocks = []
    for entity in entities:
        for svc in entity.services:
            if svc.current.status != "trusted":
                continue
            pem = base64.encodebytes(svc.der).decode("ascii").replace("\n", "")
            body = "\n".join(pem[i : i + 64] for i in range(0, len(pem), 64))
            blocks.append(
                f"Subject\t{svc.cert.subject.rfc4514_string()}\n"
                f"-----BEGIN CERTIFICATE-----\n{body}\n-----END CERTIFICATE-----\n"
            )
    return "".join(blocks)


def build_all(out_dir: Path, sequence: int, issued_at: dt.datetime, root: Path = ROOT) -> list[Path]:
    config = load_config(root)
    out_dir.mkdir(parents=True, exist_ok=True)
    written = []
    for list_id, list_cfg in config["lists"].items():
        entities = load_entities(list_id, root)
        lote = build_lote(config, list_id, entities, sequence, issued_at)
        json_path = out_dir / f"{list_cfg['basename']}.json"
        pem_path = out_dir / f"{list_cfg['basename']}.pem"
        json_path.write_text(json.dumps(lote, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        pem_path.write_text(build_pem(entities), encoding="ascii")
        written += [json_path, pem_path]
    return written


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", type=Path, default=ROOT / "dist")
    parser.add_argument("--sequence", type=int, default=1, help="LoTESequenceNumber (>= 1)")
    parser.add_argument("--issued-at", help="ListIssueDateTime, ISO 8601 (default: now)")
    args = parser.parse_args(argv)

    if args.sequence < 1:
        parser.error("--sequence must be >= 1")
    issued_at = (
        dt.datetime.fromisoformat(args.issued_at.replace("Z", "+00:00"))
        if args.issued_at
        else dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
    )
    for path in build_all(args.out, args.sequence, issued_at):
        print(f"wrote {path.relative_to(Path.cwd()) if path.is_relative_to(Path.cwd()) else path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
