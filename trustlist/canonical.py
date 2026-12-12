"""Helpers for built lists: strict JSON parsing (c2pa-org/conformance#523) and a content fingerprint
that ignores the fields which change on every issue.
"""

from __future__ import annotations

import copy
import json

# Change on every issue even when no anchor changed.
VOLATILE_FIELDS = ("LoTESequenceNumber", "ListIssueDateTime", "NextUpdate")


def _no_duplicates(pairs: list[tuple[str, object]]) -> dict:
    out = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f"duplicate object key {key!r}")
        out[key] = value
    return out


def _no_float(text: str) -> float:
    raise ValueError(f"floating-point number {text} (I-JSON lists must use integers or strings)")


def _no_constant(text: str) -> float:
    raise ValueError(f"non-finite number {text}")


def strict_loads(text: str | bytes) -> dict:
    """json.loads that rejects duplicate object keys and non-integer numbers (RFC 7493 / RFC 8785)."""
    return json.loads(text, object_pairs_hook=_no_duplicates, parse_float=_no_float, parse_constant=_no_constant)


def entity_key(te: dict) -> tuple[str, str]:
    info = te["TrustedEntityInformation"]
    return info["TEName"][0]["value"], info["TEInformationURI"][0]["uriValue"]


def service_key(svc: dict) -> tuple[str, str, str]:
    info = svc["ServiceInformation"]
    certs = info["ServiceDigitalIdentity"].get("X509Certificates", [])
    return info["ServiceName"][0]["value"], info["StatusStartingTime"], certs[0]["val"] if certs else ""


def sort_lote(lote: dict) -> dict:
    """Sort entities and their services in place (used only to compare lists); returns `lote`."""
    entities = lote["LoTE"].get("TrustedEntitiesList", [])
    for te in entities:
        te["TrustedEntityServices"].sort(key=service_key)
    entities.sort(key=entity_key)
    return lote


def content_fingerprint(lote: dict) -> str:
    """Stable text for the list's content: equal iff the same anchors, statuses and metadata.

    Ignores sequence number, issue time and NextUpdate, and the order of entities and services.
    """
    lote = sort_lote(copy.deepcopy(lote))
    info = lote["LoTE"]["ListAndSchemeInformation"]
    for field in VOLATILE_FIELDS:
        info.pop(field, None)
    return json.dumps(lote, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
