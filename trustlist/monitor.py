"""Health checks for the published lists, used by the monitor and the scheduled re-issue.

Usage:
  python -m trustlist.monitor --base-url URL [--report report.md]
      Exit 1 if any list fails to verify, is close to NextUpdate (re-issue isn't working),
      or the signer certificate is close to expiry.
  python -m trustlist.monitor --base-url URL --reissue-due-days N
      Print "due=true" or "due=false" (for $GITHUB_OUTPUT): true if any list is missing,
      fails to verify, or has fewer than N days until NextUpdate.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import sys
from dataclasses import dataclass, field
from pathlib import Path

from cryptography import x509

from . import jades
from .model import ROOT, load_config
from .verify import fetch

NEXT_UPDATE_ALERT = dt.timedelta(days=7)
CERT_EXPIRY_ALERT = dt.timedelta(days=60)


@dataclass
class ListStatus:
    basename: str
    ok: bool
    detail: str
    sequence: int | None = None
    next_update: dt.datetime | None = None


@dataclass
class Health:
    lists: list[ListStatus] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)
    cert_not_after: dt.datetime | None = None

    @property
    def ok(self) -> bool:
        return not self.problems


def check_list(base: str, basename: str, cert: x509.Certificate, now: dt.datetime) -> ListStatus:
    try:
        result = jades.verify(fetch(base, f"{basename}.jws").decode("ascii"), cert, at=now)
        if fetch(base, f"{basename}.json") != result.payload:
            raise jades.VerificationError(".json differs from the signed payload")
        info = json.loads(result.payload)["LoTE"]["ListAndSchemeInformation"]
        next_update = dt.datetime.fromisoformat(info["NextUpdate"].replace("Z", "+00:00"))
    except (jades.VerificationError, OSError, KeyError, ValueError) as exc:
        return ListStatus(basename, ok=False, detail=f"verification failed: {exc}")
    return ListStatus(
        basename, ok=True, detail="signature OK",
        sequence=info["LoTESequenceNumber"], next_update=next_update,
    )


def check(base: str, cert: x509.Certificate, now: dt.datetime, root: Path = ROOT) -> Health:
    health = Health(cert_not_after=cert.not_valid_after_utc)
    for list_cfg in load_config(root)["lists"].values():
        status = check_list(base, list_cfg["basename"], cert, now)
        health.lists.append(status)
        if not status.ok:
            health.problems.append(f"{status.basename}: {status.detail}")
        elif status.next_update - now < NEXT_UPDATE_ALERT:
            left = status.next_update - now
            health.problems.append(
                f"{status.basename}: NextUpdate {jades.iso(status.next_update)} is "
                + ("past" if left.total_seconds() < 0 else f"{left.days} days away")
                + "; the scheduled re-issue is not keeping it fresh"
            )
    if cert.not_valid_after_utc - now < CERT_EXPIRY_ALERT:
        health.problems.append(
            f"signer certificate expires {cert.not_valid_after_utc:%Y-%m-%d} "
            f"({(cert.not_valid_after_utc - now).days} days); publishing stops at 30 days. Renew it."
        )
    return health


def reissue_due(health: Health, now: dt.datetime, due_within: dt.timedelta) -> bool:
    return any(not s.ok or s.next_update - now < due_within for s in health.lists)


def report(health: Health, base: str, now: dt.datetime) -> str:
    lines = [
        f"Checked `{base}` at {jades.iso(now)}.",
        "",
        "| List | Status | Sequence | NextUpdate |",
        "|---|---|---|---|",
    ]
    for s in health.lists:
        lines.append(
            f"| `{s.basename}` | {'✅' if s.ok else '❌'} {s.detail} | {s.sequence or '-'} | "
            f"{jades.iso(s.next_update) if s.next_update else '-'} |"
        )
    lines += ["", f"Signer certificate valid until {health.cert_not_after:%Y-%m-%d}.", ""]
    if health.problems:
        lines += ["**Problems:**", ""] + [f"- {p}" for p in health.problems]
    else:
        lines.append("No problems.")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--base-url", required=True, help="URL or local directory of the latest lists")
    parser.add_argument("--cert", type=Path, default=ROOT / "signer" / "list-signer.pem")
    parser.add_argument("--report", type=Path, help="write a Markdown report here")
    parser.add_argument("--reissue-due-days", type=int, help="print due=true|false instead of alerting")
    args = parser.parse_args(argv)

    cert = x509.load_pem_x509_certificate(args.cert.read_bytes())
    now = dt.datetime.now(dt.timezone.utc)
    health = check(args.base_url, cert, now)

    if args.reissue_due_days is not None:
        due = reissue_due(health, now, dt.timedelta(days=args.reissue_due_days))
        print(f"due={'true' if due else 'false'}")
        return 0

    text = report(health, args.base_url, now)
    print(text)
    if args.report:
        args.report.write_text(text, encoding="utf-8")
    return 0 if health.ok else 1


if __name__ == "__main__":
    sys.exit(main())
