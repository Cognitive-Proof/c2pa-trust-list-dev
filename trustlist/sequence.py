"""Allocate the next LoTESequenceNumber.

Usage: python -m trustlist.sequence --bucket NAME [--prefix v1]

Prints the next number: one more than the highest N with ANY object under <prefix>/seq/N/,
or in the published latest lists. A run that failed half-way through uploading seq/N leaves
seq/N/ partly written; counting it as used means the next run takes N+1 instead of colliding
with the write-once objects already there. Sequence numbers therefore always increase but may
skip a number.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable

from .verify import tls_context

API = "https://storage.googleapis.com/storage/v1/b/{bucket}/o"


def http_get_json(url: str) -> dict | None:
    try:
        with urllib.request.urlopen(url, timeout=30, context=tls_context()) as resp:
            return json.load(resp)
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return None
        raise


def used_sequences(bucket: str, prefix: str, get: Callable[[str], dict | None] = http_get_json) -> set[int]:
    """Every N with at least one object under <prefix>/seq/N/ (public bucket listing, paginated)."""
    used, token = set(), None
    while True:
        query = {"prefix": f"{prefix}/seq/", "delimiter": "/", "fields": "prefixes,nextPageToken"}
        if token:
            query["pageToken"] = token
        page = get(f"{API.format(bucket=bucket)}?{urllib.parse.urlencode(query)}") or {}
        for p in page.get("prefixes", []):
            m = re.fullmatch(rf"{re.escape(prefix)}/seq/(\d+)/", p)
            if m:
                used.add(int(m.group(1)))
        token = page.get("nextPageToken")
        if not token:
            return used


def latest_sequences(base_url: str, basenames: list[str], get: Callable[[str], dict | None] = http_get_json) -> set[int]:
    found = set()
    for name in basenames:
        doc = get(f"{base_url.rstrip('/')}/{name}.json")
        if doc is not None:
            found.add(int(doc["LoTE"]["ListAndSchemeInformation"]["LoTESequenceNumber"]))
    return found


def next_sequence(bucket: str, prefix: str, base_url: str, basenames: list[str], get=http_get_json) -> int:
    seen = used_sequences(bucket, prefix, get) | latest_sequences(f"{base_url}/{prefix}/latest", basenames, get)
    return max(seen, default=0) + 1


def main(argv: list[str] | None = None) -> int:
    from .model import load_config

    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--bucket", required=True)
    parser.add_argument("--prefix", default="v1")
    parser.add_argument("--base-url", help="public base URL (default https://storage.googleapis.com/<bucket>)")
    args = parser.parse_args(argv)

    base_url = args.base_url or f"https://storage.googleapis.com/{args.bucket}"
    basenames = [c["basename"] for c in load_config()["lists"].values()]
    print(next_sequence(args.bucket, args.prefix, base_url, basenames))
    return 0


if __name__ == "__main__":
    sys.exit(main())
