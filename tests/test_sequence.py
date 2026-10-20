import json
from urllib.parse import parse_qs, urlparse

from trustlist.sequence import next_sequence

NAMES = ["C2PA-TRUST-LIST", "C2PA-TSA-TRUST-LIST"]
BASE = "https://storage.googleapis.com/b"


def fake_bucket(seq_dirs: list[int], latest: int | None, page_size: int = 2):
    """Simulates the public GCS listing (paginated) and the latest/*.json files."""
    prefixes = [f"v1/seq/{n}/" for n in sorted(seq_dirs)]

    def get(url: str):
        if url.startswith(f"{BASE}/v1/latest/"):
            if latest is None:
                return None
            return json.loads(json.dumps({"LoTE": {"ListAndSchemeInformation": {"LoTESequenceNumber": latest}}}))
        q = parse_qs(urlparse(url).query)
        start = int(q.get("pageToken", ["0"])[0])
        page = {"prefixes": prefixes[start : start + page_size]}
        if start + page_size < len(prefixes):
            page["nextPageToken"] = str(start + page_size)
        return page

    return get


def test_first_publish():
    assert next_sequence("b", "v1", BASE, NAMES, fake_bucket([], None)) == 1


def test_normal_increment():
    assert next_sequence("b", "v1", BASE, NAMES, fake_bucket([1, 2, 3, 4, 5], 5)) == 6


def test_partial_upload_is_skipped_not_reused():
    """Reviewer repro: seq/6/ partly uploaded while latest/ still says 5 must not yield 6 again."""
    assert next_sequence("b", "v1", BASE, NAMES, fake_bucket([1, 2, 3, 4, 5, 6], 5)) == 7


def test_pagination_and_numeric_order():
    dirs = [1, 2, 9, 10, 11]  # "11" sorts before "9" as text
    assert next_sequence("b", "v1", BASE, NAMES, fake_bucket(dirs, 11, page_size=2)) == 12


def test_latest_ahead_of_listing_still_counts():
    assert next_sequence("b", "v1", BASE, NAMES, fake_bucket([1, 2], 4)) == 5
