"""Verify a live Cloud Run milestone and advance the film service from A to B."""
import argparse
import datetime as dt
import hashlib
import json
import ssl
import subprocess
import time

import certifi

from integration.registry_milestone import FIXTURES, certificate
from registry.verifier import Verifier
from trustlist import jades


def utcnow():
    return dt.datetime.now(dt.timezone.utc)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project", required=True)
    parser.add_argument("--region", default="us-central1")
    args = parser.parse_args()
    target = ["--project", args.project, "--region", args.region]
    directory = {"type": "cawg.testnet.directory", "sequence": 1, "NextUpdate": (utcnow() + dt.timedelta(hours=1)).isoformat(),
                 "ttl": 300, "timeout": 30, "affiliations": {}, "authorities": {}}
    endpoints = set()
    for sector in ("film", "music"):
        service = f"cawg-{sector}-registry"
        base = subprocess.check_output(["gcloud", "run", "services", "describe", service, *target,
                                        "--format=value(status.url)"], text=True).strip()
        if not base.startswith("https://") or not base.endswith(".run.app"):
            raise ValueError(f"unexpected Cloud Run URL for {service}")
        endpoint = base + "/authorization"
        endpoints.add(endpoint)
        authority = f"did:example:{sector}"
        resource = f"{sector}.affiliation"
        directory["affiliations"][f"https://{sector}.example"] = {"authority_id": authority, "resource": resource}
        directory["authorities"][authority] = {"issue": [resource], "endpoint": endpoint}
    token = subprocess.check_output(["gcloud", "auth", "print-identity-token"], text=True).strip()

    def headers(endpoint):
        if endpoint not in endpoints:
            raise ValueError("unknown registry endpoint")
        return {"Authorization": "Bearer " + token}

    def status(url):
        if url != "https://status.test/list":
            raise ValueError("unknown status list")
        return (FIXTURES / "status.jwt").read_text()

    signing_key, pin = certificate("directory.test")
    signed = jades.sign(json.dumps(directory).encode(), pin, jades.LocalSigner(signing_key), utcnow())
    verifier = Verifier(signed, pin, FIXTURES / "manifest-settings.json", ssl.create_default_context(cafile=certifi.where()),
                        status, registry_headers=headers, clock=utcnow, max_clock_skew=dt.timedelta(seconds=5))

    def check(sector, revision, verdict, cache):
        result = verifier.verify(FIXTURES / f"{sector}.jpg", utcnow())
        print(json.dumps(result, sort_keys=True), flush=True)
        entry = result["entries"][0]
        assert result["verdict"] == verdict and entry["cache"] == cache
        assert entry["revision"] == hashlib.sha256((FIXTURES / f"{revision}.json").read_bytes()).hexdigest()
        assert (result["signature"], result["binding"], result["status"]) == ("valid", "valid", "clear")
        return result

    before = check("film", "film-A", "authorized", "miss")
    music = check("music", "music", "denied", "miss")
    assert music["entries"][0]["entity_id"] == before["entries"][0]["entity_id"]
    subprocess.run(["gcloud", "run", "services", "update", "cawg-film-registry", *target,
                    "--update-env-vars=SNAPSHOT=film-B", "--quiet"], check=True)
    warm = check("film", "film-A", "authorized", "hit")
    expires = min(dt.datetime.fromisoformat(before["entries"][0]["evaluated"]), dt.datetime.fromisoformat(before["verified_at"])) + dt.timedelta(seconds=directory["ttl"])
    time.sleep(max(0, (expires - utcnow()).total_seconds()))
    after = check("film", "film-B", "denied", "miss")
    for key in ("asset_sha256", "directory_sha256", "sequence"):
        assert before[key] == warm[key] == after[key]
    assert before["ica_code"] == "cawg.ica.credential_valid" and after["ica_code"] == "cawg.ica.untrusted_issuer"
    assert after["entries"][0]["code"] == "testnet.authorization.denied"


if __name__ == "__main__":
    main()
