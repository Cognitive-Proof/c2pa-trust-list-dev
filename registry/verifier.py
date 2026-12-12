"""Testnet verification of the milestone affiliation profile."""
import datetime as dt
import hashlib
import json
import urllib.request

from trustlist import jades
from .credential import instant, read_asset, require


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class Verifier:
    def __init__(self, directory_jws, pin, manifest_settings, tls, fetch_status, *, registry_headers=None, clock=None, max_clock_skew=dt.timedelta(0)):
        self.directory_jws = directory_jws
        self.pin = pin
        self.manifest_settings = manifest_settings
        self.opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=tls), NoRedirect())
        self.registry_headers = registry_headers
        self.clock = clock
        self.max_clock_skew = max_clock_skew
        self.fetch_status = fetch_status
        self.cache = {}

    def verify(self, asset, now):
        issuer, identities = read_asset(asset, self.manifest_settings, self.fetch_status, now)
        verified = jades.verify(self.directory_jws, self.pin, at=now)
        directory = json.loads(verified.payload)
        require(directory["type"] == "cawg.testnet.directory" and verified.signing_time <= now
                and now < instant(directory["NextUpdate"]), "invalid directory")
        digest = hashlib.sha256(self.directory_jws.encode()).hexdigest()
        entries = []
        for index, identity in enumerate(identities):
            provider = identity["provider"].get("id")
            scope = directory["affiliations"].get(provider)
            entry = {"index": index, "provider": provider}
            if not scope:
                entry.update(verdict="denied", code="testnet.scope.unmapped")
            else:
                authority = directory["authorities"][scope["authority_id"]]
                query = {"entity_id": issuer, "action": "issue", **scope}
                require(query["resource"] in authority["issue"], "unrecognized resource")
                key = (digest, scope["authority_id"], issuer, "issue", scope["resource"])
                cached = self.cache.get(key)
                hit = cached is not None and now < cached[0]
                entry.update(query, cache="hit" if hit else "miss")
                try:
                    if hit:
                        answer = cached[1]
                    else:
                        endpoint = authority["endpoint"]
                        require(endpoint.startswith("https://"), "expected HTTPS registry")
                        request = urllib.request.Request(endpoint, data=json.dumps(query).encode(),
                                                         headers={"Content-Type": "application/json"})
                        if self.registry_headers:
                            for name, value in self.registry_headers(endpoint).items():
                                request.add_unredirected_header(name, value)
                        with self.opener.open(request, timeout=directory["timeout"]) as response:
                            require(response.url == endpoint, "unexpected endpoint")
                            answer = json.load(response)
                        require(all(answer[k] == v for k, v in query.items()) and type(answer["authorized"]) is bool,
                                "invalid TRQP response")
                        evaluated = instant(answer["time_evaluated"])
                        expiry = min(instant(directory["NextUpdate"]), min(evaluated, now) + dt.timedelta(seconds=directory["ttl"]))
                        received = self.clock() if self.clock else now
                        require(evaluated <= received + self.max_clock_skew and received < expiry and answer["message"], "invalid evaluation time or revision")
                        self.cache[key] = expiry, answer
                    entry.update(revision=answer["message"], evaluated=answer["time_evaluated"],
                                 verdict="authorized" if answer["authorized"] else "denied")
                    if not answer["authorized"]:
                        entry["code"] = "testnet.authorization.denied"
                except (OSError, ValueError, KeyError, TypeError):
                    entry.update(verdict="indeterminate", code="testnet.authorization.unavailable")
            entries.append(entry)
        verdicts = {entry["verdict"] for entry in entries}
        verdict = "denied" if "denied" in verdicts else "indeterminate" if "indeterminate" in verdicts else "authorized"
        return {"asset_sha256": hashlib.sha256(asset.read_bytes()).hexdigest(), "directory_sha256": digest,
                "sequence": directory["sequence"], "verified_at": now.isoformat(), "entries": entries,
                "signature": "valid", "binding": "valid", "status": "clear", "verdict": verdict,
                "ica_code": "cawg.ica.credential_valid" if verdict == "authorized" else "cawg.ica.untrusted_issuer"}
