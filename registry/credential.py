"""Verify the milestone profile: C2PA JPEG, COSE Ed25519 ICA, did:jwk and a VC-JWT status list."""
import base64
import datetime as dt
import gzip
import json
import subprocess

import cbor2
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from trustlist.jades import b64url_decode


def require(condition, message):
    if not condition:
        raise ValueError(message)


def instant(value):
    result = dt.datetime.fromisoformat(value)
    require(result.tzinfo is not None, "timestamp needs a timezone")
    return result


def issuer_key(did):
    require(did.startswith("did:jwk:"), "unsupported issuer DID")
    jwk = json.loads(b64url_decode(did.removeprefix("did:jwk:")))
    require((jwk["kty"], jwk["crv"]) == ("OKP", "Ed25519"), "unsupported issuer key")
    require(jwk.get("use", "sig") == "sig", "issuer key cannot sign")
    return Ed25519PublicKey.from_public_bytes(b64url_decode(jwk["x"]))


def check_status(vc, fetch, now):
    entry = vc["credentialStatus"]
    url = entry["statusListCredential"]
    require(entry["type"] == "BitstringStatusListEntry" and entry["statusPurpose"] == "revocation", "unsupported status entry")
    header, payload, signature = fetch(url).strip().split(".")
    protected = json.loads(b64url_decode(header))
    require(protected == {"alg": "EdDSA", "typ": "vc+jwt"}, "unsupported status list proof")
    issuer_key(vc["issuer"]).verify(b64url_decode(signature), f"{header}.{payload}".encode())
    listing = json.loads(b64url_decode(payload))
    require(listing["issuer"] == vc["issuer"] and listing["id"] == url, "wrong status list")
    require("BitstringStatusListCredential" in listing["type"] and instant(listing["validFrom"]) <= now, "invalid status list")
    if "validUntil" in listing:
        require(now < instant(listing["validUntil"]), "expired status list")
    subject = listing["credentialSubject"]
    require(subject["type"] == "BitstringStatusList" and subject["statusPurpose"] == "revocation", "wrong status purpose")
    encoded = subject["encodedList"]
    require(encoded.startswith("u"), "expected base64url multibase list")
    bits = gzip.decompress(b64url_decode(encoded[1:]))
    index = int(entry["statusListIndex"])
    require(len(bits) >= 16384 and 0 <= index < len(bits) * 8, "invalid status list index or size")
    require(not bits[index // 8] & (0x80 >> (index % 8)), "cawg.ica.credential.revoked")


def read_asset(path, settings, fetch_status, now):
    report = json.loads(subprocess.check_output(["c2patool", str(path), "--settings", str(settings), "--detailed"]))
    validation = report["validation_results"]["activeManifest"]
    require(not validation["failure"], f"C2PA validation failed: {validation['failure']}")
    success = {item["code"] for item in validation["success"]}
    require({"claimSignature.validated", "assertion.dataHash.match"} <= success, "missing C2PA validation")
    manifest = report["manifests"][report["active_manifest"]]
    assertion = manifest["assertion_store"]["cawg.identity"]
    binding = assertion["signer_payload"]
    require(binding["sig_type"] == "cawg.identity_claims_aggregation", "wrong identity assertion")
    cose = cbor2.loads(base64.b64decode(assertion["signature"], validate=True))
    require(isinstance(cose, cbor2.CBORTag) and cose.tag == 18, "expected COSE_Sign1")
    protected, _, payload, signature = cose.value
    require(cbor2.loads(protected) == {1: -8, 3: "application/vc"}, "unsupported ICA protected header")
    vc = json.loads(payload)
    issuer_key(vc["issuer"]).verify(signature, cbor2.dumps(["Signature1", protected, b"", payload]))
    require(vc["@context"][0] == "https://www.w3.org/ns/credentials/v2" and
            {"VerifiableCredential", "IdentityClaimsAggregationCredential"} <= set(vc["type"]), "wrong VC profile")
    require(instant(vc["validFrom"]) <= now, "ICA not yet valid")
    if "validUntil" in vc:
        require(now < instant(vc["validUntil"]), "ICA expired")
    subject = vc["credentialSubject"]
    require(subject["c2paAsset"] == binding, "ICA signer payload mismatch")
    refs = binding["referenced_assertions"]
    claim = manifest["claim"]
    require(all(ref in claim["created_assertions"] + claim["gathered_assertions"] for ref in refs)
            and any(ref["url"] == "self#jumbf=c2pa.assertions/c2pa.hash.data" for ref in refs), "invalid assertion binding")
    check_status(vc, fetch_status, now)
    identities = subject["verifiedIdentities"]
    require(identities and all(i["type"] == "cawg.affiliation" and i["provider"]["name"] for i in identities),
            "milestone accepts affiliation-only ICAs")
    for item in identities:
        instant(item["verifiedAt"])
    return vc["issuer"], identities
