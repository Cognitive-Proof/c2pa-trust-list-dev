# Registry milestone

Use Python 3.13 and c2patool 0.27.22 on PATH. From the repository root run

```sh
python -m pip install -r integration/requirements.txt
python -m pytest -qs integration/registry_milestone.py
```

The test starts two HTTPS loopback registries and pins a fresh local directory signer. Each verification reads the signed JPEG with c2patool and checks its COSE ICA, did:jwk issuer signature, C2PA assertion references and issuer-signed status list. The test resolves the status-list URL to a fixed local copy. The verifier currently implements the affiliation-only JPEG fixture profile.

The signed film and music JPEGs were generated with the CAWG Testfiles generator and its public test credentials. The manifest trust settings contain public test anchors. Film A and B model two approved registry revisions. Each transition has a detached Ed25519 approval covering its authority, issuer, scope, decision, times and mock review reference. Only the reviewer public keys are included. These test receipts stand in for authenticated GitHub review metadata. The exercise uses local TLS and signing keys and requires no cloud credentials.

The three JSON output records are the film verdict at grant, one second before cache expiry, and at expiry. They include the asset and directory hashes, sequence, scope and snapshot digest. A separate music asset from the same issuer exercises the negative control. The directory digest varies across runs because the endpoints and signer are ephemeral.
