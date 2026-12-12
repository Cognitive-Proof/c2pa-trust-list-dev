# Registry milestone

Use Python 3.13 and c2patool 0.27.22 on PATH. From the repository root run

```sh
python -m pip install -r integration/requirements.txt
python -m pytest -qs integration/registry_milestone.py
```

The test starts two HTTPS loopback registries and pins a fresh local directory signer. Each verification reads the signed JPEG with c2patool and checks its COSE ICA, did:jwk issuer signature, C2PA assertion references and issuer-signed status list. The test resolves the status-list URL to a fixed local copy. The verifier currently implements the affiliation-only JPEG fixture profile.

The signed film and music JPEGs were generated with the CAWG Testfiles generator and its public test credentials. The manifest trust settings contain public test anchors. Film A and B model two approved registry revisions. Each transition has a detached Ed25519 approval covering its authority, issuer, scope, decision, times and mock review reference. Only the reviewer public keys are included. These test receipts stand in for authenticated GitHub review metadata. The exercise uses local TLS and signing keys and requires no cloud credentials.

The three JSON output records are the film verdict at grant, one second before cache expiry, and at expiry. They include the asset and directory hashes, sequence, scope and snapshot digest. A separate music asset from the same issuer exercises the negative control. The directory digest varies across runs because the endpoints and signer are ephemeral.

## Cloud Run milestone

The film and music services run in `trust-list-c2pa-dev/us-central1` with authenticated invocation. Both use the same container. Build the Linux amd64 image from the repository root with `integration/cloud/Dockerfile`. The container reads `SECTOR` and `SNAPSHOT` on startup. Film snapshot B first loads A and then verifies B's predecessor and signed history.

To repeat the milestone in this test project, deploy film with `SECTOR=film,SNAPSHOT=film-A` and music with `SECTOR=music,SNAPSHOT=music`. Resetting film to A reauthorizes the fixture issuer. Run the following with a gcloud user authorized to invoke both services and update film.

```sh
python -m integration.cloud_milestone --project trust-list-c2pa-dev --region us-central1
```

The runner discovers the service URLs, signs a run-specific directory locally, verifies the film grant and music denial, deploys B through a new film revision and checks the warm film cache. It waits for the real five-minute expiry before verifying the original JPEG again. The signed status list is the same local fixture used in the loopback test. A five-second response-clock tolerance accommodates small differences between machines. Cache lifetime is capped from the earlier of request start and server evaluation time.
