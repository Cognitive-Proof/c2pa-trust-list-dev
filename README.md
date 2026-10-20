# C2PA Trust List (dev)

Development/test pipeline for publishing the C2PA Trust List and C2PA TSA Trust List as signed
ETSI TS 119 602 JSON. See [PLAN.md](PLAN.md) for the full design.

**Status:** all six plan milestones are done: build and validation, GCP infrastructure, KMS HSM
signing, publish on push to `main`, scheduled re-issue and monitoring, and consumer verification.

**Using the lists?** See [docs/CONSUMERS.md](docs/CONSUMERS.md). All entries are
throwaway test CAs.

## Layout

```
config/lists.yaml          scheme operator details, list names, NextUpdate interval
entries/<list>/*.yaml      one file per trusted entity (schema: schemas/entry.schema.json)
certs/<list>/<entity>/     trust anchor certificates (PEM, one per file)
schemas/trust-list/        vendored from c2pa-org/conformance (see SOURCE)
trustlist/                 build, validate, sign (JAdES/JWS via KMS) and verify
tools/make_test_ca.py      generates throwaway test CA certs (--keep-key for e2e checks)
tools/make_test_signer.py  issues a test C2PA claim-signing cert under a CA whose key you hold
docs/                      consumer guide and a Node (jose) verification example
tools/devcert.py           creates the self-signed dev signer cert via Cloud KMS
signer/list-signer.pem     list-signing certificate (public); pin this to verify signatures
infra/                     Terraform: KMS HSM key, GitHub OIDC federation, service accounts, bucket
```

`<list>` is `claim-signing` (C2PA Trust List) or `tsa` (C2PA TSA Trust List).

## Adding or removing a CA

1. Put the certificate at `certs/<list>/<entity>/<name>.pem`.
2. Add or edit `entries/<list>/<entity>.yaml`:

   ```yaml
   name: Example CA
   info_uri: https://example.com/c2pa
   contact: mailto:pki@example.com
   address: { street: 1 Example Street, locality: Springfield, country: US }
   services:
     - cert: certs/claim-signing/example-ca/root-g1.pem
       status_history:            # oldest first; last item is the current status
         - status: trusted
           since: "2026-10-20T00:00:00Z"
   ```

3. To remove trust, **append** `- status: untrusted` with a `since` time. Do not delete the entry:
   the history is needed for long-term validation of older signatures.
4. Open a PR. CI builds the lists and validates them.

## Running locally

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
```

```bash
.venv/bin/python -m trustlist.build --out dist --sequence 1
```

```bash
.venv/bin/python -m trustlist.validate --dist dist
```

```bash
.venv/bin/python -m pytest -q
```

## Outputs

| File | Contents |
|---|---|
| `C2PA-TRUST-LIST.json` | ETSI TS 119 602 LoTE, all entries including history |
| `C2PA-TRUST-LIST.pem` | currently trusted anchors only (legacy format, same layout as conformance-public) |
| `C2PA-TSA-TRUST-LIST.json` / `.pem` | same, for TSA anchors |

## Published lists

Pushing to `main` (changes under `entries/`, `certs/`, `config/`, `signer/`, `schemas/` or `trustlist/`)
runs [publish.yml](.github/workflows/publish.yml). It can also be run manually (*Run workflow*). It
does the following:
1. Takes the next `LoTESequenceNumber` (highest published + 1).
2. Builds and validates both lists.
3. Signs them with the KMS HSM key.
4. Uploads them.
5. Verifies the public copies.

| URL | Caching |
|---|---|
| `https://storage.googleapis.com/trust-list-c2pa-dev-lists/v1/latest/<file>` | 60 s |
| `https://storage.googleapis.com/trust-list-c2pa-dev-lists/v1/seq/<N>/<file>` | immutable, never overwritten |

Files: `C2PA-TRUST-LIST.{json,jws,pem}`, `C2PA-TSA-TRUST-LIST.{json,jws,pem}`, `list-signer.pem`.

Treat the payload inside the `.jws` as authoritative. During an upload, `latest/*.json` can briefly
lag its `.jws`. To check the published lists:

```bash
.venv/bin/python -m trustlist.verify --base-url https://storage.googleapis.com/trust-list-c2pa-dev-lists/v1/latest
```

## Re-issue and monitoring

- **Daily re-issue (06:17 UTC):** [publish.yml](.github/workflows/publish.yml) checks the published lists. It
  re-signs and republishes (new sequence number, same content) when any list has fewer than 10 days
  until `NextUpdate`, or is missing or fails to verify. With the 30-day `NextUpdate`, that's about
  every 20 days.
- **Monitor (every 6 hours, and after each publish):** [monitor.yml](.github/workflows/monitor.yml) uses only the
  public URL and the pinned cert. It fails if any of these is true:
  - a list doesn't verify;
  - `NextUpdate` is less than 7 days away (re-issue isn't working);
  - the signer cert has less than 60 days left (publishing refuses at 30).
- **On failure,** the run fails and GitHub emails you. The monitor also opens one issue labelled
  `monitor-alert`, or comments on it if it's already open. The issue closes itself when checks pass again.
- **Run checks by hand:** `python -m trustlist.monitor --base-url <url>`. Add `--reissue-due-days N` to get
  only the re-issue decision.

## Signing and verifying

```bash
.venv/bin/python -m trustlist.sign --dist dist --kms-key-version "$(terraform -chdir=infra output -raw kms_key_version)"
```

```bash
.venv/bin/python -m trustlist.verify --dist dist
```

With local user credentials, set `GOOGLE_CLOUD_QUOTA_PROJECT=trust-list-c2pa-dev` first.
`verify` also takes `--base-url` to check published copies.

Each list gets a `<basename>.jws`: a compact JWS (JAdES baseline B-B style) with an attached payload,
signed ES384 by the HSM key. The protected header is:

```json
{"alg":"ES384","typ":"jose","cty":"json","x5c":["<signer cert>"],"x5t#S256":"…","sigT":"2026-10-20T15:51:58Z","crit":["sigT"]}
```

Verification checks the following:
- `x5c[0]` is byte-identical to the **pinned** `signer/list-signer.pem`; trust comes from the pin, not from the header.
- `alg` is ES384, and `sigT` is the only critical header.
- The certificate is valid at `sigT` and now, and has `digitalSignature` key usage.
- The signature verifies.
- The `.json` next to the `.jws` is byte-identical to the signed payload.
- `NextUpdate` hasn't passed.

`sign` refuses to run if the signer cert has fewer than 30 days left, and it verifies each signature
before writing it.

**Notes for consumers using a stock JOSE library:**
- Register `sigT` as an understood critical header; a correct library rejects the token otherwise.
- Allow headers of about 1 KB, because `x5c` carries the certificate. joserfc's default limit is 512 bytes.

## What validation checks

- Entries against `schemas/entry.schema.json`.
- Certificates: parse, CA with `keyCertSign`, not expired while trusted (warns within 90 days), no duplicates within a list, every PEM file referenced, and each file inside its own list's directory.
- Status history: starts `trusted`, strictly increasing time, no repeated status.
- Built JSON against the ETSI TS 119 602 schema plus the C2PA extension. The `ServiceStatus` URIs are checked in code as well, because the extension schema nests that constraint one level too deep and never applies it.

Not yet checked: the C2PA certificate profiles in `c2pa-org/conformance/docs/cert-profiles`. They
validate a JSON dump of the certificate whose generator tool isn't published in that repo.

## List-signing certificate (dev)

`signer/list-signer.pem` is a **self-signed** certificate for the Cloud KMS HSM key
`projects/trust-list-c2pa-dev/locations/us/keyRings/trust-list/cryptoKeys/list-signer` (ECC P-384).

- Subject: `CN=C2PA Trust List Signer DEV, O=Cognitive Proof, C=US`
- Validity: 2026-10-20 to 2027-10-20 (1 year)
- SHA-256: `35:18:62:22:C9:10:45:B9:84:5D:0C:8A:FB:B6:85:AD:9A:36:CF:79:9B:62:DC:E5:44:8E:81:BC:67:11:21:E0`

The production certificate will be issued by SSL.com for the same kind of key.

## Infrastructure

```bash
terraform -chdir=infra init
```

```bash
terraform -chdir=infra plan
```

Project `trust-list-c2pa-dev` overrides the org's domain-restricted sharing policy, for this project
only, so the bucket can be public. The Terraform outputs are stored as `GCP_*` GitHub Actions
variables. GitHub can get credentials only for `main` of this repo running in the `production`
environment.

