# C2PA Trust List publishing pipeline: plan

Target repo: `Cognitive-Proof/c2pa-trust-list-dev` (private, currently empty). This is a test or dev setup.

## What the specs require

- **Format.** The C2PA Trust List and the C2PA TSA Trust List are **ETSI TS 119 602 "List of Trusted Entities" (LoTE) JSON**, constrained by `c2pa-org/conformance/schemas/trust-list/c2pa-trust-list-extensions.schema.json`.
  - `ServiceStatus` must be `http://c2pa.org/conformance/trust-list/trusted` or `.../untrusted`.
  - `ServiceHistory` records when an anchor was added or removed from trust.
  - Spec 2.3 needs this history for long-term validation: signatures that chain to an anchor that is no longer trusted can still validate.
- **Trust Model.** Spec section *Trust Model › Trust Lists* says each trust anchor configuration holds an X.509 cert with optional `notBefore`/`notAfter`. There are separate lists for claim-signing (EKU `1.3.6.1.4.1.62558.2.1`) and for TSAs.
- **Existing tooling.** `conformance/scripts/convert-pem-trust-list-to-602-json.py` (and its TSA twin) already turns a PEM bundle into LoTE JSON. We start from these scripts.
- **Certificate profiles.** Anchors should validate against the profiles in `conformance/schemas/cert-profiles/` (rootCA, intermediateCA, claimSigningIssuingCA, tsaIssuingCA).
- **Signing format.** ETSI 119 602 JSON lists are signed with **JAdES** (the ETSI JWS profile, TS 119 182-1). In practice that's a JWS with ES256 and an `x5c` header that carries the list-signing certificate.
- **Conformance Program.** It requires "tight access controls" and "high availability to relying parties". That maps to a protected branch plus HSM signing plus a CDN.

## Architecture

```
PR (add/remove CA)  ──review──▶  main
                                  │  GitHub Actions
                                  ▼
  1. build:    entries/*.yaml + certs/*.pem  ──▶  LoTE JSON (claim-signing + TSA)
  2. validate: JSON Schema (ETSI + C2PA ext), cert-profile checks, expiry/dup checks
  3. sign:     JAdES/JWS over the JSON, ES384 via Google Cloud KMS (HSM key)
               auth = Workload Identity Federation (no stored GCP keys)
  4. publish:  upload to GCS bucket (versioned path + "latest") ──▶ Cloud CDN
  5. verify:   fetch from CDN, verify signature against published signer cert
```

### Repo layout

```
entries/
  claim-signing/<ca-slug>.yaml    # TE name, address, URIs, status history
  tsa/<ca-slug>.yaml
certs/
  claim-signing/<ca-slug>/*.pem   # trust anchor certs
  tsa/<ca-slug>/*.pem
schemas/                          # vendored copy of conformance/schemas/trust-list (pinned commit)
trustlist/
  build.py      # entries + certs → LoTE JSON (adapted from conformance converter)
  validate.py   # schema + cert-profile + sanity checks
  sign.py       # JAdES compact/detached JWS via Cloud KMS asymmetricSign
  verify.py     # used in CI and by consumers
signer/
  list-signer.pem                 # public cert for the KMS key (x5c)
.github/workflows/
  pr.yml        # build + validate on every PR (no signing)
  publish.yml   # on push to main: build → validate → sign → upload → verify
  reissue.yml   # cron: re-sign with fresh ListIssueDateTime before NextUpdate
```

### Published outputs (per list)

| File | Purpose |
|---|---|
| `C2PA-TRUST-LIST.json` | unsigned LoTE (readability) |
| `C2PA-TRUST-LIST.jws` | signed JAdES (authoritative) |
| `C2PA-TRUST-LIST.pem` | legacy PEM bundle that c2pa-rs and other current validators consume |
| same three for `C2PA-TSA-TRUST-LIST.*` | |
| `list-signer.pem` | cert for verifying the signature |

Serve with CORS (`Access-Control-Allow-Origin: *`) and keep these exact file names. The C2PA Conformance Explorer (spec.c2pa.org/conformance-explorer) currently fetches them from `raw.githubusercontent.com/c2pa-org/conformance-public`, so it can switch to our URLs with no code change.

Path scheme: `/v1/latest/...` (short cache TTL) and `/v1/seq/<LoTESequenceNumber>/...` (immutable, long TTL).

## Google Cloud setup (one time)

1. Create a project such as `c2pa-trust-list-dev`.
2. In **Cloud KMS**, create key ring `trust-list` and key `list-signer`.
   - Purpose `ASYMMETRIC_SIGN`, algorithm `EC_SIGN_P256_SHA256`, **protection level `HSM`**.
   - For prod, consider `EXTERNAL`/Cloud HSM single-tenant, plus a key-rotation runbook.
3. Get the **signer certificate from SSL.com** (see *List-signing certificate* below).
   - The key is generated inside Cloud KMS and never leaves it.
   - We send SSL.com a CSR signed by the KMS key, plus Cloud HSM key attestation if they ask for it.
4. Set up **Workload Identity Federation**.
   - Create a pool and an OIDC provider for `token.actions.githubusercontent.com`.
   - Restrict it with `assertion.repository == 'Cognitive-Proof/c2pa-trust-list-dev' && assertion.ref == 'refs/heads/main'`.
5. Create **service accounts**:
   - `signer@`: `roles/cloudkms.signerVerifier` on that key only.
   - `publisher@`: `roles/storage.objectAdmin` on the bucket.
6. Create a **GCS bucket** with uniform access, public read, and object versioning on, then attach an HTTPS load balancer with **Cloud CDN** and a custom domain, e.g. `trust-dev.cognitiveproof.…`.
7. Turn on audit logs for KMS sign operations.

Store all of this as Terraform in `infra/` so prod can be reproduced.

## GitHub setup

- Branch protection on `main`: PR required, at least one review (CODEOWNERS), required status checks (`pr.yml`), no force-push, signed commits optional.
- GitHub **Environment `production`**, restricted to `main`. The sign and publish jobs run in it. Required reviewers aren't available for private repos on the org's Free plan, so for now the merge to `main` is the only gate.
- `permissions: id-token: write, contents: read` only on the publish job.
- No long-lived secrets. Only non-secret vars: WIF provider, service accounts, key resource name, bucket.
- Pin actions by SHA (`google-github-actions/auth`, `setup-gcloud`).

## List-signing certificate

**Decisions for this dev example:**
- **Self-signed certificate now; SSL.com later.** The production cert will come from SSL.com, but the dev repo uses a self-signed cert on the same KMS HSM key, so only the cert file changes when we swap.
- **Lifetime: 1 year** (`notAfter = notBefore + 365 days`).
- **Certificate profile / EKU: left open.** The dev cert carries `digitalSignature` key usage only, with no EKU or policy OID; add them once SSL.com's profile is known.
- **HSM attestation: out of scope.**

Steps:
1. **Key.** Create the Cloud KMS HSM key: `EC_SIGN_P384_SHA384` (JWS `ES384`), matching SSL.com's ECC P-384 C2PA root. Fall back to P-256/`ES256` if SSL.com's profile requires it.
2. **Self-signed dev cert.** A Python tool, `tools/devcert.py`, builds the certificate with `cryptography`. It signs the TBS bytes through KMS `asymmetricSign` and assembles the DER, so the private key never leaves the HSM.
   - Subject: `CN=C2PA Trust List Signer DEV, O=Cognitive Proof`.
   - Validity: 365 days. Key usage: `digitalSignature`, with `basicConstraints CA:false`.
   - Output goes to `signer/list-signer.pem` (public; committed).
3. **Later, SSL.com.** Generate a CSR from the same tool with the same KMS key, have SSL.com issue the cert, and replace `signer/list-signer.pem` plus the chain. The JWS `x5c` header then carries signer cert + intermediate.
4. **Consumers verify.**
   - Dev: the JWS signature against the pinned self-signed cert.
   - Later: the `x5c` chain up to the SSL.com root, plus the profile/EKU once decided.
5. **Avoid circular trust.** The signer cert or root is pinned *out of band*: README, docs, validator config. Never trust it just because it appears inside the list. This matters more once SSL.com issues it, because SSL.com's C2PA roots are themselves entries on the list.
6. **Rotation.** The cert expires yearly.
   - The publish workflow fails if the signer cert has less than 30 days left, and the re-issue cron alerts at 60 days.
   - Renewal: new cert (same or new KMS key version); keep the old cert published alongside during overlap.

## Signing detail

1. Canonical payload: the LoTE JSON bytes exactly as published.
2. JWS protected header: `{"alg":"ES384","typ":"JOSE","x5c":[signer cert],"sigT":<ISO time>, ...}`. Check the exact JAdES header set against ETSI TS 119 182-1 and 119 602 Annex.
3. Compute `SHA-384(base64url(header) + "." + base64url(payload))` and call KMS `asymmetricSign` with the digest. KMS returns a DER ECDSA signature; convert it to raw r||s (96 bytes for P-384) for JWS.
4. Emit `C2PA-TRUST-LIST.jws` (compact serialization).
5. Verify in the same job with the public key before upload.
6. Increment `LoTESequenceNumber` from the last published value, which is read from the bucket's `latest` so the number is monotonic even across reruns. Set `ListIssueDateTime`, and set `NextUpdate` to issue time + N days.

## Milestones

1. **Scaffold. Done (local).** Repo layout, vendored schemas, `trustlist/build.py` and `trustlist/validate.py`, throwaway test CA entries, tests, `pr.yml`.
2. **GCP infra. Done.** Terraform for KMS HSM key, WIF, service accounts, bucket, and CDN. Manual test of `gcloud kms asymmetric-sign`. Generate the 1-year self-signed dev signer cert with `tools/devcert.py`.
3. **Signing. Done.** `sign.py` and `verify.py`, with unit tests that verify against `cryptography` and a JOSE library.
4. **Publish workflow. Done.** Push to main produces a signed list on the CDN, followed by post-publish verification.
5. **Re-issue cron and monitoring. Done.** Scheduled re-sign before `NextUpdate`, plus an alert if the CDN copy is stale or fails to verify.
6. **Consumer check. Done.** Point c2patool/c2pa-rs at the published PEM, verify the JWS with a stock JOSE library, and write consumer docs in the README.

## Open questions for C2PA

1. **Signature format.** Should it be JAdES compact, JAdES detached, or enveloped? Do they also want a detached `.sig` over the PEM?
2. **Signer cert.** SSL.com issues it for production; the dev repo is self-signed, 1-year lifetime, and HSM attestation is out of scope. Still open: SSL.com's certificate profile/EKU and which root it chains to.
3. **CDN and domain.** Is Cloud CDN on GCS fine, or do they prefer Cloudflare or another CDN in front? Which domain?
4. **Cadence.** What `NextUpdate` interval (30 days?), and are both lists (claim-signing and TSA) in scope now?
5. **Conforming Products List.** Should the CPL (`conforming-products-list.json`) be signed and published through the same pipeline?
6. **Source of truth.** Should this repo hold CA metadata directly, or ingest from `conformance-public`?
