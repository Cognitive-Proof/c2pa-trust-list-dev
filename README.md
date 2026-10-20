# C2PA Trust List (dev)

Development/test pipeline for publishing the C2PA Trust List and C2PA TSA Trust List as signed
ETSI TS 119 602 JSON. See [PLAN.md](PLAN.md) for the full design.

**Status:** milestone 1, source data, build and validation. Signing (Cloud KMS HSM) and CDN
publishing are not wired up yet. All entries are throwaway test CAs.

## Layout

```
config/lists.yaml          scheme operator details, list names, NextUpdate interval
entries/<list>/*.yaml      one file per trusted entity (schema: schemas/entry.schema.json)
certs/<list>/<entity>/     trust anchor certificates (PEM, one per file)
schemas/trust-list/        vendored from c2pa-org/conformance (see SOURCE)
trustlist/                 build + validate code
tools/make_test_ca.py      generates throwaway test CA certs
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

## What validation checks

- Entries against `schemas/entry.schema.json`.
- Certificates: parse, CA with `keyCertSign`, not expired while trusted (warns within 90 days), no duplicates within a list, every PEM file referenced, and each file inside its own list's directory.
- Status history: starts `trusted`, strictly increasing time, no repeated status.
- Built JSON against the ETSI TS 119 602 schema plus the C2PA extension. The `ServiceStatus` URIs are checked in code as well, because the extension schema nests that constraint one level too deep and never applies it.

Not yet checked: the C2PA certificate profiles in `c2pa-org/conformance/docs/cert-profiles`. They
validate a JSON dump of the certificate whose generator tool isn't published in that repo.
