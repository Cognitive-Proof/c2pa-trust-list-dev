# Consuming the C2PA trust lists (dev)

This guide is for validator authors and operators who want to use the dev C2PA Trust List and
C2PA TSA Trust List published by this repo.

> **Dev / test only.** Every entry is a throwaway test CA. Don't use these lists to make real trust
> decisions.

## Where the lists are

Base URL: `https://storage.googleapis.com/trust-list-c2pa-dev-lists/v1`

| Path | Use |
|---|---|
| `latest/<file>` | Current lists; cached up to 60 s |
| `seq/<N>/<file>` | Every published version, write-once, immutable |

| File | What it is | Signed? |
|---|---|---|
| `C2PA-TRUST-LIST.jws` | ETSI TS 119 602 list of claim-signing CA anchors, as a compact JWS (ES384, JAdES-style) | **Yes, authoritative** |
| `C2PA-TRUST-LIST.json` | Same payload, unwrapped, for reading | Covered by the `.jws` (byte-identical) |
| `C2PA-TRUST-LIST.pem` | Currently trusted anchors only, legacy PEM format | **No** |
| `C2PA-TSA-TRUST-LIST.{jws,json,pem}` | Same, for time-stamping CA anchors | as above |
| `list-signer.pem` | The list-signing certificate | n/a; pin it from this repo, see below |

The files are served with CORS (`Access-Control-Allow-Origin: *`) and use the same names as
`c2pa-org/conformance-public/trust-list/`.

## 1. Pin the list-signing certificate

Signatures are trusted because of a certificate you pin, never because of the certificate the JWS
carries in its header. Get the certificate from this repository, not from the bucket, and check its
fingerprint:

- Pin [`signer/list-signer.pem`](../signer/list-signer.pem).
- Subject: `CN=C2PA Trust List Signer DEV, O=Cognitive Proof, C=US`. The dev cert is self-signed; it will be issued by SSL.com later.
- Valid from 2026-10-20 to 2027-10-20.
- SHA-256: `35:18:62:22:C9:10:45:B9:84:5D:0C:8A:FB:B6:85:AD:9A:36:CF:79:9B:62:DC:E5:44:8E:81:BC:67:11:21:E0`

The private key is a Google Cloud KMS HSM key (ECC P-384) and has never been exported.

## 2. Verify, then use

A verifier **must** do all of the following:

1. Parse `<list>.jws` as a compact JWS. Accept only `alg: ES384`.
2. Treat `sigT` (JAdES claimed signing time) as understood, and reject any other entry in `crit`.
3. Require `x5c[0]` to be byte-identical to the pinned certificate, and `x5t#S256` to match it.
4. Check that the pinned certificate is valid at `sigT` and at the current time.
5. Verify the signature.
6. Use the **payload of the JWS** as the list. If you also fetch `<list>.json`, it must be byte-identical.
7. Reject the list if the current time is past `ListAndSchemeInformation.NextUpdate`.
8. Remember the highest `LoTESequenceNumber` you've accepted, and reject anything lower (rollback protection).

### Python (this repo)

```bash
python -m trustlist.verify --base-url https://storage.googleapis.com/trust-list-c2pa-dev-lists/v1/latest \
  --min-sequence 4 --write-pem anchors/
```

`--write-pem` writes `anchors/C2PA-TRUST-LIST.pem` and `anchors/C2PA-TSA-TRUST-LIST.pem`. They
contain the currently trusted anchors, taken **from the verified signed payload**.

### Node (stock `jose` library)

See [examples/verify.mjs](examples/verify.mjs):

```bash
cd docs/examples && npm install && node verify.mjs
```

The key call is:

```js
await compactVerify(jws, await importX509(pinnedPem, "ES384"), { algorithms: ["ES384"], crit: { sigT: true } });
```

Without `crit: { sigT: true }`, jose correctly rejects the list
(`Extension Header Parameter "sigT" is not recognized`).

### Other JOSE libraries

- Register `sigT` as an understood critical header parameter. A correct library rejects the token otherwise.
- Allow protected headers of about 1 KB, because `x5c` carries the certificate. Python `joserfc` defaults to 512 bytes; set `registry.max_header_length = 4096`.

## 3. Use with c2patool / c2pa-rs

c2patool and c2pa-rs take trust anchors as a PEM bundle. Give them a PEM **derived from the verified
JWS** (step 2, `--write-pem`), not the unsigned `.pem` from the bucket:

```bash
c2patool image.jpg trust --trust_anchors anchors/C2PA-TRUST-LIST.pem
```

In c2pa-rs, load the same PEM contents into the `trust.trust_anchors` setting.

Pointing `--trust_anchors` straight at `latest/C2PA-TRUST-LIST.pem` also works. However, that file
has no signature of its own: you would be trusting only HTTPS and the bucket.

### End-to-end check (2026-10-20, c2patool 0.27.22)

I issued a C2PA claim-signing certificate (EKU `1.3.6.1.4.1.62558.2.1` + `emailProtection`) under
**Example CA Gamma (TEST)**, which is on the dev list. I signed a PNG with it and validated it with
`c2patool <file> trust --trust_anchors <X>`:

| Trust anchors (`X`) | Result |
|---|---|
| c2patool defaults (none) | `Valid`, `signingCredential.untrusted` |
| official C2PA list (`conformance-public`), which doesn't include Gamma | `Valid`, `signingCredential.untrusted` |
| this repo's published `latest/C2PA-TRUST-LIST.pem` (sequence 4) | **`Trusted`, `signingCredential.trusted`** |
| PEM derived from the verified JWS (`verify --write-pem`) | **`Trusted`, `signingCredential.trusted`** |
| local build with Gamma marked `untrusted` | `Valid`, `signingCredential.untrusted` |

## 4. Refresh and caching

- Refresh at least daily. The lists are re-issued automatically before `NextUpdate` (currently about every 20 days, with `NextUpdate` at 30 days).
- Use `latest/` and honour its 60 s cache. To pin an exact version, use `seq/<N>/`.
- If a refresh fails, keep using the last verified list until its `NextUpdate`, then fail closed.

## 5. Limitations

- **PEM consumers lose history.** The PEM holds only anchors that are trusted *now*. When an anchor
  is removed, PEM-based validators stop trusting it for everything, including signatures made before
  the removal.

  The JSON keeps the full `ServiceHistory` with timestamps. Validators implementing the Content
  Credentials 2.3 long-term validation rules should use the JSON to decide whether an anchor was
  trusted when a signature (or its time-stamp) was made.
- **The TSA list isn't wired into c2patool.** `c2patool trust` takes only signer anchors. Validators
  that check TSA trust should load `C2PA-TSA-TRUST-LIST` separately.
- **The JAdES header profile is provisional.** The header set `{alg, typ, cty, x5c, x5t#S256, sigT, crit}`
  may change once C2PA confirms what ETSI TS 119 602 requires for JSON lists.
