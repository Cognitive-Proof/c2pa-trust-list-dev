# CAWG Testnet Trust Registry Plan

Dec 11, 2026 · @Matthew

A verifier trusts a credential's issuer for a scope only when the signed testnet directory names an authority for that scope and that authority's TRQP registry answers `authorized: true`. The registries and the directory work for any W3C credential type; each type plugs in as a credential profile, and the identity claims aggregation credential (ICA) from CAWG is the first. Each authority manages its own issuer records, the testnet operator manages only the directory, and individual credentials are revoked through their status lists. The first milestone is authorize → verify → withdraw → verify again with an ICA, with the issuer change made only in the film registry.



## What changes where

An issuer can be added or withdrawn without republishing the directory.

| Change | Where it happens | Example |
| --- | --- | --- |
| Add, suspend or withdraw an issuer's authorization | The authority's registry records, served over TRQP | The film registry withdraws an aggregator's authorization to issue ICAs for the film affiliation scope. |
| Add or remove an authority; change an endpoint, a recognized scope, the scope mapping or the cache lifetime | The signed testnet directory | The testnet operator adds a music registry or updates its endpoint URL. |
| Revoke an individual credential | The credential issuer's status list (`credentialStatus`, Bitstring Status List) | The aggregator revokes one ICA after finding an error in its membership claim. |

## 1. Registry records

Start with two mock authorities, one film and one music, each identified by a DID that serves as its TRQP `authority_id`. Records are the same for every credential type; each authority keeps one authorization record per issuer, action and scope:

| Field | Meaning |
| --- | --- |
| `authority_id` | The authority's DID |
| `entity_id` | The credential issuer's DID |
| `action` | What the issuer may do, as named by the credential profile, e.g. `issue` |
| `resource` | The TRQP resource identifier for the scope, as named by the credential profile |
| `status_history` | Append-only list of `authorized`, `suspended` or `withdrawn`, each with its effective time; a time may be in the future |
| Approval evidence on each status entry | Reviewer identity, approval time, pull request and merge revision, derived from the approved change when building the snapshot |

Records are append-only: a change adds a status entry, and CI rejects deleting a record or rewriting past entries. This is the same guard trust-list-c2pa uses for anchor history.

## 2. Credential profiles

A credential profile is how a credential type plugs into the testnet. The registries, directory, query and pipeline stay the same; each profile defines:

| A profile defines | Why |
| --- | --- |
| The credential type and its validation rules | The verifier checks the credential itself before asking any registry |
| The field that sets the scope, and a pinned table from its values to TRQP resources | The credential must never choose its own authorization scope; unknown values are denied without a query |
| The `action` and `resource` names | So authorities record authorizations in the same terms the verifier queries |
| Its result codes | Existing codes from the credential's own spec, plus the shared `testnet.*` codes |

To add a profile: write it down, add its scope table and resources to the directory, have authorities add records for it, and rerun tests 1, 2, 4 and 6 (section 6) with its credential.

### Profile 1: identity claims aggregation credential (ICA)

ICAs follow CAWG Identity Assertion 1.4, section 8.1:

- `type` includes `VerifiableCredential` and `IdentityClaimsAggregationCredential`.
- They are signed with COSE\_Sign1 (`sig_type` `cawg.identity_claims_aggregation`).
- The issuer is a DID whose key is in the DID document's `assertionMethod`; did:web is recommended.
- The spec allows VC Data Model 1.1 or 2.0. The testnet accepts 2.0 only.

**Scope field.** A `cawg.affiliation` entry has no field that names the organization. Its `provider.id` (should be present) and `provider.name` (must be present) identify the identity provider that attests the membership. The ICA profile therefore maps `provider.id` to a resource through its pinned table, and an unknown or missing `provider.id` is denied. The check answers: *may this aggregator issue affiliation claims attested by provider X?*

**Action and resources.** `issue`, with distinct resources for film affiliation and music affiliation.

**Affiliation decisions.** Evaluate every `cawg.affiliation` in `verifiedIdentities`. Report its original array index, provider ID when present, resolved scope, authority and decision. Other identity types undergo ordinary ICA validation and receive no affiliation grant. The affiliation profile requires at least one affiliation. Whole-credential testnet success requires successful ICA validation and a grant for every affiliation. A definitive failure takes precedence over an indeterminate result. Preserve every entry’s diagnostic in either case.

**Issuer trust.** For this milestone, scoped TRQP authorization supplies the verifier’s preconfigured issuer-trust policy. If trust cannot be established, emit `cawg.ica.untrusted_issuer` and withhold `cawg.ica.credential_valid`. The testnet result distinguishes an explicit denial from an inability to check. Signature, asset binding and credential status retain their own results.

## 3. The signed testnet directory

The directory tells verifiers which authority to ask for each scope, and how. It contains:

- A directory type identifier and a sequence number, so a verifier can tell it apart from any other signed list and reject an older release.
- Issue time and `NextUpdate`.
- For each authority: its `authority_id` DID, name, TRQP endpoint, and the scopes (action plus resource) it is recognized for.
- The credential profiles in use, each with its pinned scope table (for the ICA profile, `provider.id` → resource; see section 2).
- The cache lifetime for authorization answers, and the request time-out.

**Discovery.** TRQP recommends that an authority publish its endpoint in its DID document. For the testnet, the directory is authoritative and verifiers ignore DID-document endpoints, so that the endpoint move in test 3 has one clear source of truth.

**Signing.** The directory is a compact JWS (ES384) with the JAdES `iat` signing time. It is signed with its own Cloud KMS HSM key and certificate, never the C2PA list signer. Verifiers pin that certificate and reject a directory that fails the signature, has the wrong type, is past `NextUpdate`, or has a lower sequence number than one already accepted.

Persist the highest accepted sequence and its signed directory together in one atomic update. On restart, reverify the stored directory before use. Reject a different payload at the same sequence. After a failed refresh, use the last accepted directory only while the current time is strictly before its `NextUpdate`. Retain the sequence floor through expiry.

**Undo.** A mistake is corrected by publishing a higher-numbered release; published releases are never overwritten.

## 4. Reviewable updates

For the first testnet release, each mock authority's records live in version-controlled files and change only through pull requests.

**CI checks on every pull request:**

- Record schema, and no duplicate records for the same authority, issuer, action and resource.
- Every resource is a scope the directory recognizes for that authority.
- Effective times are valid RFC 3339; future times are allowed, unlike in trust-list-c2pa.
- History is only appended to, compared with the last published snapshot.

**Enforced reviews.** Protect the film and music record paths with their respective authority owners and the directory and ownership rules with the operator. Require current approvals covering every affected owner before merge, including both authorities for a cross-authority change. Generate approval evidence from reviewed PR metadata. Validate the exact merged snapshot before activation.

**Bootstrap and history.** Explicitly initialize each authority once. Thereafter require its last activated, integrity-verified snapshot as the predecessor. A missing, unreadable or invalid predecessor blocks activation. Check the full prior history prefix, including approval evidence. Require strictly increasing effective times per record and use the latest transition effective at evaluation time. Before the first effective grant, the decision is denied.

**Registry snapshots.** On merge, build a complete snapshot of the authority's records and load it atomically into that authority's TRQP service, so each request sees either the previous revision or the new one. The mock TRQP service still has to be built: it answers `POST /authorization` by evaluating the records as of `context.time`, or as of now when no time is given. Each testnet answer must carry the snapshot revision, for example in its `message`, to make test failures traceable.

Validate that each profile scope resolves to exactly one recognized authority before signing.

**Directory releases.** Use the trust-list-c2pa pipeline: validate, sign with the directory key, upload write-once to `seq/<N>/`, verify that release, and only then advance `latest/`. Fetch the numbered JWS over the public read path and verify its signature, type, sequence, payload and freshness. Promote that exact JWS as the single authoritative latest object with a generation precondition. A failed verification leaves the prior latest object in place. The reference workflow currently updates multiple latest objects before public verification.

## 5. Checks at verification time

For the first release, issuer authorization is checked when the asset or credential is verified. Once a withdrawal takes effect and cached answers expire, even a previously issued credential fails the testnet authorization check. Authorization as of issuance time (`context.time` set to the credential's issuance time) is a later test case.

**The query.** The verifier sends TRQP `POST /authorization` to the endpoint the directory gives for the scope:

- `entity_id`: the credential issuer's DID
- `authority_id`: the authority the directory names for the scope
- `action`: as named by the credential profile (`issue` for ICAs)
- `resource`: looked up in the profile's pinned scope table

**Response validation and caching.** Use HTTPS to the endpoint in the accepted directory. Require a schema-valid authorization response, including a Boolean decision, valid `time_evaluated` and exact equality of all four identifiers with the request. The mock service includes its snapshot revision for diagnostics. Cache validated Boolean answers by directory identity and revision plus the four query identifiers. For current-time queries, expire each answer at the earlier of the evaluation time plus the configured TTL and the directory’s `NextUpdate`. Accepting a new directory immediately invalidates prior answers. Historical queries, when introduced, require a separate time-qualified cache policy. Errors are never cached.

**Verdicts and diagnostics.** A required check with no usable answer yields an indeterminate testnet verdict unless another required check definitively fails. Both outcomes preclude success. The following shared diagnostic names are proposed testnet policy.

| Observation | Testnet outcome | ICA consequence |
| --- | --- | --- |
| Valid matching answer with `authorized: true` | Entry authorized | Continue evaluating remaining checks |
| Valid matching answer with `authorized: false` | Denied, `testnet.authorization.denied` | Issuer trust fails |
| Unknown or missing provider ID | Denied, `testnet.scope.unmapped`, no query for this entry | Issuer trust fails |
| 404 with the mock service’s documented unknown-entity problem type | Denied, `testnet.authorization.denied` | Issuer trust fails |
| Other 404, wrong response tuple, invalid body, timeout or server failure | Indeterminate, `testnet.authorization.unavailable` | Issuer trust could not be established |
| No usable signed directory | Indeterminate, `testnet.directory.unavailable` | Issuer trust could not be established |
| Credential revoked | Failed, `testnet.credential.revoked` | Emit `cawg.ica.credential.revoked` and stop |
| Required status list unreachable | Indeterminate, `testnet.revocation.unavailable` | Emit `cawg.ica.revocation.unavailable` |

The mock registry assigns distinct Problem Details types for unknown entity, authority, action and resource. Interpret a generic 404 as indeterminate. In all issuer-trust failure or uncertainty cases, apply the ICA issuer-trust rule in section 2.

## 6. End-to-end tests

### First milestone — withdraw authorization for the same signed asset

1. **Authorize and verify.** Use one signed asset with a film-only ICA, a controlled clock, a valid status list and a signed directory with a known TTL. Activate film snapshot A granting the issuer the film scope. Run the verifier from the signed asset through the live mock endpoint. Require passing ICA signature, asset binding, credential status, scoped authorization and overall verdict. Confirm the positive cache entry. A separate music-only control from the same issuer is denied.
2. **Withdraw and verify again.** Append a withdrawal through the film authority’s review path and activate snapshot B. Keep the asset, status list, music snapshot and signed directory fixed. Exercise the warm cache before expiry, then advance the clock to the expiry boundary. Require a fresh film query returning false from B, a denied overall verdict, `testnet.authorization.denied` and `cawg.ica.untrusted_issuer`. Signature, binding and status still pass. Capture the asset and directory SHA-256 hashes, directory sequence, evaluation time, authority, scope, snapshot revision, cache hit or miss and verdict for each run. A and B are the only film snapshots needed.

### Additional acceptance tests

3. **Directory change with a warm grant.** Prime a positive music answer. Move the endpoint in a higher directory sequence and verify immediately. Require a query to the new endpoint. Repeat with a scope remap and with authority removal. The old grant must never authorize the entry after the new directory is accepted.
4. **Credential revocation.** Revoke one ICA while the issuer remains authorized. Require a failed verdict and the credential-revoked codes. A second ICA from that issuer with a clear status bit still passes.
5. **Registry failure and recovery.** With an empty or expired cache, take the registry offline. Require an indeterminate verdict, the unavailable diagnostic and no ICA success. Restore the registry and require immediate recovery. Exercise a typed unknown-entity 404, other typed and generic 404s, malformed responses, and mismatches in each echoed identifier. Only the explicit unknown-entity case yields a denial among these errors.
6. **Scope and aggregation.** For an unknown or missing provider ID, assert zero queries for that entry and the unmapped diagnostic. Sign two fixtures containing the same film and music affiliations in opposite orders. With film granted and music denied, both yield the same denied overall verdict and the same per-provider decisions at their respective indices. With both authorized, both pass.
7. **Persistent rollback and expiry.** Accept N then N+1, restart the verifier and serve N. Reject N. Also reject a tampered, expired, wrong-type, wrong-key or conflicting same-sequence candidate. Continue with stored N+1 only before its expiry. At its `NextUpdate`, require an indeterminate verdict even with a previously cached grant. Preserve the sequence floor across another restart.
8. **Future transition.** Query before and at the effective time of a scheduled grant with a cold cache each time. Expect false then true. Separately prime a negative answer before the transition and require the grant to be visible by cache expiry.
9. **Authority ownership and history.** A film-only approval cannot activate music changes. A change spanning both authorities needs both approvals. Verify per-transition provenance and reject deletion, history rewrites and missing or corrupt predecessors after bootstrap. The previous snapshot remains active.
10. **Release promotion.** Interrupt an upload and fail public verification of a numbered release. In each case the previous latest JWS remains consumable. Retry with a fresh sequence, verify publicly, promote and compare the bytes served by latest with the verified numbered JWS.

Every additional credential profile repeats tests 1, 2, 4 and 6 with profile-specific fixtures and aggregation rules. The remaining tests cover shared machinery.

## Reuse from trust-list-c2pa

The signing, publishing and verification code carries over; the C2PA list format does not. Develop the registry on `main` in `Cognitive-Proof/c2pa-trust-list-dev`. The `C2PA-Version` branch preserves the original C2PA implementation. Reuse the signing and publication components with a separate directory key and certificate.

| Carries over | Replace or add |
| --- | --- |
| Cloud KMS HSM signing, keyless GitHub sign-in (Workload Identity Federation), separate signer and publisher accounts | A separate signing key and certificate for the directory |
| Compact JWS with `iat`, pinned-certificate verification, the list-identity check (adapted to the directory type) | The ETSI TS 119 602 builder and schemas, C2PA status URIs, entry schema, PEM output and c2patool test |
| Sequence allocation, write-once `seq/<N>/`, caller-supplied sequence floor, `NextUpdate` re-issue, the independent monitor | Persist the verifier’s sequence floor. Authorities may leave the directory, so history lives in the numbered releases, not in a never-delete rule |
| Append-only history guard | Applied to the registry records instead of to C2PA anchors |
| — | The mock TRQP service, the verifier's authorization step, and verify-before-advancing `latest/` |

## Milestone defaults and remaining choices

| # | Decision | Proposed default |
| --- | --- | --- |
| 1 | Which field sets the scope, per profile | ICA: `cawg.affiliation` `provider.id`, through the pinned table |
| 2 | Directory or DID-document endpoint discovery | Directory is authoritative; DID-document endpoints ignored |
| 3 | Mock registry problem type identifiers | Assign stable URIs for the four documented cases in section 5 |
| 4 | Cache lifetime for authorization answers | A short fixed value set in the directory, e.g. 5 minutes |
| 5 | Whether registry answers need more than HTTPS | HTTPS only for the testnet; signed snapshots later if needed |
| 6 | Names of the shared result codes | The `testnet.*` names in section 5 |
| 7 | Repository visibility | Public, so pull-request reviews can be required on the Free plan |
| 8 | Accept VC Data Model 1.1 ICAs as well as 2.0 | 2.0 only |
| 9 | Which credential type becomes profile 2, and when | Chosen after the ICA milestone passes |
| 10 | Live TRQP registries, or signed per-authority lists | TRQP, for withdrawals within the cache lifetime; signed lists are simpler and work offline but only update when verifiers refresh |

## Sources

- [CAWG Identity Assertion 1.4](https://cawg.io/identity/1.4/) (DIF Ratified Specification, 09 December 2026): section 8.1, identity claims aggregation, including verified identity types, credential status and the `cawg.ica.*` status codes
- [ToIP Trust Registry Query Protocol v2.0](https://trustoverip.github.io/tswg-trust-registry-protocol/approved/) (ToIP Approved Deliverable): authorization and recognition queries, identifiers and discovery
- trust-list-c2pa: the existing signing and publishing pipeline (`Cognitive-Proof/c2pa-trust-list-dev`, private)
