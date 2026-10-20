// Verify the published C2PA trust lists with the stock `jose` library (Node 22+).
//
//   npm install && node verify.mjs [baseUrlOrDir] [pinnedCertPath] [minSequence]
//
// Implements every check in docs/CONSUMERS.md section 2. Trust comes from the pinned signer
// certificate, never from the x5c header. Exit status 1 if any list fails.
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { X509Certificate, createHash } from "node:crypto";
import { compactVerify, importX509 } from "jose";

const base = process.argv[2] ?? "https://storage.googleapis.com/trust-list-c2pa-dev-lists/v1/latest";
const pinnedPem = readFileSync(process.argv[3] ?? new URL("../../signer/list-signer.pem", import.meta.url), "utf8");
const minSequence = Number(process.argv[4] ?? 0); // persist the highest accepted value between runs

// Both lists are signed with the same key, so each file must be checked for WHICH list it holds.
const LISTS = {
  "C2PA-TRUST-LIST": "C2PA Trust List (DEV)",
  "C2PA-TSA-TRUST-LIST": "C2PA TSA Trust List (DEV)",
};

const pinned = new X509Certificate(pinnedPem);
const pinnedDer = pinned.raw;
const notBefore = new Date(pinned.validFrom);
const notAfter = new Date(pinned.validTo);
const key = await importX509(pinnedPem, "ES384");

async function get(name) {
  if (!/^https?:\/\//.test(base)) return readFileSync(join(base, name));
  const res = await fetch(`${base}/${name}`);
  if (!res.ok) throw new Error(`HTTP ${res.status} for ${name}`);
  return Buffer.from(await res.arrayBuffer());
}

// JAdES claimed signing time: integer iat (current), or legacy sigT (RFC 3339, listed in crit).
function signingTime(h) {
  if (("iat" in h) === ("sigT" in h)) throw new Error("exactly one of iat or sigT must be present");
  if ("iat" in h) {
    if (!Number.isSafeInteger(h.iat)) throw new Error(`iat must be an integer, got ${JSON.stringify(h.iat)}`);
    return new Date(h.iat * 1000);
  }
  if (!h.crit?.includes("sigT")) throw new Error("legacy sigT must be listed in crit");
  if (!/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/.test(h.sigT)) throw new Error(`bad sigT ${JSON.stringify(h.sigT)}`);
  return new Date(h.sigT);
}

const within = (t) => t >= notBefore && t <= notAfter;

let failed = false;
for (const [name, expectedScheme] of Object.entries(LISTS)) {
  try {
    const now = new Date();
    if (!within(now)) throw new Error(`pinned certificate is not valid now (valid ${pinned.validFrom} to ${pinned.validTo})`);

    const jws = (await get(`${name}.jws`)).toString("ascii").trim();
    const { payload, protectedHeader: h } = await compactVerify(jws, key, {
      algorithms: ["ES384"],
      crit: { sigT: true }, // only for legacy signatures; its meaning is checked in signingTime()
    });

    if (!Buffer.from(h.x5c?.[0] ?? "", "base64").equals(pinnedDer)) throw new Error("x5c is not the pinned cert");
    if (h["x5t#S256"] !== createHash("sha256").update(pinnedDer).digest("base64url")) throw new Error("x5t#S256 mismatch");

    const signed = signingTime(h);
    if (!within(signed)) throw new Error(`signing time ${signed.toISOString()} is outside the certificate validity`);

    const info = JSON.parse(new TextDecoder().decode(payload)).LoTE.ListAndSchemeInformation;
    const schemes = (info.SchemeName ?? []).filter((n) => n.lang === "en").map((n) => n.value);
    if (schemes.length !== 1 || schemes[0] !== expectedScheme) {
      throw new Error(`holds the wrong list: SchemeName ${JSON.stringify(schemes)}, expected "${expectedScheme}"`);
    }
    if (!(await get(`${name}.json`)).equals(Buffer.from(payload))) throw new Error(".json differs from the signed payload");
    if (new Date(info.NextUpdate) < now) throw new Error(`stale: NextUpdate ${info.NextUpdate}`);
    if (info.LoTESequenceNumber < minSequence) {
      throw new Error(`sequence ${info.LoTESequenceNumber} is older than ${minSequence} (rollback?)`);
    }

    console.log(`${name}: OK (seq ${info.LoTESequenceNumber}, signed ${signed.toISOString()}, next update ${info.NextUpdate})`);
  } catch (err) {
    console.log(`${name}: FAILED: ${err.message}`);
    failed = true;
  }
}
process.exit(failed ? 1 : 0);
