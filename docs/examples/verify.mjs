// Verify a published C2PA trust list with the stock `jose` library (Node 20+).
//
//   npm install && node verify.mjs [baseUrl] [pinnedCertPath]
//
// Trust comes from the pinned signer certificate, not from the x5c header in the JWS.
import { readFileSync } from "node:fs";
import { X509Certificate, createHash } from "node:crypto";
import { compactVerify, importX509 } from "jose";

const base = process.argv[2] ?? "https://storage.googleapis.com/trust-list-c2pa-dev-lists/v1/latest";
const pinnedPem = readFileSync(process.argv[3] ?? new URL("../../signer/list-signer.pem", import.meta.url), "utf8");
const pinnedDer = new X509Certificate(pinnedPem).raw;
const key = await importX509(pinnedPem, "ES384");

let failed = false;
for (const name of ["C2PA-TRUST-LIST", "C2PA-TSA-TRUST-LIST"]) {
  try {
    const jws = (await (await fetch(`${base}/${name}.jws`)).text()).trim();
    const { payload, protectedHeader: h } = await compactVerify(jws, key, {
      algorithms: ["ES384"],
      crit: { sigT: true }, // JAdES claimed signing time; must be understood
    });

    // The certificate carried in the header must be exactly the pinned one.
    if (!Buffer.from(h.x5c?.[0] ?? "", "base64").equals(pinnedDer)) throw new Error("x5c is not the pinned cert");
    const x5t = createHash("sha256").update(pinnedDer).digest("base64url");
    if (h["x5t#S256"] !== x5t) throw new Error("x5t#S256 mismatch");

    const info = JSON.parse(new TextDecoder().decode(payload)).LoTE.ListAndSchemeInformation;
    if (new Date(info.NextUpdate) < new Date()) throw new Error(`stale: NextUpdate ${info.NextUpdate}`);
    console.log(`${name}: OK (seq ${info.LoTESequenceNumber}, signed ${h.sigT}, next update ${info.NextUpdate})`);
  } catch (err) {
    console.log(`${name}: FAILED: ${err.message}`);
    failed = true;
  }
}
process.exit(failed ? 1 : 0);
