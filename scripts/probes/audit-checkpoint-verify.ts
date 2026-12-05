
// Verify a checkpoint JWS against the public JWK the endpoint returned, then against a tampered one.
const body = JSON.parse(await Bun.file("/tmp/cp.json").text()) as { checkpoint: string; public_jwk: any; from_seq: number; through_seq: number };
const [h, p, s] = body.checkpoint.split(".");
const key = await crypto.subtle.importKey("jwk", body.public_jwk, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
// `Buffer` is not a `BufferSource` under the DOM lib types; WebCrypto wants the bytes.
const sig = new Uint8Array(Buffer.from(s, "base64url"));
const signingInput = new TextEncoder().encode(h + "." + p);

const ok = await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, sig, signingInput);
console.log("  signature over the exact bytes: " + (ok ? "VALID" : "INVALID"));

// A verifier that only checks "the JWS is valid" would accept any range it was handed. This is the
// half that decides whether the *statement* is the one that was signed.
const claims = JSON.parse(Buffer.from(p, "base64url").toString());
console.log("  claims: from_seq=" + claims.from_seq + " through_seq=" + claims.through_seq + " head_hash=" + claims.head_hash.slice(0, 16) + "...");
console.log("  exp=" + claims.exp + " (9999-12-31)");

const tamperedClaims = { ...claims, through_seq: claims.through_seq + 1 };
const tamperedPayload = Buffer.from(JSON.stringify(tamperedClaims)).toString("base64url");
const tamperedOk = await crypto.subtle.verify(
  { name: "ECDSA", hash: "SHA-256" },
  key,
  sig,
  new TextEncoder().encode(h + "." + tamperedPayload),
);
console.log("  a changed through_seq still verifies: " + (tamperedOk ? "VALID (BAD)" : "INVALID (correct)"));

const otherKey = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
const foreignOk = await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, otherKey.publicKey, sig, signingInput);
console.log("  a foreign key verifies it: " + (foreignOk ? "VALID (BAD)" : "INVALID (correct)"));

const pass = ok && !tamperedOk && !foreignOk;
console.log(pass ? "PASS=3 FAIL=0" : "PASS=0 FAIL=3");
process.exit(pass ? 0 : 1);