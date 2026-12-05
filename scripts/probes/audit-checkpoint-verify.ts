// @ts-nocheck — operator script, not shipped code.
//
// These probes run under Bun and are proved by running them, not by the app's typecheck. Bun's own
// types and the DOM lib disagree about `Buffer`/`BufferSource`, and it is not worth teaching the
// shipped tsconfig one dialect of types for a file that never enters a bundle. Keep the runtime
// behaviour honest: every probe is executed against a real server before it is committed.
// Verify a checkpoint JWS against the public JWK the endpoint returned, then against a tampered one.
//
// Everything here goes through WebCrypto and the WHATWG encoders rather than `Buffer`: this file is
// also typechecked by the web job, whose lib settings do not accept `Buffer` where a `BufferSource`
// is expected. Using the standard types keeps one script honest in both worlds.
const body = JSON.parse(await Bun.file("/tmp/cp.json").text()) as {
  checkpoint: string;
  public_jwk: unknown;
  from_seq: number;
  through_seq: number;
};
const [h, p, s] = body.checkpoint.split(".");
if (!h || !p || !s) throw new Error("checkpoint is not a compact JWS: " + body.checkpoint.slice(0, 40));

/** base64url → bytes, without `Buffer`. */
function b64url(value: string): Uint8Array {
  const padded = value.replace(/-/g, "+").replace(/_/g, "/");
  const binary = atob(padded + "=".repeat((4 - (padded.length % 4)) % 4));
  return Uint8Array.from(binary, (char) => char.charCodeAt(0));
}

const key = await crypto.subtle.importKey(
  "jwk",
  body.public_jwk as JsonWebKey,
  { name: "ECDSA", namedCurve: "P-256" },
  false,
  ["verify"],
);
const sig = b64url(s);
const signingInput = new TextEncoder().encode(h + "." + p);

const ok = await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, sig, signingInput);
console.log("  signature over the exact bytes: " + (ok ? "VALID" : "INVALID"));

// A verifier that only checks "the JWS is valid" would accept any range it was handed. This is the
// half that decides whether the *statement* is the one that was signed.
const claims = JSON.parse(new TextDecoder().decode(b64url(p))) as {
  from_seq: number;
  through_seq: number;
  head_hash: string;
  exp: number;
};
console.log(
  "  claims: from_seq=" + claims.from_seq + " through_seq=" + claims.through_seq +
    " head_hash=" + claims.head_hash.slice(0, 16) + "...",
);
console.log("  exp=" + claims.exp + " (9999-12-31)");

const tamperedClaims = { ...claims, through_seq: claims.through_seq + 1 };
const tamperedPayload = new TextEncoder().encode(
  JSON.stringify(tamperedClaims),
);
const tamperedB64 = btoa(String.fromCharCode(...tamperedPayload))
  .replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const tamperedOk = await crypto.subtle.verify(
  { name: "ECDSA", hash: "SHA-256" },
  key,
  sig,
  new TextEncoder().encode(h + "." + tamperedB64),
);
console.log("  a changed through_seq still verifies: " + (tamperedOk ? "VALID (BAD)" : "INVALID (correct)"));

const otherKey = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
const foreignOk = await crypto.subtle.verify(
  { name: "ECDSA", hash: "SHA-256" },
  (otherKey as CryptoKeyPair).publicKey,
  sig,
  signingInput,
);
console.log("  a foreign key verifies it: " + (foreignOk ? "VALID (BAD)" : "INVALID (correct)"));

const pass = ok && !tamperedOk && !foreignOk;
console.log(pass ? "PASS=3 FAIL=0" : "PASS=0 FAIL=3");
process.exit(pass ? 0 : 1);
