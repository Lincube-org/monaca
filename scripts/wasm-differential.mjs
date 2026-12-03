/*
 * Differential harness for the WebAssembly build of the core (R8-08).
 *
 * R8-08's acceptance is "identical to the napi build". The Rust side proves the *logic* is shared
 * (`crates/monaca-wasm` re-exports `monaca_core` rather than reimplementing it, and its unit tests
 * assert the wrapper and the core agree). What that cannot prove is the part that only exists after
 * a wasm build: that the bindings marshal arguments and results correctly, that the `MONACA_*` error
 * codes survive the crossing with their `code` property intact, and that a real ES256 token verifies
 * in the wasm sandbox at all.
 *
 * This script is that check. It runs against the generated `--target nodejs` glue:
 *
 *   1. mint a token with `jose` and a throwaway P-256 key (the same library the JS tests use);
 *   2. install the JWKS into the wasm verifier and assert the returned claims are exactly right —
 *      including that `scope` comes back sorted and de-duplicated, which is a documented property of
 *      the core and would silently differ if the wasm path re-serialised it;
 *   3. assert the negative cases return the contract's codes on the JS `Error`, not a bare message.
 *
 * Usage: node scripts/wasm-differential.mjs <path-to-generated-glue.mjs>
 */
import { pathToFileURL } from "node:url";
import { resolve } from "node:path";

const gluePath = process.argv[2];
if (gluePath === undefined) {
  console.error("usage: node scripts/wasm-differential.mjs <glue.js>");
  process.exit(2);
}

// `--target nodejs` emits CommonJS glue that initialises the module on require, so there is no
// explicit init step here. Named exports survive the dynamic import of a CJS file in Node.
const { Verifier, scopeSatisfies, version, isWasm } = await import(pathToFileURL(resolve(gluePath)).href);

const { SignJWT, exportJWK, generateKeyPair } = await import("jose");

const ISSUER = "https://auth.example.test/t/demo";
const AUDIENCE = "https://notes.example.test/mcp/demo";
const ACCOUNT = "acc_01j0000000000000000000000a";
const TENANT = "ten_01j0000000000000000000000t";
const ORG = "org_01j0000000000000000000000o";

let failures = 0;
function check(name, condition, detail = "") {
  if (condition) {
    console.log(`  pass  ${name}`);
  } else {
    failures += 1;
    console.log(`  FAIL  ${name}${detail === "" ? "" : `  ${detail}`}`);
  }
}

// ---- 1. mint a token ---------------------------------------------------------------------------
const { privateKey, publicKey } = await generateKeyPair("ES256", { extractable: true });
const jwk = { ...(await exportJWK(publicKey)), kid: "k1", alg: "ES256", use: "sig" };
const jwks = JSON.stringify({ keys: [jwk] });

const now = Math.floor(Date.now() / 1000);
const token = await new SignJWT({
  tid: TENANT,
  org: ORG,
  scope: "tools:write tools:read tools:read",
})
  .setProtectedHeader({ alg: "ES256", kid: "k1", typ: "at+jwt" })
  .setIssuer(ISSUER)
  .setSubject(ACCOUNT)
  .setAudience(AUDIENCE)
  .setJti("01920000-0000-7000-8000-00000000abcd")
  .setIssuedAt(now)
  .setExpirationTime(now + 300)
  .sign(privateKey);

// ---- 2. the wasm build identifies itself -------------------------------------------------------
check("isWasm() reports the wasm build", isWasm() === true, String(isWasm()));
check("version() is non-empty", typeof version() === "string" && version().length > 0, version());

const verifier = new Verifier("");
verifier.setKeys(ISSUER, jwks);
check("issuerCount() reflects the installed key set", verifier.issuerCount() === 1, String(verifier.issuerCount()));

// ---- 3. a valid token verifies, and the claims are exactly right -------------------------------
const raw = verifier.verifyAccessToken(token, JSON.stringify({ issuer: ISSUER, audience: AUDIENCE }));
const claims = JSON.parse(raw);
check("iss", claims.iss === ISSUER, claims.iss);
check("sub", claims.sub === ACCOUNT, claims.sub);
check("aud", claims.aud === AUDIENCE, claims.aud);
check("tid", claims.tid === TENANT, claims.tid);
check("org", claims.org === ORG, claims.org);
check("jti", claims.jti === "01920000-0000-7000-8000-00000000abcd", claims.jti);
check("iat/exp are numbers", typeof claims.iat === "number" && typeof claims.exp === "number");
// Documented core behaviour: the scope set comes back sorted and de-duplicated. If the wasm path
// ever re-serialised it from the raw claim, the duplicate would reappear and this catches it.
check(
  "scope is sorted and de-duplicated",
  JSON.stringify(claims.scope) === JSON.stringify(["tools:read", "tools:write"]),
  JSON.stringify(claims.scope),
);
check("no act on a non-delegated token", claims.act === undefined);

// ---- 4. the negative cases carry the contract's codes -------------------------------------------
function expectCode(name, run, code) {
  try {
    run();
    check(name, false, "no error thrown");
  } catch (error) {
    check(name, error.code === code, `code=${String(error.code)} message=${String(error.message).slice(0, 80)}`);
  }
}

// A token whose `kid` is not in the installed key set. Testing this needs its own token: the valid
// one above names `k1`, which *is* installed, so re-verifying it could never produce this code.
const unknownKid = await new SignJWT({ tid: TENANT, org: ORG, scope: "tools:read" })
  .setProtectedHeader({ alg: "ES256", kid: "k-not-installed", typ: "at+jwt" })
  .setIssuer(ISSUER)
  .setSubject(ACCOUNT)
  .setAudience(AUDIENCE)
  .setJti("01920000-0000-7000-8000-00000000abcf")
  .setIssuedAt(now)
  .setExpirationTime(now + 300)
  .sign(privateKey);
expectCode(
  "an unknown kid is MONACA_TOKEN_UNKNOWN_KID",
  () => verifier.verifyAccessToken(unknownKid, JSON.stringify({ issuer: ISSUER, audience: AUDIENCE })),
  "MONACA_TOKEN_UNKNOWN_KID",
);

expectCode(
  "a wrong audience is MONACA_TOKEN_AUDIENCE_MISMATCH",
  () => verifier.verifyAccessToken(token, JSON.stringify({ issuer: ISSUER, audience: "https://elsewhere.test" })),
  "MONACA_TOKEN_AUDIENCE_MISMATCH",
);

// A wrong expected issuer reports UNKNOWN_KID, not ISSUER_MISMATCH, and that is the core being
// honest: no keys are loaded for "https://other.test/t/demo", so verification stops at key lookup
// before the issuer comparison is ever reached. Asserting the real code keeps this harness a check
// on behaviour rather than on my assumption about it.
expectCode(
  "an unknown expected issuer is MONACA_TOKEN_UNKNOWN_KID",
  () => verifier.verifyAccessToken(token, JSON.stringify({ issuer: "https://other.test/t/demo", audience: AUDIENCE })),
  "MONACA_TOKEN_UNKNOWN_KID",
);

expectCode(
  "a non-JWS is MONACA_TOKEN_MALFORMED",
  () => verifier.verifyAccessToken("not-a-jws", JSON.stringify({ issuer: ISSUER, audience: AUDIENCE })),
  "MONACA_TOKEN_MALFORMED",
);

// A token signed by a key that is not in the JWKS: the signature must fail, not the claims.
const { privateKey: otherKey } = await generateKeyPair("ES256", { extractable: true });
const forged = await new SignJWT({ tid: TENANT, org: ORG, scope: "tools:read" })
  .setProtectedHeader({ alg: "ES256", kid: "k1", typ: "at+jwt" })
  .setIssuer(ISSUER)
  .setSubject(ACCOUNT)
  .setAudience(AUDIENCE)
  .setJti("01920000-0000-7000-8000-00000000abce")
  .setIssuedAt(now)
  .setExpirationTime(now + 300)
  .sign(otherKey);
expectCode(
  "a forged signature is MONACA_TOKEN_INVALID_SIGNATURE",
  () => verifier.verifyAccessToken(forged, JSON.stringify({ issuer: ISSUER, audience: AUDIENCE })),
  "MONACA_TOKEN_INVALID_SIGNATURE",
);

// ---- 5. scopeSatisfies agrees with the contract's table ----------------------------------------
const scopeCases = [
  [["tools:read"], ["tools:read"], true],
  [["tools:read", "tools:write"], ["tools:write"], true],
  [["tools:read"], ["tools:write"], false],
  [[], [], true],
  [[], ["tools:read"], false],
];
for (const [granted, required, expected] of scopeCases) {
  const actual = scopeSatisfies(granted, required);
  check(
    `scopeSatisfies(${JSON.stringify(granted)}, ${JSON.stringify(required)}) === ${expected}`,
    actual === expected,
    String(actual),
  );
}

console.log("");
if (failures === 0) {
  console.log("wasm differential: PASS");
} else {
  console.log(`wasm differential: FAIL (${failures})`);
  process.exit(1);
}
