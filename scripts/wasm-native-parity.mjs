/*
 * Same-process parity between the native and WebAssembly implementations (R8-08).
 *
 * `scripts/wasm-differential.mjs` checks the wasm build against *expected values*. This one checks it
 * against the **native build**, in one process, on identical inputs — which is what R8-08's
 * acceptance ("identical to the napi build") literally asks for. The distinction matters:
 *
 *   - expected-value checking proves the wasm build matches what I believe the contract says;
 *   - same-process parity proves the two builds agree with each other, including on the cases I did
 *     not think to enumerate.
 *
 * Every case runs through both and the results are compared field by field. A field present on one
 * side and absent on the other is a failure, not a skip — that is how a claim added to one binding
 * and forgotten in the other would surface.
 *
 * Usage: node scripts/wasm-native-parity.mjs <native.node> <wasm-glue.js>
 */
import { createRequire } from "node:module";
import { pathToFileURL } from "node:url";
import { resolve } from "node:path";

const [nativePath, wasmPath] = process.argv.slice(2);
if (nativePath === undefined || wasmPath === undefined) {
  console.error("usage: node scripts/wasm-native-parity.mjs <native.node> <wasm-glue.js>");
  process.exit(2);
}

const require = createRequire(import.meta.url);
const native = require(resolve(nativePath));
const wasm = await import(pathToFileURL(resolve(wasmPath)).href);

const { SignJWT, exportJWK, generateKeyPair } = await import("jose");

let failures = 0;
function check(name, condition, detail = "") {
  if (condition) {
    console.log(`  pass  ${name}`);
  } else {
    failures += 1;
    console.log(`  FAIL  ${name}${detail === "" ? "" : `  ${detail}`}`);
  }
}

/**
 * Call the same logical operation on both builds.
 *
 * The two take different argument shapes — the native binding takes objects, the wasm binding takes
 * JSON strings (see `crates/monaca-wasm`, which trades `serde-wasm-bindgen` for a trivially auditable
 * boundary) — so this adapter is the only place that difference lives.
 */
function pair(token, expect) {
  const expectJson = JSON.stringify(expect);
  const run = (fn) => {
    try {
      return { ok: true, value: JSON.parse(fn()) };
    } catch (error) {
      return { ok: false, code: error?.code ?? null, message: String(error?.message ?? error) };
    }
  };
  // `verifyAccessToken` is a **method on `Verifier`**, not a module-level function. Calling it off
  // the module silently produced `undefined is not a function` on both sides, which the comparison
  // below then reported as agreement — five checks passing while nothing was tested.
  return {
    native: run(() => JSON.stringify(nativeVerifier.verifyAccessToken(token, expect))),
    wasm: run(() => wasmVerifier.verifyAccessToken(token, expectJson)),
  };
}

const ISSUER = "https://auth.example.test/t/demo";
const AUDIENCE = "https://notes.example.test/mcp/demo";
const now = Math.floor(Date.now() / 1000);

const { privateKey, publicKey } = await generateKeyPair("ES256", { extractable: true });
const jwk = { ...(await exportJWK(publicKey)), kid: "k1", alg: "ES256", use: "sig" };
const jwks = JSON.stringify({ keys: [jwk] });

const nativeVerifier = new native.Verifier({ clockSkewSecs: 60 });
nativeVerifier.setKeys(ISSUER, jwks);
const wasmVerifier = new wasm.Verifier(JSON.stringify({ clockSkewSecs: 60 }));
wasmVerifier.setKeys(ISSUER, jwks);

function mint(overrides = {}) {
  const builder = new SignJWT({
    tid: "ten_01j0000000000000000000000t",
    org: "org_01j0000000000000000000000o",
    scope: "tools:write tools:read tools:read",
    ...overrides.claims,
  })
    .setProtectedHeader({ alg: "ES256", kid: overrides.kid ?? "k1", typ: "at+jwt" })
    .setIssuer(ISSUER)
    .setSubject("acc_01j0000000000000000000000a")
    .setAudience(AUDIENCE)
    .setJti(overrides.jti ?? "01920000-0000-7000-8000-00000000abcd")
    .setIssuedAt(overrides.iat ?? now)
    .setExpirationTime(overrides.exp ?? now + 300);
  return builder.sign(overrides.key ?? privateKey);
}

/** Both must succeed, and the claim objects must be equal member-for-member. */
async function expectAgreement(name, token, expect = { issuer: ISSUER, audience: AUDIENCE }) {
  const result = pair(token, expect);
  if (!result.native.ok || !result.wasm.ok) {
    check(
      name,
      false,
      `native=${JSON.stringify(result.native).slice(0, 120)} wasm=${JSON.stringify(result.wasm).slice(0, 120)}`,
    );
    return;
  }
  // Structural comparison, key-sorted: member order is not part of a JSON contract, and comparing
  // the serialised strings would fail on key order alone while the values are identical. A key
  // present on one side and absent on the other still fails — that is the case worth catching.
  const canonical = (value) =>
    JSON.stringify(Object.fromEntries(Object.entries(value).sort(([a], [b]) => (a < b ? -1 : 1))));
  const left = canonical(result.native.value);
  const right = canonical(result.wasm.value);
  check(name, left === right, `\n      native=${left}\n      wasm  =${right}`);
}

/** Both must fail with the same `MONACA_*` code. */
async function expectSameCode(name, token, expect = { issuer: ISSUER, audience: AUDIENCE }) {
  const result = pair(token, expect);
  const bothFailed = !result.native.ok && !result.wasm.ok;
  // A code is required, not just equality of two `null`s: "both threw something that is not a token
  // error" is not a match, it is both builds being broken the same way.
  const bothCoded = typeof result.native.code === "string" && result.native.code.startsWith("MONACA_");
  check(
    name,
    bothFailed && bothCoded && result.native.code === result.wasm.code,
    `native=${result.native.code ?? JSON.stringify(result.native.value)} wasm=${result.wasm.code ?? JSON.stringify(result.wasm.value)}`,
  );
}

// ---- the positive case -------------------------------------------------------------------------
await expectAgreement("a valid token verifies identically", await mint());

// ---- claim-shape cases where a field could hide -------------------------------------------------
await expectAgreement(
  "a token with no scope verifies identically",
  await mint({ claims: { scope: undefined } }),
);
await expectAgreement(
  "a token with a delegate chain verifies identically",
  await mint({ claims: { act: { sub: "agt_01j0000000000000000000000g" } } }),
);
await expectAgreement(
  "a token with grant_id verifies identically",
  await mint({ claims: { grant_id: "grt_01j0000000000000000000000r" } }),
);

// ---- the failure codes -------------------------------------------------------------------------
await expectSameCode("an unknown kid", await mint({ kid: "k-not-installed" }));
await expectSameCode("a non-JWS", "not-a-jws");
await expectSameCode("a wrong audience", await mint(), { issuer: ISSUER, audience: "https://elsewhere.test" });
await expectSameCode("a forged signature", await mint({ key: (await generateKeyPair("ES256", { extractable: true })).privateKey }));
// An expired token is the one failure that depends on the clock, so it also proves both builds read
// the same notion of "now".
await expectSameCode("an expired token", await mint({ iat: now - 3600, exp: now - 1800 }));

// ---- the pure function, over the contract's table -----------------------------------------------
const scopeCases = [
  [["tools:read"], ["tools:read"]],
  [["tools:read", "tools:write"], ["tools:write"]],
  [["tools:read"], ["tools:write"]],
  [[], []],
  [[], ["tools:read"]],
  [["tools:read", "tools:read"], ["tools:read"]],
];
for (const [granted, required] of scopeCases) {
  const left = native.scopeSatisfies(granted, required);
  const right = wasm.scopeSatisfies(granted, required);
  check(
    `scopeSatisfies(${JSON.stringify(granted)}, ${JSON.stringify(required)}) agrees`,
    left === right,
    `native=${left} wasm=${right}`,
  );
}

// ---- the identification surface -----------------------------------------------------------------
check("both report the same version", native.version() === wasm.version(), `${native.version()} vs ${wasm.version()}`);
// `issuerCount`/`clockSkewSecs` exist on the wasm binding but not on the napi one, whose surface is
// exactly §4.2. Comparing them would be a parity check between two different APIs — so the parity
// surface stays at what both builds actually expose, and the wasm-only extras are covered by
// `wasm-differential.mjs` instead.
// Jumping through the loader, which is the surface a consumer actually gets.
check("the loader prefers native when both are present", require(resolve("packages/core/index.js")).isWasm() === false);

console.log("");
if (failures === 0) {
  console.log("wasm/native parity: PASS");
} else {
  console.log(`wasm/native parity: FAIL (${failures})`);
  process.exit(1);
}
