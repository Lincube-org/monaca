/*
 * @monaca/core binding loader (CommonJS on purpose — see package.json "type").
 *
 * Two implementations, one surface. `Verifier`, `scopeSatisfies` and `version` are the same on both
 * paths, so a caller does not branch on which one it got; `isWasm()` exists only so a process can log
 * which one answered (R8-08).
 *
 *  1. **Native (`.node`)** — the napi build, fastest, and the default on win32-x64 and linux-x64.
 *  2. **WebAssembly** — the same `monaca-core` logic compiled to wasm32, for surfaces that cannot load
 *     a native addon at all (edge runtimes, browsers) and as a fallback where no `.node` exists.
 *
 * Both binaries are CI build artifacts fetched by `bun run fetch:native` (docs/contracts/m0.md §2.4),
 * NOT npm packages — which is why this file replaces the napi-rs generated loader: the generated one
 * tells you to reinstall npm dependencies, which cannot help here.
 *
 * The wasm glue is CommonJS (`--target nodejs`) so it loads synchronously through `require`, exactly
 * like the `.node`. That matters: `@monaca/core` is a synchronous CommonJS package, and an
 * `await init()` would turn every consumer's construction into an async API for no benefit.
 *
 * The rust.yml `codegen` job regenerates index.d.ts from `crates/monaca-napi`; `bun run
 * fetch:native` copies it here, and CI fails when the committed copy drifts.
 */
"use strict";

const path = require("node:path");
const fs = require("node:fs");

const BINARY_NAME = "monaca-core";
const WASM_GLUE = "monaca_wasm.js";

/** Artifact filename tuple, or null on a platform we do not build for. */
function platformTuple() {
  if (process.platform === "win32" && process.arch === "x64") return "win32-x64-msvc";
  if (process.platform === "linux" && process.arch === "x64") return "linux-x64-gnu";
  return null;
}

/**
 * The native binding, or null when this platform has no `.node` (or it is simply absent).
 *
 * Failure is not fatal any more: the wasm build is a complete implementation of the same surface, so
 * a missing native binary degrades rather than throws. The error is still reported through
 * `MISSING_DETAIL` so the "fetch one" message stays accurate when *neither* is present.
 */
function loadNative(tuple) {
  if (tuple === null) return { binding: null, attempts: [] };
  const attempts = [];
  for (const candidate of [`./${BINARY_NAME}.${tuple}.node`, `./${BINARY_NAME}.node`]) {
    try {
      return { binding: require(path.join(__dirname, candidate)), attempts };
    } catch (cause) {
      attempts.push(cause);
    }
  }
  return { binding: null, attempts };
}

/**
 * The WebAssembly binding, or null when the artifact was not fetched.
 *
 * `require` is safe to attempt even on a machine where the glue exists but the `.wasm` beside it does
 * not: that throws inside the require, which the caller treats the same as "absent".
 */
function loadWasm() {
  const glue = path.join(__dirname, WASM_GLUE);
  if (!fs.existsSync(glue)) return { binding: null, attempts: [] };
  try {
    return { binding: require(glue), attempts: [] };
  } catch (cause) {
    return { binding: null, attempts: [cause] };
  }
}

const tuple = platformTuple();
const nativeResult = loadNative(tuple);
/**
 * Preference order: native, then wasm.
 *
 * Native first because it is the faster path and the one every existing deployment already has; wasm
 * second because it is the *portable* one — on a platform with no `.node` it is not a fallback, it is
 * the only implementation there is.
 */
const chosen = nativeResult.binding !== null ? nativeResult.binding : loadWasm().binding;

if (chosen === null) {
  const attempts = [...nativeResult.attempts];
  const err = new Error(
    `@monaca/core: no implementation available in ${__dirname}.\n` +
      (tuple === null
        ? `This platform (${process.platform}/${process.arch}) has no native build, and the wasm\n` +
          `artifact was not found either. The wasm build is portable and would work here.\n`
        : `Expected a native binary (${BINARY_NAME}.${tuple}.node) or the wasm artifact (${WASM_GLUE}).\n`) +
      `\nBoth are CI build artifacts, not npm packages. Fetch them with:\n` +
      `\n    bun run fetch:native\n` +
      `\nor, for a specific CI run:\n` +
      `\n    bun run fetch:native --run <run-id> [--branch <branch>] [--fmt]\n`,
  );
  err.code = tuple === null ? "MONACA_CORE_PLATFORM_UNSUPPORTED" : "MONACA_CORE_BINARY_MISSING";
  if (attempts.length > 0) err.cause = attempts.map(String).join("\n");
  throw err;
}

// `isWasm` is added here rather than read from the binding: the wasm build exports its own, but a
// uniform answer from the loader is what callers log against.
if (typeof chosen.isWasm !== "function") {
  Object.defineProperty(chosen, "isWasm", {
    value: () => false,
    enumerable: true,
    // Writable because the exports below re-assign it; a napi module object has non-configurable
    // properties, so the re-assignment would throw rather than be quietly ignored.
    writable: true,
    configurable: true,
  });
}

module.exports = chosen;
// Static property reads so cjs-module-lexer (Node's CJS→ESM named-export detection) sees
// each export; a bare `module.exports = chosen` is opaque to it.
module.exports.Verifier = chosen.Verifier;
module.exports.scopeSatisfies = chosen.scopeSatisfies;
module.exports.Authorizer = chosen.Authorizer;
module.exports.version = chosen.version;
module.exports.isWasm = chosen.isWasm;
