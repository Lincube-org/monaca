import { createHash, createSign, generateKeyPairSync, randomBytes } from "node:crypto";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { mkdir, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { createServer } from "node:net";
import { SignJWT } from "jose";
import { generatePkce } from "../../lib/crypto.ts";
import { HttpClient } from "../../lib/http.ts";
import type { TestCase, TestContext } from "../../lib/types.ts";

// ---------------------------------------------------------------------------
// Local helpers (strictly self-contained within m5_batch_r.ts)
// ---------------------------------------------------------------------------

function safeClientId(ctx: TestContext, label: string): string {
  const runTag = createHash("sha256").update(ctx.fixtures.runId).digest("hex").slice(0, 6);
  const labelHash = createHash("sha256").update(label).digest("hex").slice(0, 6);
  const cleanLabel = label
    .toLowerCase()
    .replace(/[^a-z0-9-]+/g, "-")
    .replace(/^-+/, "")
    .replace(/-+$/, "")
    .slice(0, 16)
    .replace(/-+$/, "");
  return cleanLabel.length > 0
    ? `s-${runTag}-${cleanLabel}-${labelHash}`
    : `s-${runTag}-${labelHash}`;
}

function asObj(val: unknown, label = "JSON object"): Record<string, unknown> {
  if (!val || typeof val !== "object" || Array.isArray(val)) {
    throw new Error(`Expected ${label}, got ${JSON.stringify(val)}`);
  }
  return val as Record<string, unknown>;
}

function asArr(val: unknown, label = "JSON array"): unknown[] {
  if (!Array.isArray(val)) {
    throw new Error(`Expected ${label}, got ${JSON.stringify(val)}`);
  }
  return val;
}

async function getFreePort(): Promise<number> {
  return new Promise<number>((resolvePort, reject) => {
    const srv = createServer();
    srv.unref();
    srv.on("error", reject);
    srv.listen(0, "127.0.0.1", () => {
      const addr = srv.address();
      const port = addr && typeof addr === "object" ? addr.port : 0;
      srv.close((err) => {
        if (err) reject(err);
        else resolvePort(port);
      });
    });
  });
}

interface SpawnedServer {
  url: string;
  port: number;
  stop: () => Promise<void>;
  stderrText: () => string;
}

async function spawnMonacaServer(
  ctx: TestContext,
  envOverrides: Record<string, string>,
): Promise<SpawnedServer> {
  if (!ctx.fixtures.serverBin || !ctx.fixtures.controlDbUrl || !ctx.fixtures.adminDbUrl) {
    ctx.skip("MONACA_SERVER_BIN and DB DSNs are required to spawn isolated server");
  }
  const port = await getFreePort();
  const addr = `127.0.0.1:${port}`;
  const url = `http://${addr}`;
  const stderrChunks: string[] = [];

  const env: Record<string, string | undefined> = {
    ...process.env,
    MONACA_SERVER_ADDR: addr,
    MONACA_PUBLIC_BASE_URL: process.env.MONACA_PUBLIC_BASE_URL ?? ctx.baseUrl,
    MONACA_CONTROL_DATABASE_URL: ctx.fixtures.controlDbUrl,
    MONACA_ADMIN_DATABASE_URL: ctx.fixtures.adminDbUrl,
    MONACA_ALLOW_SUPERUSER_TENANT_POOLS: process.env.MONACA_ALLOW_SUPERUSER_TENANT_POOLS ?? "1",
    MONACA_INTERNAL_SECRET: ctx.internalSecret,
    ...envOverrides,
  };

  const proc = Bun.spawn([ctx.fixtures.serverBin, "serve", "--addr", addr], {
    stdout: "pipe",
    stderr: "pipe",
    env,
  });

  const drainStderr = (async () => {
    try {
      const text = await new Response(proc.stderr).text();
      if (text) stderrChunks.push(text);
    } catch {
      // ignore stream close
    }
  })();

  let exitedEarly = false;
  let exitCode = -1;
  void proc.exited.then((code) => {
    exitedEarly = true;
    exitCode = code;
  });

  const deadline = Date.now() + 15_000;
  let ready = false;
  while (Date.now() < deadline) {
    if (exitedEarly) {
      await drainStderr;
      throw new Error(`monaca-server exited early (${exitCode}): ${stderrChunks.join("")}`);
    }
    try {
      const res = await fetch(`${url}/healthz`, { signal: AbortSignal.timeout(1_000) });
      if (res.status === 200) {
        ready = true;
        break;
      }
    } catch {
      // retry until ready
    }
    await Bun.sleep(150);
  }

  if (!ready) {
    proc.kill();
    await proc.exited.catch(() => {});
    await drainStderr;
    throw new Error(`Timed out waiting for monaca-server /healthz on ${url}: ${stderrChunks.join("")}`);
  }

  return {
    url,
    port,
    stderrText: () => stderrChunks.join(""),
    async stop() {
      try {
        proc.kill();
      } catch {
        // already stopped
      }
      await Promise.race([proc.exited.catch(() => {}), Bun.sleep(3_000)]);
      await drainStderr;
    },
  };
}

async function expectServerStartFailure(
  ctx: TestContext,
  envOverrides: Record<string, string>,
): Promise<{ exitCode: number; output: string }> {
  if (!ctx.fixtures.serverBin || !ctx.fixtures.controlDbUrl || !ctx.fixtures.adminDbUrl) {
    ctx.skip("MONACA_SERVER_BIN and DB DSNs are required");
  }
  const port = await getFreePort();
  const addr = `127.0.0.1:${port}`;
  const proc = Bun.spawn([ctx.fixtures.serverBin, "serve", "--addr", addr], {
    stdout: "pipe",
    stderr: "pipe",
    env: {
      ...process.env,
      MONACA_SERVER_ADDR: addr,
      MONACA_PUBLIC_BASE_URL: process.env.MONACA_PUBLIC_BASE_URL ?? ctx.baseUrl,
      MONACA_CONTROL_DATABASE_URL: ctx.fixtures.controlDbUrl,
      MONACA_ADMIN_DATABASE_URL: ctx.fixtures.adminDbUrl,
      MONACA_ALLOW_SUPERUSER_TENANT_POOLS: process.env.MONACA_ALLOW_SUPERUSER_TENANT_POOLS ?? "1",
      MONACA_INTERNAL_SECRET: ctx.internalSecret,
      ...envOverrides,
    },
  });

  const timedResult = await Promise.race([
    proc.exited.then((code) => ({ exited: true as const, code })),
    Bun.sleep(8_000).then(() => ({ exited: false as const, code: -1 })),
  ]);

  if (!timedResult.exited) {
    try {
      proc.kill();
    } catch {
      // ignore
    }
    await proc.exited.catch(() => {});
    throw new Error("Expected monaca-server to refuse startup and exit non-zero, but it stayed running");
  }

  const [stdout, stderr] = await Promise.all([
    new Response(proc.stdout).text(),
    new Response(proc.stderr).text(),
  ]);
  return { exitCode: timedResult.code, output: `${stderr}\n${stdout}` };
}

async function pollUntil<T>(
  fn: () => Promise<T | null | undefined | false>,
  timeoutMs = 5_000,
  intervalMs = 150,
  label = "condition",
): Promise<T> {
  const deadline = Date.now() + timeoutMs;
  let lastErr: unknown;
  while (Date.now() < deadline) {
    try {
      const res = await fn();
      if (res) return res;
    } catch (err) {
      lastErr = err;
    }
    await Bun.sleep(intervalMs);
  }
  throw new Error(
    `Timed out after ${timeoutMs}ms waiting for ${label}${lastErr ? `: ${String(lastErr)}` : ""}`,
  );
}

async function withOtlpTarget(
  ctx: TestContext,
  fn: (targetBaseUrl: string, http: HttpClient) => Promise<void>,
): Promise<void> {
  const otlp = ctx.mocks.get("otlp");
  if (!otlp) throw new Error("otlp mock not started");

  if (process.env.MONACA_E2E_OTLP_CONFIGURED === "1") {
    await fn(ctx.baseUrl, ctx.http);
    return;
  }

  if (!ctx.fixtures.canProvisionCliTenant()) {
    ctx.skip("requires MONACA_E2E_OTLP_CONFIGURED=1 or local monaca-server CLI");
  }

  const srv = await spawnMonacaServer(ctx, {
    MONACA_OTLP_ENDPOINT: otlp.baseUrl,
    OTEL_BSP_SCHEDULE_DELAY: "150",
    OTEL_METRIC_EXPORT_INTERVAL: "300",
    OTEL_SERVICE_NAME: "monaca-server",
  });
  try {
    const client = new HttpClient(srv.url);
    await fn(srv.url, client);
  } finally {
    await srv.stop();
  }
}

function readPemOrPath(value: string): string {
  const trimmed = value.trim();
  if (trimmed.includes("-----BEGIN ")) {
    return trimmed;
  }
  return readFileSync(trimmed, "utf8");
}

function loadMtlsMaterial(ctx: TestContext): {
  internalBaseUrl: string;
  cert: string;
  key: string;
  ca?: string;
  wrongSanCert?: string;
  wrongSanKey?: string;
} {
  const certRaw = process.env.MONACA_MTLS_CLIENT_CERT;
  const keyRaw = process.env.MONACA_MTLS_CLIENT_KEY;
  if (!certRaw || !keyRaw) {
    ctx.skip("mTLS client certificate material not configured");
  }
  return {
    internalBaseUrl: (process.env.MONACA_MTLS_INTERNAL_URL ?? ctx.baseUrl).replace(/\/+$/, ""),
    cert: readPemOrPath(certRaw),
    key: readPemOrPath(keyRaw),
    ca: process.env.MONACA_MTLS_CA_CERT ? readPemOrPath(process.env.MONACA_MTLS_CA_CERT) : undefined,
    wrongSanCert: process.env.MONACA_MTLS_WRONG_SAN_CERT
      ? readPemOrPath(process.env.MONACA_MTLS_WRONG_SAN_CERT)
      : undefined,
    wrongSanKey: process.env.MONACA_MTLS_WRONG_SAN_KEY
      ? readPemOrPath(process.env.MONACA_MTLS_WRONG_SAN_KEY)
      : undefined,
  };
}

async function attemptMtlsRequest(
  url: string,
  opts: {
    method?: string;
    headers?: Record<string, string>;
    body?: string;
    cert?: string;
    key?: string;
    ca?: string;
  },
): Promise<{ ok: false; kind: "tls_or_network_error"; error: string } | { ok: true; status: number; text: string; json: unknown }> {
  try {
    const tlsOpts: Record<string, unknown> = {
      rejectUnauthorized: Boolean(opts.ca),
    };
    if (opts.cert) tlsOpts.cert = opts.cert;
    if (opts.key) tlsOpts.key = opts.key;
    if (opts.ca) tlsOpts.ca = opts.ca;

    const res = await fetch(url, {
      method: opts.method ?? "GET",
      headers: {
        accept: "application/json",
        ...opts.headers,
      },
      body: opts.body,
      redirect: "manual",
      signal: AbortSignal.timeout(8_000),
      tls: tlsOpts as Parameters<typeof fetch>[1] extends { tls?: infer T } ? T : never,
    });
    const text = await res.text();
    let json: unknown = null;
    if (text.length > 0) {
      try {
        json = JSON.parse(text) as unknown;
      } catch {
        json = null;
      }
    }
    return { ok: true, status: res.status, text, json };
  } catch (err) {
    return {
      ok: false,
      kind: "tls_or_network_error",
      error: err instanceof Error ? err.message : String(err),
    };
  }
}

// Minimal ASN.1 DER self-signed ECDSA P-256 X.509 certificate generator (no external openssl needed)
function derLen(len: number): Buffer {
  if (len < 0x80) return Buffer.from([len]);
  const bytes: number[] = [];
  let n = len;
  while (n > 0) {
    bytes.unshift(n & 0xff);
    n >>= 8;
  }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

function derTag(tag: number, content: Buffer): Buffer {
  return Buffer.concat([Buffer.from([tag]), derLen(content.length), content]);
}

function derSeq(...items: Buffer[]): Buffer {
  return derTag(0x30, Buffer.concat(items));
}

function derSet(...items: Buffer[]): Buffer {
  return derTag(0x31, Buffer.concat(items));
}

function derInt(val: number | Buffer): Buffer {
  let buf = typeof val === "number" ? Buffer.from([val]) : Buffer.from(val);
  let start = 0;
  while (start < buf.length - 1 && buf[start] === 0) {
    start += 1;
  }
  buf = buf.subarray(start);
  if (buf.length === 0) buf = Buffer.from([0]);
  if ((buf[0]! & 0x80) !== 0) {
    buf = Buffer.concat([Buffer.from([0]), buf]);
  }
  return derTag(0x02, buf);
}

function derBitString(buf: Buffer): Buffer {
  return derTag(0x03, Buffer.concat([Buffer.from([0]), buf]));
}

function derOid(bytes: number[]): Buffer {
  return derTag(0x06, Buffer.from(bytes));
}

function generateSelfSignedEcdsaCertPem(cn: string): { certPem: string; keyPem: string } {
  const { publicKey, privateKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const spkiDer = publicKey.export({ type: "spki", format: "der" }) as Buffer;
  const keyPem = privateKey.export({ type: "pkcs8", format: "pem" }) as string;

  // ecdsa-with-SHA256 OID: 1.2.840.10045.4.3.2
  const sigAlg = derSeq(derOid([0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02]));
  // commonName OID: 2.5.4.3
  const cnAttr = derSeq(derOid([0x55, 0x04, 0x03]), derTag(0x0c, Buffer.from(cn, "utf8")));
  const name = derSeq(derSet(cnAttr));
  const now = new Date();
  const fmtUtc = (d: Date) =>
    d
      .toISOString()
      .replace(/[-:T]/g, "")
      .slice(2, 14) + "Z";
  const validity = derSeq(
    derTag(0x17, Buffer.from(fmtUtc(new Date(now.getTime() - 60_000)), "ascii")),
    derTag(0x17, Buffer.from(fmtUtc(new Date(now.getTime() + 3600_000)), "ascii")),
  );
  const serialBytes = randomBytes(8);
  if (serialBytes.every((b) => b === 0)) {
    serialBytes[serialBytes.length - 1] = 1;
  }
  const serial = derInt(serialBytes);
  const version = derTag(0xa0, derInt(2));
  const tbs = derSeq(version, serial, sigAlg, name, validity, name, spkiDer);

  const signer = createSign("SHA256");
  signer.update(tbs);
  const sig = signer.sign(privateKey);
  const certDer = derSeq(tbs, sigAlg, derBitString(sig));
  const b64 = certDer.toString("base64").match(/.{1,64}/g)?.join("\n") ?? "";
  return {
    certPem: `-----BEGIN CERTIFICATE-----\n${b64}\n-----END CERTIFICATE-----\n`,
    keyPem,
  };
}

function tamperPemCertSignature(certPem: string): string {
  const b64 = certPem
    .replace(/-----BEGIN CERTIFICATE-----/g, "")
    .replace(/-----END CERTIFICATE-----/g, "")
    .replace(/\s+/g, "");
  const der = Buffer.from(b64, "base64");
  if (der.length < 16) {
    throw new Error("Certificate PEM too short to tamper");
  }
  const idx = der.length - 5;
  der[idx] = der[idx]! ^ 0xff;
  const tamperedB64 = der.toString("base64").match(/.{1,64}/g)?.join("\n") ?? "";
  return `-----BEGIN CERTIFICATE-----\n${tamperedB64}\n-----END CERTIFICATE-----\n`;
}

// ---------------------------------------------------------------------------
// RFC 8785 JCS Canonicalizer & Tamper Detection Verifier
// ---------------------------------------------------------------------------

function jcsCanonicalize(value: unknown): string {
  if (value === null) return "null";
  if (typeof value === "boolean" || typeof value === "string") {
    return JSON.stringify(value);
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value)) throw new Error("Non-finite number");
    return Object.is(value, -0) ? "0" : JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((v) => (v === undefined ? "null" : jcsCanonicalize(v))).join(",")}]`;
  }
  if (typeof value === "object") {
    const obj = value as Record<string, unknown>;
    const keys = Object.keys(obj)
      .filter((k) => obj[k] !== undefined)
      .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    return `{${keys.map((k) => `${JSON.stringify(k)}:${jcsCanonicalize(obj[k])}`).join(",")}}`;
  }
  throw new Error(`Unsupported JCS type: ${typeof value}`);
}

interface AuditExportRow {
  seq: number;
  prev_hash: string;
  hash: string;
  id: string;
  at: string;
  action: string;
  actor_chain: unknown[];
  subject: Record<string, unknown>;
  decision: string;
  grant_id?: string | null;
  jti?: string | null;
  payload: Record<string, unknown>;
}

function verifyNdjsonAuditExport(
  ndjsonText: string,
  opts?: { allowNonGenesisStart?: boolean },
): { valid: boolean; reason?: string; failedSeq?: number; checked: number } {
  const rows = ndjsonText
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l.length > 0)
    .map((l) => JSON.parse(l) as Record<string, unknown>)
    .filter((o) => typeof o.seq === "number" && typeof o.hash === "string") as unknown as AuditExportRow[];

  if (rows.length === 0) {
    return { valid: false, reason: "empty_export", checked: 0 };
  }

  const first = rows[0]!;
  let expectedSeq = first.seq;
  let expectedPrev = first.seq === 1 ? "0".repeat(64) : first.prev_hash;
  if (first.seq > 1 && !opts?.allowNonGenesisStart) {
    return { valid: false, reason: "seq_gap", failedSeq: first.seq, checked: 0 };
  }

  let checked = 0;
  for (const row of rows) {
    if (row.seq !== expectedSeq) {
      return { valid: false, reason: "seq_gap", failedSeq: row.seq, checked };
    }
    if (row.prev_hash !== expectedPrev) {
      return { valid: false, reason: "prev_hash_mismatch", failedSeq: row.seq, checked };
    }

    const canonicalEvent: Record<string, unknown> = {
      id: row.id,
      at: row.at,
      action: row.action,
      actor_chain: row.actor_chain,
      subject: row.subject,
      decision: row.decision,
      payload: row.payload,
    };
    if (row.grant_id !== undefined && row.grant_id !== null) canonicalEvent.grant_id = row.grant_id;
    if (row.jti !== undefined && row.jti !== null) canonicalEvent.jti = row.jti;

    const jcsBytes = Buffer.from(jcsCanonicalize(canonicalEvent), "utf8");
    const prevBytes = Buffer.from(row.prev_hash, "hex");
    const recomputed = createHash("sha256").update(prevBytes).update(jcsBytes).digest("hex");
    if (recomputed !== row.hash) {
      return { valid: false, reason: "hash_mismatch", failedSeq: row.seq, checked };
    }

    expectedPrev = recomputed;
    expectedSeq += 1;
    checked += 1;
  }

  return { valid: true, checked };
}

// ---------------------------------------------------------------------------
// Account & Client Fixture Helpers
// ---------------------------------------------------------------------------

async function createAccountInOrg(
  ctx: TestContext,
  http: HttpClient,
  adminToken: string,
  label: string,
): Promise<{ id: string; email: string; password: string }> {
  const email = ctx.fixtures.email(label);
  const password = `P@ssw0rd-${crypto.randomUUID().slice(0, 10)}`;
  const res = await http.postJson(
    "/v1/accounts",
    { email, display_name: `E2E ${label}`, password },
    { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
  );
  ctx.assert.equal(res.status, 201, `create account failed: ${res.text}`);
  const id = String(asObj(res.json).id ?? "");
  const memRes = await http.postJson(
    `/v1/orgs/${ctx.org}/members`,
    { account_id: id, role: "member" },
    { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
  );
  ctx.assert.equal(memRes.status, 201, `add org member failed: ${memRes.text}`);
  return { id, email, password };
}

async function deleteAccountSafe(
  http: HttpClient,
  adminToken: string,
  id: string,
  email: string,
): Promise<void> {
  await http
    .delete(`/v1/accounts/${id}?confirm=${encodeURIComponent(email)}`, {
      useJar: false,
      headers: { authorization: `Bearer ${adminToken}` },
    })
    .catch(() => {});
}

async function createTempClient(
  ctx: TestContext,
  http: HttpClient,
  adminToken: string,
  label: string,
  opts?: { isThirdParty?: boolean; scopes?: string[] },
): Promise<{ clientId: string; clientSecret?: string; rowId: string }> {
  const clientId = safeClientId(ctx, label);
  const res = await http.postJson(
    "/v1/clients",
    {
      client_id: clientId,
      name: `E2E ${label}`,
      kind: "public",
      redirect_uris: ["http://localhost:5173/bff/callback"],
      scopes: opts?.scopes ?? ["openid", "profile", "email"],
      is_third_party: opts?.isThirdParty ?? false,
    },
    { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
  );
  ctx.assert.equal(res.status, 201, `create client failed: ${res.text}`);
  const obj = asObj(res.json, "created client");
  const rowId = String(obj.id ?? "");
  ctx.assert.match(rowId, /^cli_/, `created client id must start with cli_, got "${rowId}"`);
  return {
    clientId,
    clientSecret: typeof obj.client_secret === "string" ? obj.client_secret : undefined,
    rowId,
  };
}

async function deleteClientSafe(http: HttpClient, adminToken: string, rowId: string): Promise<void> {
  await http
    .delete(`/v1/clients/${rowId}`, {
      useJar: false,
      headers: { authorization: `Bearer ${adminToken}` },
    })
    .catch(() => {});
}

async function signInUserInteractive(
  ctx: TestContext,
  http: HttpClient,
  opts: { clientId: string; email: string; password: string; resource?: string },
): Promise<{ code: string; verifier: string }> {
  const pkce = generatePkce();
  const q = new URLSearchParams({
    client_id: opts.clientId,
    redirect_uri: "http://localhost:5173/bff/callback",
    response_type: "code",
    scope: "openid profile email",
    state: crypto.randomUUID(),
    nonce: crypto.randomUUID(),
    code_challenge: pkce.challenge,
    code_challenge_method: "S256",
  });
  if (opts.resource) q.set("resource", opts.resource);
  const authRes = await http.get(`/t/${ctx.tenant}/oauth2/authorize?${q.toString()}`);
  ctx.assert.equal(authRes.status, 302, authRes.text);
  const iid = new URL(authRes.location!, http.baseUrl).searchParams.get("interaction");
  ctx.assert.ok(iid, "missing interaction id");
  const siRes = await http.postJson(`/t/${ctx.tenant}/interaction/${iid}/sign-in`, {
    identifier: opts.email,
    password: opts.password,
  });
  ctx.assert.equal(siRes.status, 200, siRes.text);
  const redirectTo = String(asObj(siRes.json).redirect_to ?? "");
  const code = new URL(redirectTo, http.baseUrl).searchParams.get("code");
  ctx.assert.ok(code, "missing authorization code");
  return { code, verifier: pkce.verifier };
}

// ---------------------------------------------------------------------------
// Tier 2 Tests: F42–F48 (>= 35 Negative / Boundary / Corner Tests)
// ---------------------------------------------------------------------------

export const tests: TestCase[] = [
  // =========================================================================
  // F42: OTLP Tracing & Metrics Resilience & Validation — 5 Tier 2 Tests
  // =========================================================================
  {
    id: "F42-T2-01",
    name: "OTLP collector 503 unavailable does NOT block or fail auth, token, or management endpoints",
    featureId: "F42",
    reqId: "R11-02",
    milestone: "M5",
    tier: 2,
    kind: "negative",
    requires: { mocks: ["otlp"], devOverrides: true },
    async run(ctx: TestContext) {
      const otlp = ctx.mocks.get("otlp")!;
      await otlp.setScenario({ mode: "unavailable" });
      await withOtlpTarget(ctx, async (baseUrl, http) => {
        const started = Date.now();
        const disc = await http.get(`/t/${ctx.tenant}/.well-known/openid-configuration`);
        ctx.assert.equal(disc.status, 200, disc.text);

        const basic = btoa(`monaca-admin:${ctx.adminSecret}`);
        const tokRes = await http.postForm(
          `/t/${ctx.tenant}/oauth2/token`,
          {
            grant_type: "client_credentials",
            scope: "monaca:admin",
            resource: `${process.env.MONACA_PUBLIC_BASE_URL ?? baseUrl}/v1`,
          },
          { useJar: false, headers: { authorization: `Basic ${basic}` } },
        );
        ctx.assert.equal(tokRes.status, 200, tokRes.text);
        const token = String(asObj(tokRes.json).access_token);

        const usage = await http.bearerGet("/v1/usage", token, { useJar: false });
        ctx.assert.equal(usage.status, 200, usage.text);
        ctx.assert.ok(Date.now() - started < 5_000, "503 OTLP collector must not stall Monaca endpoints");

        await pollUntil(async () => {
          const reqs = await otlp.requests();
          return reqs.some((r) => r.meta?.fault === "unavailable") ? reqs : null;
        }, 6_000, 200, "OTLP 503 attempt logged");
      });
    },
  },
  {
    id: "F42-T2-02",
    name: "OTLP collector 429 rate_limit does NOT block request path and recovers when cleared",
    featureId: "F42",
    reqId: "R11-02",
    milestone: "M5",
    tier: 2,
    kind: "negative",
    requires: { mocks: ["otlp"], devOverrides: true },
    async run(ctx: TestContext) {
      const otlp = ctx.mocks.get("otlp")!;
      await otlp.setScenario({ mode: "rate_limit" });
      await withOtlpTarget(ctx, async (_baseUrl, http) => {
        const r1 = await http.get(`/t/${ctx.tenant}/.well-known/openid-configuration`);
        ctx.assert.equal(r1.status, 200);

        await pollUntil(async () => {
          const reqs = await otlp.requests();
          return reqs.some((r) => r.meta?.fault === "rate_limit") ? reqs : null;
        }, 6_000, 200, "OTLP 429 attempt logged");

        await otlp.setScenario({ mode: "ok" });
        const r2 = await http.get(`/t/${ctx.tenant}/.well-known/jwks.json`);
        ctx.assert.equal(r2.status, 200);

        await pollUntil(async () => {
          const reqs = await otlp.requests();
          return reqs.some((r) => r.verified === true) ? reqs : null;
        }, 6_000, 200, "OTLP recovery verified export");
      });
    },
  },
  {
    id: "F42-T2-03",
    name: "OTLP collector timeout (5000ms hang) does NOT stall Monaca auth latency",
    featureId: "F42",
    reqId: "R11-02",
    milestone: "M5",
    tier: 2,
    kind: "negative",
    requires: { mocks: ["otlp"], devOverrides: true },
    async run(ctx: TestContext) {
      const otlp = ctx.mocks.get("otlp")!;
      await otlp.setScenario({ mode: "timeout", delayMs: 5_000 });
      await withOtlpTarget(ctx, async (baseUrl, http) => {
        const basic = btoa(`monaca-admin:${ctx.adminSecret}`);
        for (let i = 0; i < 3; i++) {
          const t0 = Date.now();
          const disc = await http.get(`/t/${ctx.tenant}/.well-known/openid-configuration`);
          ctx.assert.equal(disc.status, 200);
          const tok = await http.postForm(
            `/t/${ctx.tenant}/oauth2/token`,
            {
              grant_type: "client_credentials",
              scope: "monaca:admin",
              resource: `${process.env.MONACA_PUBLIC_BASE_URL ?? baseUrl}/v1`,
            },
            { useJar: false, headers: { authorization: `Basic ${basic}` } },
          );
          ctx.assert.equal(tok.status, 200);
          const elapsed = Date.now() - t0;
          ctx.assert.ok(elapsed < 1_500, `iteration ${i} took ${elapsed}ms, OTLP timeout stalled request path`);
        }
      });
    },
  },
  {
    id: "F42-T2-04",
    name: "OTLP collector rejects corrupt gzip, invalid JSON, and protobuf under strictJsonOnly without crashing",
    featureId: "F42",
    reqId: "R11-02",
    milestone: "M5",
    tier: 2,
    kind: "negative",
    requires: { mocks: ["otlp"] },
    async run(ctx: TestContext) {
      const otlp = ctx.mocks.get("otlp")!;

      const badGzip = await fetch(`${otlp.baseUrl}/v1/traces`, {
        method: "POST",
        headers: { "content-type": "application/json", "content-encoding": "gzip" },
        body: Buffer.from([0x00, 0x01, 0x02, 0x03]),
      });
      ctx.assert.equal(badGzip.status, 400);

      const badJson = await fetch(`${otlp.baseUrl}/v1/traces`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: "[]",
      });
      ctx.assert.equal(badJson.status, 400);

      const malformedJson = await fetch(`${otlp.baseUrl}/v1/metrics`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: "{bad",
      });
      ctx.assert.equal(malformedJson.status, 400);

      await otlp.setScenario({ strictJsonOnly: true });
      const protoRes = await fetch(`${otlp.baseUrl}/v1/traces`, {
        method: "POST",
        headers: { "content-type": "application/x-protobuf" },
        body: new Uint8Array([0x0a, 0x02, 0x08, 0x01]),
      });
      ctx.assert.equal(protoRes.status, 415);

      const health = await fetch(`${otlp.baseUrl}/__mock/health`);
      ctx.assert.equal(health.status, 200);
    },
  },
  {
    id: "F42-T2-05",
    name: "Malformed incoming traceparent header on Monaca HTTP request is safely ignored without 500",
    featureId: "F42",
    reqId: "R11-02",
    milestone: "M5",
    tier: 2,
    kind: "negative",
    requires: { mocks: ["otlp"], devOverrides: true },
    async run(ctx: TestContext) {
      await withOtlpTarget(ctx, async (_baseUrl, http) => {
        const res = await http.get(`/t/${ctx.tenant}/.well-known/openid-configuration`, {
          headers: {
            traceparent: "00-nothextraceid-badspanid-zz",
            tracestate: "k=".repeat(128) + "v",
          },
        });
        ctx.assert.equal(res.status, 200, `malformed traceparent caused ${res.status}: ${res.text}`);
        ctx.assert.ok(String(asObj(res.json).issuer ?? "").includes(`/t/${ctx.tenant}`));
      });
    },
  },

  // =========================================================================
  // F43: /internal/* mTLS Security Rejections — 5 Tier 2 Tests
  // =========================================================================
  {
    id: "F43-T2-01",
    name: "/internal/* rejects request with NO client certificate",
    featureId: "F43",
    reqId: "R11-05",
    milestone: "M5",
    tier: 2,
    kind: "negative",
    requires: { mtls: true },
    async run(ctx: TestContext) {
      const mat = loadMtlsMaterial(ctx);
      const outcome = await attemptMtlsRequest(`${mat.internalBaseUrl}/internal/health`, {
        ca: mat.ca,
        headers: { "x-monaca-internal-secret": ctx.internalSecret },
      });
      if (outcome.ok) {
        ctx.assert.ok(
          outcome.status === 401 || outcome.status === 403,
          `expected TLS rejection or 401/403 without client cert, got ${outcome.status}`,
        );
      } else {
        ctx.assert.equal(outcome.kind, "tls_or_network_error");
      }
    },
  },
  {
    id: "F43-T2-02",
    name: "/internal/* rejects client certificate signed by an untrusted or wrong CA",
    featureId: "F43",
    reqId: "R11-05",
    milestone: "M5",
    tier: 2,
    kind: "negative",
    requires: { mtls: true },
    async run(ctx: TestContext) {
      const mat = loadMtlsMaterial(ctx);
      const foreign = generateSelfSignedEcdsaCertPem("untrusted-foreign-client");
      const outcome = await attemptMtlsRequest(`${mat.internalBaseUrl}/internal/health`, {
        cert: foreign.certPem,
        key: foreign.keyPem,
        ca: mat.ca,
        headers: { "x-monaca-internal-secret": ctx.internalSecret },
      });
      if (outcome.ok) {
        ctx.assert.ok(
          outcome.status === 401 || outcome.status === 403,
          `expected rejection for untrusted-CA cert, got ${outcome.status}`,
        );
      } else {
        ctx.assert.equal(outcome.kind, "tls_or_network_error");
      }
    },
  },
  {
    id: "F43-T2-03",
    name: "/internal/* rejects trusted-CA client cert with mismatched SAN / CN",
    featureId: "F43",
    reqId: "R11-05",
    milestone: "M5",
    tier: 2,
    kind: "negative",
    requires: { mtls: true },
    async run(ctx: TestContext) {
      const mat = loadMtlsMaterial(ctx);
      if (!mat.wrongSanCert || !mat.wrongSanKey) {
        ctx.skip("requires MONACA_MTLS_WRONG_SAN_CERT and MONACA_MTLS_WRONG_SAN_KEY");
      }
      const outcome = await attemptMtlsRequest(
        `${mat.internalBaseUrl}/internal/tenants/${ctx.tenant}/jwks`,
        {
          cert: mat.wrongSanCert,
          key: mat.wrongSanKey,
          ca: mat.ca,
          headers: { "x-monaca-internal-secret": ctx.internalSecret },
        },
      );
      if (outcome.ok) {
        ctx.assert.ok(
          outcome.status === 401 || outcome.status === 403,
          `expected 401/403 for wrong SAN/CN cert, got ${outcome.status}`,
        );
      } else {
        ctx.assert.equal(outcome.kind, "tls_or_network_error");
      }
    },
  },
  {
    id: "F43-T2-04",
    name: "/internal/* rejects tampered client certificate bytes",
    featureId: "F43",
    reqId: "R11-05",
    milestone: "M5",
    tier: 2,
    kind: "negative",
    requires: { mtls: true },
    async run(ctx: TestContext) {
      const mat = loadMtlsMaterial(ctx);
      const tamperedCert = tamperPemCertSignature(mat.cert);
      const outcome = await attemptMtlsRequest(`${mat.internalBaseUrl}/internal/health`, {
        cert: tamperedCert,
        key: mat.key,
        ca: mat.ca,
        headers: { "x-monaca-internal-secret": ctx.internalSecret },
      });
      if (outcome.ok) {
        ctx.assert.ok(
          outcome.status === 401 || outcome.status === 403,
          `expected rejection for tampered cert, got ${outcome.status}`,
        );
      } else {
        ctx.assert.equal(outcome.kind, "tls_or_network_error");
      }
    },
  },
  {
    id: "F43-T2-05",
    name: "/internal/* rejects valid mTLS cert when X-Monaca-Internal-Secret is missing or wrong",
    featureId: "F43",
    reqId: "R11-05",
    milestone: "M5",
    tier: 2,
    kind: "negative",
    requires: { mtls: true },
    async run(ctx: TestContext) {
      const mat = loadMtlsMaterial(ctx);
      // Missing secret on GET /internal/health
      const missingRes = await attemptMtlsRequest(`${mat.internalBaseUrl}/internal/health`, {
        cert: mat.cert,
        key: mat.key,
        ca: mat.ca,
      });
      ctx.assert.ok(missingRes.ok, "valid mTLS cert should complete TLS handshake");
      if (missingRes.ok) {
        ctx.assert.equal(missingRes.status, 401);
        ctx.assert.equal(asObj(missingRes.json).monaca_error_code, "MONACA_UNAUTHORIZED");
      }

      // Wrong secret + malformed JSON body on POST /internal/audit must be 401 (not 422)
      const wrongRes = await attemptMtlsRequest(`${mat.internalBaseUrl}/internal/audit`, {
        method: "POST",
        cert: mat.cert,
        key: mat.key,
        ca: mat.ca,
        headers: {
          "content-type": "application/json",
          "x-monaca-internal-secret": "wrong-secret-value",
        },
        body: "{malformed",
      });
      ctx.assert.ok(wrongRes.ok, "valid mTLS cert should reach HTTP layer");
      if (wrongRes.ok) {
        ctx.assert.equal(wrongRes.status, 401, "InternalAuth must reject before JSON body extractor (401, not 422)");
        ctx.assert.equal(asObj(wrongRes.json).monaca_error_code, "MONACA_UNAUTHORIZED");
      }
    },
  },

  // =========================================================================
  // F44: Edge Path Isolation & /internal/* Non-Exposure — 5 Tier 2 Tests
  // =========================================================================
  {
    id: "F44-T2-01",
    name: "Public/gateway edge NEVER exposes /internal/health, /internal/audit, or /internal/tenants/{slug}/jwks",
    featureId: "F44",
    reqId: "R11-06",
    milestone: "M5",
    tier: 2,
    kind: "negative",
    requires: { gateway: true },
    async run(ctx: TestContext) {
      for (const path of [
        "/internal/health",
        `/internal/tenants/${ctx.tenant}/jwks`,
        `/internal/audit?tenant=${ctx.tenant}`,
      ]) {
        const res = await ctx.http.get(path, {
          headers: { "x-monaca-internal-secret": ctx.internalSecret },
        });
        ctx.assert.ok(
          res.status === 404 || res.status === 403,
          `public edge exposed ${path} with status ${res.status}`,
        );
      }

      const postRes = await ctx.http.postJson(
        "/internal/audit",
        {},
        { headers: { "x-monaca-internal-secret": ctx.internalSecret } },
      );
      ctx.assert.ok(
        postRes.status === 404 || postRes.status === 403,
        `public edge exposed POST /internal/audit with status ${postRes.status}`,
      );
    },
  },
  {
    id: "F44-T2-02",
    name: "Gateway /bff/* and /mcp/demo return 404 on direct monaca-server port",
    featureId: "F44",
    reqId: "R11-06",
    milestone: "M5",
    tier: 2,
    kind: "negative",
    requires: {},
    async run(ctx: TestContext) {
      let directUrl = (process.env.MONACA_SERVER_URL ?? "").replace(/\/+$/, "");
      let spawned: SpawnedServer | undefined;
      if (!directUrl || directUrl === ctx.baseUrl) {
        if (ctx.mode === "live-safe") {
          ctx.skip("live-safe mode requires separate MONACA_SERVER_URL and never spawns a local monaca-server binary");
        }
        if (ctx.fixtures.canProvisionCliTenant()) {
          spawned = await spawnMonacaServer(ctx, {});
          directUrl = spawned.url;
        } else {
          ctx.skip("requires separate MONACA_SERVER_URL or local monaca-server CLI");
        }
      }
      try {
        const directHttp = new HttpClient(directUrl);
        const bffRes = await directHttp.get("/bff/session");
        ctx.assert.equal(bffRes.status, 404, "direct monaca-server must not host /bff/session");
        const mcpRes = await directHttp.postJson("/mcp/demo", {});
        ctx.assert.equal(mcpRes.status, 404, "direct monaca-server must not host /mcp/demo");
      } finally {
        if (spawned) await spawned.stop();
      }
    },
  },
  {
    id: "F44-T2-03",
    name: "Direct server URL rejects /internal/mail in prod / live-safe mode with 404",
    featureId: "F44",
    reqId: "R11-06",
    milestone: "M5",
    tier: 2,
    kind: "negative",
    requires: {},
    async run(ctx: TestContext) {
      if (ctx.mode !== "live-safe" && process.env.MONACA_ENV !== "prod") {
        ctx.skip("requires MONACA_ENV=prod or --mode live-safe to assert /internal/mail is unmounted");
      }
      const targetUrl = (process.env.MONACA_SERVER_URL ?? ctx.baseUrl).replace(/\/+$/, "");
      const directHttp = new HttpClient(targetUrl);
      const res = await directHttp.get(`/internal/mail?tenant=${ctx.tenant}&to=probe@example.invalid`, {
        headers: { "x-monaca-internal-secret": ctx.internalSecret },
      });
      ctx.assert.equal(res.status, 404, `/internal/mail must be 404 in prod, got ${res.status}`);
    },
  },
  {
    id: "F44-T2-04",
    name: "Custom tenant hostname rejects /.well-known/*, /v1/*, /t/*, /internal/*, /healthz, /metrics (404)",
    featureId: "F44",
    reqId: "R11-06",
    milestone: "M5",
    tier: 2,
    kind: "negative",
    requires: { devOverrides: true },
    async run(ctx: TestContext) {
      let targetHttp = ctx.http;
      let spawned: SpawnedServer | undefined;
      let txtServer: ReturnType<typeof Bun.serve> | undefined;
      const txtRecords: Record<string, string[]> = {};
      let customHost = `${ctx.fixtures.prefix("unkhost").slice(0, 24)}.example.test`;

      try {
        if (ctx.fixtures.canProvisionCliTenant() && !process.env.MONACA_DOMAIN_TXT_ENDPOINT) {
          txtServer = Bun.serve({
            hostname: "127.0.0.1",
            port: 0,
            fetch(req) {
              const name = new URL(req.url).searchParams.get("name") ?? "";
              return new Response(JSON.stringify({ records: txtRecords[name] ?? [] }), {
                headers: { "content-type": "application/json" },
              });
            },
          });
          spawned = await spawnMonacaServer(ctx, {
            MONACA_DOMAIN_TXT_ENDPOINT: `http://127.0.0.1:${txtServer.port}`,
            MONACA_DOMAIN_CACHE_REFRESH_SECS: "1",
          });
          targetHttp = new HttpClient(spawned.url);

          const adminToken = await ctx.fixtures.getAdminToken(targetHttp);
          const createRes = await targetHttp.postJson(
            "/v1/tenant-domains",
            { domain: customHost },
            { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
          );
          ctx.assert.equal(createRes.status, 201, createRes.text);
          const domObj = asObj(createRes.json);
          txtRecords[String(domObj.verification_record)] = [String(domObj.verification_value)];
          await targetHttp.postJson(
            `/v1/tenant-domains/${customHost}/verify`,
            {},
            { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
          );
          await targetHttp.postJson(
            `/v1/tenant-domains/${customHost}/activate`,
            {},
            { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
          );
          await Bun.sleep(1_200);
        } else if (process.env.MONACA_SERVER_URL) {
          targetHttp = new HttpClient(process.env.MONACA_SERVER_URL);
        }

        const disallowedPaths = [
          "/.well-known/openid-configuration",
          `/t/${ctx.tenant}/oauth2/authorize`,
          "/v1/me",
          "/internal/health",
          "/healthz",
          "/metrics",
        ];
        for (const p of disallowedPaths) {
          const res = await targetHttp.get(p, {
            headers: {
              host: customHost,
              "x-monaca-internal-secret": ctx.internalSecret,
            },
          });
          ctx.assert.problem(res, 404, "MONACA_NOT_FOUND");
        }
      } finally {
        if (spawned) await spawned.stop();
        txtServer?.stop(true);
      }
    },
  },
  {
    id: "F44-T2-05",
    name: "Gateway proxy returns 502 MONACA_UPSTREAM_UNAVAILABLE problem+json when server is unreachable",
    featureId: "F44",
    reqId: "R11-06",
    milestone: "M5",
    tier: 2,
    kind: "negative",
    requires: {},
    async run(ctx: TestContext) {
      const gwEntry = resolve(import.meta.dir, "../../../../apps/gateway/src/main.ts");
      if (!existsSync(gwEntry)) {
        ctx.skip("apps/gateway/src/main.ts not found");
      }
      const gwPort = await getFreePort();
      const closedPort = await getFreePort();
      const gwUrl = `http://127.0.0.1:${gwPort}`;

      const proc = Bun.spawn(["bun", "run", gwEntry], {
        stdout: "pipe",
        stderr: "pipe",
        env: {
          ...process.env,
          MONACA_ENV: "dev",
          MONACA_GATEWAY_ADDR: `127.0.0.1:${gwPort}`,
          MONACA_PUBLIC_BASE_URL: gwUrl,
          MONACA_SERVER_URL: `http://127.0.0.1:${closedPort}`,
          MONACA_DEV_PROXY: "1",
          MONACA_INTERNAL_SECRET: ctx.internalSecret,
          MONACA_CONSOLE_CLIENT_SECRET: ctx.consoleSecret,
        },
      });

      try {
        await pollUntil(async () => {
          const r = await fetch(`${gwUrl}/healthz`).catch(() => null);
          return r && r.status === 200 ? r : null;
        }, 10_000, 150, "ephemeral gateway /healthz");

        const gwHttp = new HttpClient(gwUrl);
        const res = await gwHttp.get(`/t/${ctx.tenant}/.well-known/openid-configuration`);
        const body = ctx.assert.problem(res, 502, "MONACA_UPSTREAM_UNAVAILABLE");
        ctx.assert.ok(!res.text.includes(ctx.internalSecret), "502 body must never leak internal secret");
        ctx.assert.ok(!res.text.includes("at "), "502 body must never leak stack trace");
        ctx.assert.equal(body.status, 502);
      } finally {
        try {
          proc.kill();
        } catch {
          // ignore
        }
        await Promise.race([proc.exited.catch(() => {}), Bun.sleep(3_000)]);
      }
    },
  },

  // =========================================================================
  // F45: KMS / Vault Transit KEK Negative & Failure Modes — 5 Tier 2 Tests
  // =========================================================================
  {
    id: "F45-T2-01",
    name: "Server refuses to start (non-zero exit) when Vault is sealed (503)",
    featureId: "F45",
    reqId: "R11-04",
    milestone: "M5",
    tier: 2,
    kind: "negative",
    requires: { mocks: ["kms-vault"], cli: true },
    async run(ctx: TestContext) {
      const vault = ctx.mocks.get("kms-vault")!;
      await vault.setScenario({ sealed: true });

      const healthRes = await fetch(`${vault.baseUrl}/v1/sys/health`);
      ctx.assert.equal(healthRes.status, 503);

      const failRes = await expectServerStartFailure(ctx, {
        MONACA_KEY_PROVIDER: "vault",
        MONACA_VAULT_ADDR: vault.baseUrl,
        MONACA_VAULT_TOKEN: "mock-vault-root-token",
        MONACA_VAULT_KEY: "monaca-kek",
      });
      ctx.assert.notEqual(failRes.exitCode, 0, "sealed Vault must fail-closed on startup");
      ctx.assert.ok(failRes.output.length > 0, "expected diagnostic error on sealed Vault startup");
    },
  },
  {
    id: "F45-T2-02",
    name: "Server refuses to start and Vault Transit rejects when token is denied (403)",
    featureId: "F45",
    reqId: "R11-04",
    milestone: "M5",
    tier: 2,
    kind: "negative",
    requires: { mocks: ["kms-vault"], cli: true },
    async run(ctx: TestContext) {
      const vault = ctx.mocks.get("kms-vault")!;
      await vault.setScenario({ denyToken: true });

      const directRes = await fetch(`${vault.baseUrl}/v1/transit/encrypt/monaca-kek`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "x-vault-token": "mock-vault-root-token",
        },
        body: JSON.stringify({ plaintext: Buffer.from("secret").toString("base64") }),
      });
      ctx.assert.equal(directRes.status, 403);

      const badToken = "secret-vault-token-must-not-leak";
      const failRes = await expectServerStartFailure(ctx, {
        MONACA_KEY_PROVIDER: "vault",
        MONACA_VAULT_ADDR: vault.baseUrl,
        MONACA_VAULT_TOKEN: badToken,
        MONACA_VAULT_KEY: "monaca-kek",
      });
      ctx.assert.notEqual(failRes.exitCode, 0, "denied Vault token must fail-closed on startup");
      ctx.assert.ok(!failRes.output.includes(badToken), "startup error must never echo Vault token");
    },
  },
  {
    id: "F45-T2-03",
    name: "Disabled KEK fails Vault Transit and Generic KMS encrypt/decrypt cleanly (400)",
    featureId: "F45",
    reqId: "R11-04",
    milestone: "M5",
    tier: 2,
    kind: "negative",
    requires: { mocks: ["kms-vault"] },
    async run(ctx: TestContext) {
      const vault = ctx.mocks.get("kms-vault")!;
      await vault.setScenario({ disabledKeys: ["monaca-kek"] });

      const headers = {
        "content-type": "application/json",
        "x-vault-token": "mock-vault-root-token",
      };
      const encRes = await fetch(`${vault.baseUrl}/v1/transit/encrypt/monaca-kek`, {
        method: "POST",
        headers,
        body: JSON.stringify({ plaintext: Buffer.from("hello").toString("base64") }),
      });
      ctx.assert.equal(encRes.status, 400);
      ctx.assert.includes(await encRes.text(), "disabled");

      const decRes = await fetch(`${vault.baseUrl}/v1/transit/decrypt/monaca-kek`, {
        method: "POST",
        headers,
        body: JSON.stringify({ ciphertext: "vault:v1:AAAA" }),
      });
      ctx.assert.equal(decRes.status, 400);
      ctx.assert.includes(await decRes.text(), "disabled");

      const kmsRes = await fetch(`${vault.baseUrl}/kms/v1/keys/monaca-kek/encrypt`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ plaintext: Buffer.from("hello").toString("base64") }),
      });
      ctx.assert.equal(kmsRes.status, 400);
      ctx.assert.includes(await kmsRes.text(), "disabled");
    },
  },
  {
    id: "F45-T2-04",
    name: "Retired key version below minDecryptionVersion refuses decryption (400)",
    featureId: "F45",
    reqId: "R11-04",
    milestone: "M5",
    tier: 2,
    kind: "negative",
    requires: { mocks: ["kms-vault"] },
    async run(ctx: TestContext) {
      const vault = ctx.mocks.get("kms-vault")!;
      const headers = {
        "content-type": "application/json",
        "x-vault-token": "mock-vault-root-token",
      };
      const ptB64 = Buffer.from("v1-key-material").toString("base64");
      const encRes = await fetch(`${vault.baseUrl}/v1/transit/encrypt/monaca-kek`, {
        method: "POST",
        headers,
        body: JSON.stringify({ plaintext: ptB64 }),
      });
      ctx.assert.equal(encRes.status, 200);
      const ciphertext = String(asObj(asObj(await encRes.json()).data).ciphertext);
      ctx.assert.match(ciphertext, /^vault:v1:/);

      const rotRes = await fetch(`${vault.baseUrl}/v1/transit/keys/monaca-kek/rotate`, {
        method: "POST",
        headers,
      });
      ctx.assert.equal(rotRes.status, 204);
      await vault.setScenario({ minDecryptionVersion: { "monaca-kek": 2 } });

      const decVault = await fetch(`${vault.baseUrl}/v1/transit/decrypt/monaca-kek`, {
        method: "POST",
        headers,
        body: JSON.stringify({ ciphertext }),
      });
      ctx.assert.equal(decVault.status, 400);
      ctx.assert.includes(await decVault.text(), "min_decryption_version");

      const decKms = await fetch(`${vault.baseUrl}/kms/v1/keys/monaca-kek/decrypt`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ ciphertext }),
      });
      ctx.assert.equal(decKms.status, 400);
    },
  },
  {
    id: "F45-T2-05",
    name: "Tampered ciphertext, mismatched AAD context, or invalid prefix fails GCM authentication (400)",
    featureId: "F45",
    reqId: "R11-04",
    milestone: "M5",
    tier: 2,
    kind: "negative",
    requires: { mocks: ["kms-vault"] },
    async run(ctx: TestContext) {
      const vault = ctx.mocks.get("kms-vault")!;
      const headers = {
        "content-type": "application/json",
        "x-vault-token": "mock-vault-root-token",
      };
      const ctxA = Buffer.from("tenant:alpha", "utf8").toString("base64");
      const ctxB = Buffer.from("tenant:beta", "utf8").toString("base64");

      const encRes = await fetch(`${vault.baseUrl}/v1/transit/encrypt/monaca-kek`, {
        method: "POST",
        headers,
        body: JSON.stringify({
          plaintext: Buffer.from("aad-protected-secret").toString("base64"),
          context: ctxA,
        }),
      });
      ctx.assert.equal(encRes.status, 200);
      const ct = String(asObj(asObj(await encRes.json()).data).ciphertext);

      // 1. Flip 1 byte in GCM ciphertext
      const parts = ct.split(":");
      const rawBuf = Buffer.from(parts[2]!, "base64");
      rawBuf[rawBuf.length - 1] = rawBuf[rawBuf.length - 1]! ^ 0x01;
      const tamperedCt = `${parts[0]}:${parts[1]}:${rawBuf.toString("base64")}`;

      const tamperRes = await fetch(`${vault.baseUrl}/v1/transit/decrypt/monaca-kek`, {
        method: "POST",
        headers,
        body: JSON.stringify({ ciphertext: tamperedCt, context: ctxA }),
      });
      ctx.assert.equal(tamperRes.status, 400);

      // 2. Wrong AAD context
      const wrongCtxRes = await fetch(`${vault.baseUrl}/v1/transit/decrypt/monaca-kek`, {
        method: "POST",
        headers,
        body: JSON.stringify({ ciphertext: ct, context: ctxB }),
      });
      ctx.assert.equal(wrongCtxRes.status, 400);

      // 3. Invalid ciphertext prefix
      const badPrefixRes = await fetch(`${vault.baseUrl}/v1/transit/decrypt/monaca-kek`, {
        method: "POST",
        headers,
        body: JSON.stringify({ ciphertext: "raw:v1:AAAA" }),
      });
      ctx.assert.equal(badPrefixRes.status, 400);
    },
  },

  // =========================================================================
  // F46: SIEM Audit Export & Chain Tamper / Access Negative Tests — 5 Tier 2 Tests
  // =========================================================================
  {
    id: "F46-T2-01",
    name: "Unauthenticated or non-admin token is rejected on /v1/audit/export and /v1/orgs/{org}/audit/export",
    featureId: "F46",
    reqId: "R10-01",
    milestone: "M5",
    tier: 2,
    kind: "negative",
    requires: {},
    async run(ctx: TestContext) {
      const unauth1 = await ctx.http.get("/v1/audit/export", { useJar: false });
      ctx.assert.problem(unauth1, 401, "MONACA_UNAUTHORIZED");

      const unauth2 = await ctx.http.get(`/v1/orgs/${ctx.org}/audit/export`, { useJar: false });
      ctx.assert.problem(unauth2, 401, "MONACA_UNAUTHORIZED");

      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const acc = await createAccountInOrg(ctx, ctx.http, adminToken, "nonadm-exp");
      const client = await createTempClient(ctx, ctx.http, adminToken, "nonadm-c");
      try {
        const { code, verifier } = await signInUserInteractive(ctx, ctx.http, {
          clientId: client.clientId,
          email: acc.email,
          password: acc.password,
          resource: `${ctx.baseUrl}/v1`,
        });
        const tokRes = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/token`,
          {
            grant_type: "authorization_code",
            code,
            redirect_uri: "http://localhost:5173/bff/callback",
            client_id: client.clientId,
            code_verifier: verifier,
            resource: `${ctx.baseUrl}/v1`,
          },
          { useJar: false },
        );
        ctx.assert.equal(tokRes.status, 200, tokRes.text);
        const userToken = String(asObj(tokRes.json).access_token);

        const forb1 = await ctx.http.bearerGet("/v1/audit/export", userToken, { useJar: false });
        ctx.assert.problem(forb1, 403, "MONACA_INSUFFICIENT_SCOPE");

        const forb2 = await ctx.http.bearerGet(`/v1/orgs/${ctx.org}/audit/export`, userToken, {
          useJar: false,
        });
        ctx.assert.problem(forb2, 403, "MONACA_INSUFFICIENT_SCOPE");
      } finally {
        await deleteClientSafe(ctx.http, adminToken, client.rowId);
        await deleteAccountSafe(ctx.http, adminToken, acc.id, acc.email);
      }
    },
  },
  {
    id: "F46-T2-02",
    name: "Malformed or inverted time/seq bounds on audit export return 400 and unknown org returns 404",
    featureId: "F46",
    reqId: "R10-01",
    milestone: "M5",
    tier: 2,
    kind: "negative",
    requires: {},
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);

      const badTime = await ctx.http.bearerGet("/v1/audit/export?from=not-rfc3339", adminToken, {
        useJar: false,
      });
      ctx.assert.problem(badTime, 400, "MONACA_INVALID_REQUEST");

      const invertedTime = await ctx.http.bearerGet(
        "/v1/audit/export?from=2026-02-01T00:00:00Z&to=2026-01-01T00:00:00Z",
        adminToken,
        { useJar: false },
      );
      ctx.assert.problem(invertedTime, 400, "MONACA_INVALID_REQUEST");

      const invertedSeq = await ctx.http.bearerGet(
        "/v1/audit/export?from_seq=10&to_seq=5",
        adminToken,
        { useJar: false },
      );
      ctx.assert.problem(invertedSeq, 400, "MONACA_INVALID_REQUEST");

      const zeroSeq = await ctx.http.bearerGet("/v1/audit/export?from_seq=0", adminToken, {
        useJar: false,
      });
      ctx.assert.problem(zeroSeq, 400, "MONACA_INVALID_REQUEST");

      const missingOrg = await ctx.http.bearerGet(
        `/v1/orgs/nonexistent-org-${ctx.fixtures.runId}/audit/export`,
        adminToken,
        { useJar: false },
      );
      ctx.assert.problem(missingOrg, 404, "MONACA_NOT_FOUND");
    },
  },
  {
    id: "F46-T2-03",
    name: "Tampering 1 byte of exported NDJSON payload, prev_hash, or seq gap is caught by JCS+SHA-256 verification",
    featureId: "F46",
    reqId: "R10-01",
    milestone: "M5",
    tier: 2,
    kind: "negative",
    requires: {},
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      // Generate at least 3 tenant audit events so seq_gap can drop a middle line
      const createdIds: string[] = [];
      for (const lbl of ["tamp-1", "tamp-2", "tamp-3"]) {
        const r = await ctx.http.postJson(
          "/v1/roles",
          { name: ctx.fixtures.prefix(lbl), permissions: ["tools:read"] },
          { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
        );
        if (r.status === 201) createdIds.push(String(asObj(r.json).id));
      }

      try {
        const expRes = await ctx.http.bearerGet("/v1/audit/export", adminToken, {
          useJar: false,
          headers: { accept: "application/x-ndjson" },
        });
        ctx.assert.equal(expRes.status, 200, expRes.text);
        const eventLines = expRes.text
          .split(/\r?\n/)
          .map((l) => l.trim())
          .filter((l) => l.length > 0)
          .map((l) => JSON.parse(l) as Record<string, unknown>)
          .filter((o) => typeof o.seq === "number");
        ctx.assert.ok(eventLines.length >= 3, "expected at least 3 audit events");

        // Baseline valid
        const baseline = verifyNdjsonAuditExport(
          eventLines.map((o) => JSON.stringify(o)).join("\n"),
        );
        ctx.assert.equal(baseline.valid, true);

        // (a) Payload mutation
        const tamperedPayload = eventLines.map((o) => structuredClone(o));
        tamperedPayload[1]!.action = "tampered.action";
        const resA = verifyNdjsonAuditExport(tamperedPayload.map((o) => JSON.stringify(o)).join("\n"));
        ctx.assert.equal(resA.valid, false);
        ctx.assert.equal(resA.reason, "hash_mismatch");
        ctx.assert.equal(resA.failedSeq, Number(eventLines[1]!.seq));

        // (b) prev_hash mutation
        const tamperedPrev = eventLines.map((o) => structuredClone(o));
        const origPrev = String(tamperedPrev[1]!.prev_hash);
        tamperedPrev[1]!.prev_hash = (origPrev[0] === "a" ? "b" : "a") + origPrev.slice(1);
        const resB = verifyNdjsonAuditExport(tamperedPrev.map((o) => JSON.stringify(o)).join("\n"));
        ctx.assert.equal(resB.valid, false);
        ctx.assert.equal(resB.reason, "prev_hash_mismatch");
        ctx.assert.equal(resB.failedSeq, Number(eventLines[1]!.seq));

        // (c) seq_gap (drop middle row)
        const withGap = [eventLines[0]!, eventLines[2]!];
        const resC = verifyNdjsonAuditExport(withGap.map((o) => JSON.stringify(o)).join("\n"));
        ctx.assert.equal(resC.valid, false);
        ctx.assert.equal(resC.reason, "seq_gap");
        ctx.assert.equal(resC.failedSeq, Number(eventLines[2]!.seq));
      } finally {
        for (const id of createdIds) {
          await ctx.http
            .delete(`/v1/roles/${id}`, {
              useJar: false,
              headers: { authorization: `Bearer ${adminToken}` },
            })
            .catch(() => {});
        }
      }
    },
  },
  {
    id: "F46-T2-04",
    name: "Audit export is strictly read-only and never appends audit events itself",
    featureId: "F46",
    reqId: "R10-01",
    milestone: "M5",
    tier: 2,
    kind: "negative",
    requires: {},
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);

      const beforeTenant = asObj(
        asObj((await ctx.http.bearerGet("/v1/audit?limit=1", adminToken, { useJar: false })).json).head,
      );
      const beforeOrg = asObj(
        asObj((await ctx.http.bearerGet(`/v1/orgs/${ctx.org}/audit?limit=1`, adminToken, { useJar: false })).json).head,
      );

      for (let i = 0; i < 2; i++) {
        const r1 = await ctx.http.bearerGet("/v1/audit/export", adminToken, {
          useJar: false,
          headers: { accept: "application/x-ndjson" },
        });
        ctx.assert.equal(r1.status, 200);
        const r2 = await ctx.http.bearerGet(`/v1/orgs/${ctx.org}/audit/export`, adminToken, {
          useJar: false,
          headers: { accept: "application/x-ndjson" },
        });
        ctx.assert.equal(r2.status, 200);
      }

      const afterTenant = asObj(
        asObj((await ctx.http.bearerGet("/v1/audit?limit=1", adminToken, { useJar: false })).json).head,
      );
      const afterOrg = asObj(
        asObj((await ctx.http.bearerGet(`/v1/orgs/${ctx.org}/audit?limit=1`, adminToken, { useJar: false })).json).head,
      );

      ctx.assert.equal(afterTenant.seq, beforeTenant.seq);
      ctx.assert.equal(afterTenant.hash, beforeTenant.hash);
      ctx.assert.equal(afterOrg.seq, beforeOrg.seq);
      ctx.assert.equal(afterOrg.hash, beforeOrg.hash);
    },
  },
  {
    id: "F46-T2-05",
    name: "Corrupted backup dump or invalid SQL identifier fails PITR / restore drill non-zero",
    featureId: "F46",
    reqId: "R11-03",
    milestone: "M5",
    tier: 2,
    kind: "negative",
    requires: { cli: true },
    async run(ctx: TestContext) {
      const pitrScript = resolve(import.meta.dir, "../../../../deploy/pitr-drill.sh");
      const restoreScript = resolve(import.meta.dir, "../../../../deploy/restore-drill.sh");
      const script = existsSync(pitrScript) ? pitrScript : restoreScript;
      if (!existsSync(script)) {
        ctx.skip("deploy/restore-drill.sh and deploy/pitr-drill.sh not found");
      }
      const bashCheck = Bun.spawnSync(["bash", "--version"]);
      if (bashCheck.exitCode !== 0) {
        ctx.skip("bash not available on host");
      }

      const tmpDir = join(tmpdir(), `monaca-e2e-pitr-${crypto.randomUUID().slice(0, 8)}`);
      await mkdir(tmpDir, { recursive: true });
      try {
        const emptyDump = resolve(tmpDir, "empty.dump");
        writeFileSync(emptyDump, "");

        // 1. Empty dump must exit non-zero
        const p1 = Bun.spawn(
          ["bash", script, "--dump", emptyDump, "--target-db", "monaca_bad_dump", "--dsn", "postgres://invalid", "--admin-dsn", "postgres://invalid"],
          { stdout: "pipe", stderr: "pipe" },
        );
        const code1 = await p1.exited;
        ctx.assert.notEqual(code1, 0, "empty dump must exit non-zero");

        // 2. SQL injection target-db identifier must exit non-zero (2)
        const corruptDump = resolve(tmpDir, "corrupt.dump");
        writeFileSync(corruptDump, "NOT_A_PG_DUMP");
        const p2 = Bun.spawn(
          ["bash", script, "--dump", corruptDump, "--target-db", "bad;DROP TABLE x", "--dsn", "postgres://invalid", "--admin-dsn", "postgres://invalid"],
          { stdout: "pipe", stderr: "pipe" },
        );
        const code2 = await p2.exited;
        ctx.assert.notEqual(code2, 0, "invalid SQL identifier --target-db must exit non-zero");
      } finally {
        await rm(tmpDir, { recursive: true, force: true }).catch(() => {});
      }
    },
  },

  // =========================================================================
  // F47: Personal Data Export (GDPR / PIPL) Negative & Isolation Tests — 5 Tier 2 Tests
  // =========================================================================
  {
    id: "F47-T2-01",
    name: "Unauthenticated GET /t/{tenant}/account/export returns 401 MONACA_UNAUTHORIZED",
    featureId: "F47",
    reqId: "R10-02",
    milestone: "M5",
    tier: 2,
    kind: "negative",
    requires: {},
    async run(ctx: TestContext) {
      const res = await ctx.http.get(`/t/${ctx.tenant}/account/export`, { useJar: false });
      ctx.assert.problem(res, 401, "MONACA_UNAUTHORIZED");
    },
  },
  {
    id: "F47-T2-02",
    name: "Forged or revoked monaca_session cookie returns 401 MONACA_UNAUTHORIZED on /account/export",
    featureId: "F47",
    reqId: "R10-02",
    milestone: "M5",
    tier: 2,
    kind: "negative",
    requires: {},
    async run(ctx: TestContext) {
      // 1. Forged cookie
      const forged = await ctx.http.get(`/t/${ctx.tenant}/account/export`, {
        useJar: false,
        headers: { cookie: "monaca_session=ses_00000000000000000000000000" },
      });
      ctx.assert.problem(forged, 401, "MONACA_UNAUTHORIZED");

      // 2. Real session revoked by admin
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const acc = await createAccountInOrg(ctx, ctx.http, adminToken, "gdpr-rev");
      const client = await createTempClient(ctx, ctx.http, adminToken, "gdpr-rev-c");
      try {
        await signInUserInteractive(ctx, ctx.http, {
          clientId: client.clientId,
          email: acc.email,
          password: acc.password,
        });
        const okBefore = await ctx.http.get(`/t/${ctx.tenant}/account/export`);
        ctx.assert.equal(okBefore.status, 200);

        const revRes = await ctx.http.delete(`/v1/accounts/${acc.id}/sessions`, {
          useJar: false,
          headers: { authorization: `Bearer ${adminToken}` },
        });
        ctx.assert.equal(revRes.status, 200);

        const afterRevoke = await ctx.http.get(`/t/${ctx.tenant}/account/export`);
        ctx.assert.problem(afterRevoke, 401, "MONACA_UNAUTHORIZED");
      } finally {
        await deleteClientSafe(ctx.http, adminToken, client.rowId);
        await deleteAccountSafe(ctx.http, adminToken, acc.id, acc.email);
      }
    },
  },
  {
    id: "F47-T2-03",
    name: "Disabled/suspended user cannot export personal data with pre-existing session cookie (401)",
    featureId: "F47",
    reqId: "R10-02",
    milestone: "M5",
    tier: 2,
    kind: "negative",
    requires: {},
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const acc = await createAccountInOrg(ctx, ctx.http, adminToken, "gdpr-dis");
      const client = await createTempClient(ctx, ctx.http, adminToken, "gdpr-dis-c");
      try {
        await signInUserInteractive(ctx, ctx.http, {
          clientId: client.clientId,
          email: acc.email,
          password: acc.password,
        });

        const disRes = await ctx.http.patchJson(
          `/v1/accounts/${acc.id}`,
          { state: "disabled" },
          { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
        );
        ctx.assert.equal(disRes.status, 200);

        const expRes = await ctx.http.get(`/t/${ctx.tenant}/account/export`);
        ctx.assert.problem(expRes, 401, "MONACA_UNAUTHORIZED");
      } finally {
        await deleteClientSafe(ctx.http, adminToken, client.rowId);
        await deleteAccountSafe(ctx.http, adminToken, acc.id, acc.email);
      }
    },
  },
  {
    id: "F47-T2-04",
    name: "Cross-user isolation: User A export never contains User B email, ID, sessions, or consents",
    featureId: "F47",
    reqId: "R10-02",
    milestone: "M5",
    tier: 2,
    kind: "negative",
    requires: {},
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const accA = await createAccountInOrg(ctx, ctx.http, adminToken, "gdpr-iso-a");
      const accB = await createAccountInOrg(ctx, ctx.http, adminToken, "gdpr-iso-b");
      const client = await createTempClient(ctx, ctx.http, adminToken, "gdpr-iso-c");
      try {
        const httpA = new HttpClient(ctx.baseUrl);
        const httpB = new HttpClient(ctx.baseUrl);
        await signInUserInteractive(ctx, httpA, {
          clientId: client.clientId,
          email: accA.email,
          password: accA.password,
        });
        await signInUserInteractive(ctx, httpB, {
          clientId: client.clientId,
          email: accB.email,
          password: accB.password,
        });

        const bSessRes = await httpB.get(`/t/${ctx.tenant}/account/sessions`);
        ctx.assert.equal(bSessRes.status, 200);
        const bSessId = String(asObj(asArr(asObj(bSessRes.json).items)[0]).id);

        const expA = await httpA.get(`/t/${ctx.tenant}/account/export`);
        ctx.assert.equal(expA.status, 200);
        ctx.assert.includes(expA.text, accA.id);
        ctx.assert.includes(expA.text, accA.email);
        ctx.assert.ok(!expA.text.includes(accB.id), "User A export leaked User B account id");
        ctx.assert.ok(!expA.text.includes(accB.email), "User A export leaked User B email");
        ctx.assert.ok(!expA.text.includes(bSessId), "User A export leaked User B session id");
      } finally {
        await deleteClientSafe(ctx.http, adminToken, client.rowId);
        await deleteAccountSafe(ctx.http, adminToken, accA.id, accA.email);
        await deleteAccountSafe(ctx.http, adminToken, accB.id, accB.email);
      }
    },
  },
  {
    id: "F47-T2-05",
    name: "Cross-tenant isolation and read-only method safety on /account/export",
    featureId: "F47",
    reqId: "R10-02",
    milestone: "M5",
    tier: 2,
    kind: "negative",
    requires: {},
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const acc = await createAccountInOrg(ctx, ctx.http, adminToken, "gdpr-xten");
      const client = await createTempClient(ctx, ctx.http, adminToken, "gdpr-xt-c");
      try {
        await signInUserInteractive(ctx, ctx.http, {
          clientId: client.clientId,
          email: acc.email,
          password: acc.password,
        });

        const missingTenant = await ctx.http.get(
          `/t/no-such-tenant-${ctx.fixtures.runId}/account/export`,
        );
        ctx.assert.problem(missingTenant, 404, "MONACA_NOT_FOUND");

        if (ctx.tenant !== "demo") {
          const otherTenant = await ctx.http.get("/t/demo/account/export");
          ctx.assert.problem(otherTenant, 401, "MONACA_UNAUTHORIZED");
        }

        const postRes = await ctx.http.postJson(`/t/${ctx.tenant}/account/export`, {});
        ctx.assert.equal(postRes.status, 405, "POST /account/export must return 405 Method Not Allowed");

        const delRes = await ctx.http.delete(`/t/${ctx.tenant}/account/export`);
        ctx.assert.equal(delRes.status, 405, "DELETE /account/export must return 405 Method Not Allowed");
      } finally {
        await deleteClientSafe(ctx.http, adminToken, client.rowId);
        await deleteAccountSafe(ctx.http, adminToken, acc.id, acc.email);
      }
    },
  },

  // =========================================================================
  // F48: OpenID Conformance & Logto Migration Negative / Corner Tests — 5 Tier 2 Tests
  // =========================================================================
  {
    id: "F48-T2-01",
    name: "Unregistered redirect_uri or unknown client_id returns 400 problem+json and NEVER redirects",
    featureId: "F48",
    reqId: "R1-09",
    milestone: "M5",
    tier: 2,
    kind: "negative",
    requires: {},
    async run(ctx: TestContext) {
      const pkce = generatePkce();
      const badRedirectQ = new URLSearchParams({
        client_id: "e2e-login",
        redirect_uri: "https://evil.example/cb",
        response_type: "code",
        scope: "openid",
        state: "s1",
        code_challenge: pkce.challenge,
        code_challenge_method: "S256",
      });
      const r1 = await ctx.http.get(`/t/${ctx.tenant}/oauth2/authorize?${badRedirectQ.toString()}`);
      ctx.assert.problem(r1, 400, "MONACA_INVALID_REQUEST");
      ctx.assert.equal(r1.location, null, "unregistered redirect_uri must NEVER redirect");

      const badClientQ = new URLSearchParams({
        client_id: `unknown-${ctx.fixtures.runId}`,
        redirect_uri: "http://localhost:5173/bff/callback",
        response_type: "code",
        scope: "openid",
        state: "s2",
        code_challenge: pkce.challenge,
        code_challenge_method: "S256",
      });
      const r2 = await ctx.http.get(`/t/${ctx.tenant}/oauth2/authorize?${badClientQ.toString()}`);
      ctx.assert.problem(r2, 400, "MONACA_INVALID_REQUEST");
      ctx.assert.equal(r2.location, null, "unknown client_id must NEVER redirect");
    },
  },
  {
    id: "F48-T2-02",
    name: "Authorization code replay and PKCE code_verifier mismatch are rejected (400 invalid_grant)",
    featureId: "F48",
    reqId: "R1-09",
    milestone: "M5",
    tier: 2,
    kind: "negative",
    requires: {},
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const acc = await createAccountInOrg(ctx, ctx.http, adminToken, "oidc-replay");
      const client = await createTempClient(ctx, ctx.http, adminToken, "oidc-r-c");
      try {
        const { code, verifier } = await signInUserInteractive(ctx, ctx.http, {
          clientId: client.clientId,
          email: acc.email,
          password: acc.password,
        });

        // 1. Wrong code_verifier
        const wrongPkce = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/token`,
          {
            grant_type: "authorization_code",
            code,
            redirect_uri: "http://localhost:5173/bff/callback",
            client_id: client.clientId,
            code_verifier: "wrong_verifier_value_that_is_at_least_43_chars_long_12345",
          },
          { useJar: false },
        );
        ctx.assert.tokenError(wrongPkce, 400, "invalid_grant");

        // 2. Redeem once with valid verifier (or verify code was invalidated if PKCE failure consumed it)
        const okRes = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/token`,
          {
            grant_type: "authorization_code",
            code,
            redirect_uri: "http://localhost:5173/bff/callback",
            client_id: client.clientId,
            code_verifier: verifier,
          },
          { useJar: false },
        );
        if (okRes.status === 200) {
          // 3. Replay same code must fail with invalid_grant
          const replayRes = await ctx.http.postForm(
            `/t/${ctx.tenant}/oauth2/token`,
            {
              grant_type: "authorization_code",
              code,
              redirect_uri: "http://localhost:5173/bff/callback",
              client_id: client.clientId,
              code_verifier: verifier,
            },
            { useJar: false },
          );
          ctx.assert.tokenError(replayRes, 400, "invalid_grant");
        } else {
          ctx.assert.tokenError(okRes, 400, "invalid_grant");
        }
      } finally {
        await deleteClientSafe(ctx.http, adminToken, client.rowId);
        await deleteAccountSafe(ctx.http, adminToken, acc.id, acc.email);
      }
    },
  },
  {
    id: "F48-T2-03",
    name: "prompt=none without session (login_required), without consent (consent_required), and prompt=none login (invalid_request)",
    featureId: "F48",
    reqId: "R1-09",
    milestone: "M5",
    tier: 2,
    kind: "negative",
    requires: {},
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const acc = await createAccountInOrg(ctx, ctx.http, adminToken, "oidc-pnone");
      const firstParty = await createTempClient(ctx, ctx.http, adminToken, "oidc-1p");
      const thirdParty = await createTempClient(ctx, ctx.http, adminToken, "oidc-3p", {
        isThirdParty: true,
      });
      try {
        const pkce = generatePkce();

        // 1. Fresh jar + prompt=none -> login_required
        const q1 = new URLSearchParams({
          client_id: firstParty.clientId,
          redirect_uri: "http://localhost:5173/bff/callback",
          response_type: "code",
          scope: "openid",
          state: "st-login-req",
          prompt: "none",
          code_challenge: pkce.challenge,
          code_challenge_method: "S256",
        });
        const r1 = await ctx.http.get(`/t/${ctx.tenant}/oauth2/authorize?${q1.toString()}`);
        ctx.assert.equal(r1.status, 302);
        const u1 = new URL(r1.location!, ctx.http.baseUrl);
        ctx.assert.equal(u1.searchParams.get("error"), "login_required");
        ctx.assert.equal(u1.searchParams.get("state"), "st-login-req");

        // 2. Establish session on firstParty, then prompt=none on unconsented thirdParty -> consent_required
        await signInUserInteractive(ctx, ctx.http, {
          clientId: firstParty.clientId,
          email: acc.email,
          password: acc.password,
        });
        const q2 = new URLSearchParams({
          client_id: thirdParty.clientId,
          redirect_uri: "http://localhost:5173/bff/callback",
          response_type: "code",
          scope: "openid",
          state: "st-consent-req",
          prompt: "none",
          code_challenge: pkce.challenge,
          code_challenge_method: "S256",
        });
        const r2 = await ctx.http.get(`/t/${ctx.tenant}/oauth2/authorize?${q2.toString()}`);
        ctx.assert.equal(r2.status, 302);
        const u2 = new URL(r2.location!, ctx.http.baseUrl);
        ctx.assert.equal(u2.searchParams.get("error"), "consent_required");
        ctx.assert.equal(u2.searchParams.get("state"), "st-consent-req");

        // 3. prompt=none login -> invalid_request
        const q3 = new URLSearchParams({
          client_id: firstParty.clientId,
          redirect_uri: "http://localhost:5173/bff/callback",
          response_type: "code",
          scope: "openid",
          state: "st-inv-prompt",
          prompt: "none login",
          code_challenge: pkce.challenge,
          code_challenge_method: "S256",
        });
        const r3 = await ctx.http.get(`/t/${ctx.tenant}/oauth2/authorize?${q3.toString()}`);
        ctx.assert.equal(r3.status, 302);
        const u3 = new URL(r3.location!, ctx.http.baseUrl);
        ctx.assert.equal(u3.searchParams.get("error"), "invalid_request");
        ctx.assert.equal(u3.searchParams.get("state"), "st-inv-prompt");
      } finally {
        await deleteClientSafe(ctx.http, adminToken, firstParty.rowId);
        await deleteClientSafe(ctx.http, adminToken, thirdParty.rowId);
        await deleteAccountSafe(ctx.http, adminToken, acc.id, acc.email);
      }
    },
  },
  {
    id: "F48-T2-04",
    name: "Token audience (aud), issuer (iss), and alg=none/forged JWT rejections",
    featureId: "F48",
    reqId: "R1-09",
    milestone: "M5",
    tier: 2,
    kind: "negative",
    requires: {},
    async run(ctx: TestContext) {
      // 1. Forge alg=none unsigned JWT and present to UserInfo & /v1/me
      const headerB64 = Buffer.from(JSON.stringify({ alg: "none", typ: "at+jwt" }), "utf8").toString("base64url");
      const payloadB64 = Buffer.from(
        JSON.stringify({
          iss: `${ctx.baseUrl}/t/${ctx.tenant}`,
          sub: "acc_00000000000000000000000000",
          aud: `${ctx.baseUrl}/v1`,
          tid: "ten_00000000000000000000000000",
          scope: ["openid", "monaca:admin"],
          exp: Math.floor(Date.now() / 1000) + 600,
        }),
        "utf8",
      ).toString("base64url");
      const algNoneJwt = `${headerB64}.${payloadB64}.`;

      const uiNone = await ctx.http.bearerGet(`/t/${ctx.tenant}/oauth2/userinfo`, algNoneJwt, {
        useJar: false,
      });
      ctx.assert.bearerChallenge(uiNone, 401, "invalid_token");

      const v1None = await ctx.http.bearerGet("/v1/me", algNoneJwt, { useJar: false });
      ctx.assert.problem(v1None, 401, "MONACA_UNAUTHORIZED");

      // 2. Verify @monaca/core Verifier rejects mismatched aud & iss when native binding is available
      if (ctx.capabilities.core.available && ctx.capabilities.core.Verifier) {
        const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
        const jwksRes = await ctx.http.get(`/t/${ctx.tenant}/.well-known/jwks.json`);
        ctx.assert.equal(jwksRes.status, 200);
        const discRes = await ctx.http.get(`/t/${ctx.tenant}/.well-known/openid-configuration`);
        const issuer = String(asObj(discRes.json).issuer);

        const verifier = new ctx.capabilities.core.Verifier({ clockSkewSecs: 60 });
        verifier.setKeys(issuer, jwksRes.text);

        let audErr: unknown;
        try {
          verifier.verifyAccessToken(adminToken, {
            issuer,
            audience: "https://wrong-audience.example.invalid/api",
          });
        } catch (err) {
          audErr = err;
        }
        ctx.assert.ok(audErr instanceof Error, "Verifier must reject wrong audience");

        let issErr: unknown;
        try {
          verifier.verifyAccessToken(adminToken, {
            issuer: "https://wrong-issuer.example.invalid/t/other",
            audience: `${ctx.baseUrl}/v1`,
          });
        } catch (err) {
          issErr = err;
        }
        ctx.assert.ok(issErr instanceof Error, "Verifier must reject wrong issuer");
      }
    },
  },
  {
    id: "F48-T2-05",
    name: "Logto migration negative parity: wrong password fails Argon2id, unverified social blocked, foreign iss rejected",
    featureId: "F48",
    reqId: "R5-Mig",
    milestone: "M5",
    tier: 2,
    kind: "negative",
    requires: {},
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const acc = await createAccountInOrg(ctx, ctx.http, adminToken, "logto-neg");
      const client = await createTempClient(ctx, ctx.http, adminToken, "logto-neg-c");

      try {
        // 1. Wrong password fails Argon2id with 401 MONACA_INVALID_CREDENTIALS
        const pkce = generatePkce();
        const q = new URLSearchParams({
          client_id: client.clientId,
          redirect_uri: "http://localhost:5173/bff/callback",
          response_type: "code",
          scope: "openid",
          state: "neg-1",
          code_challenge: pkce.challenge,
          code_challenge_method: "S256",
        });
        const authRes = await ctx.http.get(`/t/${ctx.tenant}/oauth2/authorize?${q.toString()}`);
        ctx.assert.equal(authRes.status, 302);
        const iid = new URL(authRes.location!, ctx.http.baseUrl).searchParams.get("interaction")!;
        const badPass = await ctx.http.postJson(`/t/${ctx.tenant}/interaction/${iid}/sign-in`, {
          identifier: acc.email,
          password: "Wrong-Logto-Password-123!",
        });
        ctx.assert.problem(badPass, 401, "MONACA_INVALID_CREDENTIALS");

        // 2. Foreign/old Logto issuer JWT is rejected 401 by UserInfo and /v1/me
        const { privateKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
        const foreignJwt = await new SignJWT({
          sub: acc.id,
          scope: "openid profile email",
          tid: "ten_00000000000000000000000000",
        })
          .setProtectedHeader({ alg: "ES256", typ: "at+jwt", kid: "old-logto-kid" })
          .setIssuer("https://auth.lincube.top/oidc")
          .setAudience(`${ctx.baseUrl}/v1`)
          .setIssuedAt()
          .setExpirationTime("5m")
          .setJti(crypto.randomUUID())
          .sign(privateKey);

        const uiForeign = await ctx.http.bearerGet(`/t/${ctx.tenant}/oauth2/userinfo`, foreignJwt, {
          useJar: false,
        });
        ctx.assert.bearerChallenge(uiForeign, 401, "invalid_token");

        const v1Foreign = await ctx.http.bearerGet("/v1/me", foreignJwt, { useJar: false });
        ctx.assert.problem(v1Foreign, 401, "MONACA_UNAUTHORIZED");

        // 3. When running against local loopback server, verify unverified social email is blocked by auto_link_verified_email
        const baseHost = new URL(ctx.baseUrl).hostname;
        if (ctx.mode === "local-mocks" && (baseHost === "127.0.0.1" || baseHost === "localhost")) {
          const mockSocial = Bun.serve({
            hostname: "127.0.0.1",
            port: 0,
            fetch(req) {
              const u = new URL(req.url);
              if (u.pathname === "/authorize") {
                const cb = u.searchParams.get("redirect_uri")!;
                const st = u.searchParams.get("state")!;
                return Response.redirect(`${cb}?code=mock-code-1&state=${encodeURIComponent(st)}`, 302);
              }
              if (u.pathname === "/token") {
                return Response.json({ access_token: "mock-social-tok", token_type: "Bearer" });
              }
              if (u.pathname === "/userinfo") {
                return Response.json({
                  sub: "logto-social-sub-unverified",
                  email: acc.email,
                  email_verified: false,
                });
              }
              return new Response("not found", { status: 404 });
            },
          });
          const connId = safeClientId(ctx, "logto-soc");
          try {
            const cRes = await ctx.http.postJson(
              "/v1/connectors",
              {
                connector_id: connId,
                provider: "generic",
                display_name: "Old Logto Social",
                link_policy: "auto_link_verified_email",
                authorize_url: `http://127.0.0.1:${mockSocial.port}/authorize`,
                token_url: `http://127.0.0.1:${mockSocial.port}/token`,
                userinfo_url: `http://127.0.0.1:${mockSocial.port}/userinfo`,
                client_id: "soc-cid",
                client_secret: "soc-csec",
                scopes: ["openid", "email"],
              },
              { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
            );
            ctx.assert.equal(cRes.status, 201, cRes.text);

            const startSoc = await ctx.http.get(
              `/t/${ctx.tenant}/connectors/${connId}/authorize?interaction=${encodeURIComponent(iid)}`,
            );
            ctx.assert.equal(startSoc.status, 302);
            const providerRedir = await ctx.http.get(startSoc.location!, { useJar: true });
            ctx.assert.equal(providerRedir.status, 302);
            const cbRes = await ctx.http.get(providerRedir.location!, { useJar: true });
            ctx.assert.ok(
              cbRes.status === 403 || (cbRes.status === 302 && (cbRes.location ?? "").includes("social_error")),
              `expected 403 MONACA_SOCIAL_UNLINKED or social_error redirect for unverified email, got ${cbRes.status} (${cbRes.text})`,
            );
          } finally {
            await ctx.http
              .delete(`/v1/connectors/${connId}`, {
                useJar: false,
                headers: { authorization: `Bearer ${adminToken}` },
              })
              .catch(() => {});
            mockSocial.stop(true);
          }
        }
      } finally {
        await deleteClientSafe(ctx.http, adminToken, client.rowId);
        await deleteAccountSafe(ctx.http, adminToken, acc.id, acc.email);
      }
    },
  },
];
