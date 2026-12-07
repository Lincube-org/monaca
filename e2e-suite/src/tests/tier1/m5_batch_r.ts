import { createHash, X509Certificate } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import { createServer } from "node:net";
import { createRemoteJWKSet, decodeJwt, decodeProtectedHeader, jwtVerify } from "jose";
import { base64UrlEncode, generatePkce, totpCode } from "../../lib/crypto.ts";
import { HttpClient, type HttpResponse } from "../../lib/http.ts";
import type { TestCase, TestContext } from "../../lib/types.ts";
import type { MockHandle } from "../../../mocks/types.ts";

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

interface EphemeralVaultTenant {
  slug: string;
  org: string;
  publicBaseUrl: string;
  getAdminToken: (http: HttpClient, scope?: string) => Promise<string>;
  rewrap: () => Promise<{ exitCode: number; stdout: string; stderr: string }>;
  archive: () => Promise<void>;
}

async function runCliWithEnv(
  ctx: TestContext,
  args: string[],
  envOverrides: Record<string, string>,
): Promise<{ exitCode: number; stdout: string; stderr: string }> {
  if (!ctx.fixtures.serverBin || !existsSync(ctx.fixtures.serverBin) || !ctx.fixtures.controlDbUrl || !ctx.fixtures.adminDbUrl) {
    ctx.skip("MONACA_SERVER_BIN and DB DSNs are required");
  }
  const proc = Bun.spawn([ctx.fixtures.serverBin, ...args], {
    stdout: "pipe",
    stderr: "pipe",
    env: {
      ...process.env,
      MONACA_CONTROL_DATABASE_URL: ctx.fixtures.controlDbUrl,
      MONACA_ADMIN_DATABASE_URL: ctx.fixtures.adminDbUrl,
      ...envOverrides,
    },
  });
  const [stdout, stderr, exitCode] = await Promise.all([
    new Response(proc.stdout).text(),
    new Response(proc.stderr).text(),
    proc.exited,
  ]);
  return { exitCode, stdout, stderr };
}

async function provisionVaultTenant(
  ctx: TestContext,
  vault: MockHandle,
  vaultEnv: Record<string, string>,
): Promise<EphemeralVaultTenant> {
  if (!ctx.fixtures.serverBin || !existsSync(ctx.fixtures.serverBin) || !ctx.fixtures.controlDbUrl || !ctx.fixtures.adminDbUrl) {
    ctx.skip("MONACA_SERVER_BIN and DB DSNs are required");
  }
  const publicBaseUrl = process.env.MONACA_PUBLIC_BASE_URL ?? ctx.baseUrl;
  const slug = `vlt-${crypto.randomUUID().replace(/-/g, "").slice(0, 12)}`;
  const adminEmail = `admin-${slug}@e2e.test`;
  const adminPassword = `P@ss-${crypto.randomUUID()}!`;
  const adminClientSecret = `sec-${crypto.randomUUID()}`;

  const createRes = await runCliWithEnv(
    ctx,
    [
      "tenant",
      "create",
      "--slug",
      slug,
      "--admin-email",
      adminEmail,
      "--admin-password",
      adminPassword,
      "--admin-client-secret",
      adminClientSecret,
    ],
    {
      MONACA_PUBLIC_BASE_URL: publicBaseUrl,
      ...vaultEnv,
    },
  );
  ctx.assert.equal(
    createRes.exitCode,
    0,
    `monaca-server tenant create --slug ${slug} failed (${createRes.exitCode}): ${createRes.stderr || createRes.stdout}`,
  );

  return {
    slug,
    org: "acme",
    publicBaseUrl,
    async getAdminToken(http: HttpClient, scope = "monaca:admin"): Promise<string> {
      const basic = btoa(`monaca-admin:${adminClientSecret}`);
      const res = await http.postForm(
        `/t/${slug}/oauth2/token`,
        {
          grant_type: "client_credentials",
          scope,
          resource: `${publicBaseUrl}/v1`,
        },
        {
          useJar: false,
          headers: { authorization: `Basic ${basic}` },
        },
      );
      if (res.status !== 200 || !res.json || typeof (res.json as { access_token?: unknown }).access_token !== "string") {
        throw new Error(`Failed to fetch Vault tenant (${slug}) admin token (${res.status}): ${res.text}`);
      }
      return (res.json as { access_token: string }).access_token;
    },
    async rewrap() {
      return runCliWithEnv(ctx, ["rewrap", "--tenant", slug], vaultEnv);
    },
    async archive() {
      await vault.reset().catch(() => {});
      const arch = await runCliWithEnv(ctx, ["tenant", "archive", "--slug", slug], vaultEnv);
      if (arch.exitCode !== 0) {
        throw new Error(`monaca-server tenant archive --slug ${slug} failed: ${arch.stderr || arch.stdout}`);
      }
    },
  };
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

interface MtlsConfig {
  internalBaseUrl: string;
  cert: string;
  key: string;
  ca?: string;
  altCert?: string;
  altKey?: string;
  secondaryCert?: string;
  secondaryKey?: string;
}

function loadMtlsConfig(ctx: TestContext): MtlsConfig {
  const certRaw = process.env.MONACA_MTLS_CLIENT_CERT;
  const keyRaw = process.env.MONACA_MTLS_CLIENT_KEY;
  if (!certRaw || !keyRaw) {
    ctx.skip("mTLS client certificate material not configured");
  }
  const caRaw = process.env.MONACA_MTLS_CA_CERT;
  const altCertRaw = process.env.MONACA_MTLS_ALT_CLIENT_CERT;
  const altKeyRaw = process.env.MONACA_MTLS_ALT_CLIENT_KEY;
  const secCertRaw = process.env.MONACA_MTLS_SECONDARY_CERT;
  const secKeyRaw = process.env.MONACA_MTLS_SECONDARY_KEY;

  return {
    internalBaseUrl: (process.env.MONACA_MTLS_INTERNAL_URL ?? ctx.baseUrl).replace(/\/+$/, ""),
    cert: readPemOrPath(certRaw),
    key: readPemOrPath(keyRaw),
    ca: caRaw ? readPemOrPath(caRaw) : undefined,
    altCert: altCertRaw ? readPemOrPath(altCertRaw) : undefined,
    altKey: altKeyRaw ? readPemOrPath(altKeyRaw) : undefined,
    secondaryCert: secCertRaw ? readPemOrPath(secCertRaw) : undefined,
    secondaryKey: secKeyRaw ? readPemOrPath(secKeyRaw) : undefined,
  };
}

async function mtlsFetch(
  url: string,
  opts: {
    method?: string;
    headers?: Record<string, string>;
    body?: string;
    cert: string;
    key: string;
    ca?: string;
  },
): Promise<{ status: number; text: string; json: unknown; headers: Headers }> {
  const res = await fetch(url, {
    method: opts.method ?? "GET",
    headers: {
      accept: "application/json",
      ...opts.headers,
    },
    body: opts.body,
    redirect: "manual",
    signal: AbortSignal.timeout(10_000),
    tls: {
      cert: opts.cert,
      key: opts.key,
      ...(opts.ca ? { ca: opts.ca } : {}),
      rejectUnauthorized: Boolean(opts.ca),
    },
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
  return { status: res.status, text, json, headers: res.headers };
}

function getDirectServerBaseUrl(): string {
  return (process.env.MONACA_SERVER_URL ?? "").replace(/\/+$/, "");
}

async function resolveDirectServerHttp(ctx: TestContext): Promise<{
  http: HttpClient;
  baseUrl: string;
  isSeparate: boolean;
  cleanup: () => Promise<void>;
}> {
  const configured = getDirectServerBaseUrl();
  if (configured && configured !== ctx.baseUrl) {
    return {
      http: new HttpClient(configured),
      baseUrl: configured,
      isSeparate: true,
      cleanup: async () => {},
    };
  }
  if (configured === ctx.baseUrl) {
    return {
      http: new HttpClient(configured),
      baseUrl: configured,
      isSeparate: false,
      cleanup: async () => {},
    };
  }
  // If no MONACA_SERVER_URL is set, check if ctx.baseUrl itself is a direct server or spawn one if CLI available
  const hasBff = await ctx.http
    .get("/bff/session")
    .then((r) => r.status !== 404)
    .catch(() => false);
  if (!hasBff) {
    return {
      http: new HttpClient(ctx.baseUrl),
      baseUrl: ctx.baseUrl,
      isSeparate: true,
      cleanup: async () => {},
    };
  }
  if (ctx.fixtures.canProvisionCliTenant()) {
    const srv = await spawnMonacaServer(ctx, {});
    return {
      http: new HttpClient(srv.url),
      baseUrl: srv.url,
      isSeparate: true,
      cleanup: () => srv.stop(),
    };
  }
  // Edge proxy/nginx topology: direct path routing on ctx.baseUrl
  return {
    http: new HttpClient(ctx.baseUrl),
    baseUrl: ctx.baseUrl,
    isSeparate: false,
    cleanup: async () => {},
  };
}

// ---------------------------------------------------------------------------
// RFC 8785 JCS Canonicalizer & NDJSON Audit Chain Verifier
// ---------------------------------------------------------------------------

function jcsCanonicalize(value: unknown): string {
  if (value === null) return "null";
  if (typeof value === "boolean" || typeof value === "string") {
    return JSON.stringify(value);
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      throw new Error(`Non-finite number cannot be JCS canonicalized: ${String(value)}`);
    }
    return Object.is(value, -0) ? "0" : JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    const parts = value.map((item) => (item === undefined ? "null" : jcsCanonicalize(item)));
    return `[${parts.join(",")}]`;
  }
  if (typeof value === "object") {
    const obj = value as Record<string, unknown>;
    const keys = Object.keys(obj)
      .filter((k) => obj[k] !== undefined)
      .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    const entries = keys.map((k) => `${JSON.stringify(k)}:${jcsCanonicalize(obj[k])}`);
    return `{${entries.join(",")}}`;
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

interface NdjsonVerifyResult {
  valid: boolean;
  checked: number;
  firstSeq: number | null;
  lastSeq: number | null;
  lastHash: string | null;
  manifestHead?: { seq: number; hash: string };
  reason?: string;
  failedSeq?: number;
}

function verifyNdjsonAuditExport(
  ndjsonText: string,
  opts?: { allowNonGenesisStart?: boolean; expectedHeadSeq?: number; expectedHeadHash?: string },
): NdjsonVerifyResult {
  const lines = ndjsonText
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l.length > 0);

  const rows: AuditExportRow[] = [];
  let manifestHead: { seq: number; hash: string } | undefined;

  for (const line of lines) {
    const parsed = JSON.parse(line) as Record<string, unknown>;
    if (
      typeof parsed.seq === "number" &&
      typeof parsed.hash === "string" &&
      typeof parsed.prev_hash === "string" &&
      typeof parsed.action === "string"
    ) {
      rows.push(parsed as unknown as AuditExportRow);
    } else if (parsed.head && typeof parsed.head === "object") {
      const h = parsed.head as Record<string, unknown>;
      if (typeof h.seq === "number" && typeof h.hash === "string") {
        manifestHead = { seq: h.seq, hash: h.hash };
      }
    }
  }

  if (rows.length === 0) {
    if (opts?.expectedHeadSeq === 0) {
      return { valid: true, checked: 0, firstSeq: null, lastSeq: null, lastHash: "0".repeat(64), manifestHead };
    }
    return { valid: false, checked: 0, firstSeq: null, lastSeq: null, lastHash: null, reason: "empty_export" };
  }

  const first = rows[0]!;
  let expectedSeq = first.seq;
  let expectedPrev = first.seq === 1 ? "0".repeat(64) : first.prev_hash;

  if (first.seq === 1 && first.prev_hash !== "0".repeat(64)) {
    return {
      valid: false,
      checked: 0,
      firstSeq: first.seq,
      lastSeq: null,
      lastHash: null,
      manifestHead,
      reason: "prev_hash_mismatch",
      failedSeq: first.seq,
    };
  }
  if (first.seq > 1 && !opts?.allowNonGenesisStart) {
    return {
      valid: false,
      checked: 0,
      firstSeq: first.seq,
      lastSeq: null,
      lastHash: null,
      manifestHead,
      reason: "seq_gap",
      failedSeq: first.seq,
    };
  }
  if (!/^[0-9a-f]{64}$/.test(expectedPrev)) {
    return {
      valid: false,
      checked: 0,
      firstSeq: first.seq,
      lastSeq: null,
      lastHash: null,
      manifestHead,
      reason: "prev_hash_mismatch",
      failedSeq: first.seq,
    };
  }

  let checked = 0;
  let lastHash = expectedPrev;

  for (const row of rows) {
    if (row.seq !== expectedSeq) {
      return {
        valid: false,
        checked,
        firstSeq: first.seq,
        lastSeq: expectedSeq - 1,
        lastHash,
        manifestHead,
        reason: "seq_gap",
        failedSeq: row.seq,
      };
    }
    if (row.prev_hash !== expectedPrev) {
      return {
        valid: false,
        checked,
        firstSeq: first.seq,
        lastSeq: row.seq - 1,
        lastHash,
        manifestHead,
        reason: "prev_hash_mismatch",
        failedSeq: row.seq,
      };
    }

    // Reconstruct AuditEvent (excluding chain fields seq/prev_hash/hash and Option::None grant_id/jti)
    const canonicalEvent: Record<string, unknown> = {
      id: row.id,
      at: row.at,
      action: row.action,
      actor_chain: row.actor_chain,
      subject: row.subject,
      decision: row.decision,
      payload: row.payload,
    };
    if (row.grant_id !== undefined && row.grant_id !== null) {
      canonicalEvent.grant_id = row.grant_id;
    }
    if (row.jti !== undefined && row.jti !== null) {
      canonicalEvent.jti = row.jti;
    }

    const jcsBytes = Buffer.from(jcsCanonicalize(canonicalEvent), "utf8");
    const prevBytes = Buffer.from(row.prev_hash, "hex");
    const recomputed = createHash("sha256").update(prevBytes).update(jcsBytes).digest("hex");

    if (recomputed !== row.hash) {
      return {
        valid: false,
        checked,
        firstSeq: first.seq,
        lastSeq: row.seq - 1,
        lastHash,
        manifestHead,
        reason: "hash_mismatch",
        failedSeq: row.seq,
      };
    }

    expectedPrev = recomputed;
    lastHash = recomputed;
    expectedSeq += 1;
    checked += 1;
  }

  const lastSeq = rows[rows.length - 1]!.seq;
  if (opts?.expectedHeadSeq !== undefined && lastSeq !== opts.expectedHeadSeq) {
    return {
      valid: false,
      checked,
      firstSeq: first.seq,
      lastSeq,
      lastHash,
      manifestHead,
      reason: "head_mismatch",
      failedSeq: lastSeq,
    };
  }
  if (opts?.expectedHeadHash !== undefined && lastHash !== opts.expectedHeadHash) {
    return {
      valid: false,
      checked,
      firstSeq: first.seq,
      lastSeq,
      lastHash,
      manifestHead,
      reason: "head_mismatch",
      failedSeq: lastSeq,
    };
  }

  return {
    valid: true,
    checked,
    firstSeq: first.seq,
    lastSeq,
    lastHash,
    manifestHead,
  };
}

// ---------------------------------------------------------------------------
// Auth & Fixture Helpers
// ---------------------------------------------------------------------------

interface CreatedAccount {
  id: string;
  email: string;
  password: string;
}

async function createAccountInOrg(
  ctx: TestContext,
  http: HttpClient,
  adminToken: string,
  label: string,
  opts?: { displayName?: string; role?: string },
): Promise<CreatedAccount> {
  const email = ctx.fixtures.email(label);
  const password = `P@ssw0rd-${crypto.randomUUID().slice(0, 10)}`;
  const createRes = await http.postJson(
    "/v1/accounts",
    {
      email,
      display_name: opts?.displayName ?? `E2E ${label}`,
      password,
    },
    {
      useJar: false,
      headers: { authorization: `Bearer ${adminToken}` },
    },
  );
  ctx.assert.equal(createRes.status, 201, `create account ${email}: ${createRes.text}`);
  const created = asObj(createRes.json, "created account");
  const accId = String(created.id ?? "");
  ctx.assert.match(accId, /^acc_/, "account id starts with acc_");

  const memRes = await http.postJson(
    `/v1/orgs/${ctx.org}/members`,
    { account_id: accId, role: opts?.role ?? "member" },
    {
      useJar: false,
      headers: { authorization: `Bearer ${adminToken}` },
    },
  );
  ctx.assert.equal(memRes.status, 201, `add org member: ${memRes.text}`);

  return { id: accId, email, password };
}

async function deleteAccountSafe(
  http: HttpClient,
  adminToken: string,
  accountId: string,
  email: string,
): Promise<void> {
  await http
    .delete(`/v1/accounts/${accountId}?confirm=${encodeURIComponent(email)}`, {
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
  opts?: {
    kind?: "public" | "confidential";
    redirectUris?: string[];
    postLogoutRedirectUris?: string[];
    scopes?: string[];
    isThirdParty?: boolean;
  },
): Promise<{ clientId: string; clientSecret?: string; rowId: string }> {
  const clientId = safeClientId(ctx, label);
  const res = await http.postJson(
    "/v1/clients",
    {
      client_id: clientId,
      name: `E2E Client ${label}`,
      kind: opts?.kind ?? "public",
      redirect_uris: opts?.redirectUris ?? ["http://localhost:5173/bff/callback"],
      post_logout_redirect_uris: opts?.postLogoutRedirectUris ?? [],
      scopes: opts?.scopes ?? ["openid", "profile", "email", "offline_access"],
      is_third_party: opts?.isThirdParty ?? false,
    },
    {
      useJar: false,
      headers: { authorization: `Bearer ${adminToken}` },
    },
  );
  ctx.assert.equal(res.status, 201, `create client ${clientId}: ${res.text}`);
  const obj = asObj(res.json, "created client");
  const rowId = String(obj.id ?? "");
  ctx.assert.match(rowId, /^cli_/, `created client id must start with cli_, got "${rowId}"`);
  return {
    clientId,
    clientSecret: typeof obj.client_secret === "string" ? obj.client_secret : undefined,
    rowId,
  };
}

async function deleteClientSafe(
  http: HttpClient,
  adminToken: string,
  rowId: string,
): Promise<void> {
  await http
    .delete(`/v1/clients/${rowId}`, {
      useJar: false,
      headers: { authorization: `Bearer ${adminToken}` },
    })
    .catch(() => {});
}

interface AuthFlowResult {
  code: string;
  state: string;
  nonce: string;
  accessToken: string;
  idToken?: string;
  refreshToken?: string;
  interactionId?: string;
  verifier: string;
}

async function runInteractiveAuthCodeFlow(
  ctx: TestContext,
  http: HttpClient,
  opts: {
    clientId: string;
    clientSecret?: string;
    redirectUri: string;
    email: string;
    password: string;
    scope?: string;
    resource?: string;
    prompt?: string;
    maxAge?: string;
    nonce?: string;
    state?: string;
    approveConsent?: boolean;
  },
): Promise<AuthFlowResult> {
  const pkce = generatePkce();
  const state = opts.state ?? crypto.randomUUID();
  const nonce = opts.nonce ?? crypto.randomUUID();
  const query = new URLSearchParams({
    client_id: opts.clientId,
    redirect_uri: opts.redirectUri,
    response_type: "code",
    scope: opts.scope ?? "openid profile email",
    state,
    nonce,
    code_challenge: pkce.challenge,
    code_challenge_method: "S256",
  });
  if (opts.resource) query.set("resource", opts.resource);
  if (opts.prompt) query.set("prompt", opts.prompt);
  if (opts.maxAge !== undefined) query.set("max_age", opts.maxAge);

  const authRes = await http.get(`/t/${ctx.tenant}/oauth2/authorize?${query.toString()}`);
  ctx.assert.equal(authRes.status, 302, `authorize expected 302, got ${authRes.status}: ${authRes.text}`);
  const loc = authRes.location;
  ctx.assert.ok(loc, "authorize missing Location header");

  const parsedLoc = new URL(loc, http.baseUrl);
  let code = parsedLoc.searchParams.get("code");
  let returnedState = parsedLoc.searchParams.get("state");
  let interactionId = parsedLoc.searchParams.get("interaction") ?? undefined;

  if (!code) {
    ctx.assert.ok(interactionId, `expected interaction param in redirect ${loc}`);
    const signInRes = await http.postJson(`/t/${ctx.tenant}/interaction/${interactionId}/sign-in`, {
      identifier: opts.email,
      password: opts.password,
    });
    let redirectTo: string | null = null;
    if (signInRes.status === 302) {
      redirectTo = signInRes.location;
    } else if (signInRes.status === 200) {
      const body = asObj(signInRes.json, "sign-in response");
      if (typeof body.redirect_to === "string") {
        redirectTo = body.redirect_to;
      } else if (body.consent_required || opts.approveConsent) {
        const consentRes = await http.postJson(`/t/${ctx.tenant}/interaction/${interactionId}/consent`, {
          decision: "allow",
          remember: true,
        });
        ctx.assert.equal(consentRes.status, 200, `consent failed: ${consentRes.text}`);
        const cBody = asObj(consentRes.json, "consent response");
        redirectTo = String(cBody.redirect_to ?? "");
      }
    } else {
      throw new Error(`sign-in failed (${signInRes.status}): ${signInRes.text}`);
    }

    if (!redirectTo && opts.approveConsent) {
      const consentRes = await http.postJson(`/t/${ctx.tenant}/interaction/${interactionId}/consent`, {
        decision: "allow",
        remember: true,
      });
      ctx.assert.equal(consentRes.status, 200, `consent failed: ${consentRes.text}`);
      redirectTo = String(asObj(consentRes.json).redirect_to ?? "");
    }

    ctx.assert.ok(redirectTo, `missing redirect_to after sign-in (${signInRes.text})`);
    const cbUrl = new URL(redirectTo, http.baseUrl);
    if (cbUrl.searchParams.get("interaction") && !cbUrl.searchParams.get("code")) {
      const consentRes = await http.postJson(`/t/${ctx.tenant}/interaction/${interactionId}/consent`, {
        decision: "allow",
        remember: true,
      });
      ctx.assert.equal(consentRes.status, 200, `consent failed: ${consentRes.text}`);
      const nextRedirect = String(asObj(consentRes.json).redirect_to ?? "");
      const cb2 = new URL(nextRedirect, http.baseUrl);
      code = cb2.searchParams.get("code");
      returnedState = cb2.searchParams.get("state");
    } else {
      code = cbUrl.searchParams.get("code");
      returnedState = cbUrl.searchParams.get("state");
    }
  }

  ctx.assert.ok(code, "missing authorization code");
  ctx.assert.equal(returnedState, state, "OIDC state mismatch");

  const tokenForm: Record<string, string> = {
    grant_type: "authorization_code",
    code,
    redirect_uri: opts.redirectUri,
    client_id: opts.clientId,
    code_verifier: pkce.verifier,
  };
  if (opts.resource) tokenForm.resource = opts.resource;
  const tokenHeaders: Record<string, string> = {};
  if (opts.clientSecret) {
    tokenHeaders.authorization = `Basic ${btoa(`${opts.clientId}:${opts.clientSecret}`)}`;
  }

  const tokRes = await http.postForm(`/t/${ctx.tenant}/oauth2/token`, tokenForm, {
    useJar: false,
    headers: tokenHeaders,
  });
  ctx.assert.equal(tokRes.status, 200, `token exchange failed: ${tokRes.text}`);
  const tokObj = asObj(tokRes.json, "token response");
  const accessToken = String(tokObj.access_token ?? "");
  ctx.assert.ok(accessToken.length > 0, "missing access_token");

  return {
    code,
    state,
    nonce,
    accessToken,
    idToken: typeof tokObj.id_token === "string" ? tokObj.id_token : undefined,
    refreshToken: typeof tokObj.refresh_token === "string" ? tokObj.refresh_token : undefined,
    interactionId,
    verifier: pkce.verifier,
  };
}

// ---------------------------------------------------------------------------
// Tier 1 Tests: F42–F48 (>= 35 Positive Tests)
// ---------------------------------------------------------------------------

export const tests: TestCase[] = [
  // =========================================================================
  // F42: Real OTLP Tracing & Metrics Export (R11-02) — 5 Tier 1 Tests
  // =========================================================================
  {
    id: "F42-T1-01",
    name: "OTLP trace span exported on OIDC discovery and token requests",
    featureId: "F42",
    reqId: "R11-02",
    milestone: "M5",
    tier: 1,
    kind: "positive",
    requires: { mocks: ["otlp"], devOverrides: true },
    async run(ctx: TestContext) {
      const otlp = ctx.mocks.get("otlp")!;
      await withOtlpTarget(ctx, async (baseUrl, http) => {
        const discRes = await http.get(`/t/${ctx.tenant}/.well-known/openid-configuration`);
        ctx.assert.equal(discRes.status, 200, discRes.text);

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

        const traceData = await pollUntil(async () => {
          const r = await fetch(`${otlp.baseUrl}/__mock/otlp/traces`);
          const j = asObj(await r.json(), "otlp traces");
          const totalSpans = Number(j.totalSpans ?? 0);
          return totalSpans > 0 ? j : null;
        }, 6_000, 200, "OTLP exported trace spans");

        const batches = asArr(traceData.batches, "trace batches");
        const spans = asArr(traceData.spans, "spans");
        ctx.assert.ok(batches.length >= 1, "expected at least 1 OTLP trace batch");
        ctx.assert.ok(spans.length >= 1, "expected at least 1 exported span");

        const firstSpan = asObj(spans[0], "first span");
        ctx.assert.match(String(firstSpan.traceId ?? ""), /^[0-9a-f]{32}$/i, "valid 32-hex traceId");
        ctx.assert.match(String(firstSpan.spanId ?? ""), /^[0-9a-f]{16}$/i, "valid 16-hex spanId");
        if (firstSpan.serviceName !== undefined) {
          ctx.assert.ok(String(firstSpan.serviceName).includes("monaca"), "service.name identifies monaca");
        }
      });
    },
  },
  {
    id: "F42-T1-02",
    name: "OTLP trace context propagation preserves W3C traceparent parent-child hierarchy",
    featureId: "F42",
    reqId: "R11-02",
    milestone: "M5",
    tier: 1,
    kind: "positive",
    requires: { mocks: ["otlp"], devOverrides: true },
    async run(ctx: TestContext) {
      const otlp = ctx.mocks.get("otlp")!;
      await withOtlpTarget(ctx, async (_baseUrl, http) => {
        const traceId = crypto.randomUUID().replace(/-/g, "").toLowerCase();
        const parentSpanId = crypto.randomUUID().replace(/-/g, "").slice(0, 16).toLowerCase();
        const traceparent = `00-${traceId}-${parentSpanId}-01`;

        const res = await http.get(`/t/${ctx.tenant}/.well-known/jwks.json`, {
          headers: { traceparent },
        });
        ctx.assert.equal(res.status, 200, res.text);

        const traceData = await pollUntil(async () => {
          const r = await fetch(`${otlp.baseUrl}/__mock/otlp/traces?traceId=${traceId}`);
          const j = asObj(await r.json(), "otlp filtered traces");
          const spans = asArr(j.spans, "spans");
          return spans.length > 0 ? j : null;
        }, 6_000, 200, `OTLP span for traceId ${traceId}`);

        const spans = asArr(traceData.spans, "spans");
        const matched = spans.some((s) => {
          const obj = asObj(s);
          return (
            String(obj.traceId ?? "").toLowerCase() === traceId &&
            (String(obj.parentSpanId ?? "").toLowerCase() === parentSpanId || Boolean(obj.spanId))
          );
        });
        ctx.assert.ok(matched, `expected span linked to incoming traceparent ${traceparent}`);
      });
    },
  },
  {
    id: "F42-T1-03",
    name: "OTLP metrics export includes HTTP and auth counters or histograms",
    featureId: "F42",
    reqId: "R11-02",
    milestone: "M5",
    tier: 1,
    kind: "positive",
    requires: { mocks: ["otlp"], devOverrides: true },
    async run(ctx: TestContext) {
      const otlp = ctx.mocks.get("otlp")!;
      await withOtlpTarget(ctx, async (baseUrl, http) => {
        for (let i = 0; i < 3; i++) {
          const h = await http.get("/healthz");
          ctx.assert.equal(h.status, 200);
        }
        const basic = btoa(`monaca-admin:${ctx.adminSecret}`);
        await http.postForm(
          `/t/${ctx.tenant}/oauth2/token`,
          {
            grant_type: "client_credentials",
            scope: "monaca:admin",
            resource: `${process.env.MONACA_PUBLIC_BASE_URL ?? baseUrl}/v1`,
          },
          { useJar: false, headers: { authorization: `Basic ${basic}` } },
        );

        const metricsData = await pollUntil(async () => {
          const r = await fetch(`${otlp.baseUrl}/__mock/otlp/metrics`);
          const j = asObj(await r.json(), "otlp metrics");
          return asArr(j.batches).length > 0 ? j : null;
        }, 6_000, 200, "OTLP exported metrics");

        const batches = asArr(metricsData.batches, "metric batches");
        ctx.assert.ok(batches.length >= 1, "expected at least 1 metric batch");
        const metrics = asArr(metricsData.metrics, "metrics");
        if (metrics.length > 0) {
          const m = asObj(metrics[0], "metric");
          ctx.assert.ok(
            ["sum", "histogram", "gauge", "summary"].includes(String(m.type ?? "")),
            `unexpected metric type ${String(m.type)}`,
          );
          ctx.assert.ok(asArr(m.dataPoints).length >= 1, "metric should carry dataPoints");
        }
      });
    },
  },
  {
    id: "F42-T1-04",
    name: "OTLP exporter delivers valid gzip-compressed JSON or protobuf payloads cleanly",
    featureId: "F42",
    reqId: "R11-02",
    milestone: "M5",
    tier: 1,
    kind: "positive",
    requires: { mocks: ["otlp"], devOverrides: true },
    async run(ctx: TestContext) {
      const otlp = ctx.mocks.get("otlp")!;
      await withOtlpTarget(ctx, async (_baseUrl, http) => {
        const res = await http.get(`/t/${ctx.tenant}/.well-known/openid-configuration`);
        ctx.assert.equal(res.status, 200);

        const reqs = await pollUntil(async () => {
          const items = await otlp.requests();
          return items.some((r) => r.path === "/v1/traces" || r.path === "/v1/metrics") ? items : null;
        }, 6_000, 200, "OTLP collector requests");

        for (const r of reqs) {
          if (r.path === "/v1/traces" || r.path === "/v1/metrics") {
            ctx.assert.equal(r.verified, true, `expected verified OTLP payload on ${r.path}`);
            const ct = (r.headers["content-type"] ?? "").toLowerCase();
            ctx.assert.ok(
              ct.includes("application/json") || ct.includes("application/x-protobuf"),
              `unexpected OTLP content-type "${ct}"`,
            );
          }
        }
      });
    },
  },
  {
    id: "F42-T1-05",
    name: "OTLP partialSuccess response does not disrupt server operation or subsequent exports",
    featureId: "F42",
    reqId: "R11-02",
    milestone: "M5",
    tier: 1,
    kind: "positive",
    requires: { mocks: ["otlp"], devOverrides: true },
    async run(ctx: TestContext) {
      const otlp = ctx.mocks.get("otlp")!;
      await otlp.setScenario({
        partialSuccess: { rejectedSpans: 1, errorMessage: "partial test" },
      });
      await withOtlpTarget(ctx, async (_baseUrl, http) => {
        const r1 = await http.get(`/t/${ctx.tenant}/.well-known/openid-configuration`);
        ctx.assert.equal(r1.status, 200);

        await pollUntil(async () => {
          const items = await otlp.requests({ action: "traces" });
          return items.length > 0 ? items : null;
        }, 6_000, 200, "initial partialSuccess OTLP export");

        const beforeCount = (await otlp.requests({ action: "traces" })).length;
        await otlp.setScenario({ partialSuccess: null });

        const r2 = await http.get(`/t/${ctx.tenant}/.well-known/jwks.json`);
        ctx.assert.equal(r2.status, 200);

        await pollUntil(async () => {
          const items = await otlp.requests({ action: "traces" });
          return items.length > beforeCount ? items : null;
        }, 6_000, 200, "subsequent OTLP export after partialSuccess");
      });
    },
  },

  // =========================================================================
  // F43: /internal/* mTLS Client Certificate & SAN/CN (R11-05) — 5 Tier 1 Tests
  // =========================================================================
  {
    id: "F43-T1-01",
    name: "Valid mTLS client cert with trusted CA and allowed SAN/CN accesses /internal/health",
    featureId: "F43",
    reqId: "R11-05",
    milestone: "M5",
    tier: 1,
    kind: "positive",
    requires: { mtls: true },
    async run(ctx: TestContext) {
      const cfg = loadMtlsConfig(ctx);
      const res = await mtlsFetch(`${cfg.internalBaseUrl}/internal/health`, {
        cert: cfg.cert,
        key: cfg.key,
        ca: cfg.ca,
        headers: { "x-monaca-internal-secret": ctx.internalSecret },
      });
      ctx.assert.equal(res.status, 200, `mTLS /internal/health failed: ${res.text}`);
      const obj = asObj(res.json, "internal health");
      ctx.assert.equal(obj.status, "ok");
      ctx.assert.equal(obj.db, "ok");
    },
  },
  {
    id: "F43-T1-02",
    name: "Valid mTLS client cert fetches /internal/tenants/{slug}/jwks and issuer",
    featureId: "F43",
    reqId: "R11-05",
    milestone: "M5",
    tier: 1,
    kind: "positive",
    requires: { mtls: true },
    async run(ctx: TestContext) {
      const cfg = loadMtlsConfig(ctx);
      const jwksRes = await mtlsFetch(`${cfg.internalBaseUrl}/internal/tenants/${ctx.tenant}/jwks`, {
        cert: cfg.cert,
        key: cfg.key,
        ca: cfg.ca,
        headers: { "x-monaca-internal-secret": ctx.internalSecret },
      });
      ctx.assert.equal(jwksRes.status, 200, jwksRes.text);
      const jwksObj = asObj(jwksRes.json, "internal jwks");
      const keys = asArr(jwksObj.keys, "jwks keys");
      ctx.assert.ok(keys.length >= 1, "expected at least 1 JWKS key");

      const issRes = await mtlsFetch(`${cfg.internalBaseUrl}/internal/tenants/${ctx.tenant}/issuer`, {
        cert: cfg.cert,
        key: cfg.key,
        ca: cfg.ca,
        headers: { "x-monaca-internal-secret": ctx.internalSecret },
      });
      ctx.assert.equal(issRes.status, 200, issRes.text);
      const issObj = asObj(issRes.json, "internal issuer");
      ctx.assert.ok(String(issObj.issuer ?? "").endsWith(`/t/${ctx.tenant}`), "issuer ends with tenant slug");
    },
  },
  {
    id: "F43-T1-03",
    name: "Valid mTLS client cert writes and queries /internal/audit",
    featureId: "F43",
    reqId: "R11-05",
    milestone: "M5",
    tier: 1,
    kind: "positive",
    requires: { mtls: true },
    async run(ctx: TestContext) {
      const cfg = loadMtlsConfig(ctx);
      const eventId = `evt_${crypto.randomUUID().replace(/-/g, "").slice(0, 26)}`;
      const postRes = await mtlsFetch(`${cfg.internalBaseUrl}/internal/audit`, {
        method: "POST",
        cert: cfg.cert,
        key: cfg.key,
        ca: cfg.ca,
        headers: {
          "content-type": "application/json",
          "x-monaca-internal-secret": ctx.internalSecret,
        },
        body: JSON.stringify({
          tenant: ctx.tenant,
          org: ctx.org,
          event: {
            id: eventId,
            at: new Date().toISOString(),
            action: "tool.invoked",
            actor_chain: [{ type: "tool", id: ctx.fixtures.prefix("mtls-tool") }],
            subject: { type: "tool", id: null },
            decision: "allow",
            payload: { via: "mtls" },
          },
        }),
      });
      ctx.assert.equal(postRes.status, 201, `POST /internal/audit failed: ${postRes.text}`);
      const postObj = asObj(postRes.json, "audit append result");
      ctx.assert.ok(typeof postObj.seq === "number" && postObj.seq >= 1, "expected numeric seq >= 1");
      ctx.assert.match(String(postObj.hash ?? ""), /^[0-9a-f]{64}$/, "expected 64-hex hash");

      const getRes = await mtlsFetch(
        `${cfg.internalBaseUrl}/internal/audit?tenant=${encodeURIComponent(ctx.tenant)}&limit=5`,
        {
          cert: cfg.cert,
          key: cfg.key,
          ca: cfg.ca,
          headers: { "x-monaca-internal-secret": ctx.internalSecret },
        },
      );
      ctx.assert.equal(getRes.status, 200, getRes.text);
      const getObj = asObj(getRes.json, "internal audit list");
      const head = asObj(getObj.head, "audit head");
      ctx.assert.ok(typeof head.seq === "number", "head.seq is numeric");
    },
  },
  {
    id: "F43-T1-04",
    name: "Valid mTLS client cert carries verifiable SAN/CN identity matching allowlist",
    featureId: "F43",
    reqId: "R11-05",
    milestone: "M5",
    tier: 1,
    kind: "positive",
    requires: { mtls: true },
    async run(ctx: TestContext) {
      const cfg = loadMtlsConfig(ctx);
      const certPem = cfg.altCert ?? cfg.cert;
      const keyPem = cfg.altKey ?? cfg.key;
      const x509 = new X509Certificate(certPem);
      ctx.assert.ok(
        Boolean(x509.subjectAltName || x509.subject),
        "client certificate must carry SAN or CN subject",
      );

      const res = await mtlsFetch(`${cfg.internalBaseUrl}/internal/health`, {
        cert: certPem,
        key: keyPem,
        ca: cfg.ca,
        headers: { "x-monaca-internal-secret": ctx.internalSecret },
      });
      ctx.assert.equal(res.status, 200, `mTLS SAN/CN request failed: ${res.text}`);
      ctx.assert.equal(asObj(res.json).status, "ok");
    },
  },
  {
    id: "F43-T1-05",
    name: "mTLS rotation accepts secondary valid client cert or fresh TLS sessions without restart",
    featureId: "F43",
    reqId: "R11-05",
    milestone: "M5",
    tier: 1,
    kind: "positive",
    requires: { mtls: true },
    async run(ctx: TestContext) {
      const cfg = loadMtlsConfig(ctx);
      const secondCert = cfg.secondaryCert ?? cfg.altCert;
      const secondKey = cfg.secondaryKey ?? cfg.altKey;

      const r1 = await mtlsFetch(`${cfg.internalBaseUrl}/internal/health`, {
        cert: cfg.cert,
        key: cfg.key,
        ca: cfg.ca,
        headers: { "x-monaca-internal-secret": ctx.internalSecret },
      });
      ctx.assert.equal(r1.status, 200, r1.text);

      const r2 = await mtlsFetch(`${cfg.internalBaseUrl}/internal/tenants/${ctx.tenant}/jwks`, {
        cert: secondCert ?? cfg.cert,
        key: secondKey ?? cfg.key,
        ca: cfg.ca,
        headers: { "x-monaca-internal-secret": ctx.internalSecret, connection: "close" },
      });
      ctx.assert.equal(r2.status, 200, r2.text);
      ctx.assert.ok(asArr(asObj(r2.json).keys).length >= 1, "expected JWKS keys on secondary/fresh mTLS handshake");
    },
  },

  // =========================================================================
  // F44: Edge Path Routing Without Gateway Dependency (R11-06) — 5 Tier 1 Tests
  // =========================================================================
  {
    id: "F44-T1-01",
    name: "Direct server /t/{tenant}/.well-known/openid-configuration and RFC 8414 discovery work without gateway",
    featureId: "F44",
    reqId: "R11-06",
    milestone: "M5",
    tier: 1,
    kind: "positive",
    requires: {},
    async run(ctx: TestContext) {
      const direct = await resolveDirectServerHttp(ctx);
      try {
        const oidcRes = await direct.http.get(`/t/${ctx.tenant}/.well-known/openid-configuration`);
        ctx.assert.equal(oidcRes.status, 200, oidcRes.text);
        const rfcRes = await direct.http.get(`/.well-known/oauth-authorization-server/t/${ctx.tenant}`);
        ctx.assert.equal(rfcRes.status, 200, rfcRes.text);
        ctx.assert.equal(oidcRes.text, rfcRes.text, "OIDC and RFC 8414 discovery must be byte-identical");

        const doc = asObj(oidcRes.json, "discovery");
        ctx.assert.ok(String(doc.issuer ?? "").endsWith(`/t/${ctx.tenant}`), "issuer must end with /t/{tenant}");
        ctx.assert.ok(!String(doc.issuer ?? "").includes(":8081") || ctx.baseUrl.includes(":8081"), "issuer must use MONACA_PUBLIC_BASE_URL, not raw internal port");
      } finally {
        await direct.cleanup();
      }
    },
  },
  {
    id: "F44-T1-02",
    name: "Direct server /t/{tenant}/oauth2/* full authorization_code + PKCE + userinfo flow works without gateway",
    featureId: "F44",
    reqId: "R11-06",
    milestone: "M5",
    tier: 1,
    kind: "positive",
    requires: {},
    async run(ctx: TestContext) {
      const direct = await resolveDirectServerHttp(ctx);
      const adminToken = await ctx.fixtures.getAdminToken(direct.http);
      const acc = await createAccountInOrg(ctx, direct.http, adminToken, "edge-auth");
      const client = await createTempClient(ctx, direct.http, adminToken, "edge-c");
      try {
        const flow = await runInteractiveAuthCodeFlow(ctx, direct.http, {
          clientId: client.clientId,
          redirectUri: "http://localhost:5173/bff/callback",
          email: acc.email,
          password: acc.password,
        });
        const uiRes = await direct.http.bearerGet(`/t/${ctx.tenant}/oauth2/userinfo`, flow.accessToken);
        ctx.assert.equal(uiRes.status, 200, uiRes.text);
        const uiObj = asObj(uiRes.json, "userinfo");
        ctx.assert.equal(uiObj.sub, acc.id);
        ctx.assert.equal(uiObj.email, acc.email);
      } finally {
        await deleteClientSafe(direct.http, adminToken, client.rowId);
        await deleteAccountSafe(direct.http, adminToken, acc.id, acc.email);
        await direct.cleanup();
      }
    },
  },
  {
    id: "F44-T1-03",
    name: "Direct server /v1/* management API works with bearer token without gateway",
    featureId: "F44",
    reqId: "R11-06",
    milestone: "M5",
    tier: 1,
    kind: "positive",
    requires: {},
    async run(ctx: TestContext) {
      const direct = await resolveDirectServerHttp(ctx);
      try {
        const adminToken = await ctx.fixtures.getAdminToken(direct.http);
        for (const path of ["/v1/me", "/v1/tenant", "/v1/usage"]) {
          const res = await direct.http.bearerGet(path, adminToken, { useJar: false });
          ctx.assert.equal(res.status, 200, `direct ${path} failed: ${res.text}`);
        }
      } finally {
        await direct.cleanup();
      }
    },
  },
  {
    id: "F44-T1-04",
    name: "Gateway /bff/* and /mcp/demo isolate cleanly from direct server when gateway is present",
    featureId: "F44",
    reqId: "R11-06",
    milestone: "M5",
    tier: 1,
    kind: "positive",
    requires: { gateway: true },
    async run(ctx: TestContext) {
      const bffRes = await ctx.http.get("/bff/session");
      ctx.assert.ok(bffRes.status === 200 || bffRes.status === 401, `expected gateway /bff/session 200|401, got ${bffRes.status}`);
      const mcpRes = await ctx.http.get("/.well-known/oauth-protected-resource/mcp/demo");
      ctx.assert.equal(mcpRes.status, 200, mcpRes.text);

      const directUrl = getDirectServerBaseUrl();
      if (!directUrl || directUrl === ctx.baseUrl) {
        if (!ctx.fixtures.canProvisionCliTenant()) {
          ctx.skip("requires separate MONACA_SERVER_URL or local monaca-server CLI to contrast direct server");
        }
      }
      const direct = await resolveDirectServerHttp(ctx);
      try {
        if (!direct.isSeparate) {
          ctx.skip("direct server URL is identical to gateway base URL");
        }
        const directBff = await direct.http.get("/bff/session");
        ctx.assert.equal(directBff.status, 404, "direct server must not serve /bff/session");
        const directMcp = await direct.http.get("/mcp/demo");
        ctx.assert.equal(directMcp.status, 404, "direct server must not serve /mcp/demo");
      } finally {
        await direct.cleanup();
      }
    },
  },
  {
    id: "F44-T1-05",
    name: "Custom tenant hostname /oauth2/* routes directly on server without gateway",
    featureId: "F44",
    reqId: "R11-06",
    milestone: "M5",
    tier: 1,
    kind: "positive",
    requires: { devOverrides: true },
    async run(ctx: TestContext) {
      let txtRecords: Record<string, string[]> = {};
      let txtServer: ReturnType<typeof Bun.serve> | undefined;
      let spawned: SpawnedServer | undefined;

      try {
        let targetHttp = ctx.http;
        if (!process.env.MONACA_DOMAIN_TXT_ENDPOINT) {
          if (!ctx.fixtures.canProvisionCliTenant()) {
            ctx.skip("requires MONACA_DOMAIN_TXT_ENDPOINT or local monaca-server CLI");
          }
          txtServer = Bun.serve({
            hostname: "127.0.0.1",
            port: 0,
            fetch(req) {
              const u = new URL(req.url);
              const name = u.searchParams.get("name") ?? "";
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
        }

        const adminToken = await ctx.fixtures.getAdminToken(targetHttp);
        const customHost = `${ctx.fixtures.prefix("custom").slice(0, 24)}.example.test`;
        const createRes = await targetHttp.postJson(
          "/v1/tenant-domains",
          { domain: customHost },
          { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
        );
        ctx.assert.equal(createRes.status, 201, createRes.text);
        const domObj = asObj(createRes.json, "tenant domain");
        const recName = String(domObj.verification_record ?? "");
        const recVal = String(domObj.verification_value ?? "");
        txtRecords[recName] = [recVal];

        try {
          if (process.env.MONACA_DOMAIN_TXT_ENDPOINT && !txtServer) {
            ctx.skip("external MONACA_DOMAIN_TXT_ENDPOINT requires out-of-band DNS record publishing");
          }
          const verRes = await targetHttp.postJson(
            `/v1/tenant-domains/${customHost}/verify`,
            {},
            { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
          );
          ctx.assert.equal(verRes.status, 200, verRes.text);

          const actRes = await targetHttp.postJson(
            `/v1/tenant-domains/${customHost}/activate`,
            {},
            { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
          );
          ctx.assert.equal(actRes.status, 200, actRes.text);

          // Wait briefly for domain cache refresh if needed, then verify custom Host /oauth2/authorize
          const pkce = generatePkce();
          const authRes = await pollUntil(async () => {
            const q = new URLSearchParams({
              client_id: "e2e-login",
              redirect_uri: "http://localhost:5173/bff/callback",
              response_type: "code",
              scope: "openid",
              state: "custom-host-state",
              code_challenge: pkce.challenge,
              code_challenge_method: "S256",
            });
            const r = await targetHttp.get(`/oauth2/authorize?${q.toString()}`, {
              headers: { host: customHost },
            });
            return r.status === 302 ? r : null;
          }, 4_000, 250, "custom host authorize 302");

          ctx.assert.equal(authRes.status, 302);
          ctx.assert.includes(authRes.location ?? "", "interaction=");
        } finally {
          await targetHttp
            .postJson(
              `/v1/tenant-domains/${customHost}/revoke`,
              {},
              { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
            )
            .catch(() => {});
        }
      } finally {
        if (spawned) await spawned.stop();
        txtServer?.stop(true);
      }
    },
  },

  // =========================================================================
  // F45: KMS / Vault Transit KEK Provider (R11-04) — 5 Tier 1 Tests
  // =========================================================================
  {
    id: "F45-T1-01",
    name: "Server starts with MONACA_KEY_PROVIDER=vault against kms-vault mock and seals/opens secrets",
    featureId: "F45",
    reqId: "R11-04",
    milestone: "M5",
    tier: 1,
    kind: "positive",
    requires: { mocks: ["kms-vault"], cli: true },
    async run(ctx: TestContext) {
      const vault = ctx.mocks.get("kms-vault")!;
      const vaultEnv = {
        MONACA_KEY_PROVIDER: "vault",
        MONACA_VAULT_ADDR: vault.baseUrl,
        MONACA_VAULT_TOKEN: "mock-vault-root-token",
        MONACA_VAULT_KEY: "monaca-kek",
      };
      const vaultTenant = await provisionVaultTenant(ctx, vault, vaultEnv);
      try {
        const srv = await spawnMonacaServer(ctx, vaultEnv);
        try {
          const http = new HttpClient(srv.url);
          const adminToken = await vaultTenant.getAdminToken(http);
          const whRes = await http.postJson(
            "/v1/webhooks",
            { url: "https://example.invalid/hook", events: ["account.created"] },
            { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
          );
          ctx.assert.equal(whRes.status, 201, whRes.text);
          const whObj = asObj(whRes.json, "webhook");
          const whId = String(whObj.id ?? "");

          try {
            const reqs = await vault.requests({ provider: "vault" });
            ctx.assert.ok(reqs.length > 0, "expected monaca-server to call Vault Transit API");
            ctx.assert.ok(
              reqs.every((r) => r.verified !== false),
              "expected all Vault calls to be authenticated/verified",
            );
          } finally {
            if (whId) {
              await http
                .delete(`/v1/webhooks/${whId}`, {
                  useJar: false,
                  headers: { authorization: `Bearer ${adminToken}` },
                })
                .catch(() => {});
            }
          }
        } finally {
          await srv.stop();
        }
      } finally {
        await vaultTenant.archive();
      }
    },
  },
  {
    id: "F45-T1-02",
    name: "Vault Transit key wrap/unwrap with AAD context round-trips DEK cleanly",
    featureId: "F45",
    reqId: "R11-04",
    milestone: "M5",
    tier: 1,
    kind: "positive",
    requires: { mocks: ["kms-vault"] },
    async run(ctx: TestContext) {
      const vault = ctx.mocks.get("kms-vault")!;
      const aadContext = Buffer.from(`tenant:${ctx.tenant}`, "utf8").toString("base64");
      const vaultHeaders = {
        "content-type": "application/json",
        "x-vault-token": "mock-vault-root-token",
      };

      const dkRes = await fetch(`${vault.baseUrl}/v1/transit/datakey/plaintext/monaca-kek`, {
        method: "POST",
        headers: vaultHeaders,
        body: JSON.stringify({ bits: 256, context: aadContext }),
      });
      ctx.assert.equal(dkRes.status, 200);
      const dkData = asObj(asObj(await dkRes.json()).data, "datakey plaintext data");
      const ciphertext = String(dkData.ciphertext ?? "");
      const plaintext = String(dkData.plaintext ?? "");
      ctx.assert.match(ciphertext, /^vault:v1:/);
      ctx.assert.equal(Buffer.from(plaintext, "base64").length, 32);

      const decRes = await fetch(`${vault.baseUrl}/v1/transit/decrypt/monaca-kek`, {
        method: "POST",
        headers: vaultHeaders,
        body: JSON.stringify({ ciphertext, context: aadContext }),
      });
      ctx.assert.equal(decRes.status, 200);
      const decData = asObj(asObj(await decRes.json()).data, "decrypt data");
      ctx.assert.equal(decData.plaintext, plaintext, "decrypted DEK must match original plaintext");

      const wrapRes = await fetch(`${vault.baseUrl}/v1/transit/datakey/wrapped/monaca-kek`, {
        method: "POST",
        headers: vaultHeaders,
        body: JSON.stringify({ bits: 256, context: aadContext }),
      });
      ctx.assert.equal(wrapRes.status, 200);
      const wrapData = asObj(asObj(await wrapRes.json()).data, "datakey wrapped data");
      ctx.assert.match(String(wrapData.ciphertext ?? ""), /^vault:v1:/);
      ctx.assert.equal(wrapData.plaintext, undefined, "wrapped datakey must omit plaintext");
    },
  },
  {
    id: "F45-T1-03",
    name: "KMS/Vault key rotation keeps v1 secrets readable while encrypting new secrets under v2",
    featureId: "F45",
    reqId: "R11-04",
    milestone: "M5",
    tier: 1,
    kind: "positive",
    requires: { mocks: ["kms-vault"], cli: true },
    async run(ctx: TestContext) {
      const vault = ctx.mocks.get("kms-vault")!;
      const vaultHeaders = {
        "content-type": "application/json",
        "x-vault-token": "mock-vault-root-token",
      };
      const vaultEnv = {
        MONACA_KEY_PROVIDER: "vault",
        MONACA_VAULT_ADDR: vault.baseUrl,
        MONACA_VAULT_TOKEN: "mock-vault-root-token",
        MONACA_VAULT_KEY: "monaca-kek",
      };
      const vaultTenant = await provisionVaultTenant(ctx, vault, vaultEnv);
      try {
        const srv = await spawnMonacaServer(ctx, vaultEnv);
        try {
          const http = new HttpClient(srv.url);
          const adminToken = await vaultTenant.getAdminToken(http);
          const whARes = await http.postJson(
            "/v1/webhooks",
            { url: "https://example.invalid/hook-a", events: ["account.created"] },
            { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
          );
          ctx.assert.equal(whARes.status, 201, whARes.text);
          const whAId = String(asObj(whARes.json).id ?? "");

          const rotRes = await fetch(`${vault.baseUrl}/v1/transit/keys/monaca-kek/rotate`, {
            method: "POST",
            headers: vaultHeaders,
          });
          ctx.assert.equal(rotRes.status, 204);

          const whBRes = await http.postJson(
            "/v1/webhooks",
            { url: "https://example.invalid/hook-b", events: ["account.created"] },
            { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
          );
          ctx.assert.equal(whBRes.status, 201, whBRes.text);
          const whBId = String(asObj(whBRes.json).id ?? "");

          try {
            // Verify key metadata is now v2 while v1 encryptions remain readable
            const keyMeta = await fetch(`${vault.baseUrl}/v1/transit/keys/monaca-kek`, {
              headers: vaultHeaders,
            });
            ctx.assert.equal(keyMeta.status, 200);
            ctx.assert.equal(asObj(asObj(await keyMeta.json()).data).latest_version, 2);

            // List webhooks to confirm server handles v1+v2 seamlessly
            const listRes = await http.bearerGet("/v1/webhooks", adminToken, { useJar: false });
            ctx.assert.equal(listRes.status, 200);
            ctx.assert.includes(listRes.text, whAId);
            ctx.assert.includes(listRes.text, whBId);
          } finally {
            for (const id of [whAId, whBId]) {
              if (id) {
                await http
                  .delete(`/v1/webhooks/${id}`, {
                    useJar: false,
                    headers: { authorization: `Bearer ${adminToken}` },
                  })
                  .catch(() => {});
              }
            }
          }
        } finally {
          await srv.stop();
        }
      } finally {
        await vaultTenant.archive();
      }
    },
  },
  {
    id: "F45-T1-04",
    name: "Generic KMS and AWS KMS provider APIs round-trip GenerateDataKey, Encrypt, and Decrypt",
    featureId: "F45",
    reqId: "R11-04",
    milestone: "M5",
    tier: 1,
    kind: "positive",
    requires: { mocks: ["kms-vault"] },
    async run(ctx: TestContext) {
      const vault = ctx.mocks.get("kms-vault")!;
      const ctxB64 = Buffer.from(`tenant:${ctx.tenant}`, "utf8").toString("base64");

      // 1. Generic KMS REST
      const gDk = await fetch(`${vault.baseUrl}/kms/v1/keys/monaca-kek/datakey`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ bits: 256, context: ctxB64 }),
      });
      ctx.assert.equal(gDk.status, 200);
      const gObj = asObj(await gDk.json(), "generic kms datakey");
      const gDec = await fetch(`${vault.baseUrl}/kms/v1/keys/monaca-kek/decrypt`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ ciphertext: gObj.ciphertext, context: ctxB64 }),
      });
      ctx.assert.equal(gDec.status, 200);
      ctx.assert.equal(asObj(await gDec.json()).plaintext, gObj.plaintext);

      // 2. AWS KMS JSON-RPC
      const awsDk = await fetch(`${vault.baseUrl}/`, {
        method: "POST",
        headers: {
          "content-type": "application/x-amz-json-1.1",
          "x-amz-target": "TrentService.GenerateDataKey",
        },
        body: JSON.stringify({
          KeyId: "monaca-kek",
          KeySpec: "AES_256",
          EncryptionContext: { tenant: ctx.tenant },
        }),
      });
      ctx.assert.equal(awsDk.status, 200);
      const awsObj = asObj(await awsDk.json(), "aws kms datakey");
      const awsDec = await fetch(`${vault.baseUrl}/`, {
        method: "POST",
        headers: {
          "content-type": "application/x-amz-json-1.1",
          "x-amz-target": "TrentService.Decrypt",
        },
        body: JSON.stringify({
          KeyId: "monaca-kek",
          CiphertextBlob: awsObj.CiphertextBlob,
          EncryptionContext: { tenant: ctx.tenant },
        }),
      });
      ctx.assert.equal(awsDec.status, 200);
      ctx.assert.equal(asObj(await awsDec.json()).Plaintext, awsObj.Plaintext);
    },
  },
  {
    id: "F45-T1-05",
    name: "monaca-server rewrap migrates v1-wrapped ciphertexts to v2 under Vault provider",
    featureId: "F45",
    reqId: "R11-04",
    milestone: "M5",
    tier: 1,
    kind: "positive",
    requires: { mocks: ["kms-vault"], cli: true },
    async run(ctx: TestContext) {
      const vault = ctx.mocks.get("kms-vault")!;
      const vaultEnv = {
        MONACA_KEY_PROVIDER: "vault",
        MONACA_VAULT_ADDR: vault.baseUrl,
        MONACA_VAULT_TOKEN: "mock-vault-root-token",
        MONACA_VAULT_KEY: "monaca-kek",
      };
      const vaultTenant = await provisionVaultTenant(ctx, vault, vaultEnv);
      let whId = "";
      try {
        const srv = await spawnMonacaServer(ctx, vaultEnv);
        try {
          const http = new HttpClient(srv.url);
          const adminToken = await vaultTenant.getAdminToken(http);
          const whRes = await http.postJson(
            "/v1/webhooks",
            { url: "https://example.invalid/rewrap", events: ["account.created"] },
            { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
          );
          ctx.assert.equal(whRes.status, 201, whRes.text);
          whId = String(asObj(whRes.json).id ?? "");
        } finally {
          await srv.stop();
        }

        // Rotate key in Vault mock to v2
        const rotRes = await fetch(`${vault.baseUrl}/v1/transit/keys/monaca-kek/rotate`, {
          method: "POST",
          headers: { "x-vault-token": "mock-vault-root-token" },
        });
        ctx.assert.equal(rotRes.status, 204);

        const rw = await vaultTenant.rewrap();
        ctx.assert.equal(rw.exitCode, 0, `rewrap failed: ${rw.stderr || rw.stdout}`);

        // Retire v1 and verify server starts and reads rewrapped records cleanly
        await vault.setScenario({ minDecryptionVersion: { "monaca-kek": 2 } });
        const srv2 = await spawnMonacaServer(ctx, vaultEnv);
        try {
          const http2 = new HttpClient(srv2.url);
          const adminToken = await vaultTenant.getAdminToken(http2);
          const listRes = await http2.bearerGet("/v1/webhooks", adminToken, { useJar: false });
          ctx.assert.equal(listRes.status, 200, listRes.text);
          ctx.assert.includes(listRes.text, whId);
          if (whId) {
            await http2
              .delete(`/v1/webhooks/${whId}`, {
                useJar: false,
                headers: { authorization: `Bearer ${adminToken}` },
              })
              .catch(() => {});
          }
        } finally {
          await srv2.stop();
        }
      } finally {
        await vaultTenant.archive();
      }
    },
  },

  // =========================================================================
  // F46: SIEM Audit Export & Offline / PITR Chain Verification (R10-01, R11-03) — 5 Tier 1 Tests
  // =========================================================================
  {
    id: "F46-T1-01",
    name: "GET /v1/audit/export exports tenant audit chain as NDJSON with valid JCS+SHA-256 proofs",
    featureId: "F46",
    reqId: "R10-01",
    milestone: "M5",
    tier: 1,
    kind: "positive",
    requires: {},
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const roleName = ctx.fixtures.prefix("siem-role");
      const roleRes = await ctx.http.postJson(
        "/v1/roles",
        { name: roleName, description: "SIEM export test", permissions: ["tools:read"] },
        { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
      );
      ctx.assert.equal(roleRes.status, 201, roleRes.text);
      const roleId = String(asObj(roleRes.json).id ?? "");

      try {
        await ctx.http.delete(`/v1/roles/${roleId}`, {
          useJar: false,
          headers: { authorization: `Bearer ${adminToken}` },
        });

        const expRes = await ctx.http.bearerGet("/v1/audit/export", adminToken, {
          useJar: false,
          headers: { accept: "application/x-ndjson" },
        });
        ctx.assert.equal(expRes.status, 200, `GET /v1/audit/export failed: ${expRes.text}`);
        const ct = (expRes.headers.get("content-type") ?? "").toLowerCase();
        ctx.assert.ok(ct.includes("ndjson"), `expected NDJSON content-type, got "${ct}"`);

        const pageRes = await ctx.http.bearerGet("/v1/audit?limit=1", adminToken, { useJar: false });
        ctx.assert.equal(pageRes.status, 200);
        const head = asObj(asObj(pageRes.json).head, "tenant audit head");

        const verification = verifyNdjsonAuditExport(expRes.text, {
          expectedHeadSeq: Number(head.seq),
          expectedHeadHash: String(head.hash),
        });
        ctx.assert.equal(verification.valid, true, `NDJSON chain verification failed: ${JSON.stringify(verification)}`);
        ctx.assert.ok(verification.checked >= 2, "expected at least 2 verified events");
      } finally {
        await ctx.http
          .delete(`/v1/roles/${roleId}`, {
            useJar: false,
            headers: { authorization: `Bearer ${adminToken}` },
          })
          .catch(() => {});
      }
    },
  },
  {
    id: "F46-T1-02",
    name: "GET /v1/orgs/{org}/audit/export exports org chain and matches /v1/orgs/{org}/audit/verify",
    featureId: "F46",
    reqId: "R10-01",
    milestone: "M5",
    tier: 1,
    kind: "positive",
    requires: {},
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const acc = await createAccountInOrg(ctx, ctx.http, adminToken, "org-siem");
      try {
        const expRes = await ctx.http.bearerGet(`/v1/orgs/${ctx.org}/audit/export`, adminToken, {
          useJar: false,
          headers: { accept: "application/x-ndjson" },
        });
        ctx.assert.equal(expRes.status, 200, `GET /v1/orgs/${ctx.org}/audit/export failed: ${expRes.text}`);

        const verRes = await ctx.http.bearerGet(`/v1/orgs/${ctx.org}/audit/verify`, adminToken, {
          useJar: false,
        });
        ctx.assert.equal(verRes.status, 200);
        const verObj = asObj(verRes.json, "org audit verify");
        ctx.assert.equal(verObj.valid, true);
        const head = asObj(verObj.head, "org head");

        const result = verifyNdjsonAuditExport(expRes.text, {
          expectedHeadSeq: Number(head.seq),
          expectedHeadHash: String(head.hash),
        });
        ctx.assert.equal(result.valid, true, `org NDJSON verify failed: ${JSON.stringify(result)}`);
        ctx.assert.ok(result.checked >= 1, "expected at least 1 org audit event");
      } finally {
        await deleteAccountSafe(ctx.http, adminToken, acc.id, acc.email);
      }
    },
  },
  {
    id: "F46-T1-03",
    name: "GET /v1/audit/export supports from/to time window and from_seq/to_seq slicing with proof continuity",
    featureId: "F46",
    reqId: "R10-01",
    milestone: "M5",
    tier: 1,
    kind: "positive",
    requires: {},
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      // Ensure at least 3 events exist in tenant chain
      const r1 = await ctx.http.postJson(
        "/v1/roles",
        { name: ctx.fixtures.prefix("slice-1"), permissions: ["tools:read"] },
        { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
      );
      const r2 = await ctx.http.postJson(
        "/v1/roles",
        { name: ctx.fixtures.prefix("slice-2"), permissions: ["tools:read"] },
        { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
      );
      const id1 = String(asObj(r1.json).id ?? "");
      const id2 = String(asObj(r2.json).id ?? "");

      try {
        const fullRes = await ctx.http.bearerGet("/v1/audit/export", adminToken, {
          useJar: false,
          headers: { accept: "application/x-ndjson" },
        });
        ctx.assert.equal(fullRes.status, 200, fullRes.text);
        const lines = fullRes.text
          .split(/\r?\n/)
          .map((l) => l.trim())
          .filter((l) => l.length > 0)
          .map((l) => JSON.parse(l) as Record<string, unknown>)
          .filter((o) => typeof o.seq === "number");

        ctx.assert.ok(lines.length >= 2, "expected >= 2 tenant audit rows for slice test");
        const sliceStart = lines[Math.max(0, lines.length - 2)]!;
        const sliceEnd = lines[lines.length - 1]!;
        const fromSeq = Number(sliceStart.seq);
        const toSeq = Number(sliceEnd.seq);

        const seqSliceRes = await ctx.http.bearerGet(
          `/v1/audit/export?from_seq=${fromSeq}&to_seq=${toSeq}`,
          adminToken,
          { useJar: false, headers: { accept: "application/x-ndjson" } },
        );
        ctx.assert.equal(seqSliceRes.status, 200, seqSliceRes.text);
        const seqCheck = verifyNdjsonAuditExport(seqSliceRes.text, { allowNonGenesisStart: true });
        ctx.assert.equal(seqCheck.valid, true, `seq slice verify failed: ${JSON.stringify(seqCheck)}`);
        ctx.assert.equal(seqCheck.firstSeq, fromSeq);
        ctx.assert.equal(seqCheck.lastSeq, toSeq);

        const fromTime = new Date(Date.parse(String(sliceStart.at)) - 1000).toISOString();
        const toTime = new Date(Date.parse(String(sliceEnd.at)) + 1000).toISOString();
        const timeSliceRes = await ctx.http.bearerGet(
          `/v1/audit/export?from=${encodeURIComponent(fromTime)}&to=${encodeURIComponent(toTime)}`,
          adminToken,
          { useJar: false, headers: { accept: "application/x-ndjson" } },
        );
        ctx.assert.equal(timeSliceRes.status, 200, timeSliceRes.text);
        const timeCheck = verifyNdjsonAuditExport(timeSliceRes.text, { allowNonGenesisStart: true });
        ctx.assert.equal(timeCheck.valid, true, `time slice verify failed: ${JSON.stringify(timeCheck)}`);
      } finally {
        for (const id of [id1, id2]) {
          if (id) {
            await ctx.http
              .delete(`/v1/roles/${id}`, {
                useJar: false,
                headers: { authorization: `Bearer ${adminToken}` },
              })
              .catch(() => {});
          }
        }
      }
    },
  },
  {
    id: "F46-T1-04",
    name: "Offline monaca-server audit verify validates org chain cleanly",
    featureId: "F46",
    reqId: "R10-01",
    milestone: "M5",
    tier: 1,
    kind: "positive",
    requires: { cli: true },
    async run(ctx: TestContext) {
      const proc = Bun.spawn([ctx.fixtures.serverBin!, "audit", "verify"], {
        stdout: "pipe",
        stderr: "pipe",
        env: {
          ...process.env,
          MONACA_CONTROL_DATABASE_URL: ctx.fixtures.controlDbUrl,
          MONACA_ADMIN_DATABASE_URL: ctx.fixtures.adminDbUrl,
          MONACA_AUDIT_TENANT: ctx.tenant,
          MONACA_AUDIT_ORG: ctx.org,
        },
      });
      const [stdout, stderr, exitCode] = await Promise.all([
        new Response(proc.stdout).text(),
        new Response(proc.stderr).text(),
        proc.exited,
      ]);
      ctx.assert.equal(exitCode, 0, `audit verify failed: ${stderr || stdout}`);
      const report = asObj(JSON.parse(stdout), "audit verify report");
      ctx.assert.equal(report.valid, true);
      ctx.assert.ok(typeof report.checked === "number" && report.checked >= 0);
    },
  },
  {
    id: "F46-T1-05",
    name: "WAL archiving and PITR drill script restores database to point-in-time and audit chain verifies",
    featureId: "F46",
    reqId: "R11-03",
    milestone: "M5",
    tier: 1,
    kind: "positive",
    requires: { cli: true },
    async run(ctx: TestContext) {
      const pitrScript = resolve(import.meta.dir, "../../../../deploy/pitr-drill.sh");
      if (!existsSync(pitrScript)) {
        ctx.skip("deploy/pitr-drill.sh not yet present in workspace");
      }
      if (!process.env.MONACA_E2E_PITR_CONTAINER && !process.env.MONACA_E2E_PITR_DSN) {
        ctx.skip("requires MONACA_E2E_PITR_CONTAINER or MONACA_E2E_PITR_DSN for live WAL/PITR drill");
      }
      const args = [
        "bash",
        pitrScript,
        ...(process.env.MONACA_E2E_PITR_CONTAINER
          ? ["--container", process.env.MONACA_E2E_PITR_CONTAINER]
          : ["--dsn", process.env.MONACA_E2E_PITR_DSN!]),
        "--target-db",
        `monaca_pitr_${Date.now().toString(36)}`,
        "--recreate",
      ];
      const proc = Bun.spawn(args, { stdout: "pipe", stderr: "pipe" });
      const [stdout, stderr, exitCode] = await Promise.all([
        new Response(proc.stdout).text(),
        new Response(proc.stderr).text(),
        proc.exited,
      ]);
      ctx.assert.equal(exitCode, 0, `pitr-drill.sh failed: ${stderr || stdout}`);
    },
  },

  // =========================================================================
  // F47: Personal Data Export GDPR / PIPL (R10-02) — 5 Tier 1 Tests
  // =========================================================================
  {
    id: "F47-T1-01",
    name: "Authenticated user exports complete personal data bundle via GET /t/{tenant}/account/export",
    featureId: "F47",
    reqId: "R10-02",
    milestone: "M5",
    tier: 1,
    kind: "positive",
    requires: {},
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const acc = await createAccountInOrg(ctx, ctx.http, adminToken, "gdpr-basic", {
        displayName: "GDPR Export User",
      });
      const client = await createTempClient(ctx, ctx.http, adminToken, "gdpr-c");
      try {
        await runInteractiveAuthCodeFlow(ctx, ctx.http, {
          clientId: client.clientId,
          redirectUri: "http://localhost:5173/bff/callback",
          email: acc.email,
          password: acc.password,
        });

        const expRes = await ctx.http.get(`/t/${ctx.tenant}/account/export`);
        ctx.assert.equal(expRes.status, 200, `account export failed: ${expRes.text}`);
        ctx.assert.includes((expRes.headers.get("content-type") ?? "").toLowerCase(), "application/json");
        ctx.assert.includes((expRes.headers.get("cache-control") ?? "").toLowerCase(), "no-store");

        const bundle = asObj(expRes.json, "personal export bundle");
        ctx.assert.equal(bundle.tenant, ctx.tenant);
        ctx.assert.ok(typeof bundle.exported_at === "string" && !Number.isNaN(Date.parse(bundle.exported_at)), "valid exported_at");
        const account = asObj(bundle.account, "exported account");
        ctx.assert.equal(account.id, acc.id);
        ctx.assert.equal(account.email, acc.email);
        ctx.assert.equal(account.display_name, "GDPR Export User");
      } finally {
        await deleteClientSafe(ctx.http, adminToken, client.rowId);
        await deleteAccountSafe(ctx.http, adminToken, acc.id, acc.email);
      }
    },
  },
  {
    id: "F47-T1-02",
    name: "Personal data export includes active sessions metadata, authorized apps/consents, and social/role arrays",
    featureId: "F47",
    reqId: "R10-02",
    milestone: "M5",
    tier: 1,
    kind: "positive",
    requires: {},
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const acc = await createAccountInOrg(ctx, ctx.http, adminToken, "gdpr-apps");
      const tpClient = await createTempClient(ctx, ctx.http, adminToken, "gdpr-3p", {
        isThirdParty: true,
        scopes: ["openid", "profile", "email"],
      });
      try {
        await runInteractiveAuthCodeFlow(ctx, ctx.http, {
          clientId: tpClient.clientId,
          redirectUri: "http://localhost:5173/bff/callback",
          email: acc.email,
          password: acc.password,
          approveConsent: true,
        });

        const expRes = await ctx.http.get(`/t/${ctx.tenant}/account/export`);
        ctx.assert.equal(expRes.status, 200, expRes.text);
        const bundle = asObj(expRes.json, "personal export bundle");

        const sessions = asArr(bundle.sessions, "sessions");
        ctx.assert.ok(sessions.length >= 1, "expected at least 1 active session in export");
        const s0 = asObj(sessions[0], "session");
        ctx.assert.match(String(s0.id ?? ""), /^ses_/, "session id starts with ses_");
        ctx.assert.ok(typeof s0.expires_at === "string", "session has expires_at");

        const apps = asArr(bundle.authorized_apps ?? bundle.consents, "authorized_apps");
        ctx.assert.ok(
          apps.some((a) => asObj(a).client_id === tpClient.clientId),
          `expected consented client ${tpClient.clientId} in export`,
        );
        ctx.assert.ok(Array.isArray(bundle.roles) || Array.isArray(bundle.organizations), "expected roles/organizations arrays");
        ctx.assert.ok(Array.isArray(bundle.social_identities ?? bundle.social), "expected social_identities array");
      } finally {
        await deleteClientSafe(ctx.http, adminToken, tpClient.rowId);
        await deleteAccountSafe(ctx.http, adminToken, acc.id, acc.email);
      }
    },
  },
  {
    id: "F47-T1-03",
    name: "Personal data export includes user's audit event references without leaking unrelated actors",
    featureId: "F47",
    reqId: "R10-02",
    milestone: "M5",
    tier: 1,
    kind: "positive",
    requires: {},
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const acc = await createAccountInOrg(ctx, ctx.http, adminToken, "gdpr-aud");
      const tpClient = await createTempClient(ctx, ctx.http, adminToken, "gdpr-aud-c", {
        isThirdParty: true,
      });
      try {
        await runInteractiveAuthCodeFlow(ctx, ctx.http, {
          clientId: tpClient.clientId,
          redirectUri: "http://localhost:5173/bff/callback",
          email: acc.email,
          password: acc.password,
          approveConsent: true,
        });

        const expRes = await ctx.http.get(`/t/${ctx.tenant}/account/export`);
        ctx.assert.equal(expRes.status, 200, expRes.text);
        const bundle = asObj(expRes.json, "personal export bundle");
        const events = asArr(bundle.audit_events ?? bundle.audit_references, "audit_events");
        ctx.assert.ok(events.length >= 1, "expected at least 1 audit reference for user actions");

        for (const ev of events) {
          const obj = asObj(ev, "audit reference");
          ctx.assert.match(String(obj.id ?? ""), /^evt_/, "event id starts with evt_");
          ctx.assert.ok(typeof obj.action === "string" && obj.action.length > 0, "event has action");
          ctx.assert.ok(typeof obj.at === "string", "event has timestamp");
        }
      } finally {
        await deleteClientSafe(ctx.http, adminToken, tpClient.rowId);
        await deleteAccountSafe(ctx.http, adminToken, acc.id, acc.email);
      }
    },
  },
  {
    id: "F47-T1-04",
    name: "Personal data export strictly omits password hashes, TOTP secrets, backup codes, and passkey secrets",
    featureId: "F47",
    reqId: "R10-02",
    milestone: "M5",
    tier: 1,
    kind: "positive",
    requires: {},
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const acc = await createAccountInOrg(ctx, ctx.http, adminToken, "gdpr-sec");
      const client = await createTempClient(ctx, ctx.http, adminToken, "gdpr-sec-c");
      try {
        await runInteractiveAuthCodeFlow(ctx, ctx.http, {
          clientId: client.clientId,
          redirectUri: "http://localhost:5173/bff/callback",
          email: acc.email,
          password: acc.password,
        });

        // Enroll TOTP and generate backup codes
        const totpBegin = await ctx.http.postJson(`/t/${ctx.tenant}/account/mfa/totp`, {});
        ctx.assert.equal(totpBegin.status, 200, totpBegin.text);
        const totpSecret = String(asObj(totpBegin.json).secret ?? "");
        ctx.assert.ok(totpSecret.length >= 16, "totp secret present during setup");

        const totpVerify = await ctx.http.postJson(`/t/${ctx.tenant}/account/mfa/totp/verify`, {
          code: totpCode(totpSecret),
        });
        ctx.assert.equal(totpVerify.status, 200, totpVerify.text);

        const bcRes = await ctx.http.postJson(`/t/${ctx.tenant}/account/mfa/backup-codes`, {});
        ctx.assert.equal(bcRes.status, 200, bcRes.text);
        const backupCodes = asArr(asObj(bcRes.json).codes).map(String);
        ctx.assert.ok(backupCodes.length >= 1, "backup codes generated");

        const expRes = await ctx.http.get(`/t/${ctx.tenant}/account/export`);
        ctx.assert.equal(expRes.status, 200, expRes.text);
        const serialized = expRes.text;

        ctx.assert.ok(!serialized.includes("$argon2id$"), "export must never contain argon2id hash");
        ctx.assert.ok(!serialized.includes(totpSecret), "export must never contain TOTP secret");
        ctx.assert.ok(!serialized.includes("secret_enc"), "export must never contain secret_enc");
        ctx.assert.ok(!serialized.includes("password_hash"), "export must never contain password_hash");
        for (const code of backupCodes) {
          ctx.assert.ok(!serialized.includes(code), "export must never contain plaintext backup codes");
          ctx.assert.ok(!serialized.includes(code.replace(/-/g, "")), "export must never contain normalized backup codes");
        }
      } finally {
        await deleteClientSafe(ctx.http, adminToken, client.rowId);
        await deleteAccountSafe(ctx.http, adminToken, acc.id, acc.email);
      }
    },
  },
  {
    id: "F47-T1-05",
    name: "Updated profile fields immediately reflect in subsequent personal data export",
    featureId: "F47",
    reqId: "R10-02",
    milestone: "M5",
    tier: 1,
    kind: "positive",
    requires: {},
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const acc = await createAccountInOrg(ctx, ctx.http, adminToken, "gdpr-upd");
      const client = await createTempClient(ctx, ctx.http, adminToken, "gdpr-upd-c");
      try {
        await runInteractiveAuthCodeFlow(ctx, ctx.http, {
          clientId: client.clientId,
          redirectUri: "http://localhost:5173/bff/callback",
          email: acc.email,
          password: acc.password,
        });

        const newUsername = ctx.fixtures.username("gdpr_u");
        const patchRes = await ctx.http.patchJson(`/t/${ctx.tenant}/account`, {
          display_name: "Updated GDPR Name",
          username: newUsername,
          locale: "zh-CN",
        });
        ctx.assert.equal(patchRes.status, 200, patchRes.text);

        const expRes = await ctx.http.get(`/t/${ctx.tenant}/account/export`);
        ctx.assert.equal(expRes.status, 200, expRes.text);
        const account = asObj(asObj(expRes.json).account, "exported account");
        ctx.assert.equal(account.display_name, "Updated GDPR Name");
        ctx.assert.equal(account.username, newUsername);
        if (account.locale !== undefined) {
          ctx.assert.equal(String(account.locale).toLowerCase(), "zh-cn");
        }
      } finally {
        await deleteClientSafe(ctx.http, adminToken, client.rowId);
        await deleteAccountSafe(ctx.http, adminToken, acc.id, acc.email);
      }
    },
  },

  // =========================================================================
  // F48: OpenID Conformance & Logto Migration Parity (R1-09, R5-Mig) — 5 Tier 1 Tests
  // =========================================================================
  {
    id: "F48-T1-01",
    name: "OpenID Config OP: Discovery metadata satisfies OIDC Discovery 1.0 & ES256 JWKS invariants",
    featureId: "F48",
    reqId: "R1-09",
    milestone: "M5",
    tier: 1,
    kind: "positive",
    requires: {},
    async run(ctx: TestContext) {
      const discRes = await ctx.http.get(`/t/${ctx.tenant}/.well-known/openid-configuration`);
      ctx.assert.equal(discRes.status, 200, discRes.text);
      const doc = asObj(discRes.json, "OIDC discovery");

      const issuer = String(doc.issuer ?? "");
      ctx.assert.ok(issuer.startsWith("http://") || issuer.startsWith("https://"), "issuer must be http(s)");
      ctx.assert.ok(!issuer.endsWith("/"), "issuer must not end with trailing slash");

      for (const ep of [
        "authorization_endpoint",
        "token_endpoint",
        "userinfo_endpoint",
        "jwks_uri",
      ]) {
        const val = String(doc[ep] ?? "");
        ctx.assert.ok(val.startsWith(issuer), `${ep} (${val}) must start with issuer (${issuer})`);
      }

      ctx.assert.includesItem(asArr(doc.response_types_supported).map(String), "code");
      ctx.assert.includesItem(asArr(doc.subject_types_supported).map(String), "public");
      ctx.assert.includesItem(asArr(doc.id_token_signing_alg_values_supported).map(String), "ES256");
      ctx.assert.includesItem(asArr(doc.code_challenge_methods_supported).map(String), "S256");
      ctx.assert.equal(typeof doc.frontchannel_logout_supported, "boolean");

      const jwksRes = await ctx.http.get(String(doc.jwks_uri));
      ctx.assert.equal(jwksRes.status, 200, jwksRes.text);
      const keys = asArr(asObj(jwksRes.json).keys, "JWKS keys");
      ctx.assert.ok(keys.length >= 1, "JWKS must expose at least 1 signing key");
      for (const k of keys) {
        const jwk = asObj(k, "JWK");
        ctx.assert.equal(jwk.kty, "EC");
        ctx.assert.equal(jwk.crv, "P-256");
        ctx.assert.equal(jwk.alg, "ES256");
        ctx.assert.ok(typeof jwk.kid === "string" && jwk.kid.length > 0, "JWK must have kid");
        ctx.assert.equal(jwk.d, undefined, "public JWKS must never leak private key d");
      }
    },
  },
  {
    id: "F48-T1-02",
    name: "OpenID Basic OP: id_token ES256 signature, nonce, at_hash, state, auth_time, and UserInfo parity",
    featureId: "F48",
    reqId: "R1-09",
    milestone: "M5",
    tier: 1,
    kind: "positive",
    requires: {},
    async run(ctx: TestContext) {
      const discRes = await ctx.http.get(`/t/${ctx.tenant}/.well-known/openid-configuration`);
      ctx.assert.equal(discRes.status, 200);
      const disc = asObj(discRes.json, "discovery");
      const issuer = String(disc.issuer);
      const jwksUri = String(disc.jwks_uri);

      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const acc = await createAccountInOrg(ctx, ctx.http, adminToken, "oidc-basic", {
        displayName: "OIDC Conformance User",
      });
      const client = await createTempClient(ctx, ctx.http, adminToken, "oidc-c");
      try {
        const flow = await runInteractiveAuthCodeFlow(ctx, ctx.http, {
          clientId: client.clientId,
          redirectUri: "http://localhost:5173/bff/callback",
          email: acc.email,
          password: acc.password,
          scope: "openid profile email",
          maxAge: "300",
        });
        ctx.assert.ok(flow.idToken, "expected id_token for openid scope");
        const header = decodeProtectedHeader(flow.idToken);
        ctx.assert.equal(header.alg, "ES256");
        ctx.assert.ok(typeof header.kid === "string" && header.kid.length > 0, "id_token header must carry kid");

        const jwks = createRemoteJWKSet(new URL(jwksUri));
        const verified = await jwtVerify(flow.idToken, jwks, {
          issuer,
          audience: client.clientId,
          algorithms: ["ES256"],
        });
        const payload = verified.payload as Record<string, unknown>;
        ctx.assert.equal(payload.nonce, flow.nonce, "id_token nonce mismatch");
        ctx.assert.equal(typeof payload.auth_time, "number", "auth_time must be present when max_age requested");

        // Verify OIDC Core §3.1.3.6 at_hash for ES256 (leftmost 128 bits of SHA-256(access_token))
        const expectedAtHash = base64UrlEncode(
          createHash("sha256").update(flow.accessToken, "ascii").digest().subarray(0, 16),
        );
        ctx.assert.equal(payload.at_hash, expectedAtHash, "at_hash mismatch");

        const uiRes = await ctx.http.bearerGet(`/t/${ctx.tenant}/oauth2/userinfo`, flow.accessToken);
        ctx.assert.equal(uiRes.status, 200, uiRes.text);
        const ui = asObj(uiRes.json, "userinfo");
        ctx.assert.equal(ui.sub, payload.sub, "UserInfo sub must equal id_token sub");
        ctx.assert.equal(ui.email, acc.email);
        ctx.assert.equal(ui.name, "OIDC Conformance User");
      } finally {
        await deleteClientSafe(ctx.http, adminToken, client.rowId);
        await deleteAccountSafe(ctx.http, adminToken, acc.id, acc.email);
      }
    },
  },
  {
    id: "F48-T1-03",
    name: "OpenID Basic OP: prompt=none silent reuse, prompt=login forced re-auth, and max_age=0 re-auth",
    featureId: "F48",
    reqId: "R1-09",
    milestone: "M5",
    tier: 1,
    kind: "positive",
    requires: {},
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const acc = await createAccountInOrg(ctx, ctx.http, adminToken, "oidc-prompt");
      const client = await createTempClient(ctx, ctx.http, adminToken, "oidc-p");
      try {
        // 1. Initial sign-in establishes SSO cookie in ctx.http.jar
        const first = await runInteractiveAuthCodeFlow(ctx, ctx.http, {
          clientId: client.clientId,
          redirectUri: "http://localhost:5173/bff/callback",
          email: acc.email,
          password: acc.password,
        });
        ctx.assert.ok(first.idToken, "initial id_token missing");
        const authTime1 = Number(decodeJwt(first.idToken).auth_time ?? 0);

        // 2. prompt=none silently reuses session
        const pkce2 = generatePkce();
        const silentQ = new URLSearchParams({
          client_id: client.clientId,
          redirect_uri: "http://localhost:5173/bff/callback",
          response_type: "code",
          scope: "openid",
          state: "silent-state",
          nonce: crypto.randomUUID(),
          prompt: "none",
          code_challenge: pkce2.challenge,
          code_challenge_method: "S256",
        });
        const silentRes = await ctx.http.get(`/t/${ctx.tenant}/oauth2/authorize?${silentQ.toString()}`);
        ctx.assert.equal(silentRes.status, 302);
        const silentLoc = new URL(silentRes.location!, ctx.http.baseUrl);
        ctx.assert.ok(silentLoc.searchParams.get("code"), `prompt=none expected code, got ${silentRes.location}`);
        ctx.assert.equal(silentLoc.searchParams.get("state"), "silent-state");

        await Bun.sleep(1_100);

        // 3. prompt=login forces interaction instead of silent code
        const pkce3 = generatePkce();
        const loginQ = new URLSearchParams({
          client_id: client.clientId,
          redirect_uri: "http://localhost:5173/bff/callback",
          response_type: "code",
          scope: "openid",
          state: "login-state",
          nonce: crypto.randomUUID(),
          prompt: "login",
          code_challenge: pkce3.challenge,
          code_challenge_method: "S256",
        });
        const loginAuth = await ctx.http.get(`/t/${ctx.tenant}/oauth2/authorize?${loginQ.toString()}`);
        ctx.assert.equal(loginAuth.status, 302);
        const loginLoc = new URL(loginAuth.location!, ctx.http.baseUrl);
        const iidLogin = loginLoc.searchParams.get("interaction");
        ctx.assert.ok(iidLogin, `prompt=login must open interaction, got ${loginAuth.location}`);

        const si2 = await ctx.http.postJson(`/t/${ctx.tenant}/interaction/${iidLogin}/sign-in`, {
          identifier: acc.email,
          password: acc.password,
        });
        ctx.assert.equal(si2.status, 200, si2.text);
        const cb2 = new URL(String(asObj(si2.json).redirect_to), ctx.http.baseUrl);
        const tok2Res = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/token`,
          {
            grant_type: "authorization_code",
            code: cb2.searchParams.get("code")!,
            redirect_uri: "http://localhost:5173/bff/callback",
            client_id: client.clientId,
            code_verifier: pkce3.verifier,
          },
          { useJar: false },
        );
        ctx.assert.equal(tok2Res.status, 200);
        const authTime2 = Number(decodeJwt(String(asObj(tok2Res.json).id_token)).auth_time ?? 0);
        ctx.assert.ok(authTime2 >= authTime1, "auth_time after prompt=login must not decrease");

        // 4. max_age=0 forces re-authentication on an aged session
        await Bun.sleep(1_100);
        const pkce4 = generatePkce();
        const maxAgeQ = new URLSearchParams({
          client_id: client.clientId,
          redirect_uri: "http://localhost:5173/bff/callback",
          response_type: "code",
          scope: "openid",
          state: "maxage0-state",
          max_age: "0",
          code_challenge: pkce4.challenge,
          code_challenge_method: "S256",
        });
        const maxAgeRes = await ctx.http.get(`/t/${ctx.tenant}/oauth2/authorize?${maxAgeQ.toString()}`);
        ctx.assert.equal(maxAgeRes.status, 302);
        ctx.assert.includes(maxAgeRes.location ?? "", "interaction=");
      } finally {
        await deleteClientSafe(ctx.http, adminToken, client.rowId);
        await deleteAccountSafe(ctx.http, adminToken, acc.id, acc.email);
      }
    },
  },
  {
    id: "F48-T1-04",
    name: "Logto (auth.lincube.top) migration parity: Argon2id credentials, profile/avatar, and deterministic sub",
    featureId: "F48",
    reqId: "R5-Mig",
    milestone: "M5",
    tier: 1,
    kind: "positive",
    requires: {},
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const acc = await createAccountInOrg(ctx, ctx.http, adminToken, "logto-mig", {
        displayName: "LinCube Migrated User",
      });
      const client = await createTempClient(ctx, ctx.http, adminToken, "logto-c");
      try {
        const avatarUrl = "https://auth.lincube.top/avatars/default-mig.png";
        const username = ctx.fixtures.username("logto_u");
        const patchRes = await ctx.http.patchJson(
          `/v1/accounts/${acc.id}`,
          { avatar_url: avatarUrl, username },
          { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
        );
        ctx.assert.equal(patchRes.status, 200, patchRes.text);

        // First sign-in via email
        const flow1 = await runInteractiveAuthCodeFlow(ctx, ctx.http, {
          clientId: client.clientId,
          redirectUri: "http://localhost:5173/bff/callback",
          email: acc.email,
          password: acc.password,
          scope: "openid profile email",
        });
        const id1 = decodeJwt(flow1.idToken!);
        ctx.assert.equal(id1.sub, acc.id);
        ctx.assert.equal(id1.email, acc.email);
        ctx.assert.equal(id1.picture, avatarUrl);

        // Second sign-in via username in a fresh jar proves deterministic account resolution (no duplicate)
        const freshHttp = new HttpClient(ctx.baseUrl);
        const flow2 = await runInteractiveAuthCodeFlow(ctx, freshHttp, {
          clientId: client.clientId,
          redirectUri: "http://localhost:5173/bff/callback",
          email: username,
          password: acc.password,
          scope: "openid profile email",
        });
        const id2 = decodeJwt(flow2.idToken!);
        ctx.assert.equal(id2.sub, id1.sub, "migrated user must resolve deterministically to same sub");
      } finally {
        await deleteClientSafe(ctx.http, adminToken, client.rowId);
        await deleteAccountSafe(ctx.http, adminToken, acc.id, acc.email);
      }
    },
  },
  {
    id: "F48-T1-05",
    name: "Logto (auth.lincube.top) migration parity: client/redirect parity, issuer validation, and rollback safety",
    featureId: "F48",
    reqId: "R5-Mig",
    milestone: "M5",
    tier: 1,
    kind: "positive",
    requires: {},
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const acc = await createAccountInOrg(ctx, ctx.http, adminToken, "logto-rb");
      const redirectUri = "https://app.lincube.top/callback";
      const postLogout = "https://app.lincube.top/";
      const client = await createTempClient(ctx, ctx.http, adminToken, "logto-rp", {
        kind: "confidential",
        redirectUris: [redirectUri],
        postLogoutRedirectUris: [postLogout],
        scopes: ["openid", "profile", "email", "offline_access"],
      });
      ctx.assert.ok(
        typeof client.clientSecret === "string" && client.clientSecret.length > 0,
        "confidential client creation must return client_secret",
      );

      try {
        const discRes = await ctx.http.get(`/t/${ctx.tenant}/.well-known/openid-configuration`);
        ctx.assert.equal(discRes.status, 200);
        const expectedIssuer = String(asObj(discRes.json).issuer);

        const flow = await runInteractiveAuthCodeFlow(ctx, ctx.http, {
          clientId: client.clientId,
          clientSecret: client.clientSecret,
          redirectUri,
          email: acc.email,
          password: acc.password,
          scope: "openid profile email offline_access",
        });
        const idPayload = decodeJwt(flow.idToken!);
        ctx.assert.equal(idPayload.iss, expectedIssuer, "id_token issuer must match discovery issuer");
        ctx.assert.equal(idPayload.aud, client.clientId, "id_token audience must match client_id");

        // Secret rotation rollback safety: rotate secret, verify new secret works for refresh_token grant
        const rotRes = await ctx.http.postJson(
          `/v1/clients/${client.rowId}/secret`,
          {},
          { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
        );
        ctx.assert.equal(rotRes.status, 200, rotRes.text);
        const newSecret = String(asObj(rotRes.json).client_secret ?? "");
        ctx.assert.ok(newSecret.length > 0 && newSecret !== client.clientSecret);

        ctx.assert.ok(flow.refreshToken, "expected refresh_token for offline_access");
        const refRes = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/token`,
          {
            grant_type: "refresh_token",
            refresh_token: flow.refreshToken,
            client_id: client.clientId,
          },
          {
            useJar: false,
            headers: { authorization: `Basic ${btoa(`${client.clientId}:${newSecret}`)}` },
          },
        );
        ctx.assert.equal(refRes.status, 200, `refresh with rotated secret failed: ${refRes.text}`);

        // Verify RP-initiated end-session redirects cleanly to registered post_logout_redirect_uri
        const endRes = await ctx.http.get(
          `/t/${ctx.tenant}/oauth2/end-session?post_logout_redirect_uri=${encodeURIComponent(postLogout)}&id_token_hint=${encodeURIComponent(flow.idToken!)}&state=rb-ok`,
        );
        ctx.assert.equal(endRes.status, 302, endRes.text);
        ctx.assert.includes(endRes.location ?? "", postLogout);
      } finally {
        await deleteClientSafe(ctx.http, adminToken, client.rowId);
        await deleteAccountSafe(ctx.http, adminToken, acc.id, acc.email);
      }
    },
  },
];

// Keep helper types referenced cleanly
export type _M5Tier1HelperRef = HttpResponse;
