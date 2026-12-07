import { createCipheriv, createDecipheriv, randomBytes } from "node:crypto";
import {
  DEFAULT_MOCK_PORTS,
  filterRequests,
  headersToRecord,
  jsonResponse,
  queryToRecord,
  type MockHandle,
  type MockRequestRecord,
  type MockStartOptions,
} from "./types.ts";

interface KeyEntry {
  name: string;
  type: "aes256-gcm96";
  latestVersion: number;
  minDecryptionVersion: number;
  versions: Map<number, { key: Buffer; createdAt: number }>;
}

interface ScenarioConfig {
  sealed: boolean;
  initialized: boolean;
  standby: boolean;
  denyToken: boolean;
  requireAwsAuth: boolean;
  autoCreateKey: boolean;
  failNextN: number;
  failStatus: number;
  delayMs: number;
  disabledKeys: Set<string>;
}

function aes256GcmEncrypt(key: Buffer, plaintext: Buffer, aad?: Buffer): Buffer {
  const iv = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", key, iv);
  if (aad && aad.length > 0) cipher.setAAD(aad);
  const ct = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tag = cipher.getAuthTag();
  return Buffer.concat([iv, ct, tag]);
}

function aes256GcmDecrypt(key: Buffer, blob: Buffer, aad?: Buffer): Buffer {
  if (blob.length < 12 + 16) {
    throw new Error("ciphertext too short");
  }
  const iv = blob.subarray(0, 12);
  const tag = blob.subarray(blob.length - 16);
  const ct = blob.subarray(12, blob.length - 16);
  const decipher = createDecipheriv("aes-256-gcm", key, iv);
  decipher.setAuthTag(tag);
  if (aad && aad.length > 0) decipher.setAAD(aad);
  return Buffer.concat([decipher.update(ct), decipher.final()]);
}

function decodeBase64Strict(b64: string): Buffer | null {
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(b64) || b64.length % 4 !== 0) {
    return null;
  }
  return Buffer.from(b64, "base64");
}

function canonicalEncryptionContext(ctx: unknown): Buffer | undefined {
  if (!ctx || typeof ctx !== "object" || Array.isArray(ctx)) return undefined;
  const entries = Object.entries(ctx as Record<string, unknown>)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
    .map(([k, v]) => [k, String(v)]);
  if (entries.length === 0) return undefined;
  return Buffer.from(JSON.stringify(Object.fromEntries(entries)), "utf8");
}

export async function startKmsVaultMock(options: MockStartOptions = {}): Promise<MockHandle> {
  const requestedPort = options.port ?? 0;
  const requestsLog: MockRequestRecord[] = [];
  const validTokens = new Set<string>(["mock-vault-root-token"]);
  const keys = new Map<string, KeyEntry>();

  function seedDefaultKeys(): void {
    keys.clear();
    const nowSec = Math.floor(Date.now() / 1000);
    keys.set("monaca-kek", {
      name: "monaca-kek",
      type: "aes256-gcm96",
      latestVersion: 1,
      minDecryptionVersion: 1,
      versions: new Map([[1, { key: randomBytes(32), createdAt: nowSec }]]),
    });
  }

  seedDefaultKeys();

  let scenario: ScenarioState = {
    sealed: false,
    initialized: true,
    standby: false,
    denyToken: false,
    requireAwsAuth: false,
    autoCreateKey: false,
    failNextN: 0,
    failStatus: 500,
    delayMs: 0,
    disabledKeys: new Set<string>(),
  };

  type ScenarioState = ScenarioConfig;

  function ensureKey(name: string): KeyEntry {
    let entry = keys.get(name);
    if (!entry) {
      const nowSec = Math.floor(Date.now() / 1000);
      entry = {
        name,
        type: "aes256-gcm96",
        latestVersion: 1,
        minDecryptionVersion: 1,
        versions: new Map([[1, { key: randomBytes(32), createdAt: nowSec }]]),
      };
      keys.set(name, entry);
    }
    return entry;
  }

  function recordRequest(
    method: string,
    path: string,
    query: Record<string, string>,
    headers: Record<string, string>,
    body: unknown,
    verified: boolean,
    meta?: Record<string, unknown>,
  ): void {
    requestsLog.push({
      id: crypto.randomUUID(),
      receivedAt: new Date().toISOString(),
      method,
      path,
      query,
      headers,
      body,
      verified,
      meta,
    });
  }

  const server = Bun.serve({
    hostname: "127.0.0.1",
    port: requestedPort,
    async fetch(req): Promise<Response> {
      const url = new URL(req.url);
      const path = url.pathname;
      const method = req.method.toUpperCase();
      const headers = headersToRecord(req.headers);
      const query = queryToRecord(url);

      if (method === "GET" && path === "/__mock/health") {
        return jsonResponse({ ok: true, mock: "kms-vault" });
      }
      if (method === "GET" && path === "/__mock/requests") {
        const limitRaw = url.searchParams.get("limit");
        const limit = limitRaw ? Number(limitRaw) : undefined;
        const filtered = filterRequests(requestsLog, {
          limit: limit && Number.isFinite(limit) ? limit : undefined,
          provider: url.searchParams.get("provider") ?? undefined,
          action: url.searchParams.get("action") ?? undefined,
        });
        return jsonResponse({ items: filtered, total: filtered.length });
      }
      if (method === "POST" && path === "/__mock/reset") {
        requestsLog.length = 0;
        validTokens.clear();
        validTokens.add("mock-vault-root-token");
        seedDefaultKeys();
        scenario = {
          sealed: false,
          initialized: true,
          standby: false,
          denyToken: false,
          requireAwsAuth: false,
          autoCreateKey: false,
          failNextN: 0,
          failStatus: 500,
          delayMs: 0,
          disabledKeys: new Set<string>(),
        };
        return jsonResponse({ ok: true });
      }
      if (method === "POST" && path === "/__mock/scenario") {
        const raw = await req.text();
        const data = raw ? (JSON.parse(raw) as Record<string, unknown>) : {};
        if (typeof data.sealed === "boolean") scenario.sealed = data.sealed;
        if (typeof data.initialized === "boolean") scenario.initialized = data.initialized;
        if (typeof data.standby === "boolean") scenario.standby = data.standby;
        if (typeof data.denyToken === "boolean") scenario.denyToken = data.denyToken;
        if (typeof data.requireAwsAuth === "boolean") scenario.requireAwsAuth = data.requireAwsAuth;
        if (typeof data.autoCreateKey === "boolean") scenario.autoCreateKey = data.autoCreateKey;
        if (typeof data.failNextN === "number") scenario.failNextN = data.failNextN;
        if (typeof data.failStatus === "number") scenario.failStatus = data.failStatus;
        if (typeof data.delayMs === "number") scenario.delayMs = data.delayMs;
        if (Array.isArray(data.disabledKeys)) {
          scenario.disabledKeys = new Set(data.disabledKeys.map(String));
        }
        if (Array.isArray(data.validTokens)) {
          validTokens.clear();
          for (const t of data.validTokens) validTokens.add(String(t));
        }
        if (data.minDecryptionVersion && typeof data.minDecryptionVersion === "object") {
          for (const [k, v] of Object.entries(data.minDecryptionVersion as Record<string, unknown>)) {
            const entry = keys.get(k);
            if (entry && typeof v === "number") {
              entry.minDecryptionVersion = v;
            }
          }
        }
        return jsonResponse({ ok: true });
      }

      if (scenario.delayMs > 0) {
        await Bun.sleep(scenario.delayMs);
      }

      // Vault health (unauthenticated)
      if (method === "GET" && path === "/v1/sys/health") {
        const standbyCode = Number(query.standbycode ?? 472);
        const sealedCode = Number(query.sealedcode ?? 503);
        const uninitCode = Number(query.uninitcode ?? 501);
        let status = 200;
        if (!scenario.initialized) status = uninitCode;
        else if (scenario.sealed) status = sealedCode;
        else if (scenario.standby) status = standbyCode;

        recordRequest(method, path, query, headers, null, true, { provider: "vault", action: "sys_health" });
        return jsonResponse(
          {
            initialized: scenario.initialized,
            sealed: scenario.sealed,
            standby: scenario.standby,
            performance_standby: false,
            server_time_utc: Math.floor(Date.now() / 1000),
            version: "1.18.0-mock",
            cluster_name: "monaca-vault-mock",
            cluster_id: "00000000-0000-0000-0000-000000000001",
          },
          status,
        );
      }

      if (scenario.failNextN > 0) {
        scenario.failNextN--;
        recordRequest(method, path, query, headers, null, false, { fault: "failNextN" });
        return jsonResponse({ errors: ["injected mock failure"] }, scenario.failStatus);
      }

      const rawBody = method === "POST" || method === "PUT" ? await req.text() : "";
      let body: Record<string, unknown> = {};
      if (rawBody) {
        try {
          body = JSON.parse(rawBody) as Record<string, unknown>;
        } catch {
          return jsonResponse({ errors: ["invalid JSON body"] }, 400);
        }
      }

      // AWS KMS JSON-RPC (POST / with X-Amz-Target)
      const amzTarget = headers["x-amz-target"];
      if (method === "POST" && path === "/" && amzTarget) {
        if (scenario.denyToken || (scenario.requireAwsAuth && !headers.authorization)) {
          recordRequest(method, path, query, headers, body, false, { provider: "aws-kms", action: amzTarget });
          return jsonResponse(
            { __type: "AccessDeniedException", message: "User is not authorized to perform kms operation" },
            400,
          );
        }
        if (scenario.sealed) {
          return jsonResponse({ __type: "KMSInternalException", message: "KMS is unavailable (sealed)" }, 503);
        }

        const reqKeyId = typeof body.KeyId === "string" ? body.KeyId : undefined;
        if (amzTarget === "TrentService.GenerateDataKey") {
          if (!reqKeyId) {
            return jsonResponse({ __type: "ValidationException", message: "KeyId is required" }, 400);
          }
          if (scenario.disabledKeys.has(reqKeyId)) {
            return jsonResponse({ __type: "DisabledException", message: `${reqKeyId} is disabled` }, 400);
          }
          const entry = scenario.autoCreateKey ? ensureKey(reqKeyId) : keys.get(reqKeyId);
          if (!entry) {
            return jsonResponse({ __type: "NotFoundException", message: `Key ${reqKeyId} does not exist` }, 400);
          }
          const numBytes =
            typeof body.NumberOfBytes === "number"
              ? body.NumberOfBytes
              : body.KeySpec === "AES_128"
                ? 16
                : 32;
          const dek = randomBytes(numBytes);
          const ver = entry.latestVersion;
          const keyMat = entry.versions.get(ver)!.key;
          const aad = canonicalEncryptionContext(body.EncryptionContext);
          const sealed = aes256GcmEncrypt(keyMat, dek, aad);
          const envelope = Buffer.from(
            JSON.stringify({ k: reqKeyId, v: ver, b: sealed.toString("base64") }),
            "utf8",
          ).toString("base64");
          recordRequest(method, path, query, headers, body, true, { provider: "aws-kms", action: "GenerateDataKey" });
          return jsonResponse({
            KeyId: reqKeyId,
            Plaintext: dek.toString("base64"),
            CiphertextBlob: envelope,
          });
        }

        if (amzTarget === "TrentService.Encrypt") {
          if (!reqKeyId || typeof body.Plaintext !== "string") {
            return jsonResponse({ __type: "ValidationException", message: "KeyId and Plaintext required" }, 400);
          }
          if (scenario.disabledKeys.has(reqKeyId)) {
            return jsonResponse({ __type: "DisabledException", message: `${reqKeyId} is disabled` }, 400);
          }
          const entry = scenario.autoCreateKey ? ensureKey(reqKeyId) : keys.get(reqKeyId);
          if (!entry) {
            return jsonResponse({ __type: "NotFoundException", message: `Key ${reqKeyId} does not exist` }, 400);
          }
          const pt = decodeBase64Strict(body.Plaintext);
          if (!pt) {
            return jsonResponse({ __type: "ValidationException", message: "Invalid base64 Plaintext" }, 400);
          }
          const ver = entry.latestVersion;
          const keyMat = entry.versions.get(ver)!.key;
          const aad = canonicalEncryptionContext(body.EncryptionContext);
          const sealed = aes256GcmEncrypt(keyMat, pt, aad);
          const envelope = Buffer.from(
            JSON.stringify({ k: reqKeyId, v: ver, b: sealed.toString("base64") }),
            "utf8",
          ).toString("base64");
          recordRequest(method, path, query, headers, body, true, { provider: "aws-kms", action: "Encrypt" });
          return jsonResponse({
            KeyId: reqKeyId,
            CiphertextBlob: envelope,
            EncryptionAlgorithm: "SYMMETRIC_DEFAULT",
          });
        }

        if (amzTarget === "TrentService.Decrypt") {
          if (typeof body.CiphertextBlob !== "string") {
            return jsonResponse({ __type: "ValidationException", message: "CiphertextBlob required" }, 400);
          }
          const rawEnv = decodeBase64Strict(body.CiphertextBlob);
          if (!rawEnv) {
            return jsonResponse({ __type: "InvalidCiphertextException", message: "Invalid base64 CiphertextBlob" }, 400);
          }
          let parsed: { k: string; v: number; b: string };
          try {
            parsed = JSON.parse(rawEnv.toString("utf8")) as { k: string; v: number; b: string };
          } catch {
            return jsonResponse({ __type: "InvalidCiphertextException", message: "Malformed CiphertextBlob" }, 400);
          }
          if (reqKeyId && reqKeyId !== parsed.k) {
            return jsonResponse({ __type: "IncorrectKeyException", message: "KeyId mismatch" }, 400);
          }
          if (scenario.disabledKeys.has(parsed.k)) {
            return jsonResponse({ __type: "DisabledException", message: `${parsed.k} is disabled` }, 400);
          }
          const entry = keys.get(parsed.k);
          const verMat = entry?.versions.get(parsed.v);
          if (!entry || !verMat || parsed.v < entry.minDecryptionVersion) {
            return jsonResponse({ __type: "InvalidCiphertextException", message: "Key or version unavailable" }, 400);
          }
          const aad = canonicalEncryptionContext(body.EncryptionContext);
          try {
            const pt = aes256GcmDecrypt(verMat.key, Buffer.from(parsed.b, "base64"), aad);
            recordRequest(method, path, query, headers, body, true, { provider: "aws-kms", action: "Decrypt" });
            return jsonResponse({
              KeyId: parsed.k,
              Plaintext: pt.toString("base64"),
              EncryptionAlgorithm: "SYMMETRIC_DEFAULT",
            });
          } catch {
            recordRequest(method, path, query, headers, body, false, { provider: "aws-kms", action: "Decrypt" });
            return jsonResponse({ __type: "InvalidCiphertextException", message: "Ciphertext authentication failed" }, 400);
          }
        }

        return jsonResponse({ __type: "UnknownOperationException", message: `Unsupported target ${amzTarget}` }, 400);
      }

      // Generic KMS REST (/kms/v1/keys/:name/{datakey,encrypt,decrypt})
      const genericMatch = path.match(/^\/kms\/v1\/keys\/([^/]+)\/(datakey|encrypt|decrypt)$/);
      if (method === "POST" && genericMatch) {
        const keyName = decodeURIComponent(genericMatch[1]!);
        const op = genericMatch[2]!;
        if (scenario.denyToken) {
          return jsonResponse({ error: "permission denied" }, 403);
        }
        if (scenario.sealed) {
          return jsonResponse({ error: "KMS is sealed" }, 503);
        }
        if (scenario.disabledKeys.has(keyName)) {
          return jsonResponse({ error: `key ${keyName} is disabled` }, 400);
        }
        const entry = scenario.autoCreateKey ? ensureKey(keyName) : keys.get(keyName);
        if (!entry) {
          return jsonResponse({ error: "encryption key not found" }, 404);
        }
        const aad = typeof body.context === "string" ? (decodeBase64Strict(body.context) ?? Buffer.from(body.context, "utf8")) : undefined;

        if (op === "datakey") {
          const bits = typeof body.bits === "number" ? body.bits : 256;
          if (bits !== 128 && bits !== 256 && bits !== 512) {
            return jsonResponse({ error: "unsupported bits" }, 400);
          }
          const dek = randomBytes(bits / 8);
          const ver = entry.latestVersion;
          const sealed = aes256GcmEncrypt(entry.versions.get(ver)!.key, dek, aad);
          recordRequest(method, path, query, headers, body, true, { provider: "generic-kms", action: "datakey" });
          return jsonResponse({
            ciphertext: `vault:v${ver}:${sealed.toString("base64")}`,
            plaintext: dek.toString("base64"),
            key_version: ver,
          });
        }
        if (op === "encrypt") {
          if (typeof body.plaintext !== "string") {
            return jsonResponse({ error: "plaintext required" }, 400);
          }
          const pt = decodeBase64Strict(body.plaintext);
          if (!pt) return jsonResponse({ error: "invalid base64 plaintext" }, 400);
          const ver = entry.latestVersion;
          const sealed = aes256GcmEncrypt(entry.versions.get(ver)!.key, pt, aad);
          recordRequest(method, path, query, headers, body, true, { provider: "generic-kms", action: "encrypt" });
          return jsonResponse({
            ciphertext: `vault:v${ver}:${sealed.toString("base64")}`,
            key_version: ver,
          });
        }
        if (op === "decrypt") {
          if (typeof body.ciphertext !== "string") {
            return jsonResponse({ error: "ciphertext required" }, 400);
          }
          const m = body.ciphertext.match(/^vault:v(\d+):(.+)$/);
          if (!m) return jsonResponse({ error: "invalid ciphertext format" }, 400);
          const ver = Number(m[1]);
          const blob = decodeBase64Strict(m[2]!);
          const keyMat = entry.versions.get(ver)?.key;
          if (!blob || !keyMat || ver < entry.minDecryptionVersion) {
            return jsonResponse({ error: "cipher: message authentication failed" }, 400);
          }
          try {
            const pt = aes256GcmDecrypt(keyMat, blob, aad);
            recordRequest(method, path, query, headers, body, true, { provider: "generic-kms", action: "decrypt" });
            return jsonResponse({ plaintext: pt.toString("base64"), key_version: ver });
          } catch {
            return jsonResponse({ error: "cipher: message authentication failed" }, 400);
          }
        }
      }

      // Vault Transit endpoints require X-Vault-Token
      if (path.startsWith("/v1/transit/")) {
        const token = headers["x-vault-token"];
        if (scenario.denyToken || !token || !validTokens.has(token)) {
          recordRequest(method, path, query, headers, body, false, { provider: "vault", action: "auth_denied" });
          return jsonResponse({ errors: ["permission denied"] }, 403);
        }
        if (scenario.sealed) {
          recordRequest(method, path, query, headers, body, false, { provider: "vault", action: "sealed" });
          return jsonResponse({ errors: ["Vault is sealed"] }, 503);
        }

        // POST|GET /v1/transit/keys/:name
        const keyMetaMatch = path.match(/^\/v1\/transit\/keys\/([^/]+)$/);
        if (keyMetaMatch) {
          const name = decodeURIComponent(keyMetaMatch[1]!);
          if (method === "POST") {
            ensureKey(name);
            recordRequest(method, path, query, headers, body, true, { provider: "vault", action: "create_key" });
            return new Response(null, { status: 204 });
          }
          if (method === "GET") {
            const entry = keys.get(name);
            if (!entry) return jsonResponse({ errors: [] }, 404);
            const keysObj: Record<string, number> = {};
            entry.versions.forEach((v, k) => {
              keysObj[String(k)] = v.createdAt;
            });
            recordRequest(method, path, query, headers, null, true, { provider: "vault", action: "read_key" });
            return jsonResponse({
              request_id: crypto.randomUUID(),
              data: {
                name: entry.name,
                type: entry.type,
                latest_version: entry.latestVersion,
                min_decryption_version: entry.minDecryptionVersion,
                keys: keysObj,
              },
            });
          }
        }

        // POST /v1/transit/keys/:name/rotate
        const rotateMatch = path.match(/^\/v1\/transit\/keys\/([^/]+)\/rotate$/);
        if (method === "POST" && rotateMatch) {
          const name = decodeURIComponent(rotateMatch[1]!);
          const entry = keys.get(name);
          if (!entry) return jsonResponse({ errors: ["encryption key not found"] }, 400);
          entry.latestVersion += 1;
          entry.versions.set(entry.latestVersion, {
            key: randomBytes(32),
            createdAt: Math.floor(Date.now() / 1000),
          });
          recordRequest(method, path, query, headers, body, true, { provider: "vault", action: "rotate" });
          return new Response(null, { status: 204 });
        }

        // POST /v1/transit/encrypt/:name
        const encMatch = path.match(/^\/v1\/transit\/encrypt\/([^/]+)$/);
        if (method === "POST" && encMatch) {
          const name = decodeURIComponent(encMatch[1]!);
          if (scenario.disabledKeys.has(name)) {
            return jsonResponse({ errors: [`key ${name} is disabled`] }, 400);
          }
          const entry = scenario.autoCreateKey ? ensureKey(name) : keys.get(name);
          if (!entry) {
            return jsonResponse({ errors: ["encryption key not found"] }, 400);
          }
          if (typeof body.plaintext !== "string") {
            return jsonResponse({ errors: ["missing plaintext to encrypt"] }, 400);
          }
          const pt = decodeBase64Strict(body.plaintext);
          if (!pt) {
            return jsonResponse({ errors: ["illegal base64 data in plaintext"] }, 400);
          }
          let aad: Buffer | undefined;
          if (typeof body.context === "string") {
            const decodedCtx = decodeBase64Strict(body.context);
            if (!decodedCtx) return jsonResponse({ errors: ["illegal base64 data in context"] }, 400);
            aad = decodedCtx;
          }
          const ver = typeof body.key_version === "number" ? body.key_version : entry.latestVersion;
          const verMat = entry.versions.get(ver);
          if (!verMat) {
            return jsonResponse({ errors: ["invalid key version"] }, 400);
          }
          const sealed = aes256GcmEncrypt(verMat.key, pt, aad);
          recordRequest(method, path, query, headers, body, true, { provider: "vault", action: "encrypt", key_version: ver });
          return jsonResponse({
            request_id: crypto.randomUUID(),
            data: {
              ciphertext: `vault:v${ver}:${sealed.toString("base64")}`,
              key_version: ver,
            },
          });
        }

        // POST /v1/transit/decrypt/:name
        const decMatch = path.match(/^\/v1\/transit\/decrypt\/([^/]+)$/);
        if (method === "POST" && decMatch) {
          const name = decodeURIComponent(decMatch[1]!);
          if (scenario.disabledKeys.has(name)) {
            return jsonResponse({ errors: [`key ${name} is disabled`] }, 400);
          }
          const entry = keys.get(name);
          if (!entry) {
            return jsonResponse({ errors: ["encryption key not found"] }, 400);
          }
          if (typeof body.ciphertext !== "string") {
            return jsonResponse({ errors: ["missing ciphertext to decrypt"] }, 400);
          }
          const m = body.ciphertext.match(/^vault:v(\d+):(.+)$/);
          if (!m) {
            return jsonResponse({ errors: ["invalid ciphertext: wrong prefix"] }, 400);
          }
          const ver = Number(m[1]);
          if (ver < entry.minDecryptionVersion) {
            recordRequest(method, path, query, headers, body, false, { provider: "vault", action: "decrypt", error: "retired_version" });
            return jsonResponse({ errors: ["ciphertext version is below min_decryption_version"] }, 400);
          }
          const verMat = entry.versions.get(ver);
          const blob = decodeBase64Strict(m[2]!);
          if (!verMat || !blob) {
            return jsonResponse({ errors: ["cipher: message authentication failed"] }, 400);
          }
          let aad: Buffer | undefined;
          if (typeof body.context === "string") {
            const decodedCtx = decodeBase64Strict(body.context);
            if (!decodedCtx) return jsonResponse({ errors: ["illegal base64 data in context"] }, 400);
            aad = decodedCtx;
          }
          try {
            const pt = aes256GcmDecrypt(verMat.key, blob, aad);
            recordRequest(method, path, query, headers, body, true, { provider: "vault", action: "decrypt", key_version: ver });
            return jsonResponse({
              request_id: crypto.randomUUID(),
              data: { plaintext: pt.toString("base64") },
            });
          } catch {
            recordRequest(method, path, query, headers, body, false, { provider: "vault", action: "decrypt", error: "auth_failed" });
            return jsonResponse({ errors: ["cipher: message authentication failed"] }, 400);
          }
        }

        // POST /v1/transit/datakey/{plaintext,wrapped}/:name
        const dkMatch = path.match(/^\/v1\/transit\/datakey\/(plaintext|wrapped)\/([^/]+)$/);
        if (method === "POST" && dkMatch) {
          const dkMode = dkMatch[1]!;
          const name = decodeURIComponent(dkMatch[2]!);
          if (scenario.disabledKeys.has(name)) {
            return jsonResponse({ errors: [`key ${name} is disabled`] }, 400);
          }
          const entry = scenario.autoCreateKey ? ensureKey(name) : keys.get(name);
          if (!entry) {
            return jsonResponse({ errors: ["encryption key not found"] }, 400);
          }
          const bits = typeof body.bits === "number" ? body.bits : 256;
          if (bits !== 128 && bits !== 256 && bits !== 512) {
            return jsonResponse({ errors: ["invalid key bit length; must be 128, 256, or 512"] }, 400);
          }
          let aad: Buffer | undefined;
          if (typeof body.context === "string") {
            const decodedCtx = decodeBase64Strict(body.context);
            if (!decodedCtx) return jsonResponse({ errors: ["illegal base64 data in context"] }, 400);
            aad = decodedCtx;
          }
          const dek = randomBytes(bits / 8);
          const ver = entry.latestVersion;
          const sealed = aes256GcmEncrypt(entry.versions.get(ver)!.key, dek, aad);
          const data: Record<string, unknown> = {
            ciphertext: `vault:v${ver}:${sealed.toString("base64")}`,
          };
          if (dkMode === "plaintext") {
            data.plaintext = dek.toString("base64");
          }
          recordRequest(method, path, query, headers, body, true, { provider: "vault", action: `datakey_${dkMode}`, bits });
          return jsonResponse({ request_id: crypto.randomUUID(), data });
        }
      }

      return jsonResponse({ errors: ["unsupported path"] }, 404);
    },
  });

  const port = server.port ?? requestedPort;
  const baseUrl = `http://127.0.0.1:${port}`;

  return {
    name: "kms-vault",
    baseUrl,
    port,
    async stop() {
      server.stop(true);
    },
    async reset() {
      const res = await fetch(`${baseUrl}/__mock/reset`, { method: "POST" });
      if (!res.ok) throw new Error(`reset failed: ${res.status}`);
    },
    async requests(filter) {
      const u = new URL(`${baseUrl}/__mock/requests`);
      if (filter?.limit) u.searchParams.set("limit", String(filter.limit));
      if (filter?.provider) u.searchParams.set("provider", filter.provider);
      if (filter?.action) u.searchParams.set("action", filter.action);
      const res = await fetch(u);
      const body = (await res.json()) as { items: MockRequestRecord[] };
      return body.items;
    },
    async setScenario(next) {
      const res = await fetch(`${baseUrl}/__mock/scenario`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(next),
      });
      if (!res.ok) throw new Error(`setScenario failed: ${res.status}`);
    },
  };
}

if (import.meta.main) {
  let port = Number(process.env.MONACA_KMS_VAULT_MOCK_PORT ?? DEFAULT_MOCK_PORTS["kms-vault"]);
  for (let i = 0; i < process.argv.length; i++) {
    if (process.argv[i] === "--port" && process.argv[i + 1]) {
      port = Number(process.argv[i + 1]);
    }
  }
  const handle = await startKmsVaultMock({ port });
  console.log(JSON.stringify({ mock: handle.name, baseUrl: handle.baseUrl, port: handle.port }));
}
