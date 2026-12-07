import { createHmac, timingSafeEqual } from "node:crypto";
import { createLocalJWKSet, createRemoteJWKSet, decodeProtectedHeader, jwtVerify, type JSONWebKeySet } from "jose";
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

const BCL_EVENT_KEY = "http://schemas.openid.net/event/backchannel-logout";

export interface SyncHookRule {
  hookPoint?: string;
  email?: string;
  tenant?: string;
  client_id?: string;
  event?: string;
  delayMs?: number;
  httpStatus?: number;
  action: "allow" | "deny" | "enrich_claims";
  errorCode?: string;
  message?: string;
  claims?: Record<string, unknown>;
  idTokenClaims?: Record<string, unknown>;
  accessTokenClaims?: Record<string, unknown>;
}

interface ReceiversScenario {
  webhook: {
    signingSecret?: string;
    signingSecrets?: string[];
    failNextN: number;
    failStatus: number;
    delayMs: number;
    failOnEvents: string[];
    requireDeliveryId: boolean;
  };
  bcl: {
    jwks?: JSONWebKeySet;
    jwksUri?: string;
    expectedIssuer?: string;
    expectedClientId?: string;
    clockSkewSecs: number;
    statusCode?: number;
  };
  hooks: {
    hookSecret?: string | null;
    /** Which point the secret applies to; omitted means every point. */
    secretHookPoint?: string;
    rules: SyncHookRule[];
    defaultAction: "allow" | "deny";
  };
}

function verifyHmacSha256Sig(secret: string, rawBody: Uint8Array, headerVal: string | undefined): boolean {
  if (!headerVal || !headerVal.startsWith("sha256=")) return false;
  const providedHex = headerVal.slice("sha256=".length).toLowerCase();
  const expectedHex = createHmac("sha256", secret).update(rawBody).digest("hex").toLowerCase();
  const bufA = Buffer.from(providedHex, "utf8");
  const bufB = Buffer.from(expectedHex, "utf8");
  if (bufA.length !== bufB.length) return false;
  return timingSafeEqual(bufA, bufB);
}

function normalizeHookPoint(raw: string): string {
  return raw.replace(/_/g, "-").toLowerCase();
}

export async function startReceiversMock(options: MockStartOptions = {}): Promise<MockHandle> {
  const requestedPort = options.port ?? 0;
  const requestsLog: MockRequestRecord[] = [];
  const deliveryAttempts = new Map<string, number>();
  const deliveredIds = new Set<string>();
  const seenJtis = new Set<string>();

  let scenario: ReceiversScenario = {
    webhook: {
      failNextN: 0,
      failStatus: 500,
      delayMs: 0,
      failOnEvents: [],
      requireDeliveryId: false,
    },
    bcl: {
      clockSkewSecs: 60,
    },
    hooks: {
      rules: [],
      defaultAction: "allow",
    },
  };

  let remoteJwks: ReturnType<typeof createRemoteJWKSet> | undefined;
  let remoteJwksUri: string | undefined;

  function getJwksResolver(): ReturnType<typeof createLocalJWKSet> | ReturnType<typeof createRemoteJWKSet> | undefined {
    if (scenario.bcl.jwks) {
      return createLocalJWKSet(scenario.bcl.jwks);
    }
    if (scenario.bcl.jwksUri) {
      if (!remoteJwks || remoteJwksUri !== scenario.bcl.jwksUri) {
        remoteJwksUri = scenario.bcl.jwksUri;
        remoteJwks = createRemoteJWKSet(new URL(scenario.bcl.jwksUri));
      }
      return remoteJwks;
    }
    return undefined;
  }

  function record(
    method: string,
    path: string,
    query: Record<string, string>,
    headers: Record<string, string>,
    body: unknown,
    verified: boolean,
    meta: Record<string, unknown>,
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
        return jsonResponse({ ok: true, mock: "receivers" });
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
        deliveryAttempts.clear();
        deliveredIds.clear();
        seenJtis.clear();
        remoteJwks = undefined;
        remoteJwksUri = undefined;
        scenario = {
          webhook: {
            failNextN: 0,
            failStatus: 500,
            delayMs: 0,
            failOnEvents: [],
            requireDeliveryId: false,
          },
          bcl: {
            clockSkewSecs: 60,
          },
          hooks: {
            rules: [],
            defaultAction: "allow",
          },
        };
        return jsonResponse({ ok: true });
      }
      if (method === "POST" && path === "/__mock/scenario") {
        const raw = await req.text();
        const data = raw ? (JSON.parse(raw) as Record<string, unknown>) : {};
        if (data.webhook && typeof data.webhook === "object") {
          scenario.webhook = { ...scenario.webhook, ...(data.webhook as Partial<ReceiversScenario["webhook"]>) };
        }
        if (data.bcl && typeof data.bcl === "object") {
          scenario.bcl = { ...scenario.bcl, ...(data.bcl as Partial<ReceiversScenario["bcl"]>) };
          if ((data.bcl as { jwksUri?: string }).jwksUri !== remoteJwksUri) {
            remoteJwks = undefined;
          }
        }
        if (data.hooks && typeof data.hooks === "object") {
          scenario.hooks = { ...scenario.hooks, ...(data.hooks as Partial<ReceiversScenario["hooks"]>) };
          // `hookSecret: null` clears it. A merge alone cannot express "no secret", and a test that
          // wants an unsigned hook would otherwise inherit the previous test's secret and get a 401
          // that looks like a server bug.
          if ((data.hooks as { hookSecret?: string | null }).hookSecret === null) {
            delete scenario.hooks.hookSecret;
          }
        }
        return jsonResponse({ ok: true });
      }

      // 1. Webhook Receiver
      if (method === "POST" && path === "/webhook") {
        const rawBytes = new Uint8Array(await req.arrayBuffer());
        const rawText = Buffer.from(rawBytes).toString("utf8");
        let parsedBody: unknown = rawText;
        try {
          parsedBody = rawText ? (JSON.parse(rawText) as unknown) : {};
        } catch {
          // keep rawText
        }
        if (scenario.webhook.delayMs > 0) {
          await Bun.sleep(scenario.webhook.delayMs);
        }

        const eventName = headers["x-monaca-event"] ?? (typeof (parsedBody as { event?: unknown })?.event === "string" ? String((parsedBody as { event: string }).event) : "");
        const deliveryId = headers["x-monaca-delivery-id"];
        if (scenario.webhook.requireDeliveryId && !deliveryId) {
          record(method, path, query, headers, parsedBody, false, { provider: "webhook", action: eventName || "webhook", reason: "missing_delivery_id" });
          return jsonResponse({ error: "missing x-monaca-delivery-id" }, 400);
        }

        const secrets: string[] = [];
        if (scenario.webhook.signingSecret) secrets.push(scenario.webhook.signingSecret);
        if (scenario.webhook.signingSecrets) secrets.push(...scenario.webhook.signingSecrets);

        let signatureValid = true;
        if (secrets.length > 0) {
          signatureValid = secrets.some((s) => verifyHmacSha256Sig(s, rawBytes, headers["x-monaca-signature"]));
          if (!signatureValid) {
            record(method, path, query, headers, parsedBody, false, {
              provider: "webhook",
              action: eventName || "webhook",
              deliveryId: deliveryId ?? null,
              signatureValid: false,
            });
            return jsonResponse({ error: "invalid x-monaca-signature" }, 401);
          }
        }

        let attemptCountForDeliveryId = 1;
        let deduplicated = false;
        if (deliveryId) {
          attemptCountForDeliveryId = (deliveryAttempts.get(deliveryId) ?? 0) + 1;
          deliveryAttempts.set(deliveryId, attemptCountForDeliveryId);
          deduplicated = deliveredIds.has(deliveryId);
        }

        const shouldFailCount = scenario.webhook.failNextN > 0;
        const shouldFailEvent = eventName !== "" && scenario.webhook.failOnEvents.includes(eventName);
        if (shouldFailCount || shouldFailEvent) {
          if (shouldFailCount) scenario.webhook.failNextN -= 1;
          record(method, path, query, headers, parsedBody, signatureValid, {
            provider: "webhook",
            action: eventName || "webhook",
            deliveryId: deliveryId ?? null,
            attemptCountForDeliveryId,
            deduplicated: false,
            simulatedFailure: true,
          });
          return jsonResponse({ error: "simulated webhook receiver failure" }, scenario.webhook.failStatus);
        }

        if (deliveryId) {
          deliveredIds.add(deliveryId);
        }
        record(method, path, query, headers, parsedBody, signatureValid, {
          provider: "webhook",
          action: eventName || "webhook",
          deliveryId: deliveryId ?? null,
          attemptCountForDeliveryId,
          deduplicated,
          signatureValid,
        });
        return jsonResponse({ ok: true, deduplicated, deliveryId: deliveryId ?? null });
      }

      // 2. Back-Channel Logout RP Receiver
      if (method === "POST" && path === "/bcl") {
        const rawText = await req.text();
        const form = new URLSearchParams(rawText);
        const logoutToken = form.get("logout_token");
        const cacheHeaders = { "cache-control": "no-store" };

        if (!logoutToken) {
          record(method, path, query, headers, { logout_token: null }, false, {
            provider: "bcl",
            action: "bcl",
            rejectionReason: "missing logout_token",
          });
          return jsonResponse({ error: "invalid_request", error_description: "missing logout_token" }, 400, cacheHeaders);
        }

        let header: ReturnType<typeof decodeProtectedHeader>;
        try {
          header = decodeProtectedHeader(logoutToken);
        } catch {
          record(method, path, query, headers, { logout_token: logoutToken }, false, {
            provider: "bcl",
            action: "bcl",
            rejectionReason: "malformed JWT header",
          });
          return jsonResponse({ error: "invalid_request", error_description: "malformed logout_token" }, 400, cacheHeaders);
        }

        if (header.alg !== "ES256") {
          record(method, path, query, headers, { header }, false, {
            provider: "bcl",
            action: "bcl",
            rejectionReason: `disallowed alg: ${String(header.alg)}`,
          });
          return jsonResponse({ error: "invalid_request", error_description: "alg must be ES256" }, 400, cacheHeaders);
        }
        if (!header.kid) {
          record(method, path, query, headers, { header }, false, {
            provider: "bcl",
            action: "bcl",
            rejectionReason: "missing kid",
          });
          return jsonResponse({ error: "invalid_request", error_description: "missing kid" }, 400, cacheHeaders);
        }
        if (header.typ && header.typ !== "logout+jwt" && header.typ !== "JWT") {
          record(method, path, query, headers, { header }, false, {
            provider: "bcl",
            action: "bcl",
            rejectionReason: `invalid typ: ${header.typ}`,
          });
          return jsonResponse({ error: "invalid_request", error_description: "invalid typ" }, 400, cacheHeaders);
        }

        const resolver = getJwksResolver();
        if (!resolver) {
          return jsonResponse({ error: "server_error", error_description: "no JWKS configured on BCL mock" }, 500, cacheHeaders);
        }

        let payload: Record<string, unknown>;
        try {
          const verified = await jwtVerify(logoutToken, resolver as Parameters<typeof jwtVerify>[1], {
            algorithms: ["ES256"],
            clockTolerance: scenario.bcl.clockSkewSecs,
            issuer: scenario.bcl.expectedIssuer,
            audience: scenario.bcl.expectedClientId,
          });
          payload = verified.payload as Record<string, unknown>;
        } catch (err) {
          // Retry once if remote JWKS might have rotated
          if (scenario.bcl.jwksUri && !scenario.bcl.jwks) {
            try {
              remoteJwks = createRemoteJWKSet(new URL(scenario.bcl.jwksUri));
              const retried = await jwtVerify(logoutToken, remoteJwks as Parameters<typeof jwtVerify>[1], {
                algorithms: ["ES256"],
                clockTolerance: scenario.bcl.clockSkewSecs,
                issuer: scenario.bcl.expectedIssuer,
                audience: scenario.bcl.expectedClientId,
              });
              payload = retried.payload as Record<string, unknown>;
            } catch (retryErr) {
              const reason = retryErr instanceof Error ? retryErr.message : String(retryErr);
              record(method, path, query, headers, { header }, false, {
                provider: "bcl",
                action: "bcl",
                rejectionReason: reason,
              });
              return jsonResponse({ error: "invalid_request", error_description: reason }, 400, cacheHeaders);
            }
          } else {
            const reason = err instanceof Error ? err.message : String(err);
            record(method, path, query, headers, { header }, false, {
              provider: "bcl",
              action: "bcl",
              rejectionReason: reason,
            });
            return jsonResponse({ error: "invalid_request", error_description: reason }, 400, cacheHeaders);
          }
        }

        // Reject nonce strictly (OIDC Back-Channel Logout 1.0 §2.4)
        if ("nonce" in payload && payload.nonce !== undefined) {
          record(method, path, query, headers, { header, payload }, false, {
            provider: "bcl",
            action: "bcl",
            rejectionReason: "logout_token must not contain nonce",
          });
          return jsonResponse({ error: "invalid_request", error_description: "logout_token must not contain nonce" }, 400, cacheHeaders);
        }

        if (typeof payload.iat !== "number" || !Number.isFinite(payload.iat)) {
          record(method, path, query, headers, { header, payload }, false, {
            provider: "bcl",
            action: "bcl",
            rejectionReason: "missing iat",
          });
          return jsonResponse({ error: "invalid_request", error_description: "missing iat" }, 400, cacheHeaders);
        }

        const nowSecs = Math.floor(Date.now() / 1000);
        if (payload.iat > nowSecs + scenario.bcl.clockSkewSecs) {
          record(method, path, query, headers, { header, payload }, false, {
            provider: "bcl",
            action: "bcl",
            rejectionReason: "logout_token iat is too far in the future",
          });
          return jsonResponse(
            { error: "invalid_request", error_description: "logout_token iat is too far in the future" },
            400,
            cacheHeaders,
          );
        }

        const jti = payload.jti;
        if (typeof jti !== "string" || jti.length === 0) {
          record(method, path, query, headers, { header, payload }, false, {
            provider: "bcl",
            action: "bcl",
            rejectionReason: "missing jti",
          });
          return jsonResponse({ error: "invalid_request", error_description: "missing jti" }, 400, cacheHeaders);
        }
        if (seenJtis.has(jti)) {
          record(method, path, query, headers, { header, payload }, false, {
            provider: "bcl",
            action: "bcl",
            rejectionReason: "replayed jti",
          });
          return jsonResponse({ error: "invalid_request", error_description: "replayed jti" }, 400, cacheHeaders);
        }

        const events = payload.events;
        if (
          !events ||
          typeof events !== "object" ||
          Array.isArray(events) ||
          !(BCL_EVENT_KEY in events) ||
          typeof (events as Record<string, unknown>)[BCL_EVENT_KEY] !== "object" ||
          (events as Record<string, unknown>)[BCL_EVENT_KEY] === null ||
          Array.isArray((events as Record<string, unknown>)[BCL_EVENT_KEY])
        ) {
          record(method, path, query, headers, { header, payload }, false, {
            provider: "bcl",
            action: "bcl",
            rejectionReason: "missing backchannel-logout events claim",
          });
          return jsonResponse({ error: "invalid_request", error_description: "missing backchannel-logout events claim" }, 400, cacheHeaders);
        }

        const sub = typeof payload.sub === "string" && payload.sub.length > 0 ? payload.sub : undefined;
        const sid = typeof payload.sid === "string" && payload.sid.length > 0 ? payload.sid : undefined;
        if (!sub && !sid) {
          record(method, path, query, headers, { header, payload }, false, {
            provider: "bcl",
            action: "bcl",
            rejectionReason: "missing sub and sid",
          });
          return jsonResponse({ error: "invalid_request", error_description: "logout_token must contain sub or sid" }, 400, cacheHeaders);
        }

        if (scenario.bcl.statusCode && scenario.bcl.statusCode !== 200) {
          record(method, path, query, headers, { header, payload }, true, {
            provider: "bcl",
            action: "bcl",
            simulatedStatus: scenario.bcl.statusCode,
          });
          return jsonResponse({ error: "simulated_bcl_failure" }, scenario.bcl.statusCode, cacheHeaders);
        }

        seenJtis.add(jti);

        record(method, path, query, headers, { header, payload }, true, {
          provider: "bcl",
          action: "bcl",
          jti,
          sid: sid ?? null,
          sub: sub ?? null,
        });
        return jsonResponse({ ok: true, jti, sid: sid ?? null, sub: sub ?? null }, 200, cacheHeaders);
      }

      // 3. Sync Hook Receiver
      if (method === "POST" && (path === "/hooks" || path.startsWith("/hooks/"))) {
        const started = Date.now();
        const rawBytes = new Uint8Array(await req.arrayBuffer());
        const rawText = Buffer.from(rawBytes).toString("utf8");
        let body: Record<string, unknown> = {};
        try {
          body = rawText ? (JSON.parse(rawText) as Record<string, unknown>) : {};
        } catch {
          body = {};
        }

        const rawHookPoint = path === "/hooks"
          ? String(body.hook_point ?? body.hookPoint ?? body.event ?? "pre-sign-in")
          : path.slice("/hooks/".length);
        const hookPoint = normalizeHookPoint(rawHookPoint);

        let signatureValid = true;
        // The secret is scoped to the point the test declared it for. A test that signs only
        // `pre-sign-in` must not make an unrelated `pre-token` hook fail its signature check: that
        // would turn "this case forgot to clean up" into a 401 that reads like a server defect.
        if (scenario.hooks.hookSecret && (!scenario.hooks.secretHookPoint || scenario.hooks.secretHookPoint === hookPoint)) {
          const bearerOk = headers.authorization === `Bearer ${scenario.hooks.hookSecret}`;
          const hmacOk = verifyHmacSha256Sig(scenario.hooks.hookSecret, rawBytes, headers["x-monaca-signature"]);
          signatureValid = bearerOk || hmacOk;
          if (!signatureValid) {
            record(method, path, query, headers, body, false, {
              provider: "hooks",
              action: hookPoint,
              signatureValid: false,
              // Why it failed, so a red test names the cause instead of just "401".
              authHeaderPresent: typeof headers.authorization === "string",
              authHeaderLen: (headers.authorization ?? "").length,
              expectedSecretLen: scenario.hooks.hookSecret.length,
              signatureHeaderPresent: typeof headers["x-monaca-signature"] === "string",
            });
            return jsonResponse(
              {
                error: "unauthorized",
                // The mismatch, so a red test says which side is wrong instead of just "401".
                receivedAuthLen: (headers.authorization ?? "").length,
                expectedSecretLen: scenario.hooks.hookSecret.length,
                receivedSignaturePresent: typeof headers["x-monaca-signature"] === "string",
                receivedHookSecretHeaderLen: (headers["x-monaca-hook-secret"] ?? "").length,
              },
              401,
            );
          }
        }

        const matchedRule = scenario.hooks.rules.find((r) => {
          if (r.hookPoint && normalizeHookPoint(r.hookPoint) !== hookPoint) return false;
          if (r.email && body.email !== r.email && (body.user as { email?: unknown } | undefined)?.email !== r.email) return false;
          if (r.tenant && body.tenant !== r.tenant) return false;
          if (r.client_id && body.client_id !== r.client_id) return false;
          if (r.event && body.event !== r.event) return false;
          return true;
        });

        if (matchedRule?.delayMs && matchedRule.delayMs > 0) {
          await Bun.sleep(matchedRule.delayMs);
        }

        let responseStatus = matchedRule?.httpStatus ?? 200;
        let responseBody: Record<string, unknown>;
        const action = matchedRule?.action ?? scenario.hooks.defaultAction;

        if (matchedRule?.httpStatus && matchedRule.httpStatus >= 400 && matchedRule.action !== "deny") {
          responseBody = { error: matchedRule.message ?? "hook error" };
        } else if (action === "deny") {
          responseBody = {
            decision: "deny",
            allow: false,
            error_code: matchedRule?.errorCode ?? "MONACA_HOOK_DENIED",
            message: matchedRule?.message ?? "Blocked by sync hook",
          };
        } else if (action === "enrich_claims" && matchedRule) {
          responseBody = {
            decision: "allow",
            allow: true,
            claims: matchedRule.claims ?? {},
            id_token_claims: matchedRule.idTokenClaims ?? matchedRule.claims ?? {},
            access_token_claims: matchedRule.accessTokenClaims ?? matchedRule.claims ?? {},
          };
        } else {
          responseBody = { decision: "allow", allow: true };
        }

        record(method, path, query, headers, body, signatureValid, {
          provider: "hooks",
          action: hookPoint,
          appliedRule: matchedRule ?? null,
          responseStatus,
          responseBody,
          durationMs: Date.now() - started,
        });
        return jsonResponse(responseBody, responseStatus);
      }

      return jsonResponse({ error: `unknown route ${method} ${path}` }, 404);
    },
  });

  const port = server.port ?? requestedPort;
  const baseUrl = `http://127.0.0.1:${port}`;

  return {
    name: "receivers",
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
  let port = Number(process.env.MONACA_RECEIVERS_MOCK_PORT ?? DEFAULT_MOCK_PORTS.receivers);
  for (let i = 0; i < process.argv.length; i++) {
    if (process.argv[i] === "--port" && process.argv[i + 1]) {
      port = Number(process.argv[i + 1]);
    }
  }
  const handle = await startReceiversMock({ port });
  console.log(JSON.stringify({ mock: handle.name, baseUrl: handle.baseUrl, port: handle.port }));
}
