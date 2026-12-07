import { createHash, createHmac, timingSafeEqual } from "node:crypto";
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

export type MessagingProvider = "aliyun_sms" | "aliyun_dm" | "tencent_sms" | "tencent_ses";
export type MessagingFaultMode = "ok" | "500" | "429" | "bad_sig" | "timeout";

interface ScenarioState {
  mode: MessagingFaultMode;
  verifySignature: boolean;
  ignoreClockSkew: boolean;
  failNextN: number;
  statusCode: number;
  errorCode?: string;
  delayMs: number;
  perProviderMode: Partial<Record<MessagingProvider, MessagingFaultMode>>;
  credentials: {
    aliyun: Record<string, string>;
    tencent: Record<string, string>;
  };
}

function sha256Hex(input: string | Uint8Array): string {
  return createHash("sha256").update(input).digest("hex");
}

function hmacSha256Hex(key: string | Uint8Array, msg: string): string {
  return createHmac("sha256", key).update(msg).digest("hex");
}

function hmacSha256Raw(key: string | Uint8Array, msg: string): Buffer {
  return createHmac("sha256", key).update(msg).digest();
}

function hmacSha1Base64(key: string, msg: string): string {
  return createHmac("sha1", key).update(msg).digest("base64");
}

function safeEqualString(a: string, b: string): boolean {
  const bufA = Buffer.from(a, "utf8");
  const bufB = Buffer.from(b, "utf8");
  if (bufA.length !== bufB.length) return false;
  return timingSafeEqual(bufA, bufB);
}

const ISO8601_TIMESTAMP_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/;

async function sleepWithAbort(ms: number, signal?: AbortSignal): Promise<void> {
  if (ms <= 0 || signal?.aborted) return;
  await new Promise<void>((resolve) => {
    const onAbort = () => {
      clearTimeout(timer);
      resolve();
    };
    const timer = setTimeout(() => {
      signal?.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    signal?.addEventListener("abort", onAbort, { once: true });
  });
}

export function rfc3986Encode(str: string): string {
  return encodeURIComponent(str).replace(
    /[!'()*]/g,
    (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`,
  );
}

function extractOtpCode(text: string | undefined): string | null {
  if (!text) return null;
  const match = text.match(/\b(\d{4,8})\b/);
  return match?.[1] ?? null;
}

function verifyAliyunAcs3(
  method: string,
  url: URL,
  headers: Record<string, string>,
  rawBody: string,
  aliyunCreds: Record<string, string>,
  ignoreClockSkew: boolean,
): { ok: boolean; reason?: string } {
  const auth = headers.authorization ?? "";
  if (!auth.startsWith("ACS3-HMAC-SHA256 ")) {
    return { ok: false, reason: "missing ACS3-HMAC-SHA256 Authorization header" };
  }
  const rest = auth.slice("ACS3-HMAC-SHA256 ".length);
  const parts: Record<string, string> = {};
  for (const seg of rest.split(",")) {
    const eq = seg.indexOf("=");
    if (eq > 0) {
      parts[seg.slice(0, eq).trim()] = seg.slice(eq + 1).trim();
    }
  }
  const accessKeyId = parts.Credential;
  const signedHeadersRaw = parts.SignedHeaders;
  const signature = parts.Signature;
  if (!accessKeyId || !signedHeadersRaw || !signature) {
    return { ok: false, reason: "malformed ACS3 Authorization fields" };
  }
  const secret = aliyunCreds[accessKeyId];
  if (!secret) {
    return { ok: false, reason: "unknown Aliyun AccessKeyId" };
  }
  const xAcsDate = headers["x-acs-date"];
  const xAcsNonce = headers["x-acs-signature-nonce"];
  const xAcsVersion = headers["x-acs-version"];
  const xAcsSha256 = headers["x-acs-content-sha256"];
  if (!xAcsDate || !xAcsNonce || !xAcsVersion || !xAcsSha256) {
    return { ok: false, reason: "missing required x-acs-* headers" };
  }
  if (!ignoreClockSkew) {
    const ts = Date.parse(xAcsDate);
    if (!Number.isFinite(ts) || Math.abs(Date.now() - ts) > 15 * 60 * 1000) {
      return { ok: false, reason: "x-acs-date timestamp outside 15m skew window" };
    }
  }
  const actualBodyHash = sha256Hex(rawBody);
  if (!safeEqualString(xAcsSha256.toLowerCase(), actualBodyHash)) {
    return { ok: false, reason: "x-acs-content-sha256 mismatch" };
  }

  const signedHeaderNames = signedHeadersRaw
    .split(";")
    .map((h) => h.trim().toLowerCase())
    .filter((h) => h.length > 0)
    .sort();
  const canonicalHeaders = signedHeaderNames
    .map((name) => `${name}:${(headers[name] ?? "").trim()}\n`)
    .join("");
  const canonicalSignedHeaders = signedHeaderNames.join(";");

  const queryEntries = Array.from(url.searchParams.entries()).sort(([a], [b]) =>
    a < b ? -1 : a > b ? 1 : 0,
  );
  const canonicalQuery = queryEntries
    .map(([k, v]) => `${rfc3986Encode(k)}=${rfc3986Encode(v)}`)
    .join("&");

  const canonicalRequest = [
    method.toUpperCase(),
    url.pathname || "/",
    canonicalQuery,
    canonicalHeaders,
    canonicalSignedHeaders,
    actualBodyHash,
  ].join("\n");

  const stringToSign = `ACS3-HMAC-SHA256\n${sha256Hex(canonicalRequest)}`;
  const expected = hmacSha256Hex(secret, stringToSign);
  if (!safeEqualString(expected, signature.toLowerCase())) {
    return { ok: false, reason: "ACS3 signature mismatch" };
  }
  return { ok: true };
}

function verifyAliyunRpcSha1(
  method: string,
  params: Record<string, string>,
  aliyunCreds: Record<string, string>,
  ignoreClockSkew: boolean,
): { ok: boolean; code?: string; reason?: string } {
  const accessKeyId = params.AccessKeyId;
  const sigMethod = params.SignatureMethod;
  const sigVersion = params.SignatureVersion;
  const signature = params.Signature;
  const timestamp = params.Timestamp;
  const nonce = params.SignatureNonce;
  if (!accessKeyId || sigMethod !== "HMAC-SHA1" || sigVersion !== "1.0" || !signature) {
    return { ok: false, code: "SignatureDoesNotMatch", reason: "missing or invalid RPC HMAC-SHA1 parameters" };
  }
  if (!nonce || nonce.trim().length === 0) {
    return { ok: false, code: "SignatureDoesNotMatch", reason: "missing SignatureNonce" };
  }
  if (!timestamp || timestamp.trim().length === 0) {
    return { ok: false, code: "InvalidTimeStamp", reason: "missing Timestamp" };
  }
  const ts = Date.parse(timestamp);
  if (!ISO8601_TIMESTAMP_RE.test(timestamp) || !Number.isFinite(ts)) {
    return { ok: false, code: "InvalidTimeStamp", reason: "malformed ISO8601 Timestamp" };
  }
  const secret = aliyunCreds[accessKeyId];
  if (!secret) {
    return { ok: false, code: "SignatureDoesNotMatch", reason: "unknown Aliyun AccessKeyId" };
  }
  if (!ignoreClockSkew && Math.abs(Date.now() - ts) > 15 * 60 * 1000) {
    return { ok: false, code: "InvalidTimeStamp", reason: "Timestamp outside 15m skew window" };
  }
  const keys = Object.keys(params)
    .filter((k) => k !== "Signature")
    .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  const canonicalQuery = keys
    .map((k) => `${rfc3986Encode(k)}=${rfc3986Encode(params[k] ?? "")}`)
    .join("&");
  const stringToSign = `${method.toUpperCase()}&${rfc3986Encode("/")}&${rfc3986Encode(canonicalQuery)}`;
  const expected = hmacSha1Base64(`${secret}&`, stringToSign);
  if (!safeEqualString(expected, signature)) {
    return { ok: false, code: "SignatureDoesNotMatch", reason: "RPC HMAC-SHA1 signature mismatch" };
  }
  return { ok: true };
}

function verifyTencentTc3(
  method: string,
  url: URL,
  headers: Record<string, string>,
  rawBody: string,
  expectedService: "sms" | "ses",
  tencentCreds: Record<string, string>,
  ignoreClockSkew: boolean,
): { ok: boolean; reason?: string } {
  const auth = headers.authorization ?? "";
  if (!auth.startsWith("TC3-HMAC-SHA256 ")) {
    return { ok: false, reason: "missing TC3-HMAC-SHA256 Authorization header" };
  }
  const rest = auth.slice("TC3-HMAC-SHA256 ".length);
  const parts: Record<string, string> = {};
  for (const seg of rest.split(",")) {
    const eq = seg.indexOf("=");
    if (eq > 0) {
      parts[seg.slice(0, eq).trim()] = seg.slice(eq + 1).trim();
    }
  }
  const credential = parts.Credential;
  const signedHeadersRaw = parts.SignedHeaders;
  const signature = parts.Signature;
  if (!credential || !signedHeadersRaw || !signature) {
    return { ok: false, reason: "malformed TC3 Authorization fields" };
  }
  const credParts = credential.split("/");
  if (credParts.length !== 4 || credParts[3] !== "tc3_request") {
    return { ok: false, reason: "invalid TC3 credential scope" };
  }
  const [secretId, credDate, service] = credParts as [string, string, string, string];
  if (service !== expectedService) {
    return { ok: false, reason: `TC3 credential scope service mismatch: expected ${expectedService}, got ${service}` };
  }
  const secretKey = tencentCreds[secretId];
  if (!secretKey) {
    return { ok: false, reason: "unknown Tencent SecretId" };
  }
  const timestampStr = headers["x-tc-timestamp"];
  if (!timestampStr || !/^\d+$/.test(timestampStr)) {
    return { ok: false, reason: "missing X-TC-Timestamp" };
  }
  const timestampSec = Number(timestampStr);
  if (!ignoreClockSkew) {
    const nowSec = Math.floor(Date.now() / 1000);
    if (Math.abs(nowSec - timestampSec) > 300) {
      return { ok: false, reason: "X-TC-Timestamp outside 300s skew window" };
    }
  }
  const utcDate = new Date(timestampSec * 1000).toISOString().slice(0, 10);
  if (utcDate !== credDate) {
    return { ok: false, reason: "credential date mismatch with X-TC-Timestamp" };
  }

  const signedHeaderNames = signedHeadersRaw
    .split(";")
    .map((h) => h.trim().toLowerCase())
    .filter((h) => h.length > 0)
    .sort();
  const canonicalHeaders = signedHeaderNames
    .map((name) => `${name}:${(headers[name] ?? "").trim().toLowerCase()}\n`)
    .join("");
  const canonicalSignedHeaders = signedHeaderNames.join(";");
  const hashedPayload = sha256Hex(rawBody);

  const canonicalRequest = [
    method.toUpperCase(),
    url.pathname || "/",
    url.search ? url.search.slice(1) : "",
    canonicalHeaders,
    canonicalSignedHeaders,
    hashedPayload,
  ].join("\n");

  const credentialScope = `${credDate}/${service}/tc3_request`;
  const stringToSign = [
    "TC3-HMAC-SHA256",
    timestampStr,
    credentialScope,
    sha256Hex(canonicalRequest),
  ].join("\n");

  const secretDate = hmacSha256Raw(`TC3${secretKey}`, credDate);
  const secretService = hmacSha256Raw(secretDate, service);
  const secretSigning = hmacSha256Raw(secretService, "tc3_request");
  const expected = hmacSha256Hex(secretSigning, stringToSign);
  if (!safeEqualString(expected, signature.toLowerCase())) {
    return { ok: false, reason: "TC3-HMAC-SHA256 signature mismatch" };
  }
  return { ok: true };
}

export async function startChinaMessagingMock(options: MockStartOptions = {}): Promise<MockHandle> {
  const requestedPort = options.port ?? 0;
  const requestsLog: MockRequestRecord[] = [];
  let scenario: ScenarioState = {
    mode: "ok",
    verifySignature: true,
    ignoreClockSkew: false,
    failNextN: 0,
    statusCode: 500,
    delayMs: 0,
    perProviderMode: {},
    credentials: {
      aliyun: { LTAI_test_key: "test_aliyun_secret" },
      tencent: { AKID_test_key: "test_tencent_secret" },
    },
  };

  function pushRequest(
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
        return jsonResponse({ ok: true, mock: "china-messaging" });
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
        scenario = {
          mode: "ok",
          verifySignature: true,
          ignoreClockSkew: false,
          failNextN: 0,
          statusCode: 500,
          delayMs: 0,
          perProviderMode: {},
          credentials: {
            aliyun: { LTAI_test_key: "test_aliyun_secret" },
            tencent: { AKID_test_key: "test_tencent_secret" },
          },
        };
        return jsonResponse({ ok: true });
      }
      if (method === "POST" && path === "/__mock/scenario") {
        const raw = await req.text();
        const data = raw ? (JSON.parse(raw) as Record<string, unknown>) : {};
        if (typeof data.mode === "string") scenario.mode = data.mode as MessagingFaultMode;
        if (typeof data.verifySignature === "boolean") scenario.verifySignature = data.verifySignature;
        if (typeof data.rejectBadSignature === "boolean") scenario.verifySignature = data.rejectBadSignature;
        if (typeof data.ignoreClockSkew === "boolean") scenario.ignoreClockSkew = data.ignoreClockSkew;
        if (typeof data.failNextN === "number") scenario.failNextN = data.failNextN;
        if (typeof data.statusCode === "number") scenario.statusCode = data.statusCode;
        if (typeof data.errorCode === "string") scenario.errorCode = data.errorCode;
        if (typeof data.delayMs === "number") scenario.delayMs = data.delayMs;
        if (data.perProviderMode && typeof data.perProviderMode === "object") {
          scenario.perProviderMode = {
            ...scenario.perProviderMode,
            ...(data.perProviderMode as Partial<Record<MessagingProvider, MessagingFaultMode>>),
          };
        }
        if (data.credentials && typeof data.credentials === "object") {
          const creds = data.credentials as { aliyun?: Record<string, string>; tencent?: Record<string, string> };
          if (creds.aliyun) scenario.credentials.aliyun = { ...scenario.credentials.aliyun, ...creds.aliyun };
          if (creds.tencent) scenario.credentials.tencent = { ...scenario.credentials.tencent, ...creds.tencent };
        }
        return jsonResponse({ ok: true });
      }

      if (scenario.delayMs > 0) {
        await sleepWithAbort(scenario.delayMs, req.signal);
      }

      const rawBody = method === "POST" ? await req.text() : "";
      const ct = (headers["content-type"] ?? "").toLowerCase();
      const formParams: Record<string, string> = {};
      if (rawBody && ct.includes("application/x-www-form-urlencoded")) {
        new URLSearchParams(rawBody).forEach((v, k) => {
          formParams[k] = v;
        });
      }
      const mergedAliyunParams = { ...query, ...formParams };

      // Detect provider & action
      const tcAction = headers["x-tc-action"];
      const acsAction = headers["x-acs-action"] ?? mergedAliyunParams.Action;

      let provider: MessagingProvider | undefined;
      if (tcAction === "SendSms" || path === "/tencent/sms") provider = "tencent_sms";
      else if (tcAction === "SendEmail" || path === "/tencent/ses") provider = "tencent_ses";
      else if (acsAction === "SendSms" || path === "/aliyun/sms") provider = "aliyun_sms";
      else if (acsAction === "SingleSendMail" || path === "/aliyun/dm") provider = "aliyun_dm";

      if (!provider) {
        return jsonResponse({ Code: "InvalidAction", Message: "Unsupported action" }, 400);
      }

      // Fault injection: failNextN or perProviderMode
      const mode = scenario.perProviderMode[provider] ?? scenario.mode;
      if (scenario.delayMs <= 0 && mode === "timeout") {
        await sleepWithAbort(5000, req.signal);
      }
      if (scenario.failNextN > 0) {
        scenario.failNextN--;
        pushRequest(method, path, query, headers, rawBody, false, { provider, action: tcAction ?? acsAction, fault: "failNextN" });
        return jsonResponse(
          { Code: scenario.errorCode ?? "InternalError", Message: "Injected mock failure", RequestId: crypto.randomUUID() },
          scenario.statusCode,
        );
      }
      if (mode === "500" || mode === "429") {
        const status = mode === "429" ? 429 : 500;
        pushRequest(method, path, query, headers, rawBody, false, { provider, action: tcAction ?? acsAction, fault: mode });
        return jsonResponse(
          { Code: mode === "429" ? "Throttling" : "InternalError", Message: "Injected mock fault", RequestId: crypto.randomUUID() },
          status,
        );
      }

      const requestId = crypto.randomUUID();

      // Aliyun SMS & DM
      if (provider === "aliyun_sms" || provider === "aliyun_dm") {
        const isAcs3 = (headers.authorization ?? "").startsWith("ACS3-HMAC-SHA256 ") || Boolean(headers["x-acs-action"]);
        const scheme = isAcs3 ? "ACS3-HMAC-SHA256" : "RPC-HMAC-SHA1";
        let sigResult: { ok: boolean; code?: string; reason?: string } = { ok: true };
        if (mode === "bad_sig") {
          sigResult = { ok: false, reason: "injected bad_sig mode" };
        } else if (scenario.verifySignature) {
          sigResult = isAcs3
            ? verifyAliyunAcs3(method, url, headers, rawBody, scenario.credentials.aliyun, scenario.ignoreClockSkew)
            : verifyAliyunRpcSha1(method, mergedAliyunParams, scenario.credentials.aliyun, scenario.ignoreClockSkew);
        }

        if (!sigResult.ok) {
          pushRequest(method, path, query, headers, mergedAliyunParams, false, {
            provider,
            action: acsAction,
            signatureScheme: scheme,
            signatureValid: false,
            reason: sigResult.reason,
          });
          return jsonResponse(
            {
              Code: sigResult.code ?? "SignatureDoesNotMatch",
              Message:
                sigResult.code === "InvalidTimeStamp"
                  ? (sigResult.reason ?? "Invalid Timestamp.")
                  : "Specified signature is not matched with our calculation.",
              RequestId: requestId,
              Detail: sigResult.reason,
            },
            403,
          );
        }

        if (provider === "aliyun_sms") {
          const phone = mergedAliyunParams.PhoneNumbers;
          const signName = mergedAliyunParams.SignName;
          const templateCode = mergedAliyunParams.TemplateCode;
          if (!phone || !signName || !templateCode) {
            pushRequest(method, path, query, headers, mergedAliyunParams, true, { provider, action: "SendSms", validPayload: false });
            return jsonResponse({ Code: "MissingParameter", Message: "PhoneNumbers, SignName, TemplateCode required", RequestId: requestId }, 400);
          }
          let codeExtracted: string | null = null;
          if (mergedAliyunParams.TemplateParam) {
            try {
              const tp = JSON.parse(mergedAliyunParams.TemplateParam) as Record<string, unknown>;
              codeExtracted =
                (typeof tp.code === "string" || typeof tp.code === "number" ? String(tp.code) : null) ??
                extractOtpCode(mergedAliyunParams.TemplateParam);
            } catch {
              codeExtracted = extractOtpCode(mergedAliyunParams.TemplateParam);
            }
          }
          pushRequest(method, path, query, headers, mergedAliyunParams, true, {
            provider,
            action: "SendSms",
            to: phone,
            from: signName,
            codeExtracted,
            signatureScheme: scheme,
            signatureValid: true,
          });
          return jsonResponse({ Message: "OK", RequestId: requestId, BizId: `biz_${crypto.randomUUID()}`, Code: "OK" });
        }

        // aliyun_dm
        const accountName = mergedAliyunParams.AccountName;
        const addressType = mergedAliyunParams.AddressType;
        const toAddress = mergedAliyunParams.ToAddress;
        const subject = mergedAliyunParams.Subject;
        const bodyContent = mergedAliyunParams.HtmlBody ?? mergedAliyunParams.TextBody;
        if (!accountName || (addressType !== "0" && addressType !== "1") || !toAddress || !subject || !bodyContent) {
          pushRequest(method, path, query, headers, mergedAliyunParams, true, { provider, action: "SingleSendMail", validPayload: false });
          return jsonResponse({ Code: "InvalidMailAddress.Malformed", Message: "Missing required SingleSendMail parameter", RequestId: requestId }, 400);
        }
        pushRequest(method, path, query, headers, mergedAliyunParams, true, {
          provider,
          action: "SingleSendMail",
          to: toAddress,
          from: accountName,
          subject,
          codeExtracted: extractOtpCode(bodyContent),
          signatureScheme: scheme,
          signatureValid: true,
        });
        return jsonResponse({ EnvId: `env_${crypto.randomUUID()}`, RequestId: requestId });
      }

      // Tencent SMS & SES
      let jsonBody: Record<string, unknown> = {};
      try {
        jsonBody = rawBody ? (JSON.parse(rawBody) as Record<string, unknown>) : {};
      } catch {
        return jsonResponse({ Response: { Error: { Code: "InvalidParameter", Message: "Invalid JSON body" }, RequestId: requestId } }, 400);
      }

      let tcSig: { ok: boolean; reason?: string } = { ok: true };
      if (mode === "bad_sig") {
        tcSig = { ok: false, reason: "injected bad_sig mode" };
      } else if (scenario.verifySignature) {
        const expectedService = provider === "tencent_sms" ? "sms" : "ses";
        tcSig = verifyTencentTc3(
          method,
          url,
          headers,
          rawBody,
          expectedService,
          scenario.credentials.tencent,
          scenario.ignoreClockSkew,
        );
      }

      if (!tcSig.ok) {
        pushRequest(method, path, query, headers, jsonBody, false, {
          provider,
          action: tcAction,
          signatureScheme: "TC3-HMAC-SHA256",
          signatureValid: false,
          reason: tcSig.reason,
        });
        return jsonResponse({
          Response: {
            Error: {
              Code: "AuthFailure.SignatureFailure",
              Message: "The provided credentials could not be validated.",
            },
            RequestId: requestId,
          },
        });
      }

      if (provider === "tencent_sms") {
        const phones = jsonBody.PhoneNumberSet;
        const sdkAppId = jsonBody.SmsSdkAppId;
        const signName = jsonBody.SignName;
        const templateId = jsonBody.TemplateId;
        if (!Array.isArray(phones) || phones.length === 0 || typeof sdkAppId !== "string" || typeof signName !== "string" || typeof templateId !== "string") {
          return jsonResponse({
            Response: { Error: { Code: "InvalidParameterValue", Message: "Missing PhoneNumberSet/SmsSdkAppId/SignName/TemplateId" }, RequestId: requestId },
          }, 400);
        }
        const paramSet = Array.isArray(jsonBody.TemplateParamSet) ? (jsonBody.TemplateParamSet as unknown[]) : [];
        const firstParam = paramSet[0];
        const codeExtracted = typeof firstParam === "string" || typeof firstParam === "number" ? String(firstParam) : null;
        pushRequest(method, path, query, headers, jsonBody, true, {
          provider,
          action: "SendSms",
          to: phones,
          from: signName,
          codeExtracted,
          signatureScheme: "TC3-HMAC-SHA256",
          signatureValid: true,
        });
        return jsonResponse({
          Response: {
            SendStatusSet: phones.map((p) => ({
              SerialNo: `serial_${crypto.randomUUID()}`,
              PhoneNumber: String(p),
              Fee: 1,
              SessionContext: "",
              Code: "Ok",
              Message: "send success",
              IsoCode: "CN",
            })),
            RequestId: requestId,
          },
        });
      }

      // tencent_ses
      const fromEmail = jsonBody.FromEmailAddress;
      const dest = jsonBody.Destination;
      const subject = jsonBody.Subject;
      const simple = jsonBody.Simple as { Html?: string; Text?: string } | undefined;
      const template = jsonBody.Template as { TemplateID?: number; TemplateData?: string } | undefined;
      if (typeof fromEmail !== "string" || !Array.isArray(dest) || dest.length === 0 || typeof subject !== "string" || (!simple && !template)) {
        return jsonResponse({
          Response: { Error: { Code: "InvalidParameterValue", Message: "Missing FromEmailAddress/Destination/Subject/Simple|Template" }, RequestId: requestId },
        }, 400);
      }
      let decodedContent = "";
      if (simple?.Text) decodedContent = Buffer.from(simple.Text, "base64").toString("utf8");
      else if (simple?.Html) decodedContent = Buffer.from(simple.Html, "base64").toString("utf8");
      else if (template?.TemplateData) decodedContent = template.TemplateData;

      pushRequest(method, path, query, headers, jsonBody, true, {
        provider,
        action: "SendEmail",
        to: dest,
        from: fromEmail,
        subject,
        codeExtracted: extractOtpCode(decodedContent),
        signatureScheme: "TC3-HMAC-SHA256",
        signatureValid: true,
      });
      return jsonResponse({
        Response: {
          MessageId: `msg_${crypto.randomUUID()}@ses.mock`,
          RequestId: requestId,
        },
      });
    },
  });

  const port = server.port ?? requestedPort;
  const baseUrl = `http://127.0.0.1:${port}`;

  return {
    name: "china-messaging",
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
  let port = Number(process.env.MONACA_CHINA_MESSAGING_MOCK_PORT ?? DEFAULT_MOCK_PORTS["china-messaging"]);
  for (let i = 0; i < process.argv.length; i++) {
    if (process.argv[i] === "--port" && process.argv[i + 1]) {
      port = Number(process.argv[i + 1]);
    }
  }
  const handle = await startChinaMessagingMock({ port });
  console.log(JSON.stringify({ mock: handle.name, baseUrl: handle.baseUrl, port: handle.port }));
}
