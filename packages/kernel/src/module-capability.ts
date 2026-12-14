/** Verification-only protocol shared by the gateway and isolated module workers. */
export const MODULE_CAPABILITY_HEADER = "x-monaca-module-capability";
export const CAPABILITY_TTL_SECONDS = 30;
export const CAPABILITY_CLOCK_SKEW_SECONDS = 5;
export const MODULE_CAPABILITY_VERSION = "v1";

export interface ModuleCapability {
  readonly module: string;
  readonly tenant_id: string;
  readonly org_id: string;
  readonly account_id: string;
  readonly agent_id?: string;
  readonly aud: string;
  readonly scopes: readonly string[];
  /** SHA-256 of the exact database request authorized by the trusted manifest. */
  readonly request_hash?: string;
  readonly exp: number;
  readonly nonce: string;
}

export interface VerifyCapabilityOptions {
  readonly now?: number;
  readonly expectedModule: string;
  readonly expectedAudience: string;
  readonly expectedTenant?: string;
  readonly expectedOrg?: string;
  readonly expectedScopes?: readonly string[];
}

const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true });
const BASE64URL_PATTERN = /^[A-Za-z0-9_-]+$/;
const NONCE_PATTERN = /^[A-Za-z0-9_-]{16,128}$/;
const NAME_PATTERN = /^[a-z][a-z0-9-]{0,39}$/;

export function decodeModuleBase64(value: string): Uint8Array<ArrayBuffer> {
  if (!BASE64URL_PATTERN.test(value)) throw new Error("invalid module capability encoding");
  const bytes = Buffer.from(value, "base64url");
  if (bytes.toString("base64url") !== value) throw new Error("invalid module capability encoding");
  return new Uint8Array(bytes);
}

/** The SPKI encoding contains only an Ed25519 public key, imported with verify usage. */
export async function loadModuleVerificationKey(encoded: string): Promise<CryptoKey> {
  try {
    return await crypto.subtle.importKey("spki", decodeModuleBase64(encoded), "Ed25519", false, ["verify"]);
  } catch {
    throw new Error("module verification key must be a base64url Ed25519 SPKI public key");
  }
}

export function validateCapability(value: unknown): asserts value is ModuleCapability {
  if (value === null || typeof value !== "object" || Array.isArray(value)) throw new Error("invalid module capability payload");
  const payload = value as Partial<ModuleCapability>;
  if (typeof payload.module !== "string" || !NAME_PATTERN.test(payload.module)) throw new Error("invalid module capability module");
  for (const field of [payload.tenant_id, payload.org_id, payload.account_id, payload.aud]) {
    if (typeof field !== "string" || field.length === 0 || field.length > 512) throw new Error("invalid module capability claim");
  }
  if (payload.agent_id !== undefined && (typeof payload.agent_id !== "string" || payload.agent_id.length === 0 || payload.agent_id.length > 512)) {
    throw new Error("invalid module capability agent");
  }
  if (!Array.isArray(payload.scopes) || payload.scopes.length > 128 || payload.scopes.some((scope) => typeof scope !== "string" || scope.length === 0 || scope.length > 128)) {
    throw new Error("invalid module capability scopes");
  }
  if (!Number.isSafeInteger(payload.exp) || typeof payload.nonce !== "string" || !NONCE_PATTERN.test(payload.nonce)) {
    throw new Error("invalid module capability expiry or nonce");
  }
  if (payload.request_hash !== undefined && (typeof payload.request_hash !== "string" || !/^[0-9a-f]{64}$/.test(payload.request_hash))) {
    throw new Error("invalid module capability request hash");
  }
}

/** Replay consumption belongs to the broker's shared store, after request authorization. */
export async function verifyModuleCapability(
  encoded: string | null | undefined,
  publicKey: CryptoKey,
  options: VerifyCapabilityOptions,
): Promise<ModuleCapability> {
  if (typeof encoded !== "string") throw new Error("missing module capability");
  if (encoded.length > 32_768) throw new Error("oversized module capability");
  const [version, body, signature, extra] = encoded.split(".");
  if (version !== MODULE_CAPABILITY_VERSION || !body || !signature || extra !== undefined) throw new Error("malformed module capability");
  const valid = await crypto.subtle.verify("Ed25519", publicKey, decodeModuleBase64(signature), encoder.encode(`${version}.${body}`));
  if (!valid) throw new Error("invalid module capability signature");
  let payload: unknown;
  try {
    payload = JSON.parse(decoder.decode(decodeModuleBase64(body)));
  } catch {
    throw new Error("malformed module capability payload");
  }
  validateCapability(payload);
  const now = options.now ?? Math.floor(Date.now() / 1000);
  if (payload.exp <= now - CAPABILITY_CLOCK_SKEW_SECONDS ||
      payload.exp > now + CAPABILITY_TTL_SECONDS + CAPABILITY_CLOCK_SKEW_SECONDS) {
    throw new Error("expired module capability");
  }
  if (payload.module !== options.expectedModule) throw new Error("module capability mismatch");
  if (payload.aud !== options.expectedAudience) throw new Error("module capability audience mismatch");
  if (options.expectedTenant !== undefined && payload.tenant_id !== options.expectedTenant) throw new Error("module capability tenant mismatch");
  if (options.expectedOrg !== undefined && payload.org_id !== options.expectedOrg) throw new Error("module capability org mismatch");
  for (const scope of options.expectedScopes ?? []) {
    if (!payload.scopes.includes(scope)) throw new Error("module capability scope mismatch");
  }
  return payload;
}
