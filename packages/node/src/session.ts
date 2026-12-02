import type { IdTokenClaims } from "./oidc.ts";
import type { ResolvedConfig } from "./config.ts";
import { open, seal } from "./sealed.ts";

/**
 * What the adapter remembers about a signed-in user.
 *
 * The access token lives here because the adapter's job is to hand it back for API calls. It is
 * sealed inside the cookie, never exposed as plaintext JSON: `HttpOnly` stops scripts, but the
 * cookie itself is readable in devtools and in any proxy that terminates TLS badly.
 */
export interface Session {
  /** The account id (`acc_…`), taken from the verified `sub`. */
  sub: string;
  /** The verified id-token claims. */
  claims: IdTokenClaims;
  /** The access token for calling this application's API. */
  accessToken: string;
  /** Unix milliseconds at which `accessToken` stops being usable. */
  accessTokenExpiresAt: number;
  /** The refresh token, present only when `offline_access` was requested and granted. */
  refreshToken: string | null;
  /** Unix milliseconds at which the whole session stops being valid. */
  expiresAt: number;
}

/** The in-flight half of a flow, held between the authorize redirect and the callback. */
export interface FlowState {
  state: string;
  nonce: string;
  codeVerifier: string;
  /** Where to send the browser once sign-in completes. Already validated to be a local path. */
  returnTo: string;
  /** Unix milliseconds after which this flow is refused. */
  expiresAt: number;
}

const FLOW_COOKIE = "monaca_flow";
const SESSION_COOKIE = "monaca_session";

/**
 * Both artefacts are sealed under a key derived from the configured secret plus the cookie's own
 * role, so a value minted for one purpose cannot be replayed as the other.
 */
async function flowKey(config: ResolvedConfig): Promise<Uint8Array<ArrayBuffer>> {
  return derive(config.sessionSecret, "monaca/flow/v1");
}

async function sessionKey(config: ResolvedConfig): Promise<Uint8Array<ArrayBuffer>> {
  return derive(config.sessionSecret, "monaca/session/v1");
}

/**
 * Derive a purpose-bound AES-256 key by hashing the secret with a domain string.
 *
 * The hash is not incidental: AES-GCM accepts only 16, 24 or 32-byte keys, so concatenating a
 * 48-byte secret with a label would be rejected outright. A real KDF would be required if the input
 * were a password; here it is already a high-entropy secret and the label only has to stop one
 * cookie being accepted as the other.
 */
async function derive(secret: Uint8Array, domain: string): Promise<Uint8Array<ArrayBuffer>> {
  const label = new TextEncoder().encode(domain);
  const material = new Uint8Array(secret.byteLength + label.byteLength);
  material.set(secret, 0);
  material.set(label, secret.byteLength);
  const digest = await crypto.subtle.digest("SHA-256", material);
  return new Uint8Array(digest);
}

export async function sealFlow(config: ResolvedConfig, flow: FlowState): Promise<string> {
  return seal(await flowKey(config), JSON.stringify(flow), "flow");
}

export async function openFlow(
  config: ResolvedConfig,
  sealed: string,
): Promise<FlowState | null> {
  const text = await open(await flowKey(config), sealed, "flow");
  if (text === null) return null;
  return parse<FlowState>(text, (value) => {
    if (typeof value.state !== "string") return null;
    if (typeof value.nonce !== "string") return null;
    if (typeof value.codeVerifier !== "string") return null;
    if (typeof value.returnTo !== "string") return null;
    if (typeof value.expiresAt !== "number") return null;
    if (value.expiresAt <= config.now()) return null;
    return value;
  });
}

export async function sealSession(config: ResolvedConfig, session: Session): Promise<string> {
  return seal(await sessionKey(config), JSON.stringify(session), "session");
}

export async function openSession(
  config: ResolvedConfig,
  sealed: string,
): Promise<Session | null> {
  const text = await open(await sessionKey(config), sealed, "session");
  if (text === null) return null;
  return parse<Session>(text, (value) => {
    if (typeof value.sub !== "string" || value.sub === "") return null;
    if (typeof value.accessToken !== "string") return null;
    if (typeof value.accessTokenExpiresAt !== "number") return null;
    if (typeof value.expiresAt !== "number") return null;
    // The session bound is the adapter's own; the provider's token expiry is checked separately so
    // a caller can tell "sign in again" from "this token needs refreshing".
    if (value.expiresAt <= config.now()) return null;
    if (value.claims === null || typeof value.claims !== "object") return null;
    return value;
  });
}

/**
 * Parse sealed JSON and hand it to a shape check.
 *
 * A sealed value is authenticated, but authentication says who wrote it, not that this version of
 * the code understands it: a payload sealed by an older release must be rejected rather than
 * trusted, so the field checks are part of the contract with our own past.
 */
function parse<T>(text: string, check: (value: T) => T | null): T | null {
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    return null;
  }
  if (parsed === null || typeof parsed !== "object") return null;
  return check(parsed as T);
}

export const cookieNames = { flow: FLOW_COOKIE, session: SESSION_COOKIE } as const;

/** Build a session from verified claims and a token set. */
export function sessionFrom(
  claims: IdTokenClaims,
  tokens: { access_token: string; expires_in: number; refresh_token?: string },
  config: ResolvedConfig,
): Session {
  const sub = claims.sub;
  if (typeof sub !== "string" || sub === "") {
    // `sub` is the only claim OIDC requires in an id token; without it there is no identity to
    // store, and proceeding would create a session nobody can attribute.
    throw new Error("the id token carried no `sub`");
  }
  const now = config.now();
  const accessTokenExpiresAt = now + Math.max(0, tokens.expires_in) * 1000;
  return {
    sub,
    claims,
    accessToken: tokens.access_token,
    accessTokenExpiresAt,
    refreshToken: tokens.refresh_token ?? null,
    // The session may outlive the access token (that is what a refresh token is for), but never
    // longer than the configured bound.
    expiresAt: now + config.sessionMaxAgeSeconds * 1000,
  };
}
