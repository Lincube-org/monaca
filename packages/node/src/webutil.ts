/** Base64url without padding, the encoding every OIDC wire value uses. */
export function base64url(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function base64urlDecode(text: string): Uint8Array<ArrayBuffer> {
  const padded = text.replace(/-/g, "+").replace(/_/g, "/");
  const pad = padded.length % 4 === 0 ? "" : "=".repeat(4 - (padded.length % 4));
  const binary = atob(padded + pad);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) out[i] = binary.charCodeAt(i);
  return out;
}

/**
 * Compare two strings without leaking where they diverge through timing.
 *
 * `state` and `nonce` are compared against attacker-supplied input, so `===` would let an attacker
 * recover the expected value one character at a time. The loop always runs over the full length of
 * the longer input.
 */
export function timingSafeEqual(a: string, b: string): boolean {
  const left = new TextEncoder().encode(a);
  const right = new TextEncoder().encode(b);
  // Length is compared first and is not secret: both values are public-length random strings.
  if (left.byteLength !== right.byteLength) return false;
  let diff = 0;
  for (let i = 0; i < left.byteLength; i += 1) {
    // `?? 0` is unreachable given the length check; it keeps the compiler's strict indexing happy.
    diff |= (left[i] ?? 0) ^ (right[i] ?? 0);
  }
  return diff === 0;
}

/** Parse a `Cookie` header into a plain map. Later duplicates win, which matches RFC 6265 §5.4. */
export function parseCookies(header: string | null): Record<string, string> {
  const out: Record<string, string> = {};
  if (header === null || header === "") return out;
  for (const part of header.split(";")) {
    const eq = part.indexOf("=");
    if (eq < 0) continue;
    const name = part.slice(0, eq).trim();
    if (name === "") continue;
    const raw = part.slice(eq + 1).trim();
    try {
      out[name] = decodeURIComponent(raw);
    } catch {
      // A malformed percent-escape is not a reason to drop every other cookie.
      out[name] = raw;
    }
  }
  return out;
}

export interface CookieOptions {
  maxAgeSeconds: number;
  secure: boolean;
  /** `Lax` for the flow cookie: the provider's callback is a top-level GET navigation. */
  sameSite?: "Lax" | "Strict" | "None";
  path?: string;
}

/**
 * Serialise one `Set-Cookie` value.
 *
 * `HttpOnly` is not configurable: every cookie this adapter sets is a credential, and a credential
 * a script can read is a credential an XSS can exfiltrate. `SameSite=Lax` rather than `Strict`
 * because the callback arrives as a cross-site top-level navigation, which `Strict` would strip —
 * the flow cookie would be missing on exactly the request that needs it.
 */
export function serializeCookie(
  name: string,
  value: string,
  options: CookieOptions,
): string {
  const parts = [
    `${name}=${encodeURIComponent(value)}`,
    `Path=${options.path ?? "/"}`,
    `Max-Age=${Math.floor(options.maxAgeSeconds)}`,
    "HttpOnly",
    `SameSite=${options.sameSite ?? "Lax"}`,
  ];
  if (options.secure) parts.push("Secure");
  return parts.join("; ");
}

/** A `Set-Cookie` that deletes the named cookie on the client. */
export function clearCookie(name: string, secure: boolean, path = "/"): string {
  const parts = [`${name}=`, `Path=${path}`, "Max-Age=0", "HttpOnly", "SameSite=Lax"];
  if (secure) parts.push("Secure");
  return parts.join("; ");
}

/** Append a `Set-Cookie` to a response without dropping one the handler already set. */
export function appendSetCookie(headers: Headers, cookie: string): void {
  headers.append("set-cookie", cookie);
}

/**
 * Validate a post-sign-in destination.
 *
 * Only a path on this origin is accepted. `//evil.example` and `https://evil.example` are both
 * rejected: a `returnTo` that is echoed into a `Location` unchecked is an open redirect, which turns
 * a trusted sign-in domain into a phishing springboard.
 */
export function safeReturnTo(raw: string | null, fallback = "/"): string {
  if (raw === null || raw === "") return fallback;
  // WHATWG URL parsing removes tabs, newlines and other C0 controls before resolving a URL. Reject
  // them before a browser turns a path such as `/\t//evil.example` into a network-path reference.
  if (/[\u0000-\u001f\u007f]/.test(raw)) return fallback;
  // A leading `//` or `/\` is treated as a host by browsers even without a scheme.
  if (!raw.startsWith("/") || raw.startsWith("//") || raw.startsWith("/\\")) return fallback;
  // Browsers normalise backslashes to slashes in the path, so `/\/evil` would become `//evil`.
  if (raw.includes("\\")) return fallback;
  return raw;
}
