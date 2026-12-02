import { base64url, base64urlDecode } from "./webutil.ts";

/**
 * Encrypt-and-authenticate a value for a cookie, and the reverse.
 *
 * AES-GCM rather than "sign then base64": a signed-but-readable cookie would hand the access token
 * to anyone who opens devtools, and `HttpOnly` does not stop that — it only stops scripts. GCM seals
 * and authenticates in one pass, so a flipped bit fails to open rather than decrypting to garbage.
 *
 * The nonce is 12 random bytes per seal, which is what GCM requires to stay safe under one key.
 */
export async function seal(
  key: Uint8Array<ArrayBuffer>,
  plaintext: string,
  additionalData?: string,
): Promise<string> {
  const cryptoKey = await importKey(key, "encrypt");
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const sealed = await crypto.subtle.encrypt(
    {
      name: "AES-GCM",
      iv,
      ...(additionalData === undefined
        ? {}
        : { additionalData: new TextEncoder().encode(additionalData) }),
    },
    cryptoKey,
    new TextEncoder().encode(plaintext),
  );
  return `${base64url(iv)}.${base64url(new Uint8Array(sealed))}`;
}

/**
 * Reverse {@link seal}. Returns `null` rather than throwing when the value is unusable.
 *
 * A cookie is attacker-reachable input, so "this is not ours" is an expected answer, not an
 * exceptional one — the caller turns it into "no session" and moves on.
 */
export async function open(
  key: Uint8Array<ArrayBuffer>,
  sealed: string,
  additionalData?: string,
): Promise<string | null> {
  const dot = sealed.indexOf(".");
  if (dot <= 0 || dot === sealed.length - 1) return null;
  let iv: Uint8Array<ArrayBuffer>;
  let body: Uint8Array<ArrayBuffer>;
  try {
    iv = base64urlDecode(sealed.slice(0, dot));
    body = base64urlDecode(sealed.slice(dot + 1));
  } catch {
    return null;
  }
  if (iv.byteLength !== 12 || body.byteLength < 16) return null;
  const cryptoKey = await importKey(key, "decrypt");
  try {
    const opened = await crypto.subtle.decrypt(
      {
        name: "AES-GCM",
        iv,
        ...(additionalData === undefined
          ? {}
          : { additionalData: new TextEncoder().encode(additionalData) }),
      },
      cryptoKey,
      body,
    );
    return new TextDecoder().decode(opened);
  } catch {
    // A failed tag check is the normal outcome for a forged, truncated or stale-key cookie.
    return null;
  }
}

async function importKey(
  key: Uint8Array<ArrayBuffer>,
  usage: "encrypt" | "decrypt",
): Promise<CryptoKey> {
  // Copied into a fresh buffer so the WebCrypto types see an `ArrayBuffer`-backed view rather than
  // one that might share memory with a `SharedArrayBuffer`.
  const raw = new Uint8Array(key);
  return crypto.subtle.importKey("raw", raw, { name: "AES-GCM" }, false, [usage]);
}
