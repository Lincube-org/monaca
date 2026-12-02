import { base64url } from "./webutil.ts";

/** The shortest verifier RFC 7636 §4.1 allows. */
const MIN_VERIFIER_CHARS = 43;
/** 32 random bytes encode to 43 base64url characters, the RFC's lower bound. */
const VERIFIER_BYTES = 32;
const STATE_BYTES = 32;
const NONCE_BYTES = 16;

/**
 * Build a PKCE verifier and its S256 challenge.
 *
 * `S256` only. `plain` is in the RFC as a fallback for clients that cannot hash; this one has Web
 * Crypto, and `plain` gives up the entire protection against a code intercepted in transit.
 */
export async function createPkce(): Promise<{ verifier: string; challenge: string }> {
  const verifier = base64url(randomBytes(VERIFIER_BYTES));
  if (verifier.length < MIN_VERIFIER_CHARS) {
    // Unreachable with 32 bytes, but the invariant is what makes the value acceptable to the
    // server, so it is asserted rather than assumed.
    throw new Error(
      `the PKCE verifier must be at least ${MIN_VERIFIER_CHARS} characters, got ${verifier.length}`,
    );
  }
  return { verifier, challenge: await s256(verifier) };
}

/** The S256 challenge for an existing verifier. */
export async function s256(verifier: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier));
  return base64url(new Uint8Array(digest));
}

/** A fresh `state`: random, not derived, so it cannot be predicted from anything observable. */
export function createState(): string {
  return base64url(randomBytes(STATE_BYTES));
}

/** A fresh `nonce`, echoed by the id token to bind it to this flow. */
export function createNonce(): string {
  return base64url(randomBytes(NONCE_BYTES));
}

function randomBytes(length: number): Uint8Array {
  const bytes = new Uint8Array(length);
  crypto.getRandomValues(bytes);
  return bytes;
}
