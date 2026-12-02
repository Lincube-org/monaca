/**
 * The one error type the adapter throws.
 *
 * It carries a stable `code` rather than only a message because a caller has to branch on the
 * cause: a `state_mismatch` is a possible attack worth logging loudly, while `token_exchange_failed`
 * is usually a misconfigured redirect URI and is worth showing to an operator verbatim. Collapsing
 * both into `Error` would force string matching.
 */
export class MonacaAuthError extends Error {
  override readonly name = "MonacaAuthError";

  constructor(
    readonly code: MonacaAuthErrorCode,
    message: string,
    options?: { cause?: unknown },
  ) {
    super(message, options);
  }
}

export type MonacaAuthErrorCode =
  /** The provider redirected back with `error=…` instead of a code. */
  | "provider_error"
  /** No `code` on the callback, and no usable flow cookie. */
  | "callback_incomplete"
  /** `state` did not match the cookie: either a stale flow or a forged callback. */
  | "state_mismatch"
  /** The token endpoint refused the exchange. */
  | "token_exchange_failed"
  /** The id token failed signature or claim validation. */
  | "invalid_id_token"
  /** The discovery document or JWKS could not be read. */
  | "provider_unreachable"
  /** A configuration value is missing or malformed. */
  | "invalid_config"
  /** The session cookie is absent, tampered with, or expired. */
  | "no_session"
  /** `returnTo` pointed outside the application. */
  | "unsafe_return_to";
