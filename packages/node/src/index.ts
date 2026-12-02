/**
 * `@monaca/node` — an OIDC relying-party adapter for Fetch-API runtimes.
 *
 * Mount one handler and the sign-in flow, the callback, session storage and sign-out are done:
 *
 * ```ts
 * const auth = createMonacaAuth({ baseUrl, tenant, clientId, redirectUri, sessionSecret });
 * export const GET = auth.handler;   // Next.js app/auth/[...all]/route.ts
 * ```
 *
 * The access token never leaves a sealed `HttpOnly` cookie, and the id token is verified against
 * the tenant's JWKS — not decoded.
 */
export { createMonacaAuth, MonacaAuth } from "./auth.ts";
export type { SessionState, SignInOptions } from "./auth.ts";
export { MonacaAuthError } from "./errors.ts";
export type { MonacaAuthErrorCode } from "./errors.ts";
export type { MonacaAuthOptions, Endpoints, ResolvedConfig } from "./config.ts";
export { endpointsFor } from "./config.ts";
export { OidcProvider, decodeIdTokenUnsafe } from "./oidc.ts";
export type { ExchangeCodeOptions, IdTokenClaims, TokenSet } from "./oidc.ts";
export type { FlowState, Session } from "./session.ts";
export { cookieNames } from "./session.ts";
export { createNonce, createPkce, createState, s256 } from "./pkce.ts";
export { safeReturnTo, timingSafeEqual } from "./webutil.ts";
