import type { MonacaAuthOptions, ResolvedConfig } from "./config.ts";
import { resolveConfig } from "./config.ts";
import { MonacaAuthError, type MonacaAuthErrorCode } from "./errors.ts";
import { OidcProvider } from "./oidc.ts";
import { createNonce, createPkce, createState } from "./pkce.ts";
import {
  cookieNames,
  openFlow,
  openSession,
  sealFlow,
  sealSession,
  sessionFrom,
  type Session,
} from "./session.ts";
import {
  appendSetCookie,
  clearCookie,
  parseCookies,
  safeReturnTo,
  serializeCookie,
  timingSafeEqual,
} from "./webutil.ts";

/** Options for {@link MonacaAuth.signIn}. */
export interface SignInOptions {
  /** Where to land after sign-in. Validated as a same-origin path; anything else falls back to `/`. */
  returnTo?: string;
  /** `none` performs a silent check: it never shows a page, and fails with `login_required`. */
  prompt?: "none" | "consent" | "login";
  /** Pre-fills the identifier field. */
  loginHint?: string;
}

/** The result of reading a session, including whether the access token is still usable. */
export interface SessionState {
  session: Session;
  /** True when the access token has expired; refresh it or send the user through sign-in again. */
  accessTokenExpired: boolean;
}

/**
 * An OIDC relying-party adapter for any runtime that speaks `Request`/`Response`.
 *
 * Node 20+, Bun, Deno, and everything built on them — Hono, Next.js route handlers, Remix loaders —
 * can mount {@link MonacaAuth.handler} without an adapter for the adapter. The alternative, one
 * package per framework, would drift: each would grow its own cookie and verification quirks.
 */
export class MonacaAuth {
  readonly #config: ResolvedConfig;
  readonly #provider: OidcProvider;

  constructor(options: MonacaAuthOptions) {
    this.#config = resolveConfig(options);
    this.#provider = new OidcProvider(this.#config);
  }

  /** The resolved configuration. Read-only; useful for building links from an app. */
  get config(): Readonly<ResolvedConfig> {
    return this.#config;
  }

  /** The provider endpoints in use. */
  get endpoints(): OidcProvider["endpoints"] {
    return this.#provider.endpoints;
  }

  /**
   * Whether this adapter owns a URL.
   *
   * A router should ask before delegating, so a request to `/assets/app.js` is never answered with
   * the adapter's 404.
   */
  ownsPath(url: URL): boolean {
    const path = url.pathname;
    return (
      path === `${this.#config.basePath}/sign-in` ||
      path === `${this.#config.basePath}/callback` ||
      path === `${this.#config.basePath}/sign-out`
    );
  }

  /**
   * The single request entry point.
   *
   * It answers `404` for a path it does not own rather than `null`, so the whole integration is
   * `export const GET = auth.handler` in a Next.js route file and `app.all("/auth/*", …)` in Hono.
   * A `null` return would force every caller to write the same fallback branch.
   */
  readonly handler = async (request: Request): Promise<Response> => {
    const url = new URL(request.url);
    try {
      if (url.pathname === `${this.#config.basePath}/sign-in`) {
        return await this.signIn(request, {
          returnTo: url.searchParams.get("returnTo") ?? undefined,
          prompt: readPrompt(url.searchParams.get("prompt")),
          loginHint: url.searchParams.get("login_hint") ?? undefined,
        });
      }
      if (url.pathname === `${this.#config.basePath}/callback`) {
        return await this.callback(request);
      }
      if (url.pathname === `${this.#config.basePath}/sign-out`) {
        return await this.signOut(request);
      }
    } catch (err) {
      if (err instanceof MonacaAuthError) return errorResponse(err);
      throw err;
    }
    return problemResponse(404, "not_found", "Not found", "this path is not handled by @monaca/node");
  };

  /** Start a flow: set the flow cookie and redirect to the provider. */
  async signIn(request: Request, options: SignInOptions = {}): Promise<Response> {
    const returnTo = safeReturnTo(options.returnTo ?? null, "/");
    const { verifier, challenge } = await createPkce();
    const flow = {
      state: createState(),
      nonce: createNonce(),
      codeVerifier: verifier,
      returnTo,
      expiresAt: this.#config.now() + this.#config.flowMaxAgeSeconds * 1000,
    };

    const location = this.#provider.authorizeUrl({
      state: flow.state,
      nonce: flow.nonce,
      codeChallenge: challenge,
      ...(options.prompt === undefined ? {} : { prompt: options.prompt }),
      ...(options.loginHint === undefined ? {} : { loginHint: options.loginHint }),
    });

    const response = redirect(location, 302);
    appendSetCookie(
      response.headers,
      serializeCookie(cookieNames.flow, await sealFlow(this.#config, flow), {
        maxAgeSeconds: this.#config.flowMaxAgeSeconds,
        secure: this.#config.secureCookies,
      }),
    );
    // The tenant may have changed the user's session since this request began; nothing about the
    // old session is reused for the new flow, so a stale session cookie is simply overwritten.
    void request;
    return response;
  }

  /**
   * Finish a flow: validate, exchange, set the session cookie.
   *
   * The flow cookie is cleared on **every** path, including failure. A flow cookie that survived a
   * failed callback would let the same `state` be presented twice, which is exactly the replay the
   * cookie exists to make impossible.
   */
  async callback(request: Request): Promise<Response> {
    const url = new URL(request.url);
    const cookies = parseCookies(request.headers.get("cookie"));
    const rawFlow = cookies[cookieNames.flow];
    const clearFlow = () => clearCookie(cookieNames.flow, this.#config.secureCookies);

    const providerError = url.searchParams.get("error");
    if (providerError !== null) {
      const description = url.searchParams.get("error_description") ?? "";
      const response = errorResponse(
        new MonacaAuthError(
          "provider_error",
          `the provider refused the sign-in: ${providerError}${
            description === "" ? "" : ` (${description})`
          }`,
        ),
        providerError,
      );
      appendSetCookie(response.headers, clearFlow());
      return response;
    }

    if (rawFlow === undefined) {
      return this.#failCallback(
        new MonacaAuthError(
          "callback_incomplete",
          "no flow cookie; the sign-in was started in another browser or the cookie was blocked",
        ),
        clearFlow,
      );
    }

    const flow = await openFlow(this.#config, rawFlow);
    if (flow === null) {
      return this.#failCallback(
        new MonacaAuthError(
          "callback_incomplete",
          "the flow cookie is expired, tampered with, or was minted with a different " +
            "sessionSecret",
        ),
        clearFlow,
      );
    }

    const code = url.searchParams.get("code");
    const state = url.searchParams.get("state");
    if (code === null || code === "") {
      return this.#failCallback(
        new MonacaAuthError("callback_incomplete", "the callback carried no `code`"),
        clearFlow,
      );
    }
    if (state === null || !timingSafeEqual(state, flow.state)) {
      // Deliberately not echoing either value: a mismatch is either an attack or a stale tab, and
      // the response should not confirm which `state` was expected.
      return this.#failCallback(
        new MonacaAuthError(
          "state_mismatch",
          "the callback's `state` did not match the flow that started here",
        ),
        clearFlow,
      );
    }

    const { tokens, claims } = await this.#provider.exchangeCode({
      code,
      codeVerifier: flow.codeVerifier,
      nonce: flow.nonce,
    });

    const session = sessionFrom(claims, tokens, this.#config);
    const sealed = await sealSession(this.#config, session);

    const response = redirect(flow.returnTo, 303);
    appendSetCookie(response.headers, clearFlow());
    appendSetCookie(
      response.headers,
      serializeCookie(cookieNames.session, sealed, {
        maxAgeSeconds: this.#config.sessionMaxAgeSeconds,
        secure: this.#config.secureCookies,
      }),
    );
    return response;
  }

  /** Clear the session cookie and send the browser somewhere safe. */
  async signOut(request: Request): Promise<Response> {
    const url = new URL(request.url);
    if (request.method !== "POST") {
      return problemResponse(
        405,
        "method_not_allowed",
        "Method not allowed",
        "sign-out requires a same-origin POST request",
      );
    }
    const origin = request.headers.get("origin");
    if (origin === null || origin !== url.origin || request.headers.get("sec-fetch-site") === "cross-site") {
      return problemResponse(
        403,
        "forbidden",
        "Forbidden",
        "sign-out requires a same-origin POST request",
      );
    }
    const returnTo = safeReturnTo(url.searchParams.get("returnTo"), "/");
    // `303` so a POST sign-out turns into a GET for the destination, which is what a browser and
    // every HTTP client expect after a form submission.
    const response = redirect(returnTo, 303);
    appendSetCookie(response.headers, clearCookie(cookieNames.session, this.#config.secureCookies));
    appendSetCookie(response.headers, clearCookie(cookieNames.flow, this.#config.secureCookies));
    return response;
  }

  /** The session for a request, or `null` if there is none this adapter can trust. */
  async getSession(request: Request): Promise<Session | null> {
    const cookies = parseCookies(request.headers.get("cookie"));
    const sealed = cookies[cookieNames.session];
    if (sealed === undefined) return null;
    return openSession(this.#config, sealed);
  }

  /** The session plus whether its access token still works. `null` without a session. */
  async getSessionState(request: Request): Promise<SessionState | null> {
    const session = await this.getSession(request);
    if (session === null) return null;
    return {
      session,
      accessTokenExpired: session.accessTokenExpiresAt <= this.#config.now(),
    };
  }

  /**
   * The session, or a `401` response.
   *
   * Returns a `Response` instead of throwing it because a thrown response is invisible to a type
   * checker: a caller that forgot to handle it would compile. Handing back a union forces the
   * branch.
   */
  async requireSession(request: Request): Promise<Session | Response> {
    const session = await this.getSession(request);
    if (session !== null) return session;
    return problemResponse(
      401,
      "unauthenticated",
      "Not signed in",
      "this request carried no valid Monaca session",
    );
  }

  /** Type guard for {@link requireSession}'s union. */
  static isSession(value: Session | Response): value is Session {
    return !(value instanceof Response);
  }

  /**
   * Refresh the session's tokens and return the new session, or `null` when it cannot be refreshed.
   *
   * The caller re-seals the cookie: the adapter does not mutate the response of a request it was
   * not asked to answer.
   */
  async refresh(session: Session): Promise<Session | null> {
    if (session.refreshToken === null) return null;
    const nonce = typeof session.claims.nonce === "string" ? session.claims.nonce : "";
    try {
      const { tokens, claims } = await this.#provider.refreshTokens(session.refreshToken, nonce);
      return sessionFrom(claims, tokens, this.#config);
    } catch {
      // A refused refresh means the grant is gone (revoked, expired, or the session was kicked).
      // Reporting "no session" is the honest answer; surfacing the provider's error would leak the
      // token endpoint's internals to an end user.
      return null;
    }
  }

  /** The `Set-Cookie` value that stores a (refreshed) session. */
  async sessionCookie(session: Session): Promise<string> {
    return serializeCookie(cookieNames.session, await sealSession(this.#config, session), {
      maxAgeSeconds: this.#config.sessionMaxAgeSeconds,
      secure: this.#config.secureCookies,
    });
  }

  #failCallback(
    error: MonacaAuthError,
    clearFlow: () => string,
  ): Response {
    const response = errorResponse(error);
    appendSetCookie(response.headers, clearFlow());
    return response;
  }
}

/** Build the adapter. */
export function createMonacaAuth(options: MonacaAuthOptions): MonacaAuth {
  return new MonacaAuth(options);
}

function readPrompt(raw: string | null): SignInOptions["prompt"] {
  if (raw === "none" || raw === "consent" || raw === "login") return raw;
  return undefined;
}

function redirect(location: string, status: number): Response {
  return new Response(null, { status, headers: { location } });
}

/**
 * An RFC 9457 problem, the same envelope Monaca itself answers with.
 *
 * Matching the platform's shape means an application's own error handler does not need a second
 * branch for the adapter's failures.
 */
function problemResponse(
  status: number,
  code: string,
  title: string,
  detail: string,
): Response {
  return new Response(
    JSON.stringify({
      type: `https://monaca.dev/errors/${code}`,
      title,
      status,
      detail,
    }),
    { status, headers: { "content-type": "application/problem+json" } },
  );
}

/** Map a failure onto a status a browser or a fetch caller can act on. */
function errorResponse(error: MonacaAuthError, providerCode?: string): Response {
  const status = statusFor(error.code);
  const body = {
    type: `https://monaca.dev/errors/${error.code}`,
    title: titleFor(error.code),
    status,
    detail: error.message,
    ...(providerCode === undefined ? {} : { provider_error: providerCode }),
  };
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/problem+json" },
  });
}

/**
 * The status for each failure.
 *
 * A `state_mismatch` is `400`, not `500`: the request was wrong, and a retry from a fresh sign-in
 * fixes it. A `provider_unreachable` is `502` because this application is fine and the identity
 * provider is not — that distinction is what tells an on-call engineer where to look.
 */
function statusFor(code: MonacaAuthErrorCode): number {
  switch (code) {
    case "state_mismatch":
    case "callback_incomplete":
    case "unsafe_return_to":
    case "invalid_config":
      return 400;
    case "provider_error":
      return 401;
    case "no_session":
      return 401;
    case "invalid_id_token":
    case "token_exchange_failed":
      return 401;
    case "provider_unreachable":
      return 502;
  }
}

function titleFor(code: MonacaAuthErrorCode): string {
  switch (code) {
    case "state_mismatch":
      return "Sign-in state mismatch";
    case "callback_incomplete":
      return "Sign-in could not be completed";
    case "provider_error":
      return "The provider refused the sign-in";
    case "unsafe_return_to":
      return "Unsafe redirect destination";
    case "invalid_config":
      return "The adapter is misconfigured";
    case "token_exchange_failed":
      return "The token exchange failed";
    case "invalid_id_token":
      return "The ID token did not verify";
    case "provider_unreachable":
      return "The provider is unreachable";
    case "no_session":
      return "Not signed in";
  }
}
