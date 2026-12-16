/**
 * Development/test in-memory implementation of the BFF SessionStorage contract. Production uses
 * PostgresSessionStore so tickets and sessions are shared by every gateway process.
 *
 * The browser only ever holds an opaque session id in an HttpOnly cookie. TTL is enforced
 * lazily on read plus a periodic sweep, so an abandoned session cannot outlive its TTL even if
 * nobody ever looks at it again.
 */
import { createCipheriv, createDecipheriv, createHash, randomBytes, timingSafeEqual } from "node:crypto";
import { SQL } from "bun";

export interface BffTokens {
  accessToken: string;
  refreshToken?: string;
  /** Epoch milliseconds at which the access token expires. */
  expiresAt: number;
}

export interface BffOrg {
  readonly slug: string;
  readonly role: string;
}

/** The management tier `/v1/me` reports; the console uses it to hide write controls. */
export type ManagementTier = "none" | "read" | "write" | "full";

/** A tenant role as `/v1/me` returns it. */
export interface BffRole {
  readonly id: string;
  readonly name: string;
  readonly permissions: readonly string[];
}

export interface BffSession {
  readonly id: string;
  readonly tenant: string;
  readonly accountId: string;
  readonly email: string;
  readonly orgs: readonly BffOrg[];
  readonly management: ManagementTier;
  readonly roles: readonly BffRole[];
  readonly isTenantAdmin: boolean;
  readonly createdAt: number;
  touchedAt: number;
  tokens: BffTokens;
}

export interface LoginTicket {
  readonly state: string;
  readonly codeVerifier: string;
  readonly codeChallenge: string;
  readonly nonce: string;
  readonly browserBindingHash: string;
  readonly createdAt: number;
}

export type MaybePromise<T> = T | Promise<T>;

export type RefreshAttempt =
  | { readonly ok: true; readonly tokens: BffTokens }
  | { readonly ok: false; readonly status: number };

export type RefreshOutcome =
  | { readonly kind: "updated"; readonly tokens: BffTokens }
  | { readonly kind: "current"; readonly tokens: BffTokens }
  | { readonly kind: "missing" }
  | { readonly kind: "no_refresh" }
  | { readonly kind: "failed"; readonly status: number };

/** Storage contract used by the BFF; production adapters may perform shared database I/O. */
export interface SessionStorage {
  createTicket(browserCookie: string): MaybePromise<LoginTicket>;
  consumeTicket(state: string | null, browserCookie: string): MaybePromise<LoginTicket | undefined>;
  createSession(input: { tenant: string; accountId: string; email: string; orgs: readonly BffOrg[]; management: ManagementTier; roles: readonly BffRole[]; isTenantAdmin: boolean; tokens: BffTokens }): MaybePromise<BffSession>;
  updateAuthorization(id: string, authorization: { management: ManagementTier; roles: readonly BffRole[]; isTenantAdmin: boolean }): MaybePromise<void>;
  /** Atomically replaces a token set; false means another worker already rotated it. */
  updateTokens(id: string, tokens: BffTokens, expectedAccessToken?: string): MaybePromise<boolean>;
  /** Coordinates a refresh across concurrent requests and gateway workers. */
  refreshTokens(
    id: string,
    expectedAccessToken: string,
    refresh: (refreshToken: string) => MaybePromise<RefreshAttempt>,
  ): MaybePromise<RefreshOutcome>;
  get(id: string | undefined): MaybePromise<BffSession | undefined>;
  destroy(id: string | undefined): MaybePromise<void>;
  startSweep(): void;
  stopSweep(): void;
  readonly size: number;
}

const TICKET_TTL_MS = 10 * 60 * 1000; // login tickets are short-lived; the interaction itself is 600 s (§2.2)
const SWEEP_INTERVAL_MS = 60 * 1000;

function base64url(buffer: Buffer): string {
  return buffer.toString("base64url");
}

/** S256 PKCE challenge from a high-entropy verifier (RFC 7636). */
export function pkceChallenge(verifier: string): string {
  return createHash("sha256").update(verifier).digest("base64url");
}

/** Hash a browser-only login nonce before persisting it with the ticket. */
export function hashBrowserCookie(value: string): string {
  return createHash("sha256").update(value).digest("base64url");
}

export class SessionStore implements SessionStorage {
  readonly #sessions = new Map<string, BffSession>();
  readonly #tickets = new Map<string, LoginTicket>();
  readonly #ttlMs: number;
  #sweeper: ReturnType<typeof setInterval> | undefined;
  readonly #refreshes = new Map<string, Promise<void>>();

  constructor(ttlSecs: number) {
    this.#ttlMs = ttlSecs * 1000;
  }

  /** A fresh login ticket; the `state` doubles as its map key. */
  createTicket(browserCookie: string): LoginTicket {
    const state = base64url(randomBytes(24));
    const codeVerifier = base64url(randomBytes(32));
    const ticket: LoginTicket = {
      state,
      codeVerifier,
      codeChallenge: pkceChallenge(codeVerifier),
      nonce: base64url(randomBytes(16)),
      browserBindingHash: hashBrowserCookie(browserCookie),
      createdAt: Date.now(),
    };
    this.#tickets.set(state, ticket);
    return ticket;
  }

  /** Consumes the ticket for `state`; unknown or expired states yield `undefined`. */
  consumeTicket(state: string | null, browserCookie: string): LoginTicket | undefined {
    if (state === null) return undefined;
    const ticket = this.#tickets.get(state);
    if (ticket === undefined) return undefined;
    // Consume regardless of binding result to make every callback attempt single-use.
    this.#tickets.delete(state);
    if (Date.now() - ticket.createdAt > TICKET_TTL_MS) return undefined;
    if (!secretsMatch(ticket.browserBindingHash, hashBrowserCookie(browserCookie))) return undefined;
    return ticket;
  }

  createSession(input: {
    tenant: string;
    accountId: string;
    email: string;
    orgs: readonly BffOrg[];
    management: ManagementTier;
    roles: readonly BffRole[];
    isTenantAdmin: boolean;
    tokens: BffTokens;
  }): BffSession {
    const now = Date.now();
    const session: BffSession = {
      id: base64url(randomBytes(24)),
      tenant: input.tenant,
      accountId: input.accountId,
      email: input.email,
      management: input.management,
      roles: input.roles,
      isTenantAdmin: input.isTenantAdmin,
      orgs: input.orgs,
      createdAt: now,
      touchedAt: now,
      tokens: input.tokens,
    };
    this.#sessions.set(session.id, session);
    return session;
  }

  /**
   * Replace the cached authorization after a refusal proved it stale (R7-04).
   *
   * Only the three `/v1/me`-derived fields change; the tokens and the identity stay, because the
   * account did not become someone else — it lost a permission.
   */
  updateAuthorization(
    id: string,
    authorization: { management: ManagementTier; roles: readonly BffRole[]; isTenantAdmin: boolean },
  ): void {
    const session = this.#sessions.get(id);
    if (session === undefined) return;
    this.#sessions.set(id, { ...session, ...authorization });
  }

  updateTokens(id: string, tokens: BffTokens, expectedAccessToken?: string): boolean {
    const session = this.#sessions.get(id);
    if (session === undefined) return false;
    if (expectedAccessToken !== undefined && session.tokens.accessToken !== expectedAccessToken && session.tokens.accessToken !== tokens.accessToken) return false;
    session.tokens = tokens;
    return true;
  }

  async refreshTokens(
    id: string,
    expectedAccessToken: string,
    refresh: (refreshToken: string) => MaybePromise<RefreshAttempt>,
  ): Promise<RefreshOutcome> {
    const previous = this.#refreshes.get(id) ?? Promise.resolve();
    const run = previous.catch(() => undefined).then(async (): Promise<RefreshOutcome> => {
      const current = this.#sessions.get(id);
      if (current === undefined) return { kind: "missing" };
      if (current.tokens.accessToken !== expectedAccessToken) return { kind: "current", tokens: current.tokens };
      const refreshToken = current.tokens.refreshToken;
      if (refreshToken === undefined) return { kind: "no_refresh" };
      let attempt: RefreshAttempt;
      try {
        attempt = await refresh(refreshToken);
      } catch {
        return { kind: "failed", status: 0 };
      }
      if (!attempt.ok) return { kind: "failed", status: attempt.status };
      current.tokens = attempt.tokens;
      return { kind: "updated", tokens: attempt.tokens };
    });
    const tracked = run.then(() => undefined, () => undefined);
    this.#refreshes.set(id, tracked);
    try {
      return await run;
    } finally {
      if (this.#refreshes.get(id) === tracked) this.#refreshes.delete(id);
    }
  }

  /** The live session for an id, or `undefined` when unknown or past its TTL. */
  get(id: string | undefined): BffSession | undefined {
    if (id === undefined) return undefined;
    const session = this.#sessions.get(id);
    if (session === undefined) return undefined;
    // `>=` so a TTL of 0 means "born expired"; at exactly the TTL age the session is gone.
    if (Date.now() - session.touchedAt >= this.#ttlMs) {
      this.#sessions.delete(id);
      return undefined;
    }
    session.touchedAt = Date.now();
    return session;
  }

  destroy(id: string | undefined): void {
    if (id === undefined) return;
    this.#sessions.delete(id);
  }

  /** Drop expired tickets and sessions; runs on a timer and on demand. */
  sweep(): void {
    const now = Date.now();
    for (const [state, ticket] of this.#tickets) {
      if (now - ticket.createdAt > TICKET_TTL_MS) this.#tickets.delete(state);
    }
    for (const [id, session] of this.#sessions) {
      if (now - session.touchedAt >= this.#ttlMs) this.#sessions.delete(id);
    }
  }

  startSweep(): void {
    this.#sweeper ??= setInterval(() => this.sweep(), SWEEP_INTERVAL_MS).unref();
  }

  stopSweep(): void {
    if (this.#sweeper !== undefined) clearInterval(this.#sweeper);
    this.#sweeper = undefined;
  }

  get size(): number {
    return this.#sessions.size;
  }
}

export interface PostgresSessionStoreOptions {
  readonly url: string;
  readonly key: string | Uint8Array;
  readonly sessionTtlSecs: number;
  /** Test seam for a SQL-compatible injected pool; production uses Bun SQL. */
  readonly factory?: (url: string) => SQL;
}

interface SessionRow {
  payload: string;
  touched_at: Date | string;
  expires_at: Date | string;
}

function keyBytes(value: string | Uint8Array): Buffer {
  if (value instanceof Uint8Array) {
    if (value.byteLength !== 32) throw new Error("MONACA_GATEWAY_SESSION_KEY: must be exactly 32 bytes");
    return Buffer.from(value);
  }
  const bytes = /^[0-9a-fA-F]{64}$/.test(value) ? Buffer.from(value, "hex") : Buffer.from(value, "base64url");
  if (bytes.length !== 32) throw new Error("MONACA_GATEWAY_SESSION_KEY: must encode exactly 32 bytes");
  return bytes;
}

function assertPostgresUrl(value: string): void {
  let url: URL;
  try { url = new URL(value); } catch { throw new Error("MONACA_GATEWAY_DATABASE_URL: must be a PostgreSQL URL"); }
  if ((url.protocol !== "postgres:" && url.protocol !== "postgresql:") || url.hostname === "") {
    throw new Error("MONACA_GATEWAY_DATABASE_URL: must be a PostgreSQL URL");
  }
}

function hashId(value: string): string {
  return createHash("sha256").update(value).digest("hex");
}

function encodePayload(value: unknown, key: Buffer): string {
  const iv = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", key, iv);
  const ciphertext = Buffer.concat([cipher.update(JSON.stringify(value), "utf8"), cipher.final()]);
  return `${iv.toString("base64url")}.${cipher.getAuthTag().toString("base64url")}.${ciphertext.toString("base64url")}`;
}

function decodePayload<T>(value: string, key: Buffer): T {
  const parts = value.split(".");
  if (parts.length !== 3) throw new Error("invalid encrypted gateway session payload");
  const decipher = createDecipheriv("aes-256-gcm", key, Buffer.from(parts[0]!, "base64url"));
  decipher.setAuthTag(Buffer.from(parts[1]!, "base64url"));
  return JSON.parse(Buffer.concat([decipher.update(Buffer.from(parts[2]!, "base64url")), decipher.final()]).toString("utf8")) as T;
}

function epoch(value: Date | string): number {
  return value instanceof Date ? value.getTime() : Date.parse(value);
}

/** Shared PostgreSQL-backed storage for production gateway workers. */
export class PostgresSessionStore implements SessionStorage {
  readonly #sql: SQL;
  readonly #key: Buffer;
  readonly #ttlMs: number;
  #sweeper: ReturnType<typeof setInterval> | undefined;

  constructor(options: PostgresSessionStoreOptions) {
    assertPostgresUrl(options.url);
    if (!Number.isInteger(options.sessionTtlSecs) || options.sessionTtlSecs <= 0) throw new Error("MONACA_SESSION_TTL_SECS: must be a positive integer");
    this.#key = keyBytes(options.key);
    this.#ttlMs = options.sessionTtlSecs * 1000;
    this.#sql = (options.factory ?? ((url: string) => new SQL({ url })))(options.url);
  }

  /** Readiness is deliberately explicit: missing migration or an unreachable DB fails startup. */
  async ready(): Promise<void> {
    const rows = await this.#sql.unsafe<{ sessions_exists: boolean; tickets_exists: boolean }[]>(
      "SELECT to_regclass('public.gateway_sessions') IS NOT NULL AS sessions_exists, to_regclass('public.gateway_login_tickets') IS NOT NULL AS tickets_exists",
    );
    if (rows[0]?.sessions_exists !== true || rows[0]?.tickets_exists !== true) {
      throw new Error("gateway session migration is not installed");
    }
    const privileges = await this.#sql.unsafe<{ allowed: boolean }[]>(
      `SELECT
         has_table_privilege(current_user, 'public.gateway_sessions', 'SELECT')
         AND has_table_privilege(current_user, 'public.gateway_sessions', 'INSERT')
         AND has_table_privilege(current_user, 'public.gateway_sessions', 'UPDATE')
         AND has_table_privilege(current_user, 'public.gateway_sessions', 'DELETE')
         AND has_table_privilege(current_user, 'public.gateway_login_tickets', 'SELECT')
         AND has_table_privilege(current_user, 'public.gateway_login_tickets', 'INSERT')
         AND has_table_privilege(current_user, 'public.gateway_login_tickets', 'UPDATE')
         AND has_table_privilege(current_user, 'public.gateway_login_tickets', 'DELETE')
         AND NOT has_table_privilege(current_user, 'public.gateway_sessions', 'TRUNCATE')
         AND NOT has_table_privilege(current_user, 'public.gateway_login_tickets', 'TRUNCATE')
         AND NOT has_schema_privilege(current_user, 'public', 'CREATE')
         AND NOT r.rolsuper AND NOT r.rolcreatedb AND NOT r.rolcreaterole
         AND NOT r.rolreplication AND NOT r.rolbypassrls AND NOT r.rolinherit
         AND NOT EXISTS (SELECT 1 FROM pg_auth_members WHERE member = r.oid) AS allowed
       FROM pg_roles r WHERE r.rolname = current_user`,
    );
    if (privileges[0]?.allowed !== true) {
      throw new Error("gateway session database role is missing its least-privilege grants");
    }
  }

  async createTicket(browserCookie: string): Promise<LoginTicket> {
    const state = base64url(randomBytes(24));
    const codeVerifier = base64url(randomBytes(32));
    const ticket: LoginTicket = {
      state, codeVerifier, codeChallenge: pkceChallenge(codeVerifier), nonce: base64url(randomBytes(16)),
      browserBindingHash: hashBrowserCookie(browserCookie), createdAt: Date.now(),
    };
    const expires = new Date(ticket.createdAt + TICKET_TTL_MS);
    await this.#sql.unsafe(
      "INSERT INTO gateway_login_tickets (state_hash, payload, created_at, expires_at) VALUES ($1,$2,$3,$4)",
      [hashId(state), encodePayload(ticket, this.#key), new Date(ticket.createdAt), expires],
    );
    return ticket;
  }

  async consumeTicket(state: string | null, browserCookie: string): Promise<LoginTicket | undefined> {
    if (state === null) return undefined;
    const rows = await this.#sql.unsafe<{ payload: string }[]>(
      "DELETE FROM gateway_login_tickets WHERE state_hash = $1 AND expires_at > now() RETURNING payload",
      [hashId(state)],
    );
    const row = rows[0];
    if (row === undefined) return undefined;
    const ticket = decodePayload<LoginTicket>(row.payload, this.#key);
    return secretsMatch(ticket.browserBindingHash, hashBrowserCookie(browserCookie)) ? ticket : undefined;
  }

  async createSession(input: { tenant: string; accountId: string; email: string; orgs: readonly BffOrg[]; management: ManagementTier; roles: readonly BffRole[]; isTenantAdmin: boolean; tokens: BffTokens }): Promise<BffSession> {
    const now = Date.now();
    const session: BffSession = { id: base64url(randomBytes(24)), ...input, createdAt: now, touchedAt: now };
    await this.#sql.unsafe(
      "INSERT INTO gateway_sessions (session_id_hash, access_token_hash, payload, created_at, touched_at, expires_at) VALUES ($1,$2,$3,$4,$4,$5)",
      [hashId(session.id), hashId(input.tokens.accessToken), encodePayload(session, this.#key), new Date(now), new Date(now + this.#ttlMs)],
    );
    return session;
  }

  async get(id: string | undefined): Promise<BffSession | undefined> {
    if (id === undefined) return undefined;
    const rows = await this.#sql.unsafe<SessionRow[]>(
      "UPDATE gateway_sessions SET touched_at = now(), expires_at = now() + ($2 * interval '1 millisecond') WHERE session_id_hash = $1 AND expires_at > now() RETURNING payload, touched_at, expires_at",
      [hashId(id), this.#ttlMs],
    );
    const row = rows[0];
    if (row === undefined) return undefined;
    const session = decodePayload<BffSession>(row.payload, this.#key);
    session.touchedAt = epoch(row.touched_at);
    return session;
  }

  async destroy(id: string | undefined): Promise<void> {
    if (id !== undefined) await this.#sql.unsafe("DELETE FROM gateway_sessions WHERE session_id_hash = $1", [hashId(id)]);
  }

  async updateTokens(id: string, tokens: BffTokens, expectedAccessToken?: string): Promise<boolean> {
    return await this.#sql.begin(async (tx) => {
      const rows = await tx.unsafe<{ payload: string; access_token_hash: string }[]>(
        "SELECT payload, access_token_hash FROM gateway_sessions WHERE session_id_hash = $1 AND expires_at > now() FOR UPDATE",
        [hashId(id)],
      );
      const row = rows[0];
      if (row === undefined) return false;
      if (expectedAccessToken !== undefined && row.access_token_hash !== hashId(expectedAccessToken)) return false;
      const current = decodePayload<BffSession>(row.payload, this.#key);
      current.tokens = tokens;
      const updated = await tx.unsafe(
        "UPDATE gateway_sessions SET access_token_hash = $2, payload = $3 WHERE session_id_hash = $1 AND expires_at > now()",
        [hashId(id), hashId(tokens.accessToken), encodePayload(current, this.#key)],
      );
      return updated.length !== 0;
    });
  }

  async refreshTokens(
    id: string,
    expectedAccessToken: string,
    refresh: (refreshToken: string) => MaybePromise<RefreshAttempt>,
  ): Promise<RefreshOutcome> {
    return await this.#sql.begin(async (tx) => {
      const rows = await tx.unsafe<{ payload: string; access_token_hash: string }[]>(
        "SELECT payload, access_token_hash FROM gateway_sessions WHERE session_id_hash = $1 AND expires_at > now() FOR UPDATE",
        [hashId(id)],
      );
      const row = rows[0];
      if (row === undefined) return { kind: "missing" };
      const current = decodePayload<BffSession>(row.payload, this.#key);
      if (row.access_token_hash !== hashId(expectedAccessToken)) return { kind: "current", tokens: current.tokens };
      const refreshToken = current.tokens.refreshToken;
      if (refreshToken === undefined) return { kind: "no_refresh" };
      let attempt: RefreshAttempt;
      try {
        attempt = await refresh(refreshToken);
      } catch {
        return { kind: "failed", status: 0 };
      }
      if (!attempt.ok) return { kind: "failed", status: attempt.status };
      current.tokens = attempt.tokens;
      await tx.unsafe(
        "UPDATE gateway_sessions SET access_token_hash = $2, payload = $3 WHERE session_id_hash = $1 AND expires_at > now()",
        [hashId(id), hashId(attempt.tokens.accessToken), encodePayload(current, this.#key)],
      );
      return { kind: "updated", tokens: attempt.tokens };
    });
  }

  async updateAuthorization(id: string, authorization: { management: ManagementTier; roles: readonly BffRole[]; isTenantAdmin: boolean }): Promise<void> {
    // Authorization is inside the encrypted document. A transaction serializes read/merge/write so
    // two workers cannot silently restore an older authorization cache.
    await this.#sql.begin(async (tx) => {
      const rows = await tx.unsafe<{ payload: string }[]>("SELECT payload FROM gateway_sessions WHERE session_id_hash = $1 AND expires_at > now() FOR UPDATE", [hashId(id)]);
      if (rows[0] === undefined) return;
      const current = decodePayload<BffSession>(rows[0].payload, this.#key);
      await tx.unsafe("UPDATE gateway_sessions SET payload = $2 WHERE session_id_hash = $1 AND expires_at > now()", [hashId(id), encodePayload({ ...current, ...authorization }, this.#key)]);
    });
  }

  async sweep(): Promise<void> {
    await this.#sql.unsafe("DELETE FROM gateway_login_tickets WHERE expires_at <= now()");
    await this.#sql.unsafe("DELETE FROM gateway_sessions WHERE expires_at <= now()");
  }

  startSweep(): void { this.#sweeper ??= setInterval(() => { void this.sweep().catch(() => undefined); }, SWEEP_INTERVAL_MS).unref(); }
  stopSweep(): void { if (this.#sweeper !== undefined) clearInterval(this.#sweeper); this.#sweeper = undefined; }
  async close(): Promise<void> { this.stopSweep(); await this.#sql.close(); }
  get size(): number { return 0; }
}

// ---------------------------------------------------------------------------
// cookie helpers
// ---------------------------------------------------------------------------

export interface CookieOptions {
  readonly name: string;
  readonly value: string;
  readonly maxAgeSecs: number;
  readonly secure: boolean;
}

export function serializeSessionCookie(options: CookieOptions): string {
  const parts = [
    `${options.name}=${options.value}`,
    "Path=/",
    "HttpOnly",
    "SameSite=Lax",
    `Max-Age=${Math.max(0, Math.floor(options.maxAgeSecs))}`,
  ];
  if (options.secure) parts.push("Secure");
  return parts.join("; ");
}

export function clearSessionCookie(name: string, secure: boolean): string {
  const parts = [`${name}=`, "Path=/", "HttpOnly", "SameSite=Lax", "Max-Age=0"];
  if (secure) parts.push("Secure");
  return parts.join("; ");
}

/** Reads a cookie value out of a `Cookie` header without pulling in a parser. */
export function readCookie(header: string | undefined, name: string): string | undefined {
  if (header === undefined) return undefined;
  for (const part of header.split(";")) {
    const separator = part.indexOf("=");
    if (separator === -1) continue;
    if (part.slice(0, separator).trim() !== name) continue;
    return part.slice(separator + 1).trim();
  }
  return undefined;
}

/**
 * Constant-time comparison for the internal secret the gateway sends upstream. The server
 * performs the authoritative check (§6.3); this keeps the gateway's own copy honest.
 */
export function secretsMatch(a: string, b: string): boolean {
  const left = Buffer.from(a);
  const right = Buffer.from(b);
  return left.length === right.length && timingSafeEqual(left, right);
}
