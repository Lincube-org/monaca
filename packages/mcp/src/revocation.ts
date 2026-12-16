/**
 * The revocation set a resource server holds locally (docs/contracts/m0.md §7.8, R6-04).
 *
 * Access tokens are self-contained JWTs, so a resource server can verify a signature and still have
 * no idea the grant behind it was revoked. Without a local set the only defence is the delegated
 * token's 5-minute TTL — and with multi-hop chains (§7.6) that is one full TTL *per remaining link*,
 * so a revoked grant keeps working longest on exactly the chains that are most dangerous.
 *
 * This class is deliberately pure: no sockets, no timers, no imports of the native binary. It is the
 * cache the architecture calls for (§4 "只放纯函数和本地缓存"), and the stream in
 * `revocation-stream.ts` is what feeds it.
 *
 * Three properties are load-bearing:
 *
 *  1. **A revocation is identified by `grant_id` *and* `jti`, and both are checked.** A grant
 *     revocation must kill the tokens already minted from it, so those tokens are matched by their
 *     `grant_id` claim. A single-token revocation (RFC 7009) has no grant, so it is matched by `jti`.
 *     Checking only one of the two would leave the other kind of revocation silently ineffective.
 *
 *  2. **Entries expire, and expiry is not the same as "forgotten".** An entry carries `expires_at`:
 *     the instant past which every token it could affect has expired on its own. Dropping an entry
 *     before that would make a revoked token valid again — so `isRevoked` treats only a *live* entry
 *     as revocation, and `prune` is the single place that removes anything.
 *
 *  3. **The cursor is monotonic and survives a disconnect.** It is the `seq` of the last event
 *     applied, and the stream resumes from it with `Last-Event-ID`. An out-of-order or replayed event
 *     is applied idempotently but never moves the cursor backwards: a stale event must not cause the
 *     next reconnect to re-fetch from an earlier position.
 */

/** One revocation as the server publishes it (`GET /internal/tenants/{slug}/revocations`). */
export interface RevocationEvent {
  /** Monotonic `seq`; the reconnect cursor. */
  seq: number;
  /** `grant` revokes every token minted from that grant; `token` revokes one `jti`; `agent` revokes an actor chain. */
  kind: "grant" | "token" | "agent";
  /** A typed `grt_…` id for `grant`, a bare UUID for `token`. */
  id: string;
  /** RFC 3339. Past this instant the entry no longer applies to anything. */
  expires_at: string;
  /** RFC 3339, informational. */
  revoked_at?: string;
}

/** Actor chain carried by a delegated access token. */
export interface RevocationActor {
  readonly sub: string;
  readonly act?: RevocationActor;
}

/** What the guard asks the set about one token. */
export interface RevocationQuery {
  /** The token's `grant_id` claim, when it has one. */
  grantId?: string;
  /** The token's actor chain; agent revocations match any link. */
  act?: RevocationActor;
  /** The token's `jti`. */
  jti: string;
}

/**
 * Anything that can answer "was this token revoked" — the guard depends on this shape rather than on
 * {@link RevocationLog}, so a native or remote lookup fits too.
 */
export interface RevocationLookup {
  isRevoked(query: RevocationQuery): boolean;
}

/** Parse one SSE `data:` payload into a {@link RevocationEvent}, or `undefined` when unusable. */
export function parseRevocationEvent(data: string): RevocationEvent | undefined {
  let parsed: unknown;
  try {
    parsed = JSON.parse(data);
  } catch {
    return undefined;
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) return undefined;
  const record = parsed as Record<string, unknown>;
  const seq = record.seq;
  const kind = record.kind;
  const id = record.id;
  const expiresAt = record.expires_at;
  if (typeof seq !== "number" || !Number.isFinite(seq)) return undefined;
  if (kind !== "grant" && kind !== "token" && kind !== "agent") return undefined;
  if (typeof id !== "string" || id === "") return undefined;
  if (typeof expiresAt !== "string" || expiresAt === "") return undefined;
  const revokedAt = record.revoked_at;
  return {
    seq,
    kind,
    id,
    expires_at: expiresAt,
    ...(typeof revokedAt === "string" && revokedAt !== "" ? { revoked_at: revokedAt } : {}),
  };
}

/** Epoch milliseconds of an RFC 3339 string, or `undefined` when it does not parse. */
function toMillis(value: string): number | undefined {
  const millis = Date.parse(value);
  return Number.isFinite(millis) ? millis : undefined;
}

export interface RevocationLogOptions {
  /**
   * How long to keep an entry past `expires_at` before pruning it. A small grace period means a
   * clock that is a second or two behind does not resurrect a token whose entry just expired.
   * Defaults to 60 s.
   */
  readonly graceMs?: number;
  /** Clock, for tests. Defaults to `Date.now`. */
  readonly now?: () => number;
}

/**
 * The local revocation cache.
 *
 * Not thread-safe by design: it is a plain value owned by whoever consumes the stream, and the guard
 * reads it synchronously. Sharing it across workers needs an explicit decision, not a hidden lock.
 */
export class RevocationLog implements RevocationLookup {
  /** `grt_…` → expiry in epoch ms. */
  private readonly grants = new Map<string, number>();
  /** `agt_…` → expiry in epoch ms. */
  private readonly agents = new Map<string, number>();
  /** `jti` → expiry in epoch ms. */
  private readonly tokens = new Map<string, number>();
  private lastSeq = 0;
  private readonly graceMs: number;
  private readonly clock: () => number;

  constructor(options: RevocationLogOptions = {}) {
    this.graceMs = options.graceMs ?? 60_000;
    this.clock = options.now ?? Date.now;
  }

  /** The `seq` of the last applied event; `0` when nothing has been applied. */
  get cursor(): number {
    return this.lastSeq;
  }

  /** How many entries are currently held, for tests and metrics. */
  get size(): number {
    return this.grants.size + this.agents.size + this.tokens.size;
  }

  /**
   * Apply one event. Idempotent, and never moves the cursor backwards.
   *
   * An event whose `expires_at` is already in the past is ignored rather than stored: it can no
   * longer affect anything, and storing it would only make `size` misleading.
   */
  apply(event: RevocationEvent): void {
    const expires = toMillis(event.expires_at);
    if (expires === undefined) return;
    // The cursor advances even for an expired entry: skipping it would make the next reconnect
    // re-fetch the same event forever.
    if (event.seq > this.lastSeq) this.lastSeq = event.seq;
    if (expires <= this.clock()) return;
    if (event.kind === "grant") this.grants.set(event.id, expires);
    else if (event.kind === "agent") this.agents.set(event.id, expires);
    else this.tokens.set(event.id, expires);
  }

  /** Apply a batch in order. */
  applyAll(events: readonly RevocationEvent[]): void {
    for (const event of events) this.apply(event);
  }

  /**
   * Whether this token is revoked right now.
   *
   * A token is revoked if its `grant_id` is in the grant set **or** its `jti` is in the token set.
   * Both are needed: a grant revocation must reach tokens already minted from it, and a single-token
   * revocation has no grant to match on.
   */
  isRevoked(query: RevocationQuery): boolean {
    const now = this.clock();
    const jtiExpiry = this.tokens.get(query.jti);
    if (jtiExpiry !== undefined && jtiExpiry > now) return true;
    if (query.grantId !== undefined) {
      const grantExpiry = this.grants.get(query.grantId);
      if (grantExpiry !== undefined && grantExpiry > now) return true;
    }
    let actor = query.act;
    while (actor !== undefined) {
      const agentExpiry = this.agents.get(actor.sub);
      if (agentExpiry !== undefined && agentExpiry > now) return true;
      actor = actor.act;
    }
    return false;
  }

  /**
   * Drop entries that expired more than `graceMs` ago. Returns how many were removed.
   *
   * Separate from `isRevoked` on purpose: expiry *semantics* live in one place (the comparison
   * against now) and memory reclamation in another. Merging them would make "revoked" and "retained"
   * the same question, and a clock skew would then silently un-revoke a token.
   */
  prune(): number {
    const cutoff = this.clock() - this.graceMs;
    let removed = 0;
    for (const [grantId, expires] of this.grants) {
      if (expires <= cutoff) {
        this.grants.delete(grantId);
        removed += 1;
      }
    }
    for (const [agent, expires] of this.agents) {
      if (expires <= cutoff) {
        this.agents.delete(agent);
        removed += 1;
      }
    }
    for (const [jti, expires] of this.tokens) {
      if (expires <= cutoff) {
        this.tokens.delete(jti);
        removed += 1;
      }
    }
    return removed;
  }
}
