/**
 * Consuming the revocation SSE stream (docs/contracts/m0.md §7.8, R6-04).
 *
 * A thin reader over `GET /internal/tenants/{slug}/revocations`. Three things it must get right, and
 * each one is a way a "real-time" revocation feed is usually wrong:
 *
 *  1. **A disconnect must not be a silent gap.** The stream is resumed with `Last-Event-ID: <cursor>`
 *     taken from the log, so a verifier that was offline for a few seconds receives exactly what it
 *     missed. Reconnecting *without* the header would leave it believing nothing was revoked during
 *     the outage — the failure mode the log-with-a-cursor design (§7.8) exists to prevent.
 *
 *  2. **A reconnect that cannot resume must not silently keep the old set.** If the server has pruned
 *     past our cursor, the replay is incomplete. `Last-Event-ID` then yields whatever is still live,
 *     which is the best available answer, and that is exactly what happens — but it is worth knowing
 *     that this is a *complete* set as of now, not a complete history.
 *
 *  3. **An event we cannot parse is not an event we can act on.** Malformed frames are skipped rather
 *     than thrown: one bad byte must not tear down a stream that is otherwise working, and a skipped
 *     frame is not a *silently accepted* one — nothing is added to the set.
 *
 * The reader owns no retry timer. `stream()` runs until the caller aborts, and reconnects with
 * exponential backoff in between; a caller that wants a single connection uses `readOnce`.
 */

import { RevocationLog, parseRevocationEvent } from "./revocation.ts";

/** One frame of an SSE stream. */
export interface SseFrame {
  /** The `id:` field, when present. */
  id?: string;
  /** The `event:` field, or `message` when absent (the spec's default). */
  event: string;
  /** The `data:` field, with multiple `data:` lines joined by `\n`. */
  data: string;
}

/**
 * Parse one SSE record (the text between blank lines) into a frame.
 *
 * Only the four fields the spec defines as meaningful are read; `retry:` is exposed through the frame
 * stream caller if ever needed and every other field name is ignored, as the spec requires.
 */
export function parseSseRecord(record: string): SseFrame | undefined {
  let id: string | undefined;
  let event: string | undefined;
  const dataLines: string[] = [];
  for (const rawLine of record.split("\n")) {
    // A leading colon is a comment, which the server uses for keep-alive.
    if (rawLine === "" || rawLine.startsWith(":")) continue;
    const colon = rawLine.indexOf(":");
    const field = colon === -1 ? rawLine : rawLine.slice(0, colon);
    let value = colon === -1 ? "" : rawLine.slice(colon + 1);
    if (value.startsWith(" ")) value = value.slice(1);
    if (field === "id") id = value;
    else if (field === "event") event = value;
    else if (field === "data") dataLines.push(value);
  }
  if (dataLines.length === 0) return undefined;
  return {
    ...(id !== undefined ? { id } : {}),
    event: event === undefined || event === "" ? "message" : event,
    data: dataLines.join("\n"),
  };
}

/**
 * Split a growing buffer into complete SSE records, returning the records and the leftover.
 *
 * The spec allows `\r\n`, `\n` and `\r` as line terminators; the server writes `\n`, but normalising
 * costs nothing and a proxy is entitled to rewrite them.
 */
export function takeRecords(buffer: string): { records: string[]; rest: string } {
  const normalised = buffer.replace(/\r\n/g, "\n").replace(/\r/g, "\n");
  const parts = normalised.split("\n\n");
  const rest = parts.pop() ?? "";
  return { records: parts.filter((part) => part.trim() !== ""), rest };
}

export interface RevocationStreamOptions {
  /** Absolute URL of the stream endpoint. */
  readonly url: string;
  /** `X-Monaca-Internal-Secret` value. */
  readonly secret: string;
  /** The cache to feed. Its cursor is used as `Last-Event-ID`. */
  readonly log: RevocationLog;
  /** Stop signal. Aborting ends the loop without error. */
  readonly signal?: AbortSignal;
  /** Injected for tests; defaults to the global `fetch`. */
  readonly fetchImpl?: typeof fetch;
  /** First backoff after a failed connection, in ms. Defaults to 250. */
  readonly retryDelayMs?: number;
  /** Backoff ceiling, in ms. Defaults to 30 000. */
  readonly maxRetryDelayMs?: number;
  /** Maximum silence between stream chunks, in ms. Defaults to 60 000. */
  readonly readIdleTimeoutMs?: number;
  /** Called after a stream ends and before the reconnect, for logging. */
  readonly onReconnect?: (info: { attempt: number; error?: unknown }) => void;
}

/** Longest backoff the reader will wait, so one long outage does not push the retry to hours. */
const DEFAULT_MAX_RETRY_MS = 30_000;
const DEFAULT_RETRY_MS = 250;
const DEFAULT_READ_IDLE_TIMEOUT_MS = 60_000;

/** `true` when this abort reason means "the caller asked us to stop". */
function isAbort(error: unknown, signal?: AbortSignal): boolean {
  if (signal?.aborted === true) return true;
  return error instanceof Error && error.name === "AbortError";
}

/**
 * Read the stream until `signal` aborts, feeding every parsed revocation into `log`.
 *
 * Resolves when aborted; rejects only on a programming error (a bad URL is retried like any other
 * connection failure, since the server may simply be starting).
 */
export async function streamRevocations(options: RevocationStreamOptions): Promise<void> {
  const {
    url,
    secret,
    log,
    signal,
    fetchImpl = fetch,
    retryDelayMs = DEFAULT_RETRY_MS,
    maxRetryDelayMs = DEFAULT_MAX_RETRY_MS,
    readIdleTimeoutMs = DEFAULT_READ_IDLE_TIMEOUT_MS,
    onReconnect,
  } = options;

  let attempt = 0;
  let delay = retryDelayMs;

  while (!signal?.aborted) {
    let error: unknown;
    try {
      await readOnce({ url, secret, log, signal, fetchImpl, readIdleTimeoutMs });
      // A clean end without an abort means the server closed the stream; reconnect immediately
      // after the normal delay rather than treating it as a failure.
    } catch (caught) {
      if (isAbort(caught, signal)) return;
      error = caught;
    }
    if (signal?.aborted) return;

    attempt += 1;
    // A connection that produced events earns a reset backoff: the server is healthy, and staying at
    // a multi-second delay because of an outage an hour ago would make revocation latency permanent.
    if (error === undefined) delay = retryDelayMs;
    onReconnect?.({ attempt, ...(error === undefined ? {} : { error }) });
    await sleep(delay, signal);
    if (error !== undefined) delay = Math.min(delay * 2, maxRetryDelayMs);
  }
}

async function sleep(ms: number, signal?: AbortSignal): Promise<void> {
  if (signal?.aborted) return;
  await new Promise<void>((resolve) => {
    const timer = setTimeout(() => {
      signal?.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    // Do not keep a process alive solely for a retry timer.
    (timer as { unref?: () => void }).unref?.();
    function onAbort(): void {
      clearTimeout(timer);
      resolve();
    }
    signal?.addEventListener("abort", onAbort, { once: true });
  });
}

/** One connection. Resolves when the server closes the body; rejects on a transport error. */
async function readOnce(options: {
  url: string;
  secret: string;
  log: RevocationLog;
  signal?: AbortSignal;
  fetchImpl: typeof fetch;
  readIdleTimeoutMs: number;
}): Promise<void> {
  const { url, secret, log, signal, fetchImpl, readIdleTimeoutMs } = options;
  // `Last-Event-ID` is what an `EventSource` sends on reconnect and what the server prefers over
  // `?since=`; sending the cursor here is the whole difference between "resumed" and "started over".
  const headers: Record<string, string> = {
    accept: "text/event-stream",
    "x-monaca-internal-secret": secret,
    "last-event-id": String(log.cursor),
  };
  const response = await fetchImpl(url, {
    method: "GET",
    headers,
    ...(signal === undefined ? {} : { signal }),
  });
  if (!response.ok) {
    throw new Error(`revocation stream answered ${response.status}`);
  }
  if (response.body === null) throw new Error("revocation stream had no body");

  const decoder = new TextDecoder();
  let buffer = "";
  const reader = response.body.getReader() as unknown as RevocationReader;
  while (true) {
    const result = await readWithTimeout(reader, readIdleTimeoutMs, signal);
    if (result.done) break;
    const chunk = result.value;
    buffer += decoder.decode(chunk, { stream: true });
    const { records, rest } = takeRecords(buffer);
    buffer = rest;
    for (const record of records) {
      const frame = parseSseRecord(record);
      // A frame without `data` is a keep-alive or an unknown field: nothing to apply.
      if (frame === undefined) continue;
      // The server emits `event: error` when it cannot read its store. Ignoring it would let the
      // local set go stale while the process believes it is subscribed.
      if (frame.event === "error") {
        throw new Error(`revocation stream reported an error: ${frame.data}`);
      }
      if (frame.event !== "revoke") continue;
      const event = parseRevocationEvent(frame.data);
      if (event === undefined) continue;
      log.apply(event);
    }
  }
}

type RevocationReadResult =
  | { readonly done: true; readonly value?: undefined }
  | { readonly done: false; readonly value: Uint8Array };
type RevocationReader = {
  read(): Promise<RevocationReadResult>;
  cancel(): Promise<void>;
};

async function readWithTimeout(
  reader: RevocationReader,
  timeoutMs: number,
  signal?: AbortSignal,
): Promise<RevocationReadResult> {
  if (signal?.aborted) throw new DOMException("The operation was aborted", "AbortError");
  let timer: ReturnType<typeof setTimeout> | undefined;
  let onAbort: (() => void) | undefined;
  const timeout = new Promise<never>((_, reject) => {
    timer = setTimeout(() => {
      reject(new Error("revocation stream read timed out"));
      void reader.cancel().catch(() => undefined);
    }, timeoutMs);
  });
  const aborted = new Promise<never>((_, reject) => {
    onAbort = () => {
      reject(new DOMException("The operation was aborted", "AbortError"));
      void reader.cancel().catch(() => undefined);
    };
    signal?.addEventListener("abort", onAbort, { once: true });
  });
  try {
    return await Promise.race([reader.read(), timeout, aborted]);
  } finally {
    if (timer !== undefined) clearTimeout(timer);
    if (onAbort !== undefined) signal?.removeEventListener("abort", onAbort);
  }
}

/** Read exactly one connection's worth of events, for tests and one-shot tooling. */
export async function readRevocationStreamOnce(
  options: Omit<RevocationStreamOptions, "retryDelayMs" | "maxRetryDelayMs" | "onReconnect">,
): Promise<void> {
  await readOnce({
    url: options.url,
    secret: options.secret,
    log: options.log,
    ...(options.signal === undefined ? {} : { signal: options.signal }),
    fetchImpl: options.fetchImpl ?? fetch,
    readIdleTimeoutMs: options.readIdleTimeoutMs ?? DEFAULT_READ_IDLE_TIMEOUT_MS,
  });
}

/** Re-exported so callers can construct and inspect the cache from this module alone. */
export { type RevocationEvent, RevocationLog, parseRevocationEvent } from "./revocation.ts";
