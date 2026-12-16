import { describe, expect, test } from "bun:test";
import { RevocationLog, parseRevocationEvent } from "../src/revocation.ts";
import {
  parseSseRecord,
  readRevocationStreamOnce,
  streamRevocations,
  takeRecords,
} from "../src/revocation-stream.ts";

/** A clock the tests control, so "now" never depends on how fast the suite ran. */
function fixedClock(start = Date.UTC(2026, 0, 1, 0, 0, 0)) {
  let now = start;
  return {
    now: () => now,
    advance(ms: number) {
      now += ms;
    },
  };
}

const inSeconds = (ms: number): string => new Date(Date.now() + ms).toISOString();

describe("RevocationLog", () => {
  test("a grant revocation kills a token minted from that grant", () => {
    const log = new RevocationLog();
    log.apply({
      seq: 1,
      kind: "grant",
      id: "grt_01m8xey4qse8stc5jshvcxcebm",
      expires_at: inSeconds(60_000),
    });
    expect(
      log.isRevoked({ grantId: "grt_01m8xey4qse8stc5jshvcxcebm", jti: "any-jti" }),
    ).toBe(true);
    expect(log.isRevoked({ grantId: "grt_other", jti: "any-jti" })).toBe(false);
  });

  test("a token revocation kills that jti and leaves its neighbours alone", () => {
    const log = new RevocationLog();
    log.apply({ seq: 1, kind: "token", id: "01920000-0000-7000-8000-000000000001", expires_at: inSeconds(60_000) });
    expect(log.isRevoked({ jti: "01920000-0000-7000-8000-000000000001" })).toBe(true);
    expect(log.isRevoked({ jti: "01920000-0000-7000-8000-000000000002" })).toBe(false);
  });

  // The two kinds exist because they answer different questions; checking only one would leave the
  // other silently ineffective. A token with no `grant_id` must still be revocable by `jti`.
  test("both identifiers are consulted, and a missing grant_id does not break the lookup", () => {
    const log = new RevocationLog();
    log.apply({ seq: 1, kind: "grant", id: "grt_a", expires_at: inSeconds(60_000) });
    log.apply({ seq: 2, kind: "token", id: "jti-b", expires_at: inSeconds(60_000) });
    expect(log.isRevoked({ grantId: "grt_a", jti: "jti-b" })).toBe(true);
    expect(log.isRevoked({ jti: "jti-b" })).toBe(true);
    expect(log.isRevoked({ grantId: "grt_a", jti: "jti-c" })).toBe(true);
    expect(log.isRevoked({ jti: "jti-c" })).toBe(false);
  });

  test("an entry stops revoking at expires_at, not before", () => {
    const clock = fixedClock();
    const log = new RevocationLog({ now: clock.now });
    log.apply({ seq: 1, kind: "grant", id: "grt_a", expires_at: new Date(clock.now() + 1_000).toISOString() });
    expect(log.isRevoked({ grantId: "grt_a", jti: "j" })).toBe(true);
    clock.advance(999);
    expect(log.isRevoked({ grantId: "grt_a", jti: "j" })).toBe(true);
    clock.advance(2);
    expect(log.isRevoked({ grantId: "grt_a", jti: "j" })).toBe(false);
  });

  test("pruning removes only entries past expiry plus the grace window", () => {
    const clock = fixedClock();
    const log = new RevocationLog({ now: clock.now, graceMs: 60_000 });
    log.apply({ seq: 1, kind: "grant", id: "grt_old", expires_at: new Date(clock.now() + 1_000).toISOString() });
    log.apply({ seq: 2, kind: "grant", id: "grt_new", expires_at: new Date(clock.now() + 600_000).toISOString() });
    expect(log.size).toBe(2);
    clock.advance(2_000);
    // Expired, but inside the grace window: still held, though no longer revoking.
    expect(log.prune()).toBe(0);
    expect(log.isRevoked({ grantId: "grt_old", jti: "j" })).toBe(false);
    clock.advance(120_000);
    expect(log.prune()).toBe(1);
    expect(log.size).toBe(1);
  });

  test("the cursor is monotonic and an out-of-order event never moves it backwards", () => {
    const log = new RevocationLog();
    log.apply({ seq: 7, kind: "grant", id: "grt_a", expires_at: inSeconds(60_000) });
    expect(log.cursor).toBe(7);
    log.apply({ seq: 3, kind: "grant", id: "grt_b", expires_at: inSeconds(60_000) });
    expect(log.cursor).toBe(7);
    log.apply({ seq: 9, kind: "grant", id: "grt_c", expires_at: inSeconds(60_000) });
    expect(log.cursor).toBe(9);
  });

  // The cursor must advance past an event that is already expired, or every reconnect re-fetches it.
  test("an already-expired event still advances the cursor but is not stored", () => {
    const clock = fixedClock();
    const log = new RevocationLog({ now: clock.now });
    log.apply({ seq: 4, kind: "grant", id: "grt_a", expires_at: new Date(clock.now() - 1_000).toISOString() });
    expect(log.cursor).toBe(4);
    expect(log.size).toBe(0);
    expect(log.isRevoked({ grantId: "grt_a", jti: "j" })).toBe(false);
  });

  test("applying the same event twice is idempotent", () => {
    const log = new RevocationLog();
    const event = { seq: 1, kind: "grant" as const, id: "grt_a", expires_at: inSeconds(60_000) };
    log.apply(event);
    log.apply(event);
    expect(log.size).toBe(1);
    expect(log.cursor).toBe(1);
  });

  test("an unparseable expires_at is ignored rather than treated as never-expiring", () => {
    const log = new RevocationLog();
    log.apply({ seq: 1, kind: "grant", id: "grt_a", expires_at: "not a timestamp" });
    expect(log.isRevoked({ grantId: "grt_a", jti: "j" })).toBe(false);
  });
});

describe("parseRevocationEvent", () => {
  test("reads the server's wire shape", () => {
    const event = parseRevocationEvent(
      '{"expires_at":"2026-12-03T08:09:40.27246Z","id":"grt_01m8xey4qse8stc5jshvcxcebm","kind":"grant","revoked_at":"2026-12-03T08:04:40.27246Z","seq":1}',
    );
    expect(event).toEqual({
      seq: 1,
      kind: "grant",
      id: "grt_01m8xey4qse8stc5jshvcxcebm",
      expires_at: "2026-12-03T08:09:40.27246Z",
      revoked_at: "2026-12-03T08:04:40.27246Z",
    });
  });

  test("rejects anything it cannot act on", () => {
    expect(parseRevocationEvent("not json")).toBeUndefined();
    expect(parseRevocationEvent("[]")).toBeUndefined();
    expect(parseRevocationEvent("null")).toBeUndefined();
    expect(parseRevocationEvent('{"seq":1,"kind":"grant","id":"","expires_at":"x"}')).toBeUndefined();
    expect(parseRevocationEvent('{"seq":1,"kind":"other","id":"a","expires_at":"x"}')).toBeUndefined();
    expect(parseRevocationEvent('{"seq":"1","kind":"grant","id":"a","expires_at":"x"}')).toBeUndefined();
    expect(parseRevocationEvent('{"seq":1,"kind":"grant","id":"a"}')).toBeUndefined();
  });
});

describe("SSE framing", () => {
  test("parses one record with id, event and data", () => {
    expect(parseSseRecord('id: 1\nevent: revoke\ndata: {"a":1}')).toEqual({
      id: "1",
      event: "revoke",
      data: '{"a":1}',
    });
  });

  test("joins multiple data lines with newlines, as the spec says", () => {
    expect(parseSseRecord("data: one\ndata: two")?.data).toBe("one\ntwo");
  });

  test("ignores comments (the keep-alive) and unknown fields", () => {
    expect(parseSseRecord(": keep-alive\nretry: 5000\ndata: x")).toEqual({ event: "message", data: "x" });
  });

  test("a record with no data is not a frame", () => {
    expect(parseSseRecord(": keep-alive")).toBeUndefined();
    expect(parseSseRecord("id: 3")).toBeUndefined();
  });

  test("splits a growing buffer and keeps the incomplete tail", () => {
    const { records, rest } = takeRecords("data: a\n\ndata: b\n\ndata: hal");
    expect(records).toEqual(["data: a", "data: b"]);
    expect(rest).toBe("data: hal");
  });

  test("normalises CRLF and bare CR terminators", () => {
    expect(takeRecords("data: a\r\n\r\ndata: b\r\r").records).toEqual(["data: a", "data: b"]);
  });
});

/** A `Response`-shaped object whose body yields the given chunks. */
function sseResponse(chunks: string[], init: { status?: number } = {}): Response {
  const encoder = new TextEncoder();
  const stream = new ReadableStream<Uint8Array>({
    start(controller) {
      for (const chunk of chunks) controller.enqueue(encoder.encode(chunk));
      controller.close();
    },
  });
  return new Response(stream, {
    status: init.status ?? 200,
    headers: { "content-type": "text/event-stream" },
  });
}

describe("streamRevocations", () => {
  test("feeds parsed revocations into the log", async () => {
    const log = new RevocationLog();
    const seen: Record<string, string>[] = [];
    const fetchImpl = (async (_url: string, init: RequestInit) => {
      seen.push(init.headers as Record<string, string>);
      return sseResponse([
        'id: 1\nevent: revoke\ndata: {"seq":1,"kind":"grant","id":"grt_a","expires_at":"2999-01-01T00:00:00Z"}\n\n',
        'id: 2\nevent: revoke\ndata: {"seq":2,"kind":"token","id":"jti-b","expires_at":"2999-01-01T00:00:00Z"}\n\n',
      ]);
    }) as unknown as typeof fetch;

    await readRevocationStreamOnce({
      url: "http://x/internal/tenants/demo/revocations",
      secret: "s3cret",
      log,
      fetchImpl,
    });

    expect(seen.length).toBe(1);
    expect(log.cursor).toBe(2);
    expect(log.isRevoked({ grantId: "grt_a", jti: "j" })).toBe(true);
    expect(log.isRevoked({ jti: "jti-b" })).toBe(true);
  });

  test("resumes with Last-Event-ID carrying the cursor", async () => {
    const log = new RevocationLog();
    log.apply({ seq: 41, kind: "grant", id: "grt_prev", expires_at: "2999-01-01T00:00:00Z" });
    const headersSeen: Record<string, string>[] = [];
    const fetchImpl = (async (_url: string, init: RequestInit) => {
      headersSeen.push(init.headers as Record<string, string>);
      return sseResponse([
        'id: 42\nevent: revoke\ndata: {"seq":42,"kind":"grant","id":"grt_next","expires_at":"2999-01-01T00:00:00Z"}\n\n',
      ]);
    }) as unknown as typeof fetch;

    const controller = new AbortController();
    fetchImpl; // captured above
    // One connection is enough: abort as soon as the first event lands.
    const promise = streamRevocations({
      url: "http://x/r",
      secret: "s3cret",
      log,
      fetchImpl,
      signal: controller.signal,
      retryDelayMs: 1,
    });
    await new Promise((resolve) => setTimeout(resolve, 50));
    controller.abort();
    await promise;

    // The reconnect (if any) must carry the advanced cursor, never 0: a stream that restarted from
    // zero would replay history but, worse, would also look identical to a fresh subscriber.
    expect(headersSeen.length).toBeGreaterThanOrEqual(1);
    expect(headersSeen[0]?.["last-event-id"]).toBe("41");
    expect(log.cursor).toBe(42);
    expect(log.isRevoked({ grantId: "grt_next", jti: "j" })).toBe(true);
  });

  test("a reconnecting stream sends the advanced cursor, which is what makes replay a gap-filler", async () => {
    const log = new RevocationLog();
    const cursors: string[] = [];
    let call = 0;
    const fetchImpl = (async (_url: string, init: RequestInit) => {
      const headers = init.headers as Record<string, string>;
      cursors.push(headers["last-event-id"] ?? "");
      call += 1;
      if (call === 1) {
        return sseResponse([
          'id: 5\nevent: revoke\ndata: {"seq":5,"kind":"grant","id":"grt_a","expires_at":"2999-01-01T00:00:00Z"}\n\n',
        ]);
      }
      // Second connection: nothing missed because the cursor advanced to 5.
      return sseResponse([
        'id: 6\nevent: revoke\ndata: {"seq":6,"kind":"grant","id":"grt_b","expires_at":"2999-01-01T00:00:00Z"}\n\n',
      ]);
    }) as unknown as typeof fetch;

    const controller = new AbortController();
    const promise = streamRevocations({
      url: "http://x/r",
      secret: "s3cret",
      log,
      fetchImpl,
      signal: controller.signal,
      retryDelayMs: 1,
    });
    await new Promise((resolve) => setTimeout(resolve, 120));
    controller.abort();
    await promise;

    expect(cursors.length).toBeGreaterThanOrEqual(2);
    expect(cursors[0]).toBe("0");
    // This is the reconnect-after-disconnect case: the second connection asks for everything after
    // the last event it saw, so a revocation that landed during the gap is delivered.
    expect(cursors[1]).toBe("5");
    expect(log.cursor).toBeGreaterThanOrEqual(5);
  });

  // A malformed frame must not tear down a working stream, and must not add anything either.
  test("skips malformed frames and unknown events without throwing", async () => {
    const log = new RevocationLog();
    const fetchImpl = (async () =>
      sseResponse([
        ": keep-alive\n\n",
        "id: 1\nevent: revoke\ndata: not-json\n\n",
        "id: 2\nevent: something-else\ndata: {}\n\n",
        'id: 3\nevent: revoke\ndata: {"seq":3,"kind":"grant","id":"grt_ok","expires_at":"2999-01-01T00:00:00Z"}\n\n',
      ])) as unknown as typeof fetch;

    const controller = new AbortController();
    const promise = streamRevocations({
      url: "http://x/r",
      secret: "s3cret",
      log,
      fetchImpl,
      signal: controller.signal,
      retryDelayMs: 1,
    });
    await new Promise((resolve) => setTimeout(resolve, 60));
    controller.abort();
    await promise;

    // Only the well-formed event took effect, and the bad ones left no trace.
    expect(log.cursor).toBe(3);
    expect(log.isRevoked({ grantId: "grt_ok", jti: "j" })).toBe(true);
  });

  // `event: error` means the server could not read its store. Going quiet would let the local set go
  // stale while the process believes it is subscribed — the exact failure this feature exists to stop.
  test("a server-reported error surfaces instead of being ignored", async () => {
    const log = new RevocationLog();
    const errors: unknown[] = [];
    let call = 0;
    const fetchImpl = (async () => {
      call += 1;
      if (call === 1) {
        return sseResponse(['event: error\ndata: {"error":"store_read_failed"}\n\n']);
      }
      return sseResponse([]);
    }) as unknown as typeof fetch;

    const controller = new AbortController();
    const promise = streamRevocations({
      url: "http://x/r",
      secret: "s3cret",
      log,
      fetchImpl,
      signal: controller.signal,
      retryDelayMs: 1,
      onReconnect: (info) => {
        if (info.error !== undefined) errors.push(info.error);
      },
    });
    await new Promise((resolve) => setTimeout(resolve, 80));
    controller.abort();
    await promise;

    expect(errors.length).toBeGreaterThanOrEqual(1);
    expect(String(errors[0])).toContain("store_read_failed");
  });

  test("a non-200 answer is retried rather than treated as an empty stream", async () => {
    const log = new RevocationLog();
    const statuses: number[] = [];
    let call = 0;
    const fetchImpl = (async () => {
      call += 1;
      if (call === 1) {
        statuses.push(503);
        return new Response("nope", { status: 503 });
      }
      statuses.push(200);
      return sseResponse([]);
    }) as unknown as typeof fetch;

    const controller = new AbortController();
    const promise = streamRevocations({
      url: "http://x/r",
      secret: "s3cret",
      log,
      fetchImpl,
      signal: controller.signal,
      retryDelayMs: 1,
    });
    await new Promise((resolve) => setTimeout(resolve, 80));
    controller.abort();
    await promise;

    // Retried: a 503 means "not now", not "nothing is revoked". The exact count depends on how many
    // retries fit in the window, so assert the shape rather than a number: at least one failure
    // followed by successes, and nothing applied from the failed attempts.
    expect(statuses[0]).toBe(503);
    expect(statuses.filter((status) => status === 200).length).toBeGreaterThanOrEqual(1);
    expect(statuses.filter((status) => status === 503).length).toBeGreaterThanOrEqual(1);
    expect(log.size).toBe(0);
  });

  test("an idle stream is cancelled and reconnected after the read timeout", async () => {
    const log = new RevocationLog();
    let calls = 0;
    const fetchImpl = (async () => {
      calls += 1;
      return new Response(new ReadableStream<Uint8Array>(), {
        status: 200,
        headers: { "content-type": "text/event-stream" },
      });
    }) as unknown as typeof fetch;
    const errors: unknown[] = [];
    const controller = new AbortController();
    const promise = streamRevocations({
      url: "http://x/r",
      secret: "s3cret",
      log,
      fetchImpl,
      signal: controller.signal,
      retryDelayMs: 1,
      readIdleTimeoutMs: 10,
      onReconnect: ({ error }) => {
        if (error !== undefined) errors.push(error);
      },
    });
    await new Promise((resolve) => setTimeout(resolve, 35));
    controller.abort();
    await promise;
    expect(calls).toBeGreaterThanOrEqual(2);
    expect(String(errors[0])).toContain("read timed out");
  });
});
