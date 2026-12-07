import { gunzipSync } from "node:zlib";
import {
  DEFAULT_MOCK_PORTS,
  filterRequests,
  headersToRecord,
  jsonResponse,
  queryToRecord,
  type MockHandle,
  type MockRequestRecord,
  type MockStartOptions,
} from "./types.ts";

type Signal = "traces" | "metrics" | "logs";
type OtlpMode = "ok" | "unavailable" | "rate_limit" | "timeout";

interface ScenarioConfig {
  mode: OtlpMode;
  delayMs: number;
  strictJsonOnly: boolean;
  partialSuccess?: {
    rejectedSpans?: number;
    rejectedDataPoints?: number;
    rejectedLogRecords?: number;
    errorMessage?: string;
  };
}

interface StoredBatch {
  id: string;
  signal: Signal;
  format: "json" | "protobuf";
  receivedAt: string;
  byteLength: number;
  base64?: string;
  payload?: unknown;
  headers: Record<string, string>;
}

interface IndexedSpan {
  traceId?: string;
  spanId?: string;
  parentSpanId?: string;
  name?: string;
  kind?: unknown;
  status?: unknown;
  attributes: Record<string, unknown>;
  resourceAttributes: Record<string, unknown>;
  serviceName?: string;
}

interface IndexedMetric {
  name?: string;
  type: "gauge" | "sum" | "histogram" | "summary" | "unknown";
  dataPoints: unknown[];
  resourceAttributes: Record<string, unknown>;
  serviceName?: string;
}

interface IndexedLog {
  severityText?: string;
  body?: unknown;
  attributes: Record<string, unknown>;
  resourceAttributes: Record<string, unknown>;
  serviceName?: string;
}

function attrsToObject(attrs: unknown): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  if (!Array.isArray(attrs)) return out;
  for (const item of attrs) {
    if (item && typeof item === "object" && "key" in item) {
      const k = String((item as { key: unknown }).key);
      const v = (item as { value?: Record<string, unknown> }).value;
      if (v && typeof v === "object") {
        const first = Object.values(v)[0];
        out[k] = first;
      } else {
        out[k] = v;
      }
    }
  }
  return out;
}

async function sleepWithAbort(ms: number, signal?: AbortSignal): Promise<void> {
  if (ms <= 0 || signal?.aborted) return;
  await new Promise<void>((resolve) => {
    const onAbort = () => {
      clearTimeout(timer);
      resolve();
    };
    const timer = setTimeout(() => {
      signal?.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    signal?.addEventListener("abort", onAbort, { once: true });
  });
}

export async function startOtlpMock(options: MockStartOptions = {}): Promise<MockHandle> {
  const requestedPort = options.port ?? 0;
  const requestsLog: MockRequestRecord[] = [];
  const batches: Record<Signal, StoredBatch[]> = {
    traces: [],
    metrics: [],
    logs: [],
  };
  const indexedSpans: IndexedSpan[] = [];
  const indexedMetrics: IndexedMetric[] = [];
  const indexedLogs: IndexedLog[] = [];

  let scenario: ScenarioConfig = {
    mode: "ok",
    delayMs: 0,
    strictJsonOnly: false,
  };

  function indexJsonPayload(signal: Signal, json: Record<string, unknown>): void {
    if (signal === "traces") {
      const rss = Array.isArray(json.resourceSpans) ? json.resourceSpans : [];
      for (const rs of rss) {
        if (!rs || typeof rs !== "object") continue;
        const rAttrs = attrsToObject((rs as { resource?: { attributes?: unknown } }).resource?.attributes);
        const serviceName = typeof rAttrs["service.name"] === "string" ? rAttrs["service.name"] : undefined;
        const scopeSpans = Array.isArray((rs as { scopeSpans?: unknown }).scopeSpans)
          ? ((rs as { scopeSpans: unknown[] }).scopeSpans)
          : [];
        for (const ss of scopeSpans) {
          if (!ss || typeof ss !== "object") continue;
          const spans = Array.isArray((ss as { spans?: unknown }).spans)
            ? ((ss as { spans: unknown[] }).spans)
            : [];
          for (const sp of spans) {
            if (!sp || typeof sp !== "object") continue;
            const s = sp as Record<string, unknown>;
            indexedSpans.push({
              traceId: typeof s.traceId === "string" ? s.traceId : undefined,
              spanId: typeof s.spanId === "string" ? s.spanId : undefined,
              parentSpanId: typeof s.parentSpanId === "string" ? s.parentSpanId : undefined,
              name: typeof s.name === "string" ? s.name : undefined,
              kind: s.kind,
              status: s.status,
              attributes: attrsToObject(s.attributes),
              resourceAttributes: rAttrs,
              serviceName,
            });
          }
        }
      }
      return;
    }

    if (signal === "metrics") {
      const rms = Array.isArray(json.resourceMetrics) ? json.resourceMetrics : [];
      for (const rm of rms) {
        if (!rm || typeof rm !== "object") continue;
        const rAttrs = attrsToObject((rm as { resource?: { attributes?: unknown } }).resource?.attributes);
        const serviceName = typeof rAttrs["service.name"] === "string" ? rAttrs["service.name"] : undefined;
        const scopeMetrics = Array.isArray((rm as { scopeMetrics?: unknown }).scopeMetrics)
          ? ((rm as { scopeMetrics: unknown[] }).scopeMetrics)
          : [];
        for (const sm of scopeMetrics) {
          if (!sm || typeof sm !== "object") continue;
          const metrics = Array.isArray((sm as { metrics?: unknown }).metrics)
            ? ((sm as { metrics: unknown[] }).metrics)
            : [];
          for (const m of metrics) {
            if (!m || typeof m !== "object") continue;
            const met = m as Record<string, unknown>;
            let type: IndexedMetric["type"] = "unknown";
            let dataPoints: unknown[] = [];
            for (const kind of ["gauge", "sum", "histogram", "summary"] as const) {
              const inner = met[kind] as { dataPoints?: unknown[] } | undefined;
              if (inner && typeof inner === "object") {
                type = kind;
                dataPoints = Array.isArray(inner.dataPoints) ? inner.dataPoints : [];
                break;
              }
            }
            indexedMetrics.push({
              name: typeof met.name === "string" ? met.name : undefined,
              type,
              dataPoints,
              resourceAttributes: rAttrs,
              serviceName,
            });
          }
        }
      }
      return;
    }

    // logs
    const rls = Array.isArray(json.resourceLogs) ? json.resourceLogs : [];
    for (const rl of rls) {
      if (!rl || typeof rl !== "object") continue;
      const rAttrs = attrsToObject((rl as { resource?: { attributes?: unknown } }).resource?.attributes);
      const serviceName = typeof rAttrs["service.name"] === "string" ? rAttrs["service.name"] : undefined;
      const scopeLogs = Array.isArray((rl as { scopeLogs?: unknown }).scopeLogs)
        ? ((rl as { scopeLogs: unknown[] }).scopeLogs)
        : [];
      for (const sl of scopeLogs) {
        if (!sl || typeof sl !== "object") continue;
        const logRecords = Array.isArray((sl as { logRecords?: unknown }).logRecords)
          ? ((sl as { logRecords: unknown[] }).logRecords)
          : [];
        for (const lr of logRecords) {
          if (!lr || typeof lr !== "object") continue;
          const rec = lr as Record<string, unknown>;
          const bodyVal = rec.body && typeof rec.body === "object" ? Object.values(rec.body as Record<string, unknown>)[0] : rec.body;
          indexedLogs.push({
            severityText: typeof rec.severityText === "string" ? rec.severityText : undefined,
            body: bodyVal,
            attributes: attrsToObject(rec.attributes),
            resourceAttributes: rAttrs,
            serviceName,
          });
        }
      }
    }
  }

  const server = Bun.serve({
    hostname: "127.0.0.1",
    port: requestedPort,
    async fetch(req): Promise<Response> {
      const url = new URL(req.url);
      const path = url.pathname;
      const method = req.method.toUpperCase();
      const headers = headersToRecord(req.headers);
      const query = queryToRecord(url);

      if (method === "GET" && path === "/__mock/health") {
        return jsonResponse({ ok: true, mock: "otlp" });
      }
      if (method === "GET" && path === "/__mock/requests") {
        const limitRaw = url.searchParams.get("limit");
        const limit = limitRaw ? Number(limitRaw) : undefined;
        const filtered = filterRequests(requestsLog, {
          limit: limit && Number.isFinite(limit) ? limit : undefined,
          provider: url.searchParams.get("provider") ?? undefined,
          action: url.searchParams.get("action") ?? undefined,
        });
        return jsonResponse({ items: filtered, total: filtered.length });
      }
      if (method === "POST" && path === "/__mock/reset") {
        requestsLog.length = 0;
        batches.traces.length = 0;
        batches.metrics.length = 0;
        batches.logs.length = 0;
        indexedSpans.length = 0;
        indexedMetrics.length = 0;
        indexedLogs.length = 0;
        scenario = { mode: "ok", delayMs: 0, strictJsonOnly: false };
        return jsonResponse({ ok: true });
      }
      if (method === "POST" && path === "/__mock/scenario") {
        const raw = await req.text();
        const data = raw ? (JSON.parse(raw) as Record<string, unknown>) : {};
        if (typeof data.mode === "string") scenario.mode = data.mode as OtlpMode;
        if (typeof data.delayMs === "number") scenario.delayMs = data.delayMs;
        if (typeof data.strictJsonOnly === "boolean") scenario.strictJsonOnly = data.strictJsonOnly;
        if (data.partialSuccess && typeof data.partialSuccess === "object") {
          scenario.partialSuccess = data.partialSuccess as ScenarioConfig["partialSuccess"];
        } else if (data.partialSuccess === null) {
          scenario.partialSuccess = undefined;
        }
        return jsonResponse({ ok: true });
      }

      if (method === "GET" && path === "/__mock/otlp/traces") {
        const name = url.searchParams.get("name");
        const traceId = url.searchParams.get("traceId");
        const service = url.searchParams.get("service");
        let spans = indexedSpans;
        if (name) spans = spans.filter((s) => s.name === name);
        if (traceId) spans = spans.filter((s) => s.traceId === traceId);
        if (service) spans = spans.filter((s) => s.serviceName === service);
        return jsonResponse({ batches: batches.traces, spans, totalSpans: spans.length });
      }
      if (method === "GET" && path === "/__mock/otlp/metrics") {
        const name = url.searchParams.get("name");
        const service = url.searchParams.get("service");
        let metrics = indexedMetrics;
        if (name) metrics = metrics.filter((m) => m.name === name);
        if (service) metrics = metrics.filter((m) => m.serviceName === service);
        return jsonResponse({ batches: batches.metrics, metrics, totalMetrics: metrics.length });
      }
      if (method === "GET" && path === "/__mock/otlp/logs") {
        const severity = url.searchParams.get("severity");
        const contains = url.searchParams.get("contains");
        let logs = indexedLogs;
        if (severity) logs = logs.filter((l) => l.severityText === severity);
        if (contains) logs = logs.filter((l) => JSON.stringify(l.body ?? "").includes(contains));
        return jsonResponse({ batches: batches.logs, logs, totalLogs: logs.length });
      }

      const signalMatch = path.match(/^\/v1\/(traces|metrics|logs)$/);
      if (method === "POST" && signalMatch) {
        const signal = signalMatch[1]! as Signal;
        const rawBuf = Buffer.from(await req.arrayBuffer());
        let decodedBuf = rawBuf;
        if ((headers["content-encoding"] ?? "").toLowerCase().includes("gzip")) {
          try {
            decodedBuf = gunzipSync(rawBuf);
          } catch {
            return jsonResponse({ code: 3, message: "invalid gzip payload" }, 400);
          }
        }

        const effectiveDelayMs =
          scenario.delayMs > 0
            ? scenario.delayMs
            : scenario.mode === "timeout"
              ? 5000
              : 0;
        if (effectiveDelayMs > 0) {
          await sleepWithAbort(effectiveDelayMs, req.signal);
        }

        if (scenario.mode === "unavailable") {
          requestsLog.push({
            id: crypto.randomUUID(),
            receivedAt: new Date().toISOString(),
            method,
            path,
            query,
            headers,
            body: { byteLength: decodedBuf.length },
            verified: false,
            meta: { action: signal, fault: "unavailable" },
          });
          return jsonResponse({ code: 14, message: "collector unavailable" }, 503);
        }

        if (scenario.mode === "rate_limit") {
          requestsLog.push({
            id: crypto.randomUUID(),
            receivedAt: new Date().toISOString(),
            method,
            path,
            query,
            headers,
            body: { byteLength: decodedBuf.length },
            verified: false,
            meta: { action: signal, fault: "rate_limit" },
          });
          return jsonResponse({ code: 8, message: "rate limited" }, 429, { "retry-after": "1" });
        }

        const ct = (headers["content-type"] ?? "").toLowerCase();
        const isProtobuf =
          ct.includes("application/x-protobuf") ||
          ct.includes("application/octet-stream");

        if (isProtobuf) {
          if (scenario.strictJsonOnly) {
            return jsonResponse({ code: 3, message: "protobuf unsupported in strictJsonOnly mode" }, 415);
          }
          const batch: StoredBatch = {
            id: crypto.randomUUID(),
            signal,
            format: "protobuf",
            receivedAt: new Date().toISOString(),
            byteLength: decodedBuf.length,
            base64: decodedBuf.toString("base64"),
            headers,
          };
          batches[signal].push(batch);
          requestsLog.push({
            id: batch.id,
            receivedAt: batch.receivedAt,
            method,
            path,
            query,
            headers,
            body: { format: "protobuf", byteLength: decodedBuf.length },
            verified: true,
            meta: { action: signal, format: "protobuf" },
          });
          const accept = (headers.accept ?? "").toLowerCase();
          if (accept.includes("application/x-protobuf") || ct.includes("application/x-protobuf")) {
            return new Response(new Uint8Array(0), {
              status: 200,
              headers: { "content-type": "application/x-protobuf" },
            });
          }
          return jsonResponse({});
        }

        let parsedJson: Record<string, unknown>;
        try {
          const text = decodedBuf.toString("utf8");
          const v = text ? (JSON.parse(text) as unknown) : {};
          if (!v || typeof v !== "object" || Array.isArray(v)) {
            return jsonResponse({ code: 3, message: "invalid OTLP JSON payload" }, 400);
          }
          parsedJson = v as Record<string, unknown>;
        } catch {
          return jsonResponse({ code: 3, message: "invalid OTLP JSON payload" }, 400);
        }

        indexJsonPayload(signal, parsedJson);
        const batch: StoredBatch = {
          id: crypto.randomUUID(),
          signal,
          format: "json",
          receivedAt: new Date().toISOString(),
          byteLength: decodedBuf.length,
          payload: parsedJson,
          headers,
        };
        batches[signal].push(batch);
        requestsLog.push({
          id: batch.id,
          receivedAt: batch.receivedAt,
          method,
          path,
          query,
          headers,
          body: parsedJson,
          verified: true,
          meta: { action: signal, format: "json" },
        });

        if (scenario.partialSuccess) {
          return jsonResponse({ partialSuccess: scenario.partialSuccess });
        }
        return jsonResponse({});
      }

      return jsonResponse({ code: 5, message: `unknown route ${method} ${path}` }, 404);
    },
  });

  const port = server.port ?? requestedPort;
  const baseUrl = `http://127.0.0.1:${port}`;

  return {
    name: "otlp",
    baseUrl,
    port,
    async stop() {
      server.stop(true);
    },
    async reset() {
      const res = await fetch(`${baseUrl}/__mock/reset`, { method: "POST" });
      if (!res.ok) throw new Error(`reset failed: ${res.status}`);
    },
    async requests(filter) {
      const u = new URL(`${baseUrl}/__mock/requests`);
      if (filter?.limit) u.searchParams.set("limit", String(filter.limit));
      if (filter?.provider) u.searchParams.set("provider", filter.provider);
      if (filter?.action) u.searchParams.set("action", filter.action);
      const res = await fetch(u);
      const body = (await res.json()) as { items: MockRequestRecord[] };
      return body.items;
    },
    async setScenario(next) {
      const res = await fetch(`${baseUrl}/__mock/scenario`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(next),
      });
      if (!res.ok) throw new Error(`setScenario failed: ${res.status}`);
    },
  };
}

if (import.meta.main) {
  let port = Number(process.env.MONACA_OTLP_MOCK_PORT ?? DEFAULT_MOCK_PORTS.otlp);
  for (let i = 0; i < process.argv.length; i++) {
    if (process.argv[i] === "--port" && process.argv[i + 1]) {
      port = Number(process.argv[i + 1]);
    }
  }
  const handle = await startOtlpMock({ port });
  console.log(JSON.stringify({ mock: handle.name, baseUrl: handle.baseUrl, port: handle.port }));
}
