import { AssertionFailureError, type AssertHelper } from "./types.ts";

export interface StoredCookie {
  name: string;
  value: string;
  domain: string;
  hostOnly: boolean;
  path: string;
  secure: boolean;
  httpOnly: boolean;
  expiresAt?: number;
}

function defaultCookiePath(reqPath: string): string {
  if (!reqPath || !reqPath.startsWith("/")) return "/";
  const lastSlash = reqPath.lastIndexOf("/");
  if (lastSlash <= 0) return "/";
  return reqPath.slice(0, lastSlash);
}

function pathMatches(reqPath: string, cookiePath: string): boolean {
  if (reqPath === cookiePath) return true;
  if (reqPath.startsWith(cookiePath)) {
    if (cookiePath.endsWith("/")) return true;
    return reqPath[cookiePath.length] === "/";
  }
  return false;
}

function domainMatches(reqHost: string, cookie: StoredCookie): boolean {
  const host = reqHost.toLowerCase();
  if (cookie.hostOnly) {
    return host === cookie.domain;
  }
  return host === cookie.domain || host.endsWith(`.${cookie.domain}`);
}

export class CookieJar {
  private readonly cookies = new Map<string, StoredCookie>();

  private keyFor(name: string, domain: string, path: string): string {
    return `${name}\0${domain}\0${path}`;
  }

  private pruneExpired(): void {
    const now = Date.now();
    for (const [k, c] of this.cookies.entries()) {
      if (c.expiresAt !== undefined && c.expiresAt <= now) {
        this.cookies.delete(k);
      }
    }
  }

  applyFromHeaders(requestUrl: string | URL, headers: Headers): void {
    const url = typeof requestUrl === "string" ? new URL(requestUrl) : requestUrl;
    const setCookies =
      typeof headers.getSetCookie === "function"
        ? headers.getSetCookie()
        : headers.get("set-cookie")
          ? [headers.get("set-cookie")!]
          : [];

    for (const raw of setCookies) {
      this.setCookieString(url, raw);
    }
  }

  setCookieString(url: URL, rawHeader: string): void {
    const segments = rawHeader.split(";").map((s) => s.trim());
    const first = segments[0];
    if (!first) return;
    const eq = first.indexOf("=");
    if (eq <= 0) return;

    const name = first.slice(0, eq).trim();
    const value = first.slice(eq + 1).trim();

    let domain = url.hostname.toLowerCase();
    let hostOnly = true;
    let path = defaultCookiePath(url.pathname);
    let secure = false;
    let httpOnly = false;
    let expiresAt: number | undefined;

    for (let i = 1; i < segments.length; i++) {
      const attr = segments[i]!;
      const attrEq = attr.indexOf("=");
      const attrName = (attrEq >= 0 ? attr.slice(0, attrEq) : attr).trim().toLowerCase();
      const attrVal = attrEq >= 0 ? attr.slice(attrEq + 1).trim() : "";

      if (attrName === "domain" && attrVal) {
        const cleanDomain = attrVal.replace(/^\.+/, "").toLowerCase();
        if (cleanDomain) {
          domain = cleanDomain;
          hostOnly = false;
        }
      } else if (attrName === "path" && attrVal.startsWith("/")) {
        path = attrVal;
      } else if (attrName === "secure") {
        secure = true;
      } else if (attrName === "httponly") {
        httpOnly = true;
      } else if (attrName === "max-age") {
        const secs = Number(attrVal);
        if (Number.isFinite(secs)) {
          expiresAt = secs <= 0 ? 0 : Date.now() + secs * 1000;
        }
      } else if (attrName === "expires" && expiresAt === undefined) {
        const parsed = Date.parse(attrVal);
        if (Number.isFinite(parsed)) {
          expiresAt = parsed;
        }
      }
    }

    const key = this.keyFor(name, domain, path);
    if (expiresAt !== undefined && expiresAt <= Date.now()) {
      this.cookies.delete(key);
      return;
    }

    this.cookies.set(key, {
      name,
      value,
      domain,
      hostOnly,
      path,
      secure,
      httpOnly,
      expiresAt,
    });
  }

  matchingFor(requestUrl: string | URL): StoredCookie[] {
    this.pruneExpired();
    const url = typeof requestUrl === "string" ? new URL(requestUrl) : requestUrl;
    const isHttps = url.protocol === "https:";
    const out: StoredCookie[] = [];

    for (const c of this.cookies.values()) {
      if (c.secure && !isHttps) continue;
      if (!domainMatches(url.hostname, c)) continue;
      if (!pathMatches(url.pathname || "/", c.path)) continue;
      out.push(c);
    }

    // Longer path first per RFC 6265
    out.sort((a, b) => b.path.length - a.path.length);
    return out;
  }

  headerFor(requestUrl: string | URL): string | undefined {
    const matched = this.matchingFor(requestUrl);
    if (matched.length === 0) return undefined;
    return matched.map((c) => `${c.name}=${c.value}`).join("; ");
  }

  getCookie(name: string, requestUrl?: string | URL): StoredCookie | undefined {
    this.pruneExpired();
    if (requestUrl) {
      return this.matchingFor(requestUrl).find((c) => c.name === name);
    }
    for (const c of this.cookies.values()) {
      if (c.name === name) return c;
    }
    return undefined;
  }

  all(): StoredCookie[] {
    this.pruneExpired();
    return Array.from(this.cookies.values());
  }

  clear(): void {
    this.cookies.clear();
  }
}

export interface HttpResponse {
  status: number;
  headers: Headers;
  text: string;
  json: unknown;
  location: string | null;
  url: string;
}

export interface HttpRequestOptions {
  method?: string;
  headers?: Record<string, string>;
  body?: string | Uint8Array | Buffer;
  timeoutMs?: number;
  useJar?: boolean;
  redirect?: "follow" | "error" | "manual";
}

export class HttpClient {
  readonly baseUrl: string;
  readonly jar: CookieJar;
  readonly defaultTimeoutMs: number;

  constructor(baseUrl: string, jar = new CookieJar(), defaultTimeoutMs = 20_000) {
    this.baseUrl = baseUrl.replace(/\/+$/, "");
    this.jar = jar;
    this.defaultTimeoutMs = defaultTimeoutMs;
  }

  resolveUrl(urlOrPath: string): string {
    if (urlOrPath.startsWith("http://") || urlOrPath.startsWith("https://")) {
      return urlOrPath;
    }
    const path = urlOrPath.startsWith("/") ? urlOrPath : `/${urlOrPath}`;
    return `${this.baseUrl}${path}`;
  }

  async request(urlOrPath: string, opts: HttpRequestOptions = {}): Promise<HttpResponse> {
    const fullUrl = this.resolveUrl(urlOrPath);
    const parsedUrl = new URL(fullUrl);
    const useJar = opts.useJar ?? true;
    const headers = new Headers();
    headers.set("accept", "application/json");
    if (opts.headers) {
      for (const [k, v] of Object.entries(opts.headers)) {
        headers.set(k, v);
      }
    }
    if (useJar && !headers.has("cookie")) {
      const cookieHeader = this.jar.headerFor(parsedUrl);
      if (cookieHeader) {
        headers.set("cookie", cookieHeader);
      }
    }

    const bodyInit: RequestInit["body"] =
      opts.body instanceof Uint8Array
        ? new Uint8Array(opts.body)
        : opts.body;

    const res = await fetch(fullUrl, {
      method: opts.method ?? "GET",
      headers,
      body: bodyInit,
      redirect: opts.redirect ?? "manual",
      signal: AbortSignal.timeout(opts.timeoutMs ?? this.defaultTimeoutMs),
    });

    if (useJar) {
      this.jar.applyFromHeaders(parsedUrl, res.headers);
    }

    const text = await res.text();
    let json: unknown = null;
    if (text.length > 0) {
      try {
        json = JSON.parse(text) as unknown;
      } catch {
        json = null;
      }
    }

    return {
      status: res.status,
      headers: res.headers,
      text,
      json,
      location: res.headers.get("location"),
      url: fullUrl,
    };
  }

  get(urlOrPath: string, opts: Omit<HttpRequestOptions, "method"> = {}): Promise<HttpResponse> {
    return this.request(urlOrPath, { ...opts, method: "GET" });
  }

  postJson(urlOrPath: string, body: unknown, opts: Omit<HttpRequestOptions, "method" | "body"> = {}): Promise<HttpResponse> {
    return this.request(urlOrPath, {
      ...opts,
      method: "POST",
      headers: { "content-type": "application/json", ...opts.headers },
      body: JSON.stringify(body),
    });
  }

  patchJson(urlOrPath: string, body: unknown, opts: Omit<HttpRequestOptions, "method" | "body"> = {}): Promise<HttpResponse> {
    return this.request(urlOrPath, {
      ...opts,
      method: "PATCH",
      headers: { "content-type": "application/json", ...opts.headers },
      body: JSON.stringify(body),
    });
  }

  putJson(urlOrPath: string, body: unknown, opts: Omit<HttpRequestOptions, "method" | "body"> = {}): Promise<HttpResponse> {
    return this.request(urlOrPath, {
      ...opts,
      method: "PUT",
      headers: { "content-type": "application/json", ...opts.headers },
      body: JSON.stringify(body),
    });
  }

  delete(urlOrPath: string, opts: Omit<HttpRequestOptions, "method"> = {}): Promise<HttpResponse> {
    return this.request(urlOrPath, { ...opts, method: "DELETE" });
  }

  postForm(
    urlOrPath: string,
    form: Record<string, string> | URLSearchParams,
    opts: Omit<HttpRequestOptions, "method" | "body"> = {},
  ): Promise<HttpResponse> {
    const encoded = form instanceof URLSearchParams ? form.toString() : new URLSearchParams(form).toString();
    return this.request(urlOrPath, {
      ...opts,
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded", ...opts.headers },
      body: encoded,
    });
  }

  bearerGet(urlOrPath: string, token: string, opts: Omit<HttpRequestOptions, "method"> = {}): Promise<HttpResponse> {
    return this.get(urlOrPath, {
      ...opts,
      headers: { authorization: `Bearer ${token}`, ...opts.headers },
    });
  }

  dpopRequest(
    method: string,
    urlOrPath: string,
    accessToken: string,
    dpopProof: string,
    opts: Omit<HttpRequestOptions, "method"> = {},
  ): Promise<HttpResponse> {
    return this.request(urlOrPath, {
      ...opts,
      method,
      headers: {
        authorization: `DPoP ${accessToken}`,
        dpop: dpopProof,
        ...opts.headers,
      },
    });
  }

  async followRedirects(
    urlOrPath: string,
    maxHops = 10,
    opts: Omit<HttpRequestOptions, "method" | "redirect"> = {},
  ): Promise<HttpResponse[]> {
    const hops: HttpResponse[] = [];
    let current = this.resolveUrl(urlOrPath);
    for (let i = 0; i < maxHops; i++) {
      const res = await this.get(current, opts);
      hops.push(res);
      if (res.status < 300 || res.status >= 400 || !res.location) {
        break;
      }
      current = new URL(res.location, current).toString();
    }
    return hops;
  }
}

function failAssert(msg: string): never {
  throw new AssertionFailureError(msg);
}

export function createAssertHelper(): AssertHelper {
  const fail: (msg: string) => never = failAssert;

  return {
    ok(condition: unknown, message = "Assertion failed"): asserts condition {
      if (!condition) fail(message);
    },
    equal<T>(actual: T, expected: T, message?: string): void {
      if (!Object.is(actual, expected)) {
        fail(`${message ? `${message}: ` : ""}expected ${JSON.stringify(expected)}, got ${JSON.stringify(actual)}`);
      }
    },
    notEqual<T>(actual: T, unexpected: T, message?: string): void {
      if (Object.is(actual, unexpected)) {
        fail(`${message ? `${message}: ` : ""}expected value not to equal ${JSON.stringify(unexpected)}`);
      }
    },
    match(actual: string, pattern: RegExp, message?: string): void {
      if (!pattern.test(actual)) {
        fail(`${message ? `${message}: ` : ""}expected ${JSON.stringify(actual)} to match ${String(pattern)}`);
      }
    },
    includes(haystack: string, needle: string, message?: string): void {
      if (!haystack.includes(needle)) {
        fail(`${message ? `${message}: ` : ""}expected ${JSON.stringify(haystack)} to include ${JSON.stringify(needle)}`);
      }
    },
    includesItem<T>(haystack: readonly T[], needle: T, message?: string): void {
      if (!haystack.includes(needle)) {
        fail(`${message ? `${message}: ` : ""}expected array to include ${JSON.stringify(needle)}`);
      }
    },
    problem(res: HttpResponse, expectedStatus: number, expectedMonacaErrorCode?: string): Record<string, unknown> {
      if (res.status !== expectedStatus) {
        fail(`RFC 9457 problem expected HTTP ${expectedStatus}, got ${res.status} (${res.text.slice(0, 300)})`);
      }
      const ct = (res.headers.get("content-type") ?? "").toLowerCase();
      if (!ct.includes("application/problem+json") && !ct.includes("application/json")) {
        fail(`RFC 9457 problem expected application/problem+json content-type, got "${ct}"`);
      }
      if (!res.json || typeof res.json !== "object" || Array.isArray(res.json)) {
        fail(`RFC 9457 problem expected JSON object body, got ${res.text.slice(0, 200)}`);
      }
      const body = res.json as Record<string, unknown>;
      if (body.status !== expectedStatus) {
        fail(`RFC 9457 problem body.status=${String(body.status)} !== HTTP ${expectedStatus}`);
      }
      if (typeof body.type !== "string" || typeof body.title !== "string") {
        fail(`RFC 9457 problem missing string type/title: ${JSON.stringify(body)}`);
      }
      if (expectedMonacaErrorCode !== undefined && body.monaca_error_code !== expectedMonacaErrorCode) {
        fail(
          `RFC 9457 problem expected monaca_error_code="${expectedMonacaErrorCode}", got "${String(body.monaca_error_code)}"`,
        );
      }
      return body;
    },
    tokenError(res: HttpResponse, expectedStatus: number, expectedErrorCode: string): Record<string, unknown> {
      if (res.status !== expectedStatus) {
        fail(`RFC 6749 token error expected HTTP ${expectedStatus}, got ${res.status} (${res.text.slice(0, 300)})`);
      }
      if (!res.json || typeof res.json !== "object" || Array.isArray(res.json)) {
        fail(`RFC 6749 token error expected JSON object body, got ${res.text.slice(0, 200)}`);
      }
      const body = res.json as Record<string, unknown>;
      if (body.error !== expectedErrorCode) {
        fail(`RFC 6749 token error expected error="${expectedErrorCode}", got "${String(body.error)}"`);
      }
      if (expectedStatus === 401) {
        const www = res.headers.get("www-authenticate");
        if (!www) {
          fail(`RFC 6749 401 token error missing WWW-Authenticate header`);
        }
      }
      return body;
    },
    bearerChallenge(res: HttpResponse, expectedStatus: 401 | 403, expectedErrorCode?: string, expectedScope?: string): void {
      if (res.status !== expectedStatus) {
        fail(`Bearer challenge expected HTTP ${expectedStatus}, got ${res.status} (${res.text.slice(0, 300)})`);
      }
      const www = res.headers.get("www-authenticate");
      if (!www || (!www.startsWith("Bearer") && !www.startsWith("DPoP"))) {
        fail(`Expected WWW-Authenticate Bearer/DPoP header, got "${String(www)}"`);
      }
      if (expectedErrorCode && !www.includes(`error="${expectedErrorCode}"`)) {
        fail(`Expected WWW-Authenticate to include error="${expectedErrorCode}", got "${www}"`);
      }
      if (expectedScope && !www.includes(`scope="${expectedScope}"`)) {
        fail(`Expected WWW-Authenticate to include scope="${expectedScope}", got "${www}"`);
      }
    },
    async throwsAsync(fn: () => Promise<unknown>, message = "Expected async function to throw"): Promise<Error> {
      try {
        await fn();
      } catch (err) {
        return err instanceof Error ? err : new Error(String(err));
      }
      fail(message);
    },
  };
}
