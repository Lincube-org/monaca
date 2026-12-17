/**
 * Static hosting for the two browser surfaces, served from the single public origin (ADR 0019).
 *
 * The console owns `/`; the hosted sign-in and account centre owns `/auth`. Registration is
 * opt-in: a deployment that leaves the roots unset keeps the previous behaviour (Vite in dev, an
 * external host elsewhere). The reserved prefixes keep protocol and management paths out of the
 * SPA fallback, so `/t/unknown` stays a protocol 404 instead of becoming HTML.
 */
import type { Hono } from "hono";
import { statSync } from "node:fs";
import { extname, join, resolve, sep } from "node:path";

/** The mount, without the trailing slash; the Vite build uses `/auth/`. */
export const AUTH_UI_BASE_PATH = "/auth";

/** Paths the console catch-all must not answer: they belong to the BFF, protocol or management. */
const CONSOLE_RESERVED_PREFIXES = [
  "/bff",
  "/t",
  "/v1",
  "/oauth2",
  "/oauth",
  "/interaction",
  "/.well-known",
  "/healthz",
  "/readyz",
  "/version",
  "/mcp",
  "/internal",
  AUTH_UI_BASE_PATH,
] as const;

const CONTENT_TYPES: Record<string, string> = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".mjs": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json",
  ".map": "application/json",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".jpg": "image/jpeg",
  ".jpeg": "image/jpeg",
  ".gif": "image/gif",
  ".webp": "image/webp",
  ".ico": "image/x-icon",
  ".woff": "font/woff",
  ".woff2": "font/woff2",
  ".txt": "text/plain; charset=utf-8",
};

const IMMUTABLE = "public, max-age=31536000, immutable";
const NO_CACHE = "no-cache";

export interface StaticRoots {
  readonly consoleRoot?: string;
  readonly authUiRoot?: string;
}

interface Mount {
  readonly root: string;
  readonly basePath: string;
  readonly reserved: readonly string[];
}

function assertRoot(variable: string, root: string): void {
  let isFile = false;
  try {
    isFile = statSync(join(root, "index.html")).isFile();
  } catch {
    isFile = false;
  }
  if (!isFile) throw new Error(`${variable}: ${root} has no index.html`);
}

function respond(request: Request, path: string, cacheControl: string): Response {
  const size = statSync(path).size;
  const headers = {
    "content-type": CONTENT_TYPES[extname(path).toLowerCase()] ?? "application/octet-stream",
    "content-length": String(size),
    "cache-control": cacheControl,
    "x-content-type-options": "nosniff",
    "referrer-policy": "strict-origin-when-cross-origin",
  };
  return new Response(request.method === "HEAD" ? null : Bun.file(path), { headers });
}

function handle(mount: Mount, request: Request): Response {
  const url = new URL(request.url);

  let path: string;
  try {
    path = decodeURIComponent(url.pathname);
  } catch {
    return new Response("bad request", { status: 400 });
  }
  if (path.includes("\0")) return new Response("not found", { status: 404 });

  // A mount without its trailing slash breaks relative asset URLs; redirect before any lookup.
  if (mount.basePath !== "" && path === mount.basePath) {
    return new Response(null, {
      status: 308,
      headers: { location: `${mount.basePath}/${url.search}` },
    });
  }

  if (mount.reserved.some((prefix) => path === prefix || path.startsWith(`${prefix}/`))) {
    return new Response("not found", { status: 404 });
  }

  const relative = mount.basePath === "" ? path : path.slice(mount.basePath.length);
  const root = resolve(mount.root);
  const candidate = resolve(root, `.${relative}`);
  // `resolve` already collapsed `..`; this rejects the ones that escaped the root.
  if (candidate !== root && !candidate.startsWith(`${root}${sep}`)) {
    return new Response("not found", { status: 404 });
  }

  let isFile = false;
  try {
    isFile = statSync(candidate).isFile();
  } catch {
    isFile = false;
  }

  const cacheControl = relative.startsWith("/assets/") ? IMMUTABLE : NO_CACHE;
  if (isFile) return respond(request, candidate, cacheControl);

  // A path that names an asset must not receive index.html: a missing bundle is a 404, and a
  // soft success would surface as a MIME error in the browser.
  if (extname(relative) !== "") return new Response("not found", { status: 404 });

  return respond(request, join(root, "index.html"), NO_CACHE);
}

/**
 * Registers the configured surfaces on the gateway app.
 *
 * Auth-ui goes first so `/auth/*` never reaches the console catch-all. A configured root without
 * `index.html` throws here — a misconfigured image must fail at startup, not answer 404 forever.
 */
export function registerStaticRoutes(app: Hono, roots: StaticRoots): void {
  if (roots.authUiRoot !== undefined) {
    assertRoot("MONACA_AUTH_UI_ROOT", roots.authUiRoot);
    const mount: Mount = { root: roots.authUiRoot, basePath: AUTH_UI_BASE_PATH, reserved: [] };
    app.on(["GET", "HEAD"], AUTH_UI_BASE_PATH, (c) => handle(mount, c.req.raw));
    app.on(["GET", "HEAD"], `${AUTH_UI_BASE_PATH}/*`, (c) => handle(mount, c.req.raw));
  }

  if (roots.consoleRoot !== undefined) {
    assertRoot("MONACA_CONSOLE_ROOT", roots.consoleRoot);
    const mount: Mount = {
      root: roots.consoleRoot,
      basePath: "",
      reserved: CONSOLE_RESERVED_PREFIXES,
    };
    app.on(["GET", "HEAD"], "*", (c) => handle(mount, c.req.raw));
  }
}
