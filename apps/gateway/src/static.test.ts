import { afterAll, describe, expect, test } from "bun:test";
import { Hono } from "hono";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { registerStaticRoutes } from "./static.ts";

const FIXTURE_ROOT = mkdtempSync(join(tmpdir(), "monaca-static-"));
const CONSOLE_ROOT = join(FIXTURE_ROOT, "console");
const AUTH_ROOT = join(FIXTURE_ROOT, "auth");
const EMPTY_ROOT = join(FIXTURE_ROOT, "empty");

mkdirSync(join(CONSOLE_ROOT, "assets"), { recursive: true });
mkdirSync(join(AUTH_ROOT, "assets"), { recursive: true });
mkdirSync(EMPTY_ROOT, { recursive: true });
writeFileSync(join(CONSOLE_ROOT, "index.html"), '<!doctype html><div id="console-index"></div>');
writeFileSync(join(CONSOLE_ROOT, "assets/app.js"), "console.log('console')");
writeFileSync(join(AUTH_ROOT, "index.html"), '<!doctype html><div id="auth-index"></div>');
writeFileSync(join(AUTH_ROOT, "assets/app.js"), "console.log('auth')");
writeFileSync(join(FIXTURE_ROOT, "secret.txt"), "secret");

afterAll(() => {
  rmSync(FIXTURE_ROOT, { recursive: true, force: true });
});

function createApp(): Hono {
  const app = new Hono();
  // Registered before the catch-all: the static layer must never shadow a real route.
  app.get("/bff/session", (c) => c.json({ error: "unauthorized" }, 401));
  registerStaticRoutes(app, { consoleRoot: CONSOLE_ROOT, authUiRoot: AUTH_ROOT });
  return app;
}

describe("static surfaces", () => {
  test("serves the console index at /", async () => {
    const response = await createApp().request("/");
    expect(response.status).toBe(200);
    expect(response.headers.get("content-type")).toBe("text/html; charset=utf-8");
    expect(response.headers.get("cache-control")).toBe("no-cache");
    expect(response.headers.get("x-content-type-options")).toBe("nosniff");
    expect(response.headers.get("referrer-policy")).toBe("strict-origin-when-cross-origin");
    expect(await response.text()).toContain("console-index");
  });

  test("falls back to the console index for a client route", async () => {
    const response = await createApp().request("/accounts/acc_1");
    expect(response.status).toBe(200);
    expect(await response.text()).toContain("console-index");
  });

  test("does not mistake /tenant-roles for the /t protocol prefix", async () => {
    const response = await createApp().request("/tenant-roles");
    expect(response.status).toBe(200);
    expect(await response.text()).toContain("console-index");
  });

  test("serves hashed console assets as immutable", async () => {
    const response = await createApp().request("/assets/app.js");
    expect(response.status).toBe(200);
    expect(response.headers.get("content-type")).toBe("text/javascript; charset=utf-8");
    expect(response.headers.get("cache-control")).toBe("public, max-age=31536000, immutable");
    expect(await response.text()).toBe("console.log('console')");
  });

  test("404s a missing asset instead of returning the SPA", async () => {
    const response = await createApp().request("/missing.js");
    expect(response.status).toBe(404);
  });

  test("keeps protocol and BFF prefixes out of the console catch-all", async () => {
    expect((await createApp().request("/t/unknown")).status).toBe(404);
    expect((await createApp().request("/bff/unknown")).status).toBe(404);
  });

  test("lets a registered BFF route win over the catch-all", async () => {
    const response = await createApp().request("/bff/session");
    expect(response.status).toBe(401);
    expect(response.headers.get("content-type")).toContain("application/json");
    expect(await response.json()).toEqual({ error: "unauthorized" });
  });

  test("redirects /auth to the mounted base", async () => {
    const response = await createApp().request("/auth?tenant=demo");
    expect(response.status).toBe(308);
    expect(response.headers.get("location")).toBe("/auth/?tenant=demo");
  });

  test("serves the auth-ui index for sign-in and account routes", async () => {
    for (const path of ["/auth/", "/auth/sign-in/demo/int_1", "/auth/account/demo"]) {
      const response = await createApp().request(path);
      expect(response.status).toBe(200);
      expect(await response.text()).toContain("auth-index");
    }
  });

  test("serves hashed auth-ui assets as immutable", async () => {
    const response = await createApp().request("/auth/assets/app.js");
    expect(response.status).toBe(200);
    expect(response.headers.get("cache-control")).toBe("public, max-age=31536000, immutable");
    expect(await response.text()).toBe("console.log('auth')");
  });

  test("rejects traversal that escapes the root", async () => {
    expect((await createApp().request("/%2e%2e%2fsecret.txt")).status).toBe(404);
    expect((await createApp().request("/../secret.txt")).status).toBe(404);
  });

  test("rejects malformed percent-encoding", async () => {
    expect((await createApp().request("/%zz")).status).toBe(400);
  });

  test("only answers GET and HEAD", async () => {
    expect((await createApp().request("/", { method: "POST" })).status).toBe(404);
  });

  test("fails at registration when a root has no index.html", () => {
    expect(() => registerStaticRoutes(new Hono(), { consoleRoot: EMPTY_ROOT })).toThrow(
      /MONACA_CONSOLE_ROOT: .* has no index\.html/,
    );
    expect(() => registerStaticRoutes(new Hono(), { authUiRoot: EMPTY_ROOT })).toThrow(
      /MONACA_AUTH_UI_ROOT: .* has no index\.html/,
    );
  });
});
