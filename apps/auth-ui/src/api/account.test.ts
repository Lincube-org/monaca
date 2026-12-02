import { afterEach, describe, expect, test } from "bun:test";

import {
  AccountError,
  approveAgentGrant,
  listAgentGrants,
  listAuthorizedApps,
  revokeAuthorizedApp,
  withdrawAgentGrant,
} from "./account";

/**
 * The account centre's authorized-applications calls (docs/contracts/m0.md §6.1 consent).
 *
 * The page lists what the wire returns and withdraws by the application's public `client_id`;
 * these tests pin that path and method so a rename on either side shows up as a failing call.
 */

const originalFetch = globalThis.fetch;

afterEach(() => {
  globalThis.fetch = originalFetch;
});

interface Call {
  url: string;
  init: RequestInit | undefined;
}

function respond(body: unknown, status = 200): { calls: Call[] } {
  const calls: Call[] = [];
  globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
    calls.push({ url: String(input), init });
    return new Response(body === undefined ? null : JSON.stringify(body), {
      status,
      headers: { "content-type": "application/json" },
    });
  }) as unknown as typeof fetch;
  return { calls };
}

describe("listAuthorizedApps", () => {
  test("lists the account's approvals under the tenant's account base", async () => {
    const items = [
      {
        client_id: "acme-notes",
        name: "Acme Notes",
        scopes: ["openid", "profile"],
        granted_at: "2026-01-02T03:04:05Z",
        updated_at: "2026-01-02T03:04:05Z",
      },
    ];
    const { calls } = respond({ items, next: null });

    expect(await listAuthorizedApps("demo")).toEqual({ items, next: null });
    expect(calls).toHaveLength(1);
    expect(calls[0]?.url).toBe("/t/demo/account/authorized-apps");
    expect(calls[0]?.init?.method).toBeUndefined();
    expect(calls[0]?.init?.credentials).toBe("same-origin");
  });
});

describe("revokeAuthorizedApp", () => {
  test("deletes the grant by client id and treats the empty 204 as done", async () => {
    const { calls } = respond(undefined, 204);

    expect(await revokeAuthorizedApp("demo", "acme/notes")).toBeUndefined();
    expect(calls[0]?.url).toBe("/t/demo/account/authorized-apps/acme%2Fnotes");
    expect(calls[0]?.init?.method).toBe("DELETE");
  });

  test("surfaces the server's detail when the grant is already gone", async () => {
    respond({ title: "Not Found", detail: "no approval for this application" }, 404);

    const failure = (await revokeAuthorizedApp("demo", "acme-notes").catch(
      (error: unknown) => error,
    )) as AccountError;
    expect(failure).toBeInstanceOf(AccountError);
    expect(failure.status).toBe(404);
    expect(failure.message).toBe("no approval for this application");
  });
});

/**
 * Agent grants (R6-03).
 *
 * The shape these pin is the security property, not just the wire: there is no account parameter
 * anywhere, so the page literally cannot ask to approve a grant for somebody else. A future edit that
 * adds one would fail the request-shape assertions below.
 */
describe("listAgentGrants", () => {
  test("lists the account's grants with no query string by default", async () => {
    const items = [
      {
        id: "grt_01m8w1parted8bxdx39g0b04hn",
        org: "acme",
        agent_id: "agt_01m8w1paqze4jvcy7z5gth5n5r",
        scopes: ["tools:read"],
        resource: "https://mcp.example.com/mcp/demo",
        expires_at: null,
        revoked_at: null,
        created_at: "2026-12-02T18:53:54Z",
      },
    ];
    const { calls } = respond({ items, next: null });

    expect(await listAgentGrants("demo")).toEqual({ items, next: null });
    expect(calls[0]?.url).toBe("/t/demo/account/agent-grants");
    expect(calls[0]?.init?.credentials).toBe("same-origin");
  });

  test("passes the agent and active filters as query parameters", async () => {
    const { calls } = respond({ items: [], next: null });

    await listAgentGrants("demo", { agent: "agt_abc", active: true });
    expect(calls[0]?.url).toBe("/t/demo/account/agent-grants?agent=agt_abc&active=true");

    await listAgentGrants("demo", { active: false });
    expect(calls[1]?.url).toBe("/t/demo/account/agent-grants?active=false");
  });
});

describe("approveAgentGrant", () => {
  test("posts the body and never names an account", async () => {
    const created = {
      id: "grt_new",
      org: "acme",
      agent_id: "agt_abc",
      scopes: ["tools:read"],
      resource: "https://mcp.example.com/mcp/demo",
      expires_at: null,
      revoked_at: null,
      created_at: "2026-12-02T18:53:54Z",
    };
    const { calls } = respond(created, 201);

    expect(
      await approveAgentGrant("demo", {
        agent_id: "agt_abc",
        scopes: ["tools:read"],
        resource: "https://mcp.example.com/mcp/demo",
      }),
    ).toEqual(created);

    expect(calls[0]?.url).toBe("/t/demo/account/agent-grants");
    expect(calls[0]?.init?.method).toBe("POST");
    expect(calls[0]?.init?.headers).toMatchObject({ "Content-Type": "application/json" });
    // The delegator is the session; sending an account id at all would be the bug this guards.
    const body = JSON.parse(String(calls[0]?.init?.body)) as Record<string, unknown>;
    expect(Object.keys(body).sort()).toEqual(["agent_id", "resource", "scopes"]);
  });

  test("surfaces the server's explanation when a scope is outside what the account holds", async () => {
    respond(
      {
        title: "Insufficient scope",
        detail: "this account does not hold: tools:admin; a grant may only delegate scopes the account has",
      },
      403,
    );

    const failure = (await approveAgentGrant("demo", {
      agent_id: "agt_abc",
      scopes: ["tools:admin"],
      resource: "https://mcp.example.com/mcp/demo",
    }).catch((error: unknown) => error)) as AccountError;
    expect(failure).toBeInstanceOf(AccountError);
    expect(failure.status).toBe(403);
    // The message names the offending scope, which is what the page shows the account.
    expect(failure.message).toContain("tools:admin");
  });
});

describe("withdrawAgentGrant", () => {
  test("deletes by typed grant id and treats the empty 204 as done", async () => {
    const { calls } = respond(undefined, 204);

    expect(await withdrawAgentGrant("demo", "grt_01m8w1parted8bxdx39g0b04hn")).toBeUndefined();
    expect(calls[0]?.url).toBe(
      "/t/demo/account/agent-grants/grt_01m8w1parted8bxdx39g0b04hn",
    );
    expect(calls[0]?.init?.method).toBe("DELETE");
  });

  test("surfaces the conflict when the grant was already withdrawn", async () => {
    respond({ title: "Grant revoked", detail: "grant was already withdrawn" }, 409);

    const failure = (await withdrawAgentGrant("demo", "grt_x").catch(
      (error: unknown) => error,
    )) as AccountError;
    expect(failure.status).toBe(409);
    expect(failure.message).toBe("grant was already withdrawn");
  });
});
