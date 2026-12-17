import { describe, expect, test } from "bun:test";
import { Hono } from "hono";
import { MCP_GUARD_KEY, resourceGuard, type McpGuardContext } from "../src/guard.ts";
import type { ToolAuditRecord, TokenVerifier, VerifiedToken, VerifyExpectations } from "../src/types.ts";
import type { RevocationLookup } from "../src/revocation.ts";
import type { ToolPolicyAuthorizer, ToolPolicyQuery } from "../src/cedar.ts";

const META = "http://localhost:8080/.well-known/oauth-protected-resource/mcp/demo";
const SCOPE_MAP = { list_notes: ["tools:read"], delete_note: ["tools:write"] } as const;

const TOKEN: VerifiedToken = {
  iss: "http://localhost:8080/t/demo",
  sub: "acc_00000000000000000000000001",
  aud: "http://localhost:8080/mcp/demo",
  tid: "ten_00000000000000000000000001",
  org: "org_00000000000000000000000001",
  scope: ["tools:read"],
  act: { sub: "agt_00000000000000000000000001" },
  grantId: "grt_00000000000000000000000001",
  jti: "01920000-0000-7000-8000-000000000001",
  iat: 1767225600,
  exp: 1767225900,
};

/** A verifier that hands out `token` — or throws `error` — for every call. */
function stubVerifier(token: VerifiedToken | Error): TokenVerifier {
  return {
    verifyAccessToken(_token: string, expect: VerifyExpectations): VerifiedToken {
      if (token instanceof Error) throw token;
      if (expect.issuer !== "http://localhost:8080/t/demo") throw new Error("issuer mismatch in test");
      if (expect.audience !== "http://localhost:8080/mcp/demo") throw new Error("audience mismatch in test");
      return token;
    },
  };
}

function codeError(code: string): Error {
  const error = new Error(`${code}: stub`);
  (error as Error & { code?: string }).code = code;
  return error;
}

interface Harness {
  app: Hono;
  records: ToolAuditRecord[];
  handled: () => number;
}

function harness(options: {
  verifier?: TokenVerifier;
  audit?: (entry: ToolAuditRecord) => void;
  revocations?: RevocationLookup;
  toolPolicies?: ToolPolicyAuthorizer;
} = {}): Harness {
  const records: ToolAuditRecord[] = [];
  let handled = 0;
  const app = new Hono();
  app.use(
    "/mcp/demo",
    resourceGuard({
      verifier: options.verifier ?? stubVerifier(TOKEN),
      scopeMap: SCOPE_MAP,
      resourceMetadataUrl: META,
      expect: { issuer: "http://localhost:8080/t/demo", audience: "http://localhost:8080/mcp/demo" },
      auditSink: { record: (entry) => (options.audit ?? ((e) => records.push(e)))(entry) },
      ...(options.revocations === undefined ? {} : { revocations: options.revocations }),
      ...(options.toolPolicies === undefined ? {} : { toolPolicies: options.toolPolicies }),
    }),
  );
  app.all("/mcp/demo", (c) => {
    handled += 1;
    return c.json({ ok: true, mcp: c.get(MCP_GUARD_KEY) satisfies McpGuardContext });
  });
  return { app, records, handled: () => handled };
}

const rpc = (method: string, name?: string, authorization = "Bearer t") =>
  new Request("http://test/mcp/demo", {
    method: "POST",
    headers: { "content-type": "application/json", ...(authorization === "" ? {} : { authorization }) },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, ...(name === undefined ? {} : { params: { name } }) }),
  });

describe("resourceGuard: authentication (contract §9)", () => {
  test("no token → 401 with the bare challenge", async () => {
    const res = await harness().app.request(rpc("tools/call", "list_notes", ""));
    expect(res.status).toBe(401);
    expect(res.headers.get("www-authenticate")).toBe(`Bearer resource_metadata="${META}"`);
    expect((await res.json() as { monaca_error_code: string }).monaca_error_code).toBe("MONACA_TOKEN_MISSING");
  });

  test("malformed token → 401 with error=invalid_token", async () => {
    const res = await harness().app.request(
      new Request("http://test/mcp/demo", {
        method: "POST",
        headers: { authorization: "Bearer two tokens" },
        body: "{}",
      }),
    );
    expect(res.status).toBe(401);
    expect(res.headers.get("www-authenticate")).toBe(`Bearer error="invalid_token", resource_metadata="${META}"`);
    expect((await res.json() as { monaca_error_code: string }).monaca_error_code).toBe("MONACA_TOKEN_MALFORMED");
  });

  test("rejected token → 401 carrying the verifier's code", async () => {
    const res = await harness({ verifier: stubVerifier(codeError("MONACA_TOKEN_EXPIRED")) }).app.request(
      rpc("tools/call", "list_notes"),
    );
    expect(res.status).toBe(401);
    expect((await res.json() as { monaca_error_code: string }).monaca_error_code).toBe("MONACA_TOKEN_EXPIRED");
  });

  test("verifier unavailable → 503 fail-closed, never 401", async () => {
    const res = await harness({ verifier: stubVerifier(codeError("MONACA_VERIFIER_UNAVAILABLE")) }).app.request(
      rpc("tools/call", "list_notes"),
    );
    expect(res.status).toBe(503);
    expect((await res.json() as { monaca_error_code: string }).monaca_error_code).toBe("MONACA_VERIFIER_UNAVAILABLE");
  });
});

describe("resourceGuard: scope enforcement (contract §9)", () => {
  test("list_notes with tools:read is allowed and audited as tool.invoked", async () => {
    const h = harness();
    const res = await h.app.request(rpc("tools/call", "list_notes"));
    expect(res.status).toBe(200);
    const body = (await res.json()) as { ok: boolean; mcp: McpGuardContext };
    expect(body.ok).toBe(true);
    expect(body.mcp.token.sub).toBe(TOKEN.sub);
    expect(h.handled()).toBe(1);
    expect(h.records).toHaveLength(1);
    expect(h.records[0]).toMatchObject({ action: "tool.invoked", decision: "allow", tool: "list_notes" });
  });

  test("delete_note with only tools:read → 403 with the exact challenge and body", async () => {
    const h = harness();
    const res = await h.app.request(rpc("tools/call", "delete_note"));
    expect(res.status).toBe(403);
    expect(res.headers.get("www-authenticate")).toBe(
      `Bearer error="insufficient_scope", scope="tools:write", resource_metadata="${META}"`,
    );
    expect(res.headers.get("content-type")).toBe("application/problem+json");
    expect((await res.json() as { monaca_error_code: string }).monaca_error_code).toBe("MONACA_INSUFFICIENT_SCOPE");
    expect(h.handled()).toBe(0);
    expect(h.records).toHaveLength(1);
    expect(h.records[0]).toMatchObject({ action: "tool.denied", decision: "deny", reason: "insufficient_scope" });
  });

  test("a tool outside the fixed map is denied as unknown_tool", async () => {
    const h = harness();
    const res = await h.app.request(rpc("tools/call", "admin_nuke"));
    expect(res.status).toBe(403);
    expect((await res.json() as { monaca_error_code: string }).monaca_error_code).toBe("MONACA_TOOL_UNKNOWN");
    expect(h.records[0]).toMatchObject({ action: "tool.denied", reason: "unknown_tool" });
  });

  test("a batch with one allowed and one denied call is denied whole, with no false invoked record", async () => {
    const h = harness();
    const res = await h.app.request(
      new Request("http://test/mcp/demo", {
        method: "POST",
        headers: { authorization: "Bearer t", "content-type": "application/json" },
        body: JSON.stringify([
          { jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "list_notes" } },
          { jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "delete_note" } },
        ]),
      }),
    );
    expect(res.status).toBe(403);
    expect(h.handled()).toBe(0);
    // Only the refused call is audited: the allowed one never ran, so it has no invoked record.
    expect(h.records.map((r) => r.action)).toEqual(["tool.denied"]);
    expect(h.records[0]).toMatchObject({ tool: "delete_note", reason: "insufficient_scope" });
  });

  test("non-tools/call requests are authenticated but not audited", async () => {
    const h = harness();
    const res = await h.app.request(rpc("tools/list"));
    expect(res.status).toBe(200);
    const initialized = await h.app.request(rpc("notifications/initialized"));
    expect(initialized.status).toBe(200);
    const ping = await h.app.request(rpc("ping"));
    expect(ping.status).toBe(200);
    expect(h.records).toHaveLength(0);
  });

  test("resource, prompt, completion and server-extension methods are outside the tool surface", async () => {
    const h = harness();
    for (const method of [
      "resources/list",
      "resources/read",
      "prompts/list",
      "prompts/get",
      "completion/complete",
      "logging/setLevel",
      "sampling/createMessage",
    ]) {
      const response = await h.app.request(rpc(method));
      expect(response.status).toBe(400);
      expect((await response.json() as { monaca_error_code: string }).monaca_error_code)
        .toBe("MONACA_MCP_METHOD_UNSUPPORTED");
    }
    expect(h.handled()).toBe(0);
    expect(h.records).toHaveLength(0);
  });

  test("a batch with an unsupported method denies and audits its tool calls", async () => {
    const h = harness();
    const response = await h.app.request(
      new Request("http://test/mcp/demo", {
        method: "POST",
        headers: { authorization: "Bearer t", "content-type": "application/json" },
        body: JSON.stringify([
          { jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "list_notes" } },
          { jsonrpc: "2.0", id: 2, method: "resources/read", params: { uri: "private://value" } },
        ]),
      }),
    );
    expect(response.status).toBe(400);
    expect(h.handled()).toBe(0);
    expect(h.records).toMatchObject([
      { action: "tool.denied", tool: "list_notes", reason: "invalid_request" },
    ]);
  });

  test("a GET without a body still requires a token", async () => {
    const h = harness();
    const res = await h.app.request(new Request("http://test/mcp/demo", { method: "GET" }));
    expect(res.status).toBe(401);
    const ok = await h.app.request(
      new Request("http://test/mcp/demo", { method: "GET", headers: { authorization: "Bearer t" } }),
    );
    expect(ok.status).toBe(200);
  });
});

describe("resourceGuard: audit fail-closed", () => {
  test("a throwing sink fails the request 503 and the handler never runs", async () => {
    const h = harness({
      audit: () => {
        throw new Error("audit backend down");
      },
    });
    const res = await h.app.request(rpc("tools/call", "list_notes"));
    expect(res.status).toBe(503);
    expect((await res.json() as { monaca_error_code: string }).monaca_error_code).toBe("MONACA_AUDIT_UNAVAILABLE");
    expect(h.handled()).toBe(0);
  });

  test("a throwing sink also fails the deny path 503", async () => {
    const h = harness({
      audit: () => {
        throw new Error("audit backend down");
      },
    });
    const res = await h.app.request(rpc("tools/call", "delete_note"));
    expect(res.status).toBe(503);
    expect(h.handled()).toBe(0);
  });
});

describe("resourceGuard: revocation (contract §7.8, R6-04)", () => {
  const revokedGrant: RevocationLookup = { isRevoked: () => true };
  const clean: RevocationLookup = { isRevoked: () => false };

  // A verified signature says the token was minted by us. It says nothing about whether the grant
  // behind it is still alive — and that is the whole reason this hook exists.
  test("a revoked grant is refused even though the signature verifies", async () => {
    const built = harness({ revocations: revokedGrant });
    const res = await built.app.request(rpc("tools/call", "list_notes"));
    expect(res.status).toBe(401);
    expect((await res.json() as { monaca_error_code: string }).monaca_error_code).toBe("MONACA_TOKEN_REVOKED");
    // The route handler must not have run.
    expect(built.handled()).toBe(0);
  });

  test("the refusal carries the invalid_token challenge, so the client knows to re-authorize", async () => {
    const res = await harness({ revocations: revokedGrant }).app.request(rpc("tools/call", "list_notes"));
    expect(res.headers.get("www-authenticate")).toBe(
      `Bearer error="invalid_token", resource_metadata="${META}"`,
    );
  });

  test("an unrevoked token passes through to the handler", async () => {
    const built = harness({ revocations: clean });
    const res = await built.app.request(rpc("tools/call", "list_notes"));
    expect(res.status).toBe(200);
    expect(built.handled()).toBe(1);
  });

  // The lookup is asked about the token's own identifiers; asking about something else (a subject, a
  // client, a session) would revoke the wrong things.
  test("the lookup is consulted with the token's grant_id and jti", async () => {
    const asked: { grantId?: string; jti: string }[] = [];
    const recording: RevocationLookup = {
      isRevoked: (query) => {
        asked.push({ ...query });
        return false;
      },
    };
    await harness({ revocations: recording }).app.request(rpc("tools/call", "list_notes"));
    expect(asked).toHaveLength(1);
    expect(asked[0]?.grantId).toBe("grt_00000000000000000000000001");
    expect(asked[0]?.jti).toBe("01920000-0000-7000-8000-000000000001");
  });

  // A token with no grant (a plain user token, or one minted by a non-agent flow) is still revocable,
  // and the query must not carry `grantId: undefined` as if it were a value.
  test("a token with no grant_id is queried by jti alone", async () => {
    const { grantId: _dropped, ...noGrant } = TOKEN;
    const asked: { grantId?: string; jti: string }[] = [];
    const recording: RevocationLookup = {
      isRevoked: (query) => {
        asked.push({ ...query });
        return false;
      },
    };
    await harness({ verifier: stubVerifier(noGrant as VerifiedToken), revocations: recording }).app.request(
      rpc("tools/call", "list_notes"),
    );
    expect(asked).toHaveLength(1);
    expect(asked[0]).not.toHaveProperty("grantId");
    expect(asked[0]?.jti).toBe("01920000-0000-7000-8000-000000000001");
  });

  // Revocation is checked before scopes, so a revoked token cannot learn which scopes it would have
  // needed — the refusal must not become an oracle for the tool's requirements.
  test("a revoked token is refused before the scope check names anything", async () => {
    const res = await harness({ revocations: revokedGrant }).app.request(rpc("tools/call", "delete_note"));
    const body = await res.json() as { detail?: string; monaca_error_code: string };
    expect(body.monaca_error_code).toBe("MONACA_TOKEN_REVOKED");
    expect(body.detail ?? "").not.toContain("tools:write");
  });

  test("no revocations configured means the hook is skipped, not failed closed", async () => {
    const built = harness();
    const res = await built.app.request(rpc("tools/call", "list_notes"));
    expect(res.status).toBe(200);
    expect(built.handled()).toBe(1);
  });
});
describe("resourceGuard: tool-level policy (contract §9, R6-05)", () => {
  const allowAll: ToolPolicyAuthorizer = { authorize: () => "allow" };
  const denyAll: ToolPolicyAuthorizer = { authorize: () => "deny" };

  test("a policy denial is 403 MONACA_POLICY_DENIED and the handler never runs", async () => {
    const built = harness({ toolPolicies: denyAll });
    const res = await built.app.request(rpc("tools/call", "list_notes"));
    expect(res.status).toBe(403);
    expect((await res.json() as { monaca_error_code: string }).monaca_error_code).toBe("MONACA_POLICY_DENIED");
    expect(built.handled()).toBe(0);
  });

  // The requirement's negative case: a policy refusal must be audited, and audited as a *policy*
  // refusal — reporting `insufficient_scope` would send an operator looking at the wrong thing.
  test("a policy denial writes a tool.denied record with reason policy_denied", async () => {
    const built = harness({ toolPolicies: denyAll });
    await built.app.request(rpc("tools/call", "list_notes"));
    expect(built.records).toHaveLength(1);
    const record = built.records[0];
    expect(record?.action).toBe("tool.denied");
    expect(record?.decision).toBe("deny");
    expect(record?.tool).toBe("list_notes");
    expect(record?.reason).toBe("policy_denied");
  });

  // The denial must not name scopes: the caller holds them, so a scope list would point at a fix
  // that does not exist.
  test("a policy denial does not name the scopes the caller already holds", async () => {
    const res = await harness({ toolPolicies: denyAll }).app.request(rpc("tools/call", "list_notes"));
    const body = await res.json() as { detail?: string };
    expect(body.detail ?? "").not.toContain("tools:read");
    // And the challenge is the plain one, not `insufficient_scope`.
    expect(res.headers.get("www-authenticate")).toBe(`Bearer resource_metadata="${META}"`);
  });

  test("a policy that allows leaves the call untouched", async () => {
    const built = harness({ toolPolicies: allowAll });
    const res = await built.app.request(rpc("tools/call", "list_notes"));
    expect(res.status).toBe(200);
    expect(built.handled()).toBe(1);
    expect(built.records[0]?.action).toBe("tool.invoked");
  });

  // Scope is the coarse gate and is asked first, so a caller without it never reaches the policy
  // engine — it must not learn what the finer rule would have said.
  test("a caller that fails the scope check never reaches the policy engine", async () => {
    const asked: string[] = [];
    const recording: ToolPolicyAuthorizer = {
      authorize: (query) => {
        asked.push(query.tool);
        return "allow";
      },
    };
    const res = await harness({ toolPolicies: recording }).app.request(rpc("tools/call", "delete_note"));
    expect(res.status).toBe(403);
    expect((await res.json() as { monaca_error_code: string }).monaca_error_code).toBe("MONACA_INSUFFICIENT_SCOPE");
    expect(asked).toEqual([]);
  });

  // The policy must see the *agent* as principal when the token is delegated, or every agent of one
  // human becomes indistinguishable and a per-agent rule cannot be written.
  test("a delegated token is presented to the policy as the agent, not the account", async () => {
    const seen: ToolPolicyQuery[] = [];
    const recording: ToolPolicyAuthorizer = {
      authorize: (query) => {
        seen.push(query);
        return "allow";
      },
    };
    await harness({ toolPolicies: recording }).app.request(rpc("tools/call", "list_notes"));
    expect(seen[0]?.principal).toEqual({ type: "Agent", id: "agt_00000000000000000000000001" });
    // The account remains reachable through the context, and the identity is repeated as
    // `principal_id` because Cedar 4 has no `principal.id` operator.
    expect(seen[0]?.context?.["principal_id"]).toBe("agt_00000000000000000000000001");
  });

  test("an undelegated token is presented as the account", async () => {
    const { act: _dropped, ...noAct } = TOKEN;
    const seen: ToolPolicyQuery[] = [];
    const recording: ToolPolicyAuthorizer = {
      authorize: (query) => {
        seen.push(query);
        return "allow";
      },
    };
    await harness({ verifier: stubVerifier(noAct as VerifiedToken), toolPolicies: recording }).app.request(
      rpc("tools/call", "list_notes"),
    );
    expect(seen[0]?.principal).toEqual({ type: "Account", id: TOKEN.sub });
  });

  test("the token's facts reach the policy as context", async () => {
    const seen: ToolPolicyQuery[] = [];
    const recording: ToolPolicyAuthorizer = {
      authorize: (query) => {
        seen.push(query);
        return "allow";
      },
    };
    await harness({ toolPolicies: recording }).app.request(rpc("tools/call", "list_notes"));
    expect(seen[0]?.context).toMatchObject({
      scope: ["tools:read"],
      org: TOKEN.org,
      tid: TOKEN.tid,
      aud: TOKEN.aud,
      grant_id: "grt_00000000000000000000000001",
    });
  });

  // A batch is decided whole: one policy denial refuses the batch, and no call is audited as invoked.
  test("one policy denial in a batch refuses the whole batch", async () => {
    const selective: ToolPolicyAuthorizer = {
      authorize: (query) => (query.tool === "delete_note" ? "deny" : "allow"),
    };
    const built = harness({ toolPolicies: selective });
    const res = await built.app.request(
      new Request("http://test/mcp/demo", {
        method: "POST",
        headers: { "content-type": "application/json", authorization: "Bearer t" },
        body: JSON.stringify([
          { jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "list_notes" } },
          { jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "delete_note" } },
        ]),
      }),
    );
    expect(res.status).toBe(403);
    expect(built.handled()).toBe(0);
    expect(built.records.map((record) => record.action)).toEqual(["tool.denied"]);
  });

  // An authorizer may be async (a remote policy service, say); the guard must await it.
  test("an async authorizer is awaited", async () => {
    const asyncDeny: ToolPolicyAuthorizer = { authorize: async () => "deny" };
    const res = await harness({ toolPolicies: asyncDeny }).app.request(rpc("tools/call", "list_notes"));
    expect(res.status).toBe(403);
    expect((await res.json() as { monaca_error_code: string }).monaca_error_code).toBe("MONACA_POLICY_DENIED");
  });

  test("no toolPolicies configured keeps the M0 behaviour", async () => {
    const built = harness();
    const res = await built.app.request(rpc("tools/call", "list_notes"));
    expect(res.status).toBe(200);
    expect(built.handled()).toBe(1);
  });
});
