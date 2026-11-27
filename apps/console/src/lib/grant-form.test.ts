import { describe, expect, test } from "bun:test";

import type { ApiResource } from "@/api/types";
import {
  defaultResourceIdentifier,
  resolveSelectedResource,
  syncScopesForResource,
  validateGrantSubmission,
} from "./grant-form";

const RESOURCES: ApiResource[] = [
  {
    id: "res_01",
    name: "Demo MCP",
    identifier: "http://localhost:8080/mcp/demo",
    scopes: ["tools:read", "tools:write"],
    created_at: "2026-01-01T00:00:00Z",
  },
  {
    id: "res_02",
    name: "Notes API",
    identifier: "https://notes.example.com",
    scopes: ["notes:read", "notes:write"],
    created_at: "2026-01-01T00:00:00Z",
  },
];

describe("grant-form", () => {
  test("returns empty default when zero resources exist", () => {
    expect(defaultResourceIdentifier([])).toBe("");
    expect(resolveSelectedResource([], "http://localhost:8080/mcp/demo")).toBeNull();
    expect(syncScopesForResource(null, ["tools:read"])).toEqual([]);
  });

  test("resolves selected resource and syncs scopes to the chosen resource", () => {
    const first = resolveSelectedResource(RESOURCES, defaultResourceIdentifier(RESOURCES));
    expect(first?.id).toBe("res_01");
    expect(syncScopesForResource(first, [])).toEqual(["tools:read"]);

    // Switching to Notes API drops stale tools:read and selects notes:read.
    const second = resolveSelectedResource(RESOURCES, "https://notes.example.com");
    expect(syncScopesForResource(second, ["tools:read"])).toEqual(["notes:read"]);

    // Retaining a valid scope for the same resource keeps it.
    expect(syncScopesForResource(second, ["notes:write"])).toEqual(["notes:write"]);
  });

  test("blocks submission when zero resources exist or caller is read-only", () => {
    expect(
      validateGrantSubmission({
        canWrite: false,
        resources: RESOURCES,
        agentId: "agt_1",
        accountId: "acc_1",
        resourceIdentifier: RESOURCES[0]!.identifier,
        scopes: ["tools:read"],
      }),
    ).toEqual({ ok: false, reason: "read_only" });

    expect(
      validateGrantSubmission({
        canWrite: true,
        resources: [],
        agentId: "agt_1",
        accountId: "acc_1",
        resourceIdentifier: "",
        scopes: [],
      }),
    ).toEqual({ ok: false, reason: "no_resources" });

    expect(
      validateGrantSubmission({
        canWrite: true,
        resources: RESOURCES,
        agentId: "agt_1",
        accountId: "acc_1",
        resourceIdentifier: "https://unregistered.example",
        scopes: ["tools:read"],
      }),
    ).toEqual({ ok: false, reason: "unknown_resource" });
  });

  test("validates registered resource and strips foreign scopes", () => {
    const result = validateGrantSubmission({
      canWrite: true,
      resources: RESOURCES,
      agentId: "agt_1",
      accountId: "acc_1",
      resourceIdentifier: "https://notes.example.com",
      scopes: ["tools:read", "notes:write"],
    });
    expect(result).toEqual({
      ok: true,
      resource: RESOURCES[1]!,
      scopes: ["notes:write"],
    });
  });
});
