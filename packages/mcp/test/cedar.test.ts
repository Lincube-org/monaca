import { createRequire } from "node:module";
import { describe, expect, test } from "bun:test";
import { cedarToolPolicy, CedarToolPolicy } from "../src/cedar.ts";

const require = createRequire(import.meta.url);
const nativeAvailable = (() => {
  try {
    const core: unknown = require("@monaca/core");
    return (
      core !== null &&
      typeof core === "object" &&
      "Authorizer" in core &&
      typeof core.Authorizer === "function"
    );
  } catch {
    return false;
  }
})();

/** A policy set that permits `list_notes` and refuses everything else, for the default-deny tests. */
const LIST_ONLY = `permit(principal, action == Action::"list_notes", resource);`;

 describe.if(nativeAvailable)("CedarToolPolicy: the native canonical engine decides per tool", () => {
  test("a permitted tool is allowed", () => {
    const policy = cedarToolPolicy({ policies: LIST_ONLY });
    expect(policy.authorize({ tool: "list_notes", principal: { type: "Agent", id: "agt_1" } })).toBe("allow");
  });

  // The entity type in the query is the caller's real type: a guard that verified an ordinary
  // access token says Account, and a policy that only permits Accounts must see it.
  test("an Account principal is evaluated as an Account, not as the default Agent", () => {
    const policy = cedarToolPolicy({
      policies: `permit(principal is Account, action == Action::"list_notes", resource);`,
    });
    expect(policy.authorize({ tool: "list_notes", principal: { type: "Account", id: "acc_1" } })).toBe("allow");
    expect(policy.authorize({ tool: "list_notes", principal: { type: "Agent", id: "agt_1" } })).toBe("deny");
  });

  // Cedar's default deny is the whole safety property: an unlisted tool is an unconsidered tool.
  test("a tool with no matching permit is denied", () => {
    const policy = cedarToolPolicy({ policies: LIST_ONLY });
    expect(policy.authorize({ tool: "delete_note", principal: { type: "Agent", id: "agt_1" } })).toBe("deny");
  });

  test("an empty policy set denies everything", () => {
    const policy = cedarToolPolicy({ policies: "" });
    expect(policy.authorize({ tool: "list_notes", principal: { type: "Agent", id: "agt_1" } })).toBe("deny");
  });

  // The distinction the scope check cannot express: same tool, different caller.
  test("the same tool is allowed for one principal and denied for another", () => {
    const policy = cedarToolPolicy({
      policies: `permit(principal == Agent::"agt_allowed", action == Action::"delete_note", resource);`,
    });
    expect(policy.authorize({ tool: "delete_note", principal: { type: "Agent", id: "agt_allowed" } })).toBe("allow");
    expect(policy.authorize({ tool: "delete_note", principal: { type: "Agent", id: "agt_other" } })).toBe("deny");
  });

  // The requirement's motivating example: "can delete their own notes, not anyone else's". A scope
  // string cannot express this — the same tool, the same caller, two answers depending on the note.
  //
  // Cedar 4 has no `principal.id` operator, so the caller's identity travels in the context as
  // `principal_id` (the guard fills it from the verified token, never from the request). That makes
  // the comparison available without entity data.
  test("the same tool is permitted for the owner of a note and refused for anyone else", () => {
    const policy = cedarToolPolicy({
      policies: `permit(principal, action == Action::"delete_note", resource)
                 when { context.resource_owner == context.principal_id };`,
    });
    const query = (owner: string) => ({
      tool: "delete_note",
      principal: { type: "Agent", id: "agt_1" },
      resource: { type: "Tool", id: "delete_note" },
      context: { resource_owner: owner, principal_id: "agt_1" },
    });
    expect(policy.authorize(query("agt_1"))).toBe("allow");
    expect(policy.authorize(query("agt_2"))).toBe("deny");
  });

  // Context is how a policy reads facts the token carries.
  test("a policy can require a context attribute the caller supplies", () => {
    const policy = cedarToolPolicy({
      policies: `permit(principal, action == Action::"delete_note", resource) when { context.org == "acme" };`,
    });
    expect(
      policy.authorize({ tool: "delete_note", principal: { type: "Agent", id: "a" }, context: { org: "acme" } }),
    ).toBe("allow");
    expect(
      policy.authorize({ tool: "delete_note", principal: { type: "Agent", id: "a" }, context: { org: "other" } }),
    ).toBe("deny");
    // Absent attribute: the `when` clause is false, so deny — not an error.
    expect(policy.authorize({ tool: "delete_note", principal: { type: "Agent", id: "a" } })).toBe("deny");
  });

  test("a forbid overrides a permit, which is what makes exceptions expressible", () => {
    const policy = cedarToolPolicy({
      policies: [
        `permit(principal, action == Action::"delete_note", resource);`,
        `forbid(principal, action == Action::"delete_note", resource) when { context.scope.contains("tools:read-only") };`,
      ].join("\n"),
    });
    expect(policy.authorize({ tool: "delete_note", principal: { type: "Agent", id: "a" } })).toBe("allow");
    expect(
      policy.authorize({
        tool: "delete_note",
        principal: { type: "Agent", id: "a" },
        context: { scope: ["tools:read-only"] },
      }),
    ).toBe("deny");
  });
});

 describe.if(nativeAvailable)("CedarToolPolicy: configuration failures are loud", () => {
  // A policy set that does not parse must stop the deployment, not silently deny everything: the two
  // are indistinguishable from the outside, and only one of them is a mistake.
  test("an unparseable policy set throws at construction", () => {
    expect(() => new CedarToolPolicy({ policies: "this is not cedar" })).toThrow(/failed to parse/i);
  });

  test("a policy referencing an undefined action parses, because the schema is optional", () => {
    // Without a schema Cedar accepts the policy text; the action simply never matches. That is
    // default deny, not a configuration error — and it is why supplying a schema is recommended.
    const policy = cedarToolPolicy({ policies: `permit(principal, action == Action::"ghost", resource);` });
    expect(policy.authorize({ tool: "ghost", principal: { type: "Agent", id: "a" } })).toBe("allow");
  });

  // An evaluation error is request-specific, so it denies that request and reports, rather than
  // throwing out of the guard.
  test("an evaluation error denies the request and reports it", () => {
    const errors: string[] = [];
    const policy = cedarToolPolicy({
      policies: `permit(principal, action == Action::"delete_note", resource) when { context.org == "acme" };`,
      // A schema that says `org` is an integer, while the caller supplies a string: the engine
      // rejects the request instead of quietly evaluating to false.
      schema: {
        Monaca: {
          entityTypes: {
            Agent: { shape: { type: "Record", attributes: {} }, memberOfTypes: [] },
            Tool: { shape: { type: "Record", attributes: {} }, memberOfTypes: [] },
          },
          actions: {
            delete_note: {
              appliesTo: {
                principalTypes: ["Agent"],
                resourceTypes: ["Tool"],
                context: { type: "Record", attributes: { org: { type: "Long" } } },
              },
            },
          },
        },
      },
      onError: (message) => errors.push(message),
    });
    const decision = policy.authorize({
      tool: "delete_note",
      principal: { type: "Agent", id: "a" },
      context: { org: "acme" },
    });
    expect(decision).toBe("deny");
    expect(errors.length).toBe(1);
    expect(errors[0]).toContain("delete_note");
  });
});

 describe.if(nativeAvailable)("CedarToolPolicy: two instances do not collide", () => {
  // The engine keys preparsed sets by id, so a shared constant id would make one authorizer answer
  // with another's policies — a security bug that would look like flaky behaviour.
  test("two policy sets with different rules answer independently", () => {
    const allowAll = cedarToolPolicy({ policies: `permit(principal, action, resource);` });
    const denyAll = cedarToolPolicy({ policies: "" });
    expect(allowAll.authorize({ tool: "delete_note", principal: { type: "Agent", id: "a" } })).toBe("allow");
    expect(denyAll.authorize({ tool: "delete_note", principal: { type: "Agent", id: "a" } })).toBe("deny");
    // And the first still answers correctly after the second was constructed.
    expect(allowAll.authorize({ tool: "delete_note", principal: { type: "Agent", id: "a" } })).toBe("allow");
  });
});
