/**
 * Tool-level authorization with Cedar (docs/contracts/m0.md §9, R6-05).
 *
 * The scope check answers a coarse question: does the caller hold `tools:write`? That is the right
 * gate for "may this caller touch this server at all", and the wrong gate for "may this caller delete
 * *this* note". A scope string cannot express "can delete their own notes, not anyone else's", so
 * every deployment either over-grants or writes the distinction into application code.
 *
 * Cedar supplies the missing layer. A policy set names the tool (`action`), the caller
 * (`principal`), the thing being acted on (`resource`) and the request's facts (`context`), and the
 * engine decides. Three properties are enforced here rather than described:
 *
 *  1. **Default deny.** Cedar's own semantics: no matching `permit` means `deny`. A tool with no
 *     policy is refused, not allowed — an unlisted tool is an unconsidered tool.
 *
 *  2. **A policy set that does not parse throws at construction.** It must not degrade to "deny
 *     everything" quietly: that looks identical to a working-but-restrictive deployment, and the
 *     operator would only find out from user complaints. A broken policy set is a broken
 *     configuration and should stop the process that loaded it.
 *
 *  3. **An evaluation error is a denial.** Unlike a parse error, an error *during* evaluation can be
 *     request-specific (an attribute of the wrong type for this principal). Failing that one request
 *     closed and reporting it is correct; failing the process is not. `onError` is how it becomes
 *     visible instead of silent.
 */

import { preparsePolicySet, statefulIsAuthorized } from "@cedar-policy/cedar-wasm/nodejs";

/** What the guard tells the authorizer about one tool call. */
export interface ToolPolicyQuery {
  /** The tool name, used as the Cedar `action` id. */
  readonly tool: string;
  /** The caller. `id` is the account (`acc_…`) or agent (`agt_…`) typed id. */
  readonly principal: { readonly type: string; readonly id: string };
  /** What is being acted on. Defaults to the tool itself. */
  readonly resource?: { readonly type: string; readonly id: string };
  /** Request facts Cedar policies may read. Values must be JSON-representable. */
  readonly context?: Readonly<Record<string, unknown>>;
}

/** `allow` or `deny`. There is deliberately no third state: an unknown outcome is a denial. */
export type ToolPolicyDecision = "allow" | "deny";

/**
 * Anything that can decide a tool call. The guard depends on this shape, not on {@link CedarToolPolicy},
 * so a remote or stubbed authorizer fits without the guard knowing about Cedar.
 */
export interface ToolPolicyAuthorizer {
  authorize(query: ToolPolicyQuery): ToolPolicyDecision | Promise<ToolPolicyDecision>;
}

/** Options for {@link CedarToolPolicy}. */
export interface CedarToolPolicyOptions {
  /** The Cedar policy set, in Cedar's textual syntax. */
  readonly policies: string;
  /**
   * Optional Cedar schema (JSON form). Supplying one enables request validation — a policy that
   * references an attribute the schema does not define then fails at request time rather than
   * silently evaluating to `false`.
   */
  readonly schema?: unknown;
  /** Resource entity type. Defaults to `Tool`. */
  readonly resourceType?: string;
  /** Called with a message whenever an evaluation error is turned into a denial. */
  readonly onError?: (message: string) => void;
}

/**
 * A Cedar-backed {@link ToolPolicyAuthorizer}.
 *
 * The policy set is parsed **once**, at construction, and each call reuses the parsed form. Parsing
 * per request would put a full policy-set parse in the hot path of every tool call for no benefit:
 * the policy set does not change between requests.
 */
export class CedarToolPolicy implements ToolPolicyAuthorizer {
  private readonly policySetId: string;
  private readonly resourceType: string;
  private readonly schema: unknown;
  private readonly onError: ((message: string) => void) | undefined;

  constructor(options: CedarToolPolicyOptions) {
    this.resourceType = options.resourceType ?? "Tool";
    this.schema = options.schema;
    this.onError = options.onError;
    // One id per instance: the engine keys preparsed sets by name, so a shared constant would make
    // two differently-configured authorizers collide.
    this.policySetId = `monaca-tool-policy-${CedarToolPolicy.nextId++}`;

    const parsed = preparsePolicySet(this.policySetId, { staticPolicies: options.policies });
    if (parsed.type === "failure") {
      // Thrown, not swallowed: see the module comment. A deployment whose policy set does not parse
      // must not start and then deny everything as if that were intended behaviour.
      throw new Error(
        `Cedar policy set failed to parse: ${parsed.errors.map((error) => error.message).join("; ")}`,
      );
    }
  }

  private static nextId = 1;

  /** The action entity uid for a tool, in the form Cedar requires. */
  private actionUid(tool: string): { type: string; id: string } {
    return { type: "Action", id: tool };
  }

  authorize(query: ToolPolicyQuery): ToolPolicyDecision {
    const resource = query.resource ?? { type: this.resourceType, id: query.tool };
    try {
      const answer = statefulIsAuthorized({
        // The guard knows whether the token names an Agent or an Account. Substituting the
        // configured default here would evaluate every ordinary user token as an Agent and make
        // `principal is Account` policies unenforceable.
        principal: { type: query.principal.type, id: query.principal.id },
        action: this.actionUid(query.tool),
        resource,
        context: (query.context ?? {}) as never,
        // Cedar's stateful entry point requires an explicit entity store. Monaca passes no entity
        // data yet: policies read the principal/resource ids and the request context, which is
        // enough to express tool-level rules. Supplying entities would let policies traverse
        // relationships (`principal in Role::"admins"`) — that is a deliberate next step, not an
        // oversight, because entity data would have to come from the server per request.
        entities: [],
        preparsedPolicySetId: this.policySetId,
        ...(this.schema === undefined ? {} : { schema: this.schema as never }),
      });
      if (answer.type === "failure") {
        // Request-specific: fail this call closed and say why.
        const message = answer.errors.map((error) => error.message).join("; ");
        this.onError?.(`Cedar evaluation failed for tool \`${query.tool}\`: ${message}`);
        return "deny";
      }
      return answer.response.decision === "allow" ? "allow" : "deny";
    } catch (error) {
      // The wasm boundary throws on a malformed call (for example a context value Cedar cannot
      // represent). Same rule: this request is denied, and the reason is reported.
      this.onError?.(`Cedar threw for tool \`${query.tool}\`: ${String(error)}`);
      return "deny";
    }
  }
}

/**
 * Build an authorizer from a policy set. Convenience for the common case where the type defaults
 * apply.
 */
export function cedarToolPolicy(options: CedarToolPolicyOptions): CedarToolPolicy {
  return new CedarToolPolicy(options);
}
