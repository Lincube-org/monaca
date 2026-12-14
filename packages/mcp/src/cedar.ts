import { createRequire } from "node:module";

/** Canonical policy request shared with monaca-policy and @monaca/core. */
export interface PolicyEntity {
  readonly type: string;
  readonly id: string;
}

export interface PolicyRequest {
  readonly principal: PolicyEntity;
  readonly action: PolicyEntity;
  readonly resource: PolicyEntity;
  readonly context: Readonly<Record<string, unknown>>;
}

/** What the guard tells the authorizer about one tool call. */
export interface ToolPolicyQuery {
  readonly tool: string;
  readonly principal: PolicyEntity;
  readonly resource?: PolicyEntity;
  readonly context?: Readonly<Record<string, unknown>>;
}

export type ToolPolicyDecision = "allow" | "deny";

export interface ToolPolicyAuthorizer {
  authorize(query: ToolPolicyQuery): ToolPolicyDecision | Promise<ToolPolicyDecision>;
}

export interface CedarToolPolicyOptions {
  /** Cedar policy text. It is parsed by the canonical native evaluator. */
  readonly policies: string;
  readonly resourceType?: string;
  /** Explicit authorizer injection for tests or a policy service adapter. */
  readonly authorizer?: ToolPolicyAuthorizer;
  readonly onError?: (message: string) => void;
}

type NativeAuthorizer = new (policies: string) => {
  authorize(requestJson: string): ToolPolicyDecision;
};

/** Load @monaca/core only when a native authorizer is requested. */
function loadNativeAuthorizer(): NativeAuthorizer {
  try {
    const require = createRequire(import.meta.url);
    const core: unknown = require("@monaca/core");
    if (
      core === null ||
      typeof core !== "object" ||
      !("Authorizer" in core) ||
      typeof core.Authorizer !== "function"
    ) {
      throw new Error("@monaca/core does not export Authorizer; rebuild the native binding");
    }
    return core.Authorizer as NativeAuthorizer;
  } catch (error) {
    throw new Error(`canonical policy authorizer unavailable: ${String(error)}`, { cause: error });
  }
}

/**
 * Native-backed canonical Cedar authorizer. There is intentionally no wasm or permissive fallback:
 * a missing native binding is a deployment error, while a request evaluation failure is denied and
 * reported through onError.
 */
export class CedarToolPolicy implements ToolPolicyAuthorizer {
  private readonly resourceType: string;
  private readonly onError: ((message: string) => void) | undefined;
  private readonly injected: ToolPolicyAuthorizer | undefined;
  private readonly native: { authorize(requestJson: string): ToolPolicyDecision } | undefined;

  constructor(options: CedarToolPolicyOptions) {
    this.resourceType = options.resourceType ?? "Tool";
    this.onError = options.onError;
    this.injected = options.authorizer;
    if (!this.injected) {
      const Authorizer = loadNativeAuthorizer();
      this.native = new Authorizer(options.policies);
    }
  }

  authorize(query: ToolPolicyQuery): ToolPolicyDecision | Promise<ToolPolicyDecision> {
    const resource = query.resource ?? { type: this.resourceType, id: query.tool };
    const request: PolicyRequest = {
      principal: query.principal,
      action: { type: "Action", id: query.tool },
      resource,
      context: query.context ?? {},
    };
    try {
      const answer = this.injected
        ? this.injected.authorize(query)
        : this.native!.authorize(JSON.stringify(request));
      if (answer instanceof Promise) {
        return answer.catch((error) => {
          this.onError?.(`Cedar evaluation failed for tool \`${query.tool}\`: ${String(error)}`);
          return "deny";
        }) as Promise<ToolPolicyDecision>;
      }
      return answer === "allow" ? "allow" : "deny";
    } catch (error) {
      this.onError?.(`Cedar evaluation failed for tool \`${query.tool}\`: ${String(error)}`);
      return "deny";
    }
  }
}

export function cedarToolPolicy(options: CedarToolPolicyOptions): CedarToolPolicy {
  return new CedarToolPolicy(options);
}
