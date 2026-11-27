import type { ApiResource } from "@/api/types";

export function defaultResourceIdentifier(resources: readonly ApiResource[]): string {
  return resources[0]?.identifier ?? "";
}

export function resolveSelectedResource(
  resources: readonly ApiResource[],
  identifier: string,
): ApiResource | null {
  if (!identifier) return null;
  return resources.find((resource) => resource.identifier === identifier) ?? null;
}

export function syncScopesForResource(
  resource: ApiResource | null,
  currentScopes: readonly string[],
): string[] {
  if (!resource || resource.scopes.length === 0) return [];
  const valid = currentScopes.filter((scope) => resource.scopes.includes(scope));
  return valid.length > 0 ? valid : resource.scopes.slice(0, 1);
}

export type GrantValidationResult =
  | { ok: true; resource: ApiResource; scopes: string[] }
  | {
      ok: false;
      reason:
        | "read_only"
        | "no_resources"
        | "missing_agent"
        | "missing_account"
        | "unknown_resource"
        | "no_scopes";
    };

export function validateGrantSubmission(input: {
  canWrite: boolean;
  resources: readonly ApiResource[];
  agentId: string;
  accountId: string;
  resourceIdentifier: string;
  scopes: readonly string[];
}): GrantValidationResult {
  if (!input.canWrite) return { ok: false, reason: "read_only" };
  if (input.resources.length === 0) return { ok: false, reason: "no_resources" };
  if (!input.agentId) return { ok: false, reason: "missing_agent" };
  if (!input.accountId) return { ok: false, reason: "missing_account" };

  const resource = resolveSelectedResource(input.resources, input.resourceIdentifier);
  if (!resource) return { ok: false, reason: "unknown_resource" };

  const scopes = input.scopes.filter((scope) =>
    resource.scopes.length === 0 ? false : resource.scopes.includes(scope),
  );
  if (scopes.length === 0) return { ok: false, reason: "no_scopes" };

  return { ok: true, resource, scopes };
}
