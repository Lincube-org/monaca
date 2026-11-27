import type { ListTenantAuditQuery, ManagementTier } from "@/api/types";

export type AuditScope = "org" | "tenant";

export interface TenantAuditFilterDraft {
  action: string;
  action_prefix: string;
  actor: string;
  subject: string;
  from: string;
  to: string;
}

export const EMPTY_TENANT_AUDIT_FILTERS: TenantAuditFilterDraft = {
  action: "",
  action_prefix: "",
  actor: "",
  subject: "",
  from: "",
  to: "",
};

export type TenantAuditQueryBuildResult =
  | { ok: true; query: ListTenantAuditQuery }
  | {
      ok: false;
      error: "invalid_from" | "invalid_to" | "inverted_window" | "filter_too_long";
      field?: "action" | "action_prefix" | "actor" | "subject";
    };

export function normalizeOptionalTimestamp(raw: string): { value?: string; error?: "invalid" } {
  const trimmed = raw.trim();
  if (trimmed === "") return {};
  const parsed = Date.parse(trimmed);
  if (Number.isNaN(parsed)) {
    return { error: "invalid" };
  }
  return { value: new Date(parsed).toISOString() };
}

export function buildTenantAuditQuery(
  draft: TenantAuditFilterDraft,
  limit = 50,
): TenantAuditQueryBuildResult {
  const textFields = [
    ["action", draft.action],
    ["action_prefix", draft.action_prefix],
    ["actor", draft.actor],
    ["subject", draft.subject],
  ] as const;

  const normalizedText: Partial<Record<"action" | "action_prefix" | "actor" | "subject", string>> = {};
  for (const [field, raw] of textFields) {
    const trimmed = raw.trim();
    if (trimmed === "") continue;
    if ([...trimmed].length > 200) {
      return { ok: false, error: "filter_too_long", field };
    }
    normalizedText[field] = trimmed;
  }

  const fromParsed = normalizeOptionalTimestamp(draft.from);
  if (fromParsed.error) return { ok: false, error: "invalid_from" };

  const toParsed = normalizeOptionalTimestamp(draft.to);
  if (toParsed.error) return { ok: false, error: "invalid_to" };

  if (
    fromParsed.value !== undefined &&
    toParsed.value !== undefined &&
    Date.parse(fromParsed.value) >= Date.parse(toParsed.value)
  ) {
    return { ok: false, error: "inverted_window" };
  }

  return {
    ok: true,
    query: {
      limit: Math.max(1, Math.min(Math.trunc(limit), 200)),
      ...normalizedText,
      ...(fromParsed.value !== undefined ? { from: fromParsed.value } : {}),
      ...(toParsed.value !== undefined ? { to: toParsed.value } : {}),
    },
  };
}

export function hasActiveTenantFilters(query: ListTenantAuditQuery): boolean {
  return Boolean(
    query.action ||
      query.action_prefix ||
      query.actor ||
      query.subject ||
      query.from ||
      query.to,
  );
}

export function canReadManagement(tier?: ManagementTier): boolean {
  return tier === "read" || tier === "write" || tier === "full";
}

export function canWriteManagement(tier?: ManagementTier): boolean {
  return tier === "write" || tier === "full";
}
