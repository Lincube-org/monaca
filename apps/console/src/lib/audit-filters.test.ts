import { describe, expect, test } from "bun:test";

import {
  EMPTY_TENANT_AUDIT_FILTERS,
  buildTenantAuditQuery,
  canReadManagement,
  canWriteManagement,
  hasActiveTenantFilters,
  normalizeOptionalTimestamp,
} from "./audit-filters";

describe("audit-filters", () => {
  test("empty draft builds a clean query with bounded limit", () => {
    const res = buildTenantAuditQuery(EMPTY_TENANT_AUDIT_FILTERS, 999);
    expect(res).toEqual({
      ok: true,
      query: { limit: 200 },
    });
    if (res.ok) {
      expect(hasActiveTenantFilters(res.query)).toBe(false);
    }
  });

  test("trims filter fields and converts valid timestamps to ISO RFC 3339", () => {
    const res = buildTenantAuditQuery({
      action: " account.created ",
      action_prefix: " account. ",
      actor: " acc_01 ",
      subject: " account ",
      from: "2026-11-27T00:00:00Z",
      to: "2026-11-28T00:00:00Z",
    });
    expect(res).toEqual({
      ok: true,
      query: {
        limit: 50,
        action: "account.created",
        action_prefix: "account.",
        actor: "acc_01",
        subject: "account",
        from: "2026-11-27T00:00:00.000Z",
        to: "2026-11-28T00:00:00.000Z",
      },
    });
    if (res.ok) {
      expect(hasActiveTenantFilters(res.query)).toBe(true);
    }
  });

  test("rejects filter strings longer than 200 characters", () => {
    const res = buildTenantAuditQuery({
      ...EMPTY_TENANT_AUDIT_FILTERS,
      subject: "x".repeat(201),
    });
    expect(res).toEqual({ ok: false, error: "filter_too_long", field: "subject" });
  });

  test("rejects invalid from/to timestamps and inverted time windows", () => {
    expect(normalizeOptionalTimestamp("not-a-date")).toEqual({ error: "invalid" });
    expect(
      buildTenantAuditQuery({
        ...EMPTY_TENANT_AUDIT_FILTERS,
        from: "bad-time",
      }),
    ).toEqual({ ok: false, error: "invalid_from" });

    expect(
      buildTenantAuditQuery({
        ...EMPTY_TENANT_AUDIT_FILTERS,
        to: "bad-time",
      }),
    ).toEqual({ ok: false, error: "invalid_to" });

    expect(
      buildTenantAuditQuery({
        ...EMPTY_TENANT_AUDIT_FILTERS,
        from: "2026-11-28T00:00:00Z",
        to: "2026-11-28T00:00:00Z",
      }),
    ).toEqual({ ok: false, error: "inverted_window" });
  });

  test("management tier helpers separate read-only from write-capable sessions", () => {
    expect(canReadManagement("none")).toBe(false);
    expect(canReadManagement("read")).toBe(true);
    expect(canReadManagement("write")).toBe(true);
    expect(canReadManagement("full")).toBe(true);

    expect(canWriteManagement("none")).toBe(false);
    expect(canWriteManagement("read")).toBe(false);
    expect(canWriteManagement("write")).toBe(true);
    expect(canWriteManagement("full")).toBe(true);
  });
});
