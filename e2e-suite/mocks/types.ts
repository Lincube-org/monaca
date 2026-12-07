export type MockName =
  | "china-social"
  | "china-messaging"
  | "kms-vault"
  | "ldap"
  | "otlp"
  | "receivers";

export const DEFAULT_MOCK_PORTS: Record<MockName, number> & { ldapControl: number } = {
  "china-social": 38510,
  "china-messaging": 38520,
  "kms-vault": 38530,
  ldap: 38540,
  ldapControl: 38541,
  otlp: 38550,
  receivers: 38560,
};

export interface MockRequestRecord {
  id: string;
  receivedAt: string;
  method: string;
  path: string;
  query: Record<string, string>;
  headers: Record<string, string>;
  body: unknown;
  verified?: boolean;
  meta?: Record<string, unknown>;
}

export interface MockStartOptions {
  port?: number;
  controlPort?: number;
}

export interface MockHandle {
  name: MockName;
  baseUrl: string;
  port: number;
  controlUrl?: string;
  controlPort?: number;
  stop(): Promise<void>;
  reset(): Promise<void>;
  requests(filter?: { limit?: number; provider?: string; action?: string }): Promise<MockRequestRecord[]>;
  setScenario(scenario: Record<string, unknown>): Promise<void>;
}

export function headersToRecord(headers: Headers): Record<string, string> {
  const out: Record<string, string> = {};
  headers.forEach((value, key) => {
    out[key.toLowerCase()] = value;
  });
  return out;
}

export function queryToRecord(url: URL): Record<string, string> {
  const out: Record<string, string> = {};
  url.searchParams.forEach((value, key) => {
    out[key] = value;
  });
  return out;
}

export function jsonResponse(data: unknown, status = 200, extraHeaders?: Record<string, string>): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      ...extraHeaders,
    },
  });
}

export function filterRequests(
  items: MockRequestRecord[],
  filter?: { limit?: number; provider?: string; action?: string },
): MockRequestRecord[] {
  let out = items;
  if (filter?.provider) {
    const p = filter.provider;
    out = out.filter((r) => r.meta?.provider === p);
  }
  if (filter?.action) {
    const a = filter.action;
    out = out.filter((r) => r.meta?.action === a);
  }
  if (filter?.limit !== undefined && filter.limit > 0 && out.length > filter.limit) {
    out = out.slice(out.length - filter.limit);
  }
  return out;
}
