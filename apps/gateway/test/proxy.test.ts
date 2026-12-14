import { describe, expect, test } from "bun:test";
import { isSafeProxyPath } from "../src/proxy.ts";

describe("proxy path validation", () => {
  test("accepts ordinary and safely encoded path segments", () => {
    expect(isSafeProxyPath("/v1/clients/cli_01h455vb4pex5vsknk084sn02q")).toBe(true);
    expect(isSafeProxyPath("/t/demo/interaction/int_01h455vb4pex5vsknk084sn02q/sign-in")).toBe(true);
    expect(isSafeProxyPath("/bff/api/orgs/acme%20engineering")).toBe(true);
  });

  test("rejects encoded separators and dot segments through repeated encoding", () => {
    expect(isSafeProxyPath("/v1/..%5C..%5Cmetrics")).toBe(false);
    expect(isSafeProxyPath("/bff/api/..%5C..%5Cinternal%5Cmail")).toBe(false);
    expect(isSafeProxyPath("/v1/%2e%2e/metrics")).toBe(false);
    expect(isSafeProxyPath("/v1/%252e%252e%255cmetrics")).toBe(false);
    expect(isSafeProxyPath("/v1/%2fmetrics")).toBe(false);
    expect(isSafeProxyPath("/v1/%ZZ")).toBe(false);
  });
});
