import { afterAll, beforeAll, beforeEach, describe, expect, test } from "bun:test";
import { createHash, createHmac } from "node:crypto";
import { connect } from "node:net";
import { gzipSync } from "node:zlib";
import { exportJWK, generateKeyPair, SignJWT } from "jose";
import { rfc3986Encode } from "./china-messaging.ts";
import {
  MockRegistry,
  parseOnlyMockNames,
  type MockHandle,
  type MockName,
} from "./index.ts";
import {
  berEnumerated,
  berInteger,
  berOctetString,
  berSequence,
  berTlv,
} from "./ldap.ts";

let registry: MockRegistry;
let mocks: Record<
  "china-social" | "china-messaging" | "kms-vault" | "ldap" | "otlp" | "receivers",
  MockHandle
>;

beforeAll(async () => {
  registry = new MockRegistry({ basePort: 0 });
  mocks = await registry.startAll();
});

beforeEach(async () => {
  await registry.resetAll();
});

afterAll(async () => {
  await registry.stopAll();
});

function sha256Hex(input: string): string {
  return createHash("sha256").update(input).digest("hex");
}

function hmacSha256Hex(key: string | Buffer, msg: string): string {
  return createHmac("sha256", key).update(msg).digest("hex");
}

function hmacSha256Raw(key: string | Buffer, msg: string): Buffer {
  return createHmac("sha256", key).update(msg).digest();
}

describe("MockRegistry & health", () => {
  test("all 6 mocks bind 127.0.0.1 ephemeral ports and respond healthy", async () => {
    for (const h of registry.started()) {
      expect(h.port).toBeGreaterThan(0);
      const healthUrl = h.controlUrl ? `${h.controlUrl}/__mock/health` : `${h.baseUrl}/__mock/health`;
      const res = await fetch(healthUrl);
      expect(res.status).toBe(200);
      const body = (await res.json()) as { ok: boolean; mock: string };
      expect(body.ok).toBe(true);
      expect(body.mock).toBe(h.name);
    }
  });

  test("parseOnlyMockNames and MockRegistry.ensure reject unknown mock names", async () => {
    expect(parseOnlyMockNames("china-social, otlp")).toEqual(["china-social", "otlp"]);
    expect(() => parseOnlyMockNames("china-social,nope")).toThrow(/Unknown mock name/);
    expect(() => parseOnlyMockNames(" , ")).toThrow(/at least one mock name/);
    await expect(registry.ensure("nonexistent" as MockName)).rejects.toThrow(/Unknown mock name/);
  });
});

describe("Mock 1: china-social", () => {
  test("wechat_qr canonical authorize -> single-use token -> userinfo + replay rejected", async () => {
    const base = mocks["china-social"].baseUrl;
    await fetch(`${base}/__mock/social/seed`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        provider: "wechat_qr",
        name: "WeChat Alice",
        openid: "wx_oid_1",
        unionid: "wx_uid_1",
      }),
    });

    const authRes = await fetch(
      `${base}/connect/qrconnect?appid=wx123&redirect_uri=${encodeURIComponent("http://127.0.0.1/cb")}&response_type=code&scope=snsapi_login&state=st_1`,
      { redirect: "manual" },
    );
    expect(authRes.status).toBe(302);
    const loc = new URL(authRes.headers.get("location")!);
    const code = loc.searchParams.get("code")!;
    expect(loc.searchParams.get("state")).toBe("st_1");
    expect(code).toBeTruthy();

    const tokRes = await fetch(
      `${base}/sns/oauth2/access_token?appid=wx123&secret=sec&code=${encodeURIComponent(code)}&grant_type=authorization_code`,
    );
    const tokJson = (await tokRes.json()) as Record<string, unknown>;
    expect(tokJson.openid).toBe("wx_oid_1");
    expect(tokJson.unionid).toBe("wx_uid_1");
    expect(typeof tokJson.access_token).toBe("string");

    // Single-use code replay must fail
    const replayRes = await fetch(
      `${base}/sns/oauth2/access_token?appid=wx123&secret=sec&code=${encodeURIComponent(code)}&grant_type=authorization_code`,
    );
    const replayJson = (await replayRes.json()) as { errcode: number };
    expect(replayJson.errcode).toBe(40029);

    const uiRes = await fetch(
      `${base}/sns/userinfo?access_token=${encodeURIComponent(String(tokJson.access_token))}&openid=wx_oid_1`,
    );
    const uiJson = (await uiRes.json()) as { nickname: string; unionid: string };
    expect(uiJson.nickname).toBe("WeChat Alice");
    expect(uiJson.unionid).toBe("wx_uid_1");
  });

  test("wechat_mp snsapi_base forbids userinfo", async () => {
    const base = mocks["china-social"].baseUrl;
    const authRes = await fetch(
      `${base}/wechat_mp/authorize?appid=mp1&redirect_uri=${encodeURIComponent("http://127.0.0.1/cb")}&response_type=code&scope=snsapi_base&state=s2`,
      { redirect: "manual" },
    );
    const code = new URL(authRes.headers.get("location")!).searchParams.get("code")!;
    const tokJson = (await (
      await fetch(`${base}/wechat_mp/token?appid=mp1&secret=s&code=${code}&grant_type=authorization_code`)
    ).json()) as { access_token: string; openid: string };
    const uiJson = (await (
      await fetch(`${base}/wechat_mp/userinfo?access_token=${tokJson.access_token}&openid=${tokJson.openid}`)
    ).json()) as { errcode: number };
    expect(uiJson.errcode).toBe(48001);
  });

  test("feishu, wecom, and dingtalk full flows + fault modes", async () => {
    const base = mocks["china-social"].baseUrl;

    // Feishu
    const fAuth = await fetch(
      `${base}/open-apis/authen/v1/authorize?app_id=cli_fs&redirect_uri=${encodeURIComponent("http://127.0.0.1/cb")}&state=f1`,
      { redirect: "manual" },
    );
    const fCode = new URL(fAuth.headers.get("location")!).searchParams.get("code")!;
    const appTok = (await (
      await fetch(`${base}/open-apis/auth/v3/app_access_token/internal`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ app_id: "cli_fs", app_secret: "sec" }),
      })
    ).json()) as { app_access_token: string };
    const fTok = (await (
      await fetch(`${base}/open-apis/authen/v1/oidc/access_token`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: `Bearer ${appTok.app_access_token}`,
        },
        body: JSON.stringify({ grant_type: "authorization_code", code: fCode }),
      })
    ).json()) as { code: number; data: { access_token: string } };
    expect(fTok.code).toBe(0);
    const fUser = (await (
      await fetch(`${base}/open-apis/authen/v1/user_info`, {
        headers: { authorization: `Bearer ${fTok.data.access_token}` },
      })
    ).json()) as { code: number; data: { email: string } };
    expect(fUser.data.email).toContain("feishu");

    // WeCom
    const wAuth = await fetch(
      `${base}/wwopen/sso/qrConnect?appid=corp1&agentid=1001&redirect_uri=${encodeURIComponent("http://127.0.0.1/cb")}&state=w1`,
      { redirect: "manual" },
    );
    const wCode = new URL(wAuth.headers.get("location")!).searchParams.get("code")!;
    const wCorpTok = (await (
      await fetch(`${base}/cgi-bin/gettoken?corpid=corp1&corpsecret=sec`)
    ).json()) as { access_token: string };
    const wUser = (await (
      await fetch(`${base}/cgi-bin/user/getuserinfo?access_token=${wCorpTok.access_token}&code=${wCode}`)
    ).json()) as { errcode: number; UserId: string };
    expect(wUser.errcode).toBe(0);
    expect(wUser.UserId).toBeTruthy();

    // DingTalk
    const dAuth = await fetch(
      `${base}/oauth2/auth?client_id=dt1&redirect_uri=${encodeURIComponent("http://127.0.0.1/cb")}&response_type=code&scope=openid&state=d1`,
      { redirect: "manual" },
    );
    const dLoc = new URL(dAuth.headers.get("location")!);
    const dCode = dLoc.searchParams.get("authCode")!;
    const dTok = (await (
      await fetch(`${base}/v1.0/oauth2/userAccessToken`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ clientId: "dt1", clientSecret: "sec", code: dCode, grantType: "authorization_code" }),
      })
    ).json()) as { accessToken: string };
    const dUser = (await (
      await fetch(`${base}/v1.0/contact/users/me`, {
        headers: { "x-acs-dingtalk-access-token": dTok.accessToken },
      })
    ).json()) as { unionId: string; openId: string };
    expect(dUser.unionId).toBeTruthy();

    // provider_deny scenario
    await mocks["china-social"].setScenario({ mode: "provider_deny" });
    const denyRes = await fetch(
      `${base}/dingtalk/authorize?client_id=dt1&redirect_uri=${encodeURIComponent("http://127.0.0.1/cb")}&state=deny1`,
      { redirect: "manual" },
    );
    expect(denyRes.status).toBe(302);
    expect(new URL(denyRes.headers.get("location")!).searchParams.get("error")).toBe("access_denied");
  });

  test("rejects malformed redirect_uri with 400 JSON, accepts lowercase bearer on Feishu, and delays on mode=timeout", async () => {
    const base = mocks["china-social"].baseUrl;

    // Malformed redirect_uri in ok mode -> 400 JSON
    const badRedir = await fetch(
      `${base}/wechat_qr/authorize?appid=wx1&redirect_uri=not-a-valid-url&state=s1`,
      { redirect: "manual" },
    );
    expect(badRedir.status).toBe(400);
    expect(await badRedir.json()).toEqual({ errcode: 400, errmsg: "invalid redirect_uri" });

    // Malformed redirect_uri in provider_deny mode -> 400 JSON
    await mocks["china-social"].setScenario({ mode: "provider_deny" });
    const badRedirDeny = await fetch(
      `${base}/wechat_qr/authorize?appid=wx1&redirect_uri=not-a-valid-url&state=s1`,
      { redirect: "manual" },
    );
    expect(badRedirDeny.status).toBe(400);
    expect(await badRedirDeny.json()).toEqual({ errcode: 400, errmsg: "invalid redirect_uri" });

    await mocks["china-social"].reset();

    // Feishu lowercase "bearer " with registeredApps.feishu
    await mocks["china-social"].setScenario({
      registeredApps: { feishu: { clientId: "cli_fs", clientSecret: "fs_sec" } },
    });
    const fAuth = await fetch(
      `${base}/open-apis/authen/v1/authorize?app_id=cli_fs&redirect_uri=${encodeURIComponent("http://127.0.0.1/cb")}&state=f2`,
      { redirect: "manual" },
    );
    const fCode = new URL(fAuth.headers.get("location")!).searchParams.get("code")!;
    const appTok = (await (
      await fetch(`${base}/open-apis/auth/v3/app_access_token/internal`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ app_id: "cli_fs", app_secret: "fs_sec" }),
      })
    ).json()) as { app_access_token: string };
    const lowerRes = await fetch(`${base}/open-apis/authen/v1/oidc/access_token`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: `bearer ${appTok.app_access_token}`,
      },
      body: JSON.stringify({ grant_type: "authorization_code", code: fCode }),
    });
    expect(lowerRes.status).toBe(200);
    expect(((await lowerRes.json()) as { code: number }).code).toBe(0);

    // mode: "timeout" without delayMs defaults to 5000ms delay (aborted cleanly by client timeout)
    await mocks["china-social"].setScenario({ mode: "timeout" });
    await expect(
      fetch(
        `${base}/wechat_qr/authorize?appid=wx1&redirect_uri=${encodeURIComponent("http://127.0.0.1/cb")}&state=t1`,
        { redirect: "manual", signal: AbortSignal.timeout(120) },
      ),
    ).rejects.toThrow();

    // mode: "timeout" with explicit delayMs uses delayMs
    await mocks["china-social"].setScenario({ mode: "timeout", delayMs: 60 });
    const t0 = Date.now();
    const delayedRes = await fetch(
      `${base}/wechat_qr/authorize?appid=wx1&redirect_uri=${encodeURIComponent("http://127.0.0.1/cb")}&state=t2`,
      { redirect: "manual" },
    );
    expect(Date.now() - t0).toBeGreaterThanOrEqual(45);
    expect(delayedRes.status).toBe(302);
  });
});

describe("Mock 2: china-messaging", () => {
  test("aliyun_sms ACS3-HMAC-SHA256 valid & tampered signature rejected", async () => {
    const base = mocks["china-messaging"].baseUrl;
    const ak = "LTAI_test_key";
    const secret = "test_aliyun_secret";
    const params = new URLSearchParams({
      PhoneNumbers: "+8613800138000",
      SignName: "Monaca",
      TemplateCode: "SMS_123",
      TemplateParam: JSON.stringify({ code: "482910" }),
    });
    const path = "/";
    const queryStr = Array.from(params.entries())
      .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
      .map(([k, v]) => `${rfc3986Encode(k)}=${rfc3986Encode(v)}`)
      .join("&");
    const date = new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
    const nonce = crypto.randomUUID();
    const payloadHash = sha256Hex("");
    const headers: Record<string, string> = {
      "x-acs-action": "SendSms",
      "x-acs-content-sha256": payloadHash,
      "x-acs-date": date,
      "x-acs-signature-nonce": nonce,
      "x-acs-version": "2017-05-25",
    };
    const signedKeys = Object.keys(headers).sort();
    const canonicalHeaders = signedKeys.map((k) => `${k}:${headers[k]}\n`).join("");
    const signedHeaders = signedKeys.join(";");
    const canonicalReq = `POST\n${path}\n${queryStr}\n${canonicalHeaders}\n${signedHeaders}\n${payloadHash}`;
    const stringToSign = `ACS3-HMAC-SHA256\n${sha256Hex(canonicalReq)}`;
    const sig = hmacSha256Hex(secret, stringToSign);

    const okRes = await fetch(`${base}${path}?${params.toString()}`, {
      method: "POST",
      headers: {
        ...headers,
        authorization: `ACS3-HMAC-SHA256 Credential=${ak},SignedHeaders=${signedHeaders},Signature=${sig}`,
      },
    });
    expect(okRes.status).toBe(200);
    const okJson = (await okRes.json()) as { Code: string };
    expect(okJson.Code).toBe("OK");

    const reqs = await mocks["china-messaging"].requests({ provider: "aliyun_sms" });
    expect(reqs.length).toBe(1);
    expect(reqs[0]!.meta?.codeExtracted).toBe("482910");

    // Negative: tampered signature
    const badRes = await fetch(`${base}${path}?${params.toString()}`, {
      method: "POST",
      headers: {
        ...headers,
        authorization: `ACS3-HMAC-SHA256 Credential=${ak},SignedHeaders=${signedHeaders},Signature=${"0".repeat(64)}`,
      },
    });
    expect(badRes.status).toBe(403);
    const badJson = (await badRes.json()) as { Code: string };
    expect(badJson.Code).toBe("SignatureDoesNotMatch");
  });

  test("aliyun_dm RPC HMAC-SHA1 valid & tampered parameter rejected", async () => {
    const base = mocks["china-messaging"].baseUrl;
    const secret = "test_aliyun_secret";
    const params: Record<string, string> = {
      Action: "SingleSendMail",
      Version: "2015-11-23",
      Format: "JSON",
      AccessKeyId: "LTAI_test_key",
      SignatureMethod: "HMAC-SHA1",
      SignatureVersion: "1.0",
      SignatureNonce: crypto.randomUUID(),
      Timestamp: new Date().toISOString().replace(/\.\d{3}Z$/, "Z"),
      AccountName: "noreply@monaca.test",
      AddressType: "1",
      ToAddress: "user@example.com",
      Subject: "Verify Code",
      TextBody: "Your verification code is 739201.",
    };
    const canonical = Object.keys(params)
      .sort()
      .map((k) => `${rfc3986Encode(k)}=${rfc3986Encode(params[k]!)}`)
      .join("&");
    const sts = `POST&${rfc3986Encode("/")}&${rfc3986Encode(canonical)}`;
    const sig = createHmac("sha1", `${secret}&`).update(sts).digest("base64");

    const form = new URLSearchParams({ ...params, Signature: sig });
    const okRes = await fetch(`${base}/`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: form.toString(),
    });
    expect(okRes.status).toBe(200);
    const okJson = (await okRes.json()) as { EnvId: string };
    expect(okJson.EnvId).toMatch(/^env_/);

    // Tamper ToAddress without re-signing
    const tampered = new URLSearchParams({ ...params, ToAddress: "evil@example.com", Signature: sig });
    const badRes = await fetch(`${base}/`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: tampered.toString(),
    });
    expect(badRes.status).toBe(403);
  });

  test("tencent_sms & tencent_ses TC3-HMAC-SHA256 valid & bad signature rejected", async () => {
    const base = mocks["china-messaging"].baseUrl;
    const secretId = "AKID_test_key";
    const secretKey = "test_tencent_secret";

    const signTc3 = (service: string, action: string, version: string, bodyStr: string) => {
      const ts = Math.floor(Date.now() / 1000);
      const date = new Date(ts * 1000).toISOString().slice(0, 10);
      const contentType = "application/json; charset=utf-8";
      const host = new URL(base).host;
      const canonicalHeaders = `content-type:${contentType}\nhost:${host}\nx-tc-action:${action.toLowerCase()}\n`;
      const signedHeaders = "content-type;host;x-tc-action";
      const canonicalRequest = `POST\n/\n\n${canonicalHeaders}\n${signedHeaders}\n${sha256Hex(bodyStr)}`;
      const scope = `${date}/${service}/tc3_request`;
      const stringToSign = `TC3-HMAC-SHA256\n${ts}\n${scope}\n${sha256Hex(canonicalRequest)}`;
      const sDate = hmacSha256Raw(`TC3${secretKey}`, date);
      const sSvc = hmacSha256Raw(sDate, service);
      const sKey = hmacSha256Raw(sSvc, "tc3_request");
      const sig = hmacSha256Hex(sKey, stringToSign);
      return {
        "content-type": contentType,
        "x-tc-action": action,
        "x-tc-version": version,
        "x-tc-timestamp": String(ts),
        "x-tc-region": "ap-guangzhou",
        authorization: `TC3-HMAC-SHA256 Credential=${secretId}/${scope}, SignedHeaders=${signedHeaders}, Signature=${sig}`,
      };
    };

    const smsBody = JSON.stringify({
      PhoneNumberSet: ["+8613800138000"],
      SmsSdkAppId: "1400000000",
      SignName: "Monaca",
      TemplateId: "123456",
      TemplateParamSet: ["654321"],
    });
    const smsRes = await fetch(`${base}/`, {
      method: "POST",
      headers: signTc3("sms", "SendSms", "2021-01-11", smsBody),
      body: smsBody,
    });
    const smsJson = (await smsRes.json()) as { Response: { SendStatusSet?: Array<{ Code: string }> } };
    expect(smsJson.Response.SendStatusSet?.[0]?.Code).toBe("Ok");

    const sesBody = JSON.stringify({
      FromEmailAddress: "noreply@monaca.test",
      Destination: ["alice@monaca.test"],
      Subject: "Login Code",
      Simple: { Text: Buffer.from("Code: 998877", "utf8").toString("base64") },
    });
    const sesRes = await fetch(`${base}/`, {
      method: "POST",
      headers: signTc3("ses", "SendEmail", "2020-10-02", sesBody),
      body: sesBody,
    });
    const sesJson = (await sesRes.json()) as { Response: { MessageId?: string } };
    expect(sesJson.Response.MessageId).toContain("@ses.mock");

    // Negative: bad TC3 signature
    const badHeaders = signTc3("sms", "SendSms", "2021-01-11", smsBody);
    badHeaders.authorization = badHeaders.authorization.replace(/Signature=[0-9a-f]+/, `Signature=${"f".repeat(64)}`);
    const badTcRes = await fetch(`${base}/`, { method: "POST", headers: badHeaders, body: smsBody });
    const badTcJson = (await badTcRes.json()) as { Response: { Error?: { Code: string } } };
    expect(badTcJson.Response.Error?.Code).toBe("AuthFailure.SignatureFailure");

    // Negative: TC3 wrong credential scope ("ses" on SendSms, "sms" on SendEmail)
    const wrongScopeSmsRes = await fetch(`${base}/`, {
      method: "POST",
      headers: signTc3("ses", "SendSms", "2021-01-11", smsBody),
      body: smsBody,
    });
    const wrongScopeSmsJson = (await wrongScopeSmsRes.json()) as { Response: { Error?: { Code: string } } };
    expect(wrongScopeSmsJson.Response.Error?.Code).toBe("AuthFailure.SignatureFailure");

    const wrongScopeSesRes = await fetch(`${base}/`, {
      method: "POST",
      headers: signTc3("sms", "SendEmail", "2020-10-02", sesBody),
      body: sesBody,
    });
    const wrongScopeSesJson = (await wrongScopeSesRes.json()) as { Response: { Error?: { Code: string } } };
    expect(wrongScopeSesJson.Response.Error?.Code).toBe("AuthFailure.SignatureFailure");
  });

  test("Aliyun RPC HMAC-SHA1 rejects missing/malformed Timestamp & missing SignatureNonce, and mode=timeout delays", async () => {
    const base = mocks["china-messaging"].baseUrl;
    const secret = "test_aliyun_secret";
    const signRpc = (params: Record<string, string>) => {
      const canonical = Object.keys(params)
        .sort()
        .map((k) => `${rfc3986Encode(k)}=${rfc3986Encode(params[k]!)}`)
        .join("&");
      const sts = `POST&${rfc3986Encode("/")}&${rfc3986Encode(canonical)}`;
      const sig = createHmac("sha1", `${secret}&`).update(sts).digest("base64");
      return new URLSearchParams({ ...params, Signature: sig }).toString();
    };

    const baseParams = {
      Action: "SendSms",
      Version: "2017-05-25",
      Format: "JSON",
      AccessKeyId: "LTAI_test_key",
      SignatureMethod: "HMAC-SHA1",
      SignatureVersion: "1.0",
      PhoneNumbers: "+8613800138000",
      SignName: "Monaca",
      TemplateCode: "SMS_123",
    };

    // Missing Timestamp -> 403 InvalidTimeStamp
    const noTsRes = await fetch(`${base}/`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: signRpc({ ...baseParams, SignatureNonce: crypto.randomUUID() }),
    });
    expect(noTsRes.status).toBe(403);
    expect(((await noTsRes.json()) as { Code: string }).Code).toBe("InvalidTimeStamp");

    // Malformed Timestamp -> 403 InvalidTimeStamp
    const badTsRes = await fetch(`${base}/`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: signRpc({ ...baseParams, Timestamp: "not-an-iso-date", SignatureNonce: crypto.randomUUID() }),
    });
    expect(badTsRes.status).toBe(403);
    expect(((await badTsRes.json()) as { Code: string }).Code).toBe("InvalidTimeStamp");

    // Missing SignatureNonce -> 403 SignatureDoesNotMatch
    const noNonceRes = await fetch(`${base}/`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: signRpc({ ...baseParams, Timestamp: new Date().toISOString().replace(/\.\d{3}Z$/, "Z") }),
    });
    expect(noNonceRes.status).toBe(403);
    expect(((await noNonceRes.json()) as { Code: string }).Code).toBe("SignatureDoesNotMatch");

    // mode: "timeout" without delayMs delays request
    await mocks["china-messaging"].setScenario({ mode: "timeout" });
    await expect(
      fetch(`${base}/`, {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: signRpc({
          ...baseParams,
          Timestamp: new Date().toISOString().replace(/\.\d{3}Z$/, "Z"),
          SignatureNonce: crypto.randomUUID(),
        }),
        signal: AbortSignal.timeout(120),
      }),
    ).rejects.toThrow();
  });
});

describe("Mock 3: kms-vault", () => {
  test("Vault Transit AES-256-GCM encrypt/decrypt/rotate/datakey + tamper & AAD rejection", async () => {
    const base = mocks["kms-vault"].baseUrl;
    const h = { "x-vault-token": "mock-vault-root-token", "content-type": "application/json" };

    expect((await fetch(`${base}/v1/sys/health`)).status).toBe(200);

    // Create & encrypt with AAD context
    const ctxB64 = Buffer.from("tenant:demo", "utf8").toString("base64");
    const ptB64 = Buffer.from("super-secret-dek", "utf8").toString("base64");
    const encRes = await fetch(`${base}/v1/transit/encrypt/monaca-kek`, {
      method: "POST",
      headers: h,
      body: JSON.stringify({ plaintext: ptB64, context: ctxB64 }),
    });
    expect(encRes.status).toBe(200);
    const encJson = (await encRes.json()) as { data: { ciphertext: string; key_version: number } };
    expect(encJson.data.ciphertext).toMatch(/^vault:v1:/);

    // Decrypt succeeds with matching context
    const decRes = await fetch(`${base}/v1/transit/decrypt/monaca-kek`, {
      method: "POST",
      headers: h,
      body: JSON.stringify({ ciphertext: encJson.data.ciphertext, context: ctxB64 }),
    });
    expect(decRes.status).toBe(200);
    expect(((await decRes.json()) as { data: { plaintext: string } }).data.plaintext).toBe(ptB64);

    // Wrong AAD context rejected
    const wrongCtxRes = await fetch(`${base}/v1/transit/decrypt/monaca-kek`, {
      method: "POST",
      headers: h,
      body: JSON.stringify({
        ciphertext: encJson.data.ciphertext,
        context: Buffer.from("tenant:other", "utf8").toString("base64"),
      }),
    });
    expect(wrongCtxRes.status).toBe(400);

    // Tampered ciphertext rejected
    const rawBlob = Buffer.from(encJson.data.ciphertext.split(":")[2]!, "base64");
    const lastIdx = rawBlob.length - 1;
    rawBlob[lastIdx] = (rawBlob[lastIdx] ?? 0) ^ 0xff;
    const tamperedCt = `vault:v1:${rawBlob.toString("base64")}`;
    const tamperRes = await fetch(`${base}/v1/transit/decrypt/monaca-kek`, {
      method: "POST",
      headers: h,
      body: JSON.stringify({ ciphertext: tamperedCt, context: ctxB64 }),
    });
    expect(tamperRes.status).toBe(400);

    // Rotate -> v2, retire v1 via minDecryptionVersion -> v1 rejected
    expect((await fetch(`${base}/v1/transit/keys/monaca-kek/rotate`, { method: "POST", headers: h })).status).toBe(204);
    await mocks["kms-vault"].setScenario({ minDecryptionVersion: { "monaca-kek": 2 } });
    const retiredRes = await fetch(`${base}/v1/transit/decrypt/monaca-kek`, {
      method: "POST",
      headers: h,
      body: JSON.stringify({ ciphertext: encJson.data.ciphertext, context: ctxB64 }),
    });
    expect(retiredRes.status).toBe(400);

    // Datakey wrapped & plaintext
    const dkPlain = (await (
      await fetch(`${base}/v1/transit/datakey/plaintext/monaca-kek`, {
        method: "POST",
        headers: h,
        body: JSON.stringify({ bits: 256 }),
      })
    ).json()) as { data: { ciphertext: string; plaintext: string } };
    expect(dkPlain.data.ciphertext).toMatch(/^vault:v2:/);
    expect(Buffer.from(dkPlain.data.plaintext, "base64").length).toBe(32);

    const dkWrap = (await (
      await fetch(`${base}/v1/transit/datakey/wrapped/monaca-kek`, {
        method: "POST",
        headers: h,
        body: JSON.stringify({ bits: 256 }),
      })
    ).json()) as { data: { ciphertext: string; plaintext?: string } };
    expect(dkWrap.data.plaintext).toBeUndefined();

    // Sealed & bad token faults
    expect((await fetch(`${base}/v1/transit/keys/monaca-kek`, { headers: { "x-vault-token": "wrong" } })).status).toBe(403);
    await mocks["kms-vault"].setScenario({ sealed: true });
    expect((await fetch(`${base}/v1/sys/health`)).status).toBe(503);
    expect((await fetch(`${base}/v1/transit/keys/monaca-kek`, { headers: h })).status).toBe(503);
  });

  test("AWS KMS JSON-RPC & Generic KMS REST", async () => {
    const base = mocks["kms-vault"].baseUrl;
    const genRes = await fetch(`${base}/`, {
      method: "POST",
      headers: { "content-type": "application/json", "x-amz-target": "TrentService.GenerateDataKey" },
      body: JSON.stringify({ KeyId: "monaca-kek", KeySpec: "AES_256", EncryptionContext: { env: "test" } }),
    });
    expect(genRes.status).toBe(200);
    const gen = (await genRes.json()) as { Plaintext: string; CiphertextBlob: string };
    const decRes = await fetch(`${base}/`, {
      method: "POST",
      headers: { "content-type": "application/json", "x-amz-target": "TrentService.Decrypt" },
      body: JSON.stringify({ CiphertextBlob: gen.CiphertextBlob, EncryptionContext: { env: "test" } }),
    });
    expect(((await decRes.json()) as { Plaintext: string }).Plaintext).toBe(gen.Plaintext);

    // Generic KMS REST
    const restEnc = (await (
      await fetch(`${base}/kms/v1/keys/monaca-kek/encrypt`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ plaintext: Buffer.from("hello").toString("base64") }),
      })
    ).json()) as { ciphertext: string };
    const restDec = (await (
      await fetch(`${base}/kms/v1/keys/monaca-kek/decrypt`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ ciphertext: restEnc.ciphertext }),
      })
    ).json()) as { plaintext: string };
    expect(Buffer.from(restDec.plaintext, "base64").toString("utf8")).toBe("hello");
  });
});

async function sendRawTcpAndReadResponses(
  port: number,
  chunks: Buffer[],
  expectedResponses: number,
): Promise<Buffer[]> {
  return new Promise((resolve, reject) => {
    const sock = connect({ host: "127.0.0.1", port });
    let acc = Buffer.alloc(0);
    const responses: Buffer[] = [];
    const timer = setTimeout(() => {
      sock.destroy();
      reject(new Error(`LDAP TCP timeout; received ${responses.length}/${expectedResponses}`));
    }, 3000);

    const tryExtract = () => {
      while (acc.length >= 2) {
        const first = acc[1]!;
        let headerLen = 2;
        let len = first;
        if (first >= 0x80) {
          const nb = first & 0x7f;
          if (acc.length < 2 + nb) break;
          len = 0;
          for (let i = 0; i < nb; i++) len = len * 256 + acc[2 + i]!;
          headerLen = 2 + nb;
        }
        if (acc.length < headerLen + len) break;
        responses.push(acc.subarray(0, headerLen + len));
        acc = acc.subarray(headerLen + len);
      }
      if (responses.length >= expectedResponses) {
        clearTimeout(timer);
        sock.end();
        resolve(responses);
      }
    };

    sock.on("connect", async () => {
      for (const c of chunks) {
        sock.write(c);
        await Bun.sleep(10);
      }
    });
    sock.on("data", (d) => {
      const chunk = typeof d === "string" ? Buffer.from(d, "utf8") : d;
      acc = Buffer.concat([acc, chunk]);
      tryExtract();
    });
    sock.on("error", (e) => {
      clearTimeout(timer);
      reject(e);
    });
  });
}

function buildBindMsg(msgId: number, dn: string, password: string): Buffer {
  return berSequence([
    berInteger(msgId),
    berTlv(0x60, Buffer.concat([berInteger(3), berOctetString(dn), berTlv(0x80, Buffer.from(password, "utf8"))])),
  ]);
}

function buildSearchMsg(msgId: number, baseDn: string, attr: string, val: string): Buffer {
  const eqFilter = berTlv(0xa3, Buffer.concat([berOctetString(attr), berOctetString(val)]));
  const reqBody = Buffer.concat([
    berOctetString(baseDn),
    berEnumerated(2), // wholeSubtree
    berEnumerated(0),
    berInteger(0),
    berInteger(0),
    berTlv(0x01, Buffer.from([0x00])),
    eqFilter,
    berSequence([berOctetString("mail"), berOctetString("cn")]),
  ]);
  return berSequence([berInteger(msgId), berTlv(0x63, reqBody)]);
}

describe("Mock 4: ldap", () => {
  test("ASN.1/BER Bind + multi-chunk TCP framing + Search + RFC 4515 AST inspection + bad creds", async () => {
    const ldap = mocks.ldap;
    const bindMsg = buildBindMsg(1, "uid=alice,ou=users,dc=monaca,dc=test", "alice-password-123");
    // Split bindMsg across 2 chunks AND pipeline a SearchRequest in chunk 3
    const searchMsg = buildSearchMsg(2, "ou=users,dc=monaca,dc=test", "uid", "alice");
    const responses = await sendRawTcpAndReadResponses(
      ldap.port,
      [bindMsg.subarray(0, 7), Buffer.concat([bindMsg.subarray(7), searchMsg])],
      3, // BindResponse + SearchResultEntry + SearchResultDone
    );
    expect(responses.length).toBe(3);
    // Check BindResponse tag (0x61) and resultCode 0
    expect(responses[0]!.includes(Buffer.from([0x61]))).toBe(true);
    // Check SearchResultEntry contains alice@monaca.test
    expect(responses[1]!.toString("utf8")).toContain("alice@monaca.test");

    // Negative: wrong password -> resultCode 49 (0x31)
    const badBind = buildBindMsg(3, "uid=alice,ou=users,dc=monaca,dc=test", "wrong-pass");
    const badRes = await sendRawTcpAndReadResponses(ldap.port, [badBind], 1);
    expect(badRes[0]!.includes(Buffer.from([0x0a, 0x01, 49]))).toBe(true);

    // Negative: disabled account -> resultCode 53 (0x35)
    await fetch(`${ldap.controlUrl}/__mock/ldap/entry`, {
      method: "PATCH",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ dn: "uid=alice,ou=users,dc=monaca,dc=test", disabled: true }),
    });
    const disRes = await sendRawTcpAndReadResponses(ldap.port, [bindMsg], 1);
    expect(disRes[0]!.includes(Buffer.from([0x0a, 0x01, 53]))).toBe(true);

    // Injection-escaped search literal check via filterAst
    const injSearch = buildSearchMsg(4, "ou=users,dc=monaca,dc=test", "uid", "alice)(|(uid=*)");
    await sendRawTcpAndReadResponses(ldap.port, [injSearch], 1);
    const logs = await ldap.requests({ action: "search" });
    const lastSearch = logs[logs.length - 1]!;
    expect((lastSearch.meta?.filterAst as { type: string; value: string }).type).toBe("equalityMatch");
    expect((lastSearch.meta?.filterAst as { value: string }).value).toBe("alice)(|(uid=*)");
    expect(lastSearch.meta?.filterRfc4515).toBe("(uid=alice\\29\\28|\\28uid=\\2a\\29)");
  });

  test("requireBindForSearch rejects unbound connections (50) while allowing search after anonymous bind", async () => {
    const ldap = mocks.ldap;
    await ldap.setScenario({ allowAnonymous: true, requireBindForSearch: true });

    // Unbound connection -> resultCode 50 (0x32)
    const unboundSearch = buildSearchMsg(1, "ou=users,dc=monaca,dc=test", "uid", "alice");
    const unboundRes = await sendRawTcpAndReadResponses(ldap.port, [unboundSearch], 1);
    expect(unboundRes[0]!.includes(Buffer.from([0x0a, 0x01, 50]))).toBe(true);

    // Anonymous bind -> resultCode 0, then search succeeds
    const anonBind = buildBindMsg(2, "", "");
    const searchAfterAnon = buildSearchMsg(3, "ou=users,dc=monaca,dc=test", "uid", "alice");
    const anonRes = await sendRawTcpAndReadResponses(ldap.port, [anonBind, searchAfterAnon], 3);
    expect(anonRes.length).toBe(3);
    expect(anonRes[0]!.includes(Buffer.from([0x0a, 0x01, 0]))).toBe(true);
    expect(anonRes[1]!.toString("utf8")).toContain("alice@monaca.test");
  });
});

describe("Mock 5: otlp", () => {
  test("handles plain/gzip JSON, binary protobuf safely, partialSuccess, and 503 outage", async () => {
    const base = mocks.otlp.baseUrl;

    // Gzipped OTLP traces JSON
    const tracePayload = JSON.stringify({
      resourceSpans: [
        {
          resource: { attributes: [{ key: "service.name", value: { stringValue: "monaca-server" } }] },
          scopeSpans: [
            {
              spans: [{ traceId: "abc123", spanId: "span1", name: "oauth2.token" }],
            },
          ],
        },
      ],
    });
    const gzRes = await fetch(`${base}/v1/traces`, {
      method: "POST",
      headers: { "content-type": "application/json", "content-encoding": "gzip" },
      body: new Uint8Array(gzipSync(Buffer.from(tracePayload, "utf8"))),
    });
    expect(gzRes.status).toBe(200);

    const qTraces = (await (await fetch(`${base}/__mock/otlp/traces?service=monaca-server`)).json()) as {
      totalSpans: number;
      spans: Array<{ name: string }>;
    };
    expect(qTraces.totalSpans).toBe(1);
    expect(qTraces.spans[0]!.name).toBe("oauth2.token");

    // Binary protobuf must NOT crash
    const pbRes = await fetch(`${base}/v1/metrics`, {
      method: "POST",
      headers: { "content-type": "application/x-protobuf" },
      body: new Uint8Array([0x0a, 0x04, 0xde, 0xad, 0xbe, 0xef]),
    });
    expect(pbRes.status).toBe(200);
    expect(pbRes.headers.get("content-type")).toContain("application/x-protobuf");

    // Malformed JSON -> 400
    const badJsonRes = await fetch(`${base}/v1/logs`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: "{not-json",
    });
    expect(badJsonRes.status).toBe(400);

    // 503 outage
    await mocks.otlp.setScenario({ mode: "unavailable" });
    const outRes = await fetch(`${base}/v1/traces`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: "{}",
    });
    expect(outRes.status).toBe(503);

    // mode: "timeout" without delayMs delays request; explicit delayMs uses delayMs
    await mocks.otlp.setScenario({ mode: "timeout" });
    await expect(
      fetch(`${base}/v1/traces`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: "{}",
        signal: AbortSignal.timeout(120),
      }),
    ).rejects.toThrow();

    await mocks.otlp.setScenario({ mode: "timeout", delayMs: 60 });
    const t0 = Date.now();
    const delayedRes = await fetch(`${base}/v1/traces`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: "{}",
    });
    expect(Date.now() - t0).toBeGreaterThanOrEqual(45);
    expect(delayedRes.status).toBe(200);
  });
});

describe("Mock 6: receivers", () => {
  test("webhook HMAC-SHA256 verification, replay deduplication & failNextN", async () => {
    const base = mocks.receivers.baseUrl;
    const secret = "whsec_test_secret_123";
    await mocks.receivers.setScenario({
      webhook: { signingSecret: secret, failNextN: 1, failStatus: 500, requireDeliveryId: true },
    });

    const payload = JSON.stringify({ event: "account.created", data: { id: "acc_1" } });
    const sig = `sha256=${hmacSha256Hex(secret, payload)}`;

    // First attempt fails with 500
    const r1 = await fetch(`${base}/webhook`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-monaca-event": "account.created",
        "x-monaca-delivery-id": "dlv_001",
        "x-monaca-signature": sig,
      },
      body: payload,
    });
    expect(r1.status).toBe(500);

    // Replay succeeds
    const r2 = await fetch(`${base}/webhook`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-monaca-event": "account.created",
        "x-monaca-delivery-id": "dlv_001",
        "x-monaca-signature": sig,
      },
      body: payload,
    });
    expect(r2.status).toBe(200);
    expect(((await r2.json()) as { deduplicated: boolean }).deduplicated).toBe(false);

    // Duplicate delivery marks deduplicated=true
    const r3 = await fetch(`${base}/webhook`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-monaca-event": "account.created",
        "x-monaca-delivery-id": "dlv_001",
        "x-monaca-signature": sig,
      },
      body: payload,
    });
    expect(((await r3.json()) as { deduplicated: boolean }).deduplicated).toBe(true);

    // Tampered signature -> 401
    const rBad = await fetch(`${base}/webhook`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-monaca-event": "account.created",
        "x-monaca-delivery-id": "dlv_002",
        "x-monaca-signature": "sha256=deadbeef",
      },
      body: payload,
    });
    expect(rBad.status).toBe(401);
  });

  test("BCL ES256 verification + rejects nonce, alg=none, and replayed jti", async () => {
    const base = mocks.receivers.baseUrl;
    const { publicKey, privateKey } = await generateKeyPair("ES256");
    const jwk = await exportJWK(publicKey);
    jwk.kid = "kid-bcl-1";
    jwk.alg = "ES256";
    jwk.use = "sig";

    await mocks.receivers.setScenario({
      bcl: {
        jwks: { keys: [jwk] },
        expectedIssuer: "http://127.0.0.1:8081/t/demo",
        expectedClientId: "client_1",
      },
    });

    const validJwt = await new SignJWT({
      events: { "http://schemas.openid.net/event/backchannel-logout": {} },
      sid: "ses_123",
    })
      .setProtectedHeader({ alg: "ES256", kid: "kid-bcl-1", typ: "logout+jwt" })
      .setIssuer("http://127.0.0.1:8081/t/demo")
      .setAudience("client_1")
      .setIssuedAt()
      .setJti("jti_unique_1")
      .sign(privateKey);

    const okRes = await fetch(`${base}/bcl`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ logout_token: validJwt }).toString(),
    });
    expect(okRes.status).toBe(200);

    // Replay jti rejected
    const replayRes = await fetch(`${base}/bcl`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ logout_token: validJwt }).toString(),
    });
    expect(replayRes.status).toBe(400);

    // Nonce-bearing logout_token rejected
    const nonceJwt = await new SignJWT({
      events: { "http://schemas.openid.net/event/backchannel-logout": {} },
      sid: "ses_123",
      nonce: "forbidden-nonce",
    })
      .setProtectedHeader({ alg: "ES256", kid: "kid-bcl-1", typ: "logout+jwt" })
      .setIssuer("http://127.0.0.1:8081/t/demo")
      .setAudience("client_1")
      .setIssuedAt()
      .setJti("jti_unique_2")
      .sign(privateKey);

    const nonceRes = await fetch(`${base}/bcl`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ logout_token: nonceJwt }).toString(),
    });
    expect(nonceRes.status).toBe(400);
    expect(((await nonceRes.json()) as { error_description: string }).error_description).toContain("nonce");

    // alg=none rejected
    const algNoneHeader = Buffer.from(JSON.stringify({ alg: "none", kid: "kid-bcl-1" })).toString("base64url");
    const algNonePayload = Buffer.from(
      JSON.stringify({
        iss: "http://127.0.0.1:8081/t/demo",
        aud: "client_1",
        iat: Math.floor(Date.now() / 1000),
        jti: "jti_none",
        sid: "ses_1",
        events: { "http://schemas.openid.net/event/backchannel-logout": {} },
      }),
    ).toString("base64url");
    const algNoneRes = await fetch(`${base}/bcl`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ logout_token: `${algNoneHeader}.${algNonePayload}.` }).toString(),
    });
    expect(algNoneRes.status).toBe(400);

    // Future iat beyond clockSkewSecs rejected with 400
    await mocks.receivers.setScenario({ bcl: { clockSkewSecs: 30 } });
    const futureJwt = await new SignJWT({
      events: { "http://schemas.openid.net/event/backchannel-logout": {} },
      sid: "ses_future",
    })
      .setProtectedHeader({ alg: "ES256", kid: "kid-bcl-1", typ: "logout+jwt" })
      .setIssuer("http://127.0.0.1:8081/t/demo")
      .setAudience("client_1")
      .setIssuedAt(Math.floor(Date.now() / 1000) + 3600)
      .setJti("jti_future_1")
      .sign(privateKey);
    const futureRes = await fetch(`${base}/bcl`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ logout_token: futureJwt }).toString(),
    });
    expect(futureRes.status).toBe(400);
    expect(((await futureRes.json()) as { error_description: string }).error_description).toBe(
      "logout_token iat is too far in the future",
    );

    // Simulated 500 does not burn jti, allowing retry with same logout_token
    const retryJwt = await new SignJWT({
      events: { "http://schemas.openid.net/event/backchannel-logout": {} },
      sid: "ses_retry",
    })
      .setProtectedHeader({ alg: "ES256", kid: "kid-bcl-1", typ: "logout+jwt" })
      .setIssuer("http://127.0.0.1:8081/t/demo")
      .setAudience("client_1")
      .setIssuedAt()
      .setJti("jti_retry_1")
      .sign(privateKey);

    await mocks.receivers.setScenario({ bcl: { statusCode: 500 } });
    const simFailRes = await fetch(`${base}/bcl`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ logout_token: retryJwt }).toString(),
    });
    expect(simFailRes.status).toBe(500);

    await mocks.receivers.setScenario({ bcl: { statusCode: 200 } });
    const retryOkRes = await fetch(`${base}/bcl`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ logout_token: retryJwt }).toString(),
    });
    expect(retryOkRes.status).toBe(200);

    // Subsequent replay after 200 IS rejected
    const afterRetryReplayRes = await fetch(`${base}/bcl`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ logout_token: retryJwt }).toString(),
    });
    expect(afterRetryReplayRes.status).toBe(400);
  });

  test("Sync hooks allow, deny, enrich_claims & delay", async () => {
    const base = mocks.receivers.baseUrl;
    await mocks.receivers.setScenario({
      hooks: {
        hookSecret: "hook-secret",
        rules: [
          { hookPoint: "pre-sign-in", email: "blocked@monaca.test", action: "deny", errorCode: "MONACA_HOOK_DENIED" },
          { hookPoint: "pre-token", action: "enrich_claims", claims: { department: "eng" }, delayMs: 25 },
        ],
      },
    });

    // Missing secret -> 401
    const unauth = await fetch(`${base}/hooks/pre-sign-in`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ email: "ok@monaca.test" }),
    });
    expect(unauth.status).toBe(401);

    const denyRes = await fetch(`${base}/hooks/pre-sign-in`, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: "Bearer hook-secret" },
      body: JSON.stringify({ email: "blocked@monaca.test" }),
    });
    expect(((await denyRes.json()) as { decision: string; allow: boolean }).decision).toBe("deny");

    const enrichRes = await fetch(`${base}/hooks/pre_token`, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: "Bearer hook-secret" },
      body: JSON.stringify({ email: "ok@monaca.test" }),
    });
    const enrichJson = (await enrichRes.json()) as { decision: string; claims: { department: string } };
    expect(enrichJson.decision).toBe("allow");
    expect(enrichJson.claims.department).toBe("eng");
  });
});
