import type { Socket } from "bun";
import {
  DEFAULT_MOCK_PORTS,
  filterRequests,
  headersToRecord,
  jsonResponse,
  queryToRecord,
  type MockHandle,
  type MockRequestRecord,
  type MockStartOptions,
} from "./types.ts";

export interface LdapEntry {
  dn: string;
  password?: string;
  disabled?: boolean;
  locked?: boolean;
  attributes: Record<string, string[]>;
}

export type FilterAst =
  | { type: "and"; filters: FilterAst[] }
  | { type: "or"; filters: FilterAst[] }
  | { type: "not"; filter: FilterAst }
  | { type: "equalityMatch"; attribute: string; value: string }
  | { type: "substrings"; attribute: string; initial?: string; any: string[]; final?: string }
  | { type: "greaterOrEqual"; attribute: string; value: string }
  | { type: "lessOrEqual"; attribute: string; value: string }
  | { type: "present"; attribute: string }
  | { type: "approxMatch"; attribute: string; value: string }
  | { type: "extensibleMatch"; matchingRule?: string; attribute?: string; value: string; dnAttributes?: boolean };

interface LdapScenario {
  allowAnonymous: boolean;
  requireBindForSearch: boolean;
  bindDelayMs: number;
  searchDelayMs: number;
  forceResultCode?: number;
  disabledSubcode?: string;
}

interface SocketSession {
  buffer: Buffer;
  boundDn: string | null;
  remoteAddress: string;
}

const MAX_BER_FRAME = 1024 * 1024;

// --- ASN.1 / BER Encoder ---

export function berEncodeLength(len: number): Buffer {
  if (len < 0x80) {
    return Buffer.from([len]);
  }
  const bytes: number[] = [];
  let rem = len;
  while (rem > 0) {
    bytes.unshift(rem & 0xff);
    rem >>>= 8;
  }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

export function berTlv(tag: number, content: Buffer): Buffer {
  return Buffer.concat([Buffer.from([tag]), berEncodeLength(content.length), content]);
}

export function berInteger(value: number): Buffer {
  if (value === 0) return berTlv(0x02, Buffer.from([0]));
  const bytes: number[] = [];
  let v = value;
  if (v > 0) {
    while (v > 0) {
      bytes.unshift(v & 0xff);
      v >>= 8;
    }
    if ((bytes[0]! & 0x80) !== 0) bytes.unshift(0x00);
  } else {
    // negative small integers
    let n = value;
    while (true) {
      bytes.unshift(n & 0xff);
      n >>= 8;
      if ((n === -1 && (bytes[0]! & 0x80) !== 0) || (n === 0 && (bytes[0]! & 0x80) === 0)) break;
    }
  }
  return berTlv(0x02, Buffer.from(bytes));
}

export function berEnumerated(value: number): Buffer {
  const intBuf = berInteger(value);
  intBuf[0] = 0x0a;
  return intBuf;
}

export function berOctetString(value: string | Buffer): Buffer {
  const buf = typeof value === "string" ? Buffer.from(value, "utf8") : value;
  return berTlv(0x04, buf);
}

export function berSequence(items: Buffer[]): Buffer {
  return berTlv(0x30, Buffer.concat(items));
}

export function berSet(items: Buffer[]): Buffer {
  return berTlv(0x31, Buffer.concat(items));
}

function ldapMessage(messageId: number, opTag: number, opParts: Buffer[]): Buffer {
  return berSequence([berInteger(messageId), berTlv(opTag, Buffer.concat(opParts))]);
}

function ldapResultParts(resultCode: number, matchedDN: string, diagnosticMessage: string): Buffer[] {
  return [berEnumerated(resultCode), berOctetString(matchedDN), berOctetString(diagnosticMessage)];
}

// --- ASN.1 / BER Decoder ---

interface BerElement {
  tag: number;
  content: Buffer;
  totalLength: number;
}

class BerProtocolError extends Error {}

function readBerLength(buf: Buffer, offset: number): { length: number; headerLen: number } | null {
  if (offset >= buf.length) return null;
  const first = buf[offset]!;
  if (first < 0x80) {
    return { length: first, headerLen: 1 };
  }
  if (first === 0x80) {
    throw new BerProtocolError("indefinite BER length is not supported");
  }
  const numBytes = first & 0x7f;
  if (numBytes > 4) {
    throw new BerProtocolError("BER length exceeds 4 octets");
  }
  if (offset + 1 + numBytes > buf.length) return null;
  let len = 0;
  for (let i = 0; i < numBytes; i++) {
    len = len * 256 + buf[offset + 1 + i]!;
  }
  if (len > MAX_BER_FRAME) {
    throw new BerProtocolError("BER frame exceeds 1MB limit");
  }
  return { length: len, headerLen: 1 + numBytes };
}

function readBerElement(buf: Buffer, offset: number): BerElement | null {
  if (offset + 2 > buf.length) return null;
  const tag = buf[offset]!;
  const lenInfo = readBerLength(buf, offset + 1);
  if (!lenInfo) return null;
  const totalLength = 1 + lenInfo.headerLen + lenInfo.length;
  if (totalLength > MAX_BER_FRAME) {
    throw new BerProtocolError("BER frame exceeds 1MB limit");
  }
  if (offset + totalLength > buf.length) return null;
  const contentStart = offset + 1 + lenInfo.headerLen;
  return {
    tag,
    content: buf.subarray(contentStart, contentStart + lenInfo.length),
    totalLength,
  };
}

function readAllChildren(buf: Buffer): BerElement[] {
  const out: BerElement[] = [];
  let offset = 0;
  while (offset < buf.length) {
    const el = readBerElement(buf, offset);
    if (!el) throw new BerProtocolError("truncated BER child element");
    out.push(el);
    offset += el.totalLength;
  }
  return out;
}

function decodeBerInt(content: Buffer): number {
  if (content.length === 0 || content.length > 6) {
    throw new BerProtocolError("invalid INTEGER length");
  }
  const negative = (content[0]! & 0x80) !== 0;
  let val = negative ? -1 : 0;
  for (let i = 0; i < content.length; i++) {
    val = val * 256 + (negative ? content[i]! - 256 : content[i]!);
    if (negative && i > 0) {
      // simpler two's complement reconstruction for <= 48 bits
      val = 0;
      break;
    }
  }
  if (negative) {
    let unsigned = 0n;
    for (const b of content) unsigned = (unsigned << 8n) | BigInt(b);
    const bits = BigInt(content.length * 8);
    return Number(unsigned - (1n << bits));
  }
  let res = 0;
  for (const b of content) res = res * 256 + b;
  return res;
}

function decodeFilter(el: BerElement): FilterAst {
  switch (el.tag) {
    case 0xa0: {
      const children = readAllChildren(el.content);
      return { type: "and", filters: children.map(decodeFilter) };
    }
    case 0xa1: {
      const children = readAllChildren(el.content);
      return { type: "or", filters: children.map(decodeFilter) };
    }
    case 0xa2: {
      const children = readAllChildren(el.content);
      if (children.length !== 1) throw new BerProtocolError("NOT filter must have 1 child");
      return { type: "not", filter: decodeFilter(children[0]!) };
    }
    case 0xa3:
    case 0xa5:
    case 0xa6:
    case 0xa8: {
      const children = readAllChildren(el.content);
      if (children.length < 2) throw new BerProtocolError("AVA filter requires 2 children");
      const attribute = children[0]!.content.toString("utf8");
      const value = children[1]!.content.toString("utf8");
      if (el.tag === 0xa3) return { type: "equalityMatch", attribute, value };
      if (el.tag === 0xa5) return { type: "greaterOrEqual", attribute, value };
      if (el.tag === 0xa6) return { type: "lessOrEqual", attribute, value };
      return { type: "approxMatch", attribute, value };
    }
    case 0xa4: {
      const children = readAllChildren(el.content);
      if (children.length < 2) throw new BerProtocolError("substrings filter requires type and sequence");
      const attribute = children[0]!.content.toString("utf8");
      const parts = readAllChildren(children[1]!.content);
      let initial: string | undefined;
      const any: string[] = [];
      let finalStr: string | undefined;
      for (const part of parts) {
        const val = part.content.toString("utf8");
        if (part.tag === 0x80) initial = val;
        else if (part.tag === 0x81) any.push(val);
        else if (part.tag === 0x82) finalStr = val;
      }
      return { type: "substrings", attribute, initial, any, final: finalStr };
    }
    case 0x87: {
      return { type: "present", attribute: el.content.toString("utf8") };
    }
    case 0xa9: {
      const children = readAllChildren(el.content);
      let matchingRule: string | undefined;
      let attribute: string | undefined;
      let value = "";
      let dnAttributes = false;
      for (const ch of children) {
        if (ch.tag === 0x81) matchingRule = ch.content.toString("utf8");
        else if (ch.tag === 0x82) attribute = ch.content.toString("utf8");
        else if (ch.tag === 0x83) value = ch.content.toString("utf8");
        else if (ch.tag === 0x84) dnAttributes = ch.content[0] !== 0;
      }
      return { type: "extensibleMatch", matchingRule, attribute, value, dnAttributes };
    }
    default:
      throw new BerProtocolError(`unsupported filter tag 0x${el.tag.toString(16)}`);
  }
}

export function escapeRfc4515(value: string): string {
  let out = "";
  for (let i = 0; i < value.length; i++) {
    const ch = value[i]!;
    if (ch === "\\") out += "\\5c";
    else if (ch === "*") out += "\\2a";
    else if (ch === "(") out += "\\28";
    else if (ch === ")") out += "\\29";
    else if (ch === "\0") out += "\\00";
    else out += ch;
  }
  return out;
}

export function filterToRfc4515(ast: FilterAst): string {
  switch (ast.type) {
    case "and":
      return `(&${ast.filters.map(filterToRfc4515).join("")})`;
    case "or":
      return `(|${ast.filters.map(filterToRfc4515).join("")})`;
    case "not":
      return `(!${filterToRfc4515(ast.filter)})`;
    case "equalityMatch":
      return `(${ast.attribute}=${escapeRfc4515(ast.value)})`;
    case "substrings": {
      const segs: string[] = [];
      segs.push(ast.initial ? escapeRfc4515(ast.initial) : "");
      for (const a of ast.any) segs.push(escapeRfc4515(a));
      segs.push(ast.final ? escapeRfc4515(ast.final) : "");
      return `(${ast.attribute}=${segs.join("*")})`;
    }
    case "greaterOrEqual":
      return `(${ast.attribute}>=${escapeRfc4515(ast.value)})`;
    case "lessOrEqual":
      return `(${ast.attribute}<=${escapeRfc4515(ast.value)})`;
    case "present":
      return `(${ast.attribute}=*)`;
    case "approxMatch":
      return `(${ast.attribute}~=${escapeRfc4515(ast.value)})`;
    case "extensibleMatch": {
      const attr = ast.attribute ?? "";
      const dn = ast.dnAttributes ? ":dn" : "";
      const rule = ast.matchingRule ? `:${ast.matchingRule}` : "";
      return `(${attr}${dn}${rule}:=${escapeRfc4515(ast.value)})`;
    }
  }
}

function normalizeDn(dn: string): string {
  return dn
    .split(",")
    .map((part) => {
      const eq = part.indexOf("=");
      if (eq < 0) return part.trim().toLowerCase();
      return `${part.slice(0, eq).trim().toLowerCase()}=${part.slice(eq + 1).trim().toLowerCase()}`;
    })
    .filter((p) => p.length > 0)
    .join(",");
}

function getAttrValues(entry: LdapEntry, attrName: string): string[] {
  const lower = attrName.toLowerCase();
  for (const [k, v] of Object.entries(entry.attributes)) {
    if (k.toLowerCase() === lower) return v;
  }
  return [];
}

function matchFilter(entry: LdapEntry, ast: FilterAst): boolean {
  switch (ast.type) {
    case "and":
      return ast.filters.every((f) => matchFilter(entry, f));
    case "or":
      return ast.filters.some((f) => matchFilter(entry, f));
    case "not":
      return !matchFilter(entry, ast.filter);
    case "present":
      return getAttrValues(entry, ast.attribute).length > 0;
    case "equalityMatch":
    case "approxMatch": {
      const vals = getAttrValues(entry, ast.attribute);
      const target = ast.value.toLowerCase();
      return vals.some((v) => v.toLowerCase() === target);
    }
    case "greaterOrEqual": {
      const vals = getAttrValues(entry, ast.attribute);
      return vals.some((v) => {
        const nV = Number(v);
        const nT = Number(ast.value);
        if (Number.isFinite(nV) && Number.isFinite(nT)) return nV >= nT;
        return v.toLowerCase() >= ast.value.toLowerCase();
      });
    }
    case "lessOrEqual": {
      const vals = getAttrValues(entry, ast.attribute);
      return vals.some((v) => {
        const nV = Number(v);
        const nT = Number(ast.value);
        if (Number.isFinite(nV) && Number.isFinite(nT)) return nV <= nT;
        return v.toLowerCase() <= ast.value.toLowerCase();
      });
    }
    case "substrings": {
      const vals = getAttrValues(entry, ast.attribute);
      return vals.some((raw) => {
        const v = raw.toLowerCase();
        let idx = 0;
        if (ast.initial !== undefined) {
          const init = ast.initial.toLowerCase();
          if (!v.startsWith(init)) return false;
          idx = init.length;
        }
        for (const mid of ast.any) {
          const pos = v.indexOf(mid.toLowerCase(), idx);
          if (pos < 0) return false;
          idx = pos + mid.length;
        }
        if (ast.final !== undefined) {
          const fin = ast.final.toLowerCase();
          if (!v.endsWith(fin) || v.length - fin.length < idx) return false;
        }
        return true;
      });
    }
    case "extensibleMatch": {
      if (!ast.attribute) return false;
      const vals = getAttrValues(entry, ast.attribute);
      if (ast.matchingRule === "1.2.840.113556.1.4.803") {
        const mask = Number(ast.value);
        return vals.some((v) => (Number(v) & mask) === mask);
      }
      if (ast.matchingRule === "1.2.840.113556.1.4.804") {
        const mask = Number(ast.value);
        return vals.some((v) => (Number(v) & mask) !== 0);
      }
      return vals.some((v) => v.toLowerCase() === ast.value.toLowerCase());
    }
  }
}

function defaultDirectoryEntries(): LdapEntry[] {
  return [
    {
      dn: "dc=monaca,dc=test",
      attributes: {
        objectClass: ["top", "domain"],
        dc: ["monaca"],
      },
    },
    {
      dn: "ou=users,dc=monaca,dc=test",
      attributes: {
        objectClass: ["top", "organizationalUnit"],
        ou: ["users"],
      },
    },
    {
      dn: "cn=svc-bind,ou=users,dc=monaca,dc=test",
      password: "bind-password-123",
      attributes: {
        objectClass: ["top", "person", "organizationalPerson", "inetOrgPerson"],
        cn: ["svc-bind"],
        uid: ["svc-bind"],
        mail: ["svc-bind@monaca.test"],
      },
    },
    {
      dn: "uid=alice,ou=users,dc=monaca,dc=test",
      password: "alice-password-123",
      attributes: {
        objectClass: ["top", "person", "organizationalPerson", "inetOrgPerson"],
        uid: ["alice"],
        cn: ["Alice Zhang"],
        sn: ["Zhang"],
        mail: ["alice@monaca.test"],
        sAMAccountName: ["alice"],
        memberOf: ["cn=admins,ou=groups,dc=monaca,dc=test"],
      },
    },
  ];
}

export async function startLdapMock(options: MockStartOptions = {}): Promise<MockHandle> {
  const requestedTcpPort = options.port ?? 0;
  const requestedCtrlPort = options.controlPort ?? 0;
  const requestsLog: MockRequestRecord[] = [];
  const entries = new Map<string, LdapEntry>();

  function seedEntries(list: LdapEntry[], replace: boolean): void {
    if (replace) entries.clear();
    for (const item of list) {
      entries.set(normalizeDn(item.dn), {
        dn: item.dn,
        password: item.password,
        disabled: item.disabled ?? false,
        locked: item.locked ?? false,
        attributes: { ...item.attributes },
      });
    }
  }

  seedEntries(defaultDirectoryEntries(), true);

  let scenario: LdapScenario = {
    allowAnonymous: true,
    requireBindForSearch: false,
    bindDelayMs: 0,
    searchDelayMs: 0,
  };

  function logLdapEvent(event: Record<string, unknown>, verified: boolean): void {
    requestsLog.push({
      id: crypto.randomUUID(),
      receivedAt: new Date().toISOString(),
      method: "LDAP",
      path: String(event.type ?? "unknown"),
      query: {},
      headers: {},
      body: event,
      verified,
      meta: { provider: "ldap", action: String(event.type ?? "unknown"), ...event },
    });
  }

  async function processMessage(
    socket: Socket<SocketSession>,
    session: SocketSession,
    msgEl: BerElement,
  ): Promise<void> {
    if (msgEl.tag !== 0x30) {
      throw new BerProtocolError("LDAPMessage must be SEQUENCE (0x30)");
    }
    const children = readAllChildren(msgEl.content);
    if (children.length < 2) {
      throw new BerProtocolError("LDAPMessage requires messageID and protocolOp");
    }
    if (children[0]!.tag !== 0x02) {
      throw new BerProtocolError("messageID must be INTEGER (0x02)");
    }
    const messageId = decodeBerInt(children[0]!.content);
    const op = children[1]!;

    // UnbindRequest (0x42)
    if (op.tag === 0x42) {
      logLdapEvent({ type: "unbind", bindDn: session.boundDn, remoteAddress: session.remoteAddress }, true);
      session.boundDn = null;
      socket.end();
      return;
    }

    // AbandonRequest (0x50)
    if (op.tag === 0x50) {
      return;
    }

    // BindRequest (0x60)
    if (op.tag === 0x60) {
      if (scenario.bindDelayMs > 0) await Bun.sleep(scenario.bindDelayMs);
      const parts = readAllChildren(op.content);
      if (parts.length < 3) throw new BerProtocolError("malformed BindRequest");
      const version = decodeBerInt(parts[0]!.content);
      const name = parts[1]!.content.toString("utf8");
      const authEl = parts[2]!;

      if (scenario.forceResultCode !== undefined) {
        const rc = scenario.forceResultCode;
        logLdapEvent({ type: "bind", bindDn: name, success: rc === 0, resultCode: rc, remoteAddress: session.remoteAddress }, rc === 0);
        socket.write(ldapMessage(messageId, 0x61, ldapResultParts(rc, "", "forced resultCode")));
        return;
      }

      if (version !== 3) {
        logLdapEvent({ type: "bind", bindDn: name, success: false, resultCode: 2, remoteAddress: session.remoteAddress }, false);
        socket.write(ldapMessage(messageId, 0x61, ldapResultParts(2, "", "only LDAPv3 supported")));
        return;
      }
      if (authEl.tag !== 0x80) {
        logLdapEvent({ type: "bind", bindDn: name, success: false, resultCode: 7, remoteAddress: session.remoteAddress }, false);
        socket.write(ldapMessage(messageId, 0x61, ldapResultParts(7, "", "only simple bind supported")));
        return;
      }

      const password = authEl.content.toString("utf8");
      const normName = normalizeDn(name);
      if (normName === "" && password === "") {
        if (!scenario.allowAnonymous) {
          logLdapEvent({ type: "bind", bindDn: "", success: false, resultCode: 48, remoteAddress: session.remoteAddress }, false);
          socket.write(ldapMessage(messageId, 0x61, ldapResultParts(48, "", "anonymous bind disabled")));
          return;
        }
        session.boundDn = "";
        logLdapEvent({ type: "bind", bindDn: "", success: true, resultCode: 0, remoteAddress: session.remoteAddress }, true);
        socket.write(ldapMessage(messageId, 0x61, ldapResultParts(0, "", "")));
        return;
      }

      const entry = entries.get(normName);
      if (!entry) {
        logLdapEvent({ type: "bind", bindDn: name, success: false, resultCode: 49, remoteAddress: session.remoteAddress }, false);
        socket.write(ldapMessage(messageId, 0x61, ldapResultParts(49, "", "invalid credentials")));
        return;
      }
      if (entry.disabled) {
        const msg = scenario.disabledSubcode ? `account is disabled (${scenario.disabledSubcode})` : "account is disabled";
        logLdapEvent({ type: "bind", bindDn: entry.dn, success: false, resultCode: 53, remoteAddress: session.remoteAddress }, false);
        socket.write(ldapMessage(messageId, 0x61, ldapResultParts(53, "", msg)));
        return;
      }
      if (entry.locked) {
        logLdapEvent({ type: "bind", bindDn: entry.dn, success: false, resultCode: 53, remoteAddress: session.remoteAddress }, false);
        socket.write(ldapMessage(messageId, 0x61, ldapResultParts(53, "", "account is locked")));
        return;
      }
      if (password === "" || entry.password !== password) {
        logLdapEvent({ type: "bind", bindDn: entry.dn, success: false, resultCode: 49, remoteAddress: session.remoteAddress }, false);
        socket.write(ldapMessage(messageId, 0x61, ldapResultParts(49, "", "invalid credentials")));
        return;
      }

      session.boundDn = entry.dn;
      logLdapEvent({ type: "bind", bindDn: entry.dn, success: true, resultCode: 0, remoteAddress: session.remoteAddress }, true);
      socket.write(ldapMessage(messageId, 0x61, ldapResultParts(0, "", "")));
      return;
    }

    // SearchRequest (0x63)
    if (op.tag === 0x63) {
      if (scenario.searchDelayMs > 0) await Bun.sleep(scenario.searchDelayMs);
      const parts = readAllChildren(op.content);
      if (parts.length < 8) throw new BerProtocolError("malformed SearchRequest");
      const baseObject = parts[0]!.content.toString("utf8");
      const scope = decodeBerInt(parts[1]!.content);
      const sizeLimit = decodeBerInt(parts[3]!.content);
      const typesOnly = parts[5]!.content[0] !== 0;
      const filterAst = decodeFilter(parts[6]!);
      const filterRfc4515 = filterToRfc4515(filterAst);
      const requestedAttrs = readAllChildren(parts[7]!.content).map((el) => el.content.toString("utf8"));

      if (scenario.forceResultCode !== undefined) {
        const rc = scenario.forceResultCode;
        logLdapEvent(
          { type: "search", baseDn: baseObject, scope, filterAst, filterRfc4515, matchedCount: 0, resultCode: rc, remoteAddress: session.remoteAddress },
          rc === 0,
        );
        socket.write(ldapMessage(messageId, 0x65, ldapResultParts(rc, "", "forced resultCode")));
        return;
      }

      if (scenario.requireBindForSearch && session.boundDn === null) {
        logLdapEvent(
          { type: "search", baseDn: baseObject, scope, filterAst, filterRfc4515, matchedCount: 0, resultCode: 50, remoteAddress: session.remoteAddress },
          false,
        );
        socket.write(ldapMessage(messageId, 0x65, ldapResultParts(50, "", "authentication required")));
        return;
      }

      const normBase = normalizeDn(baseObject);
      if (normBase !== "" && !entries.has(normBase)) {
        logLdapEvent(
          { type: "search", baseDn: baseObject, scope, filterAst, filterRfc4515, matchedCount: 0, resultCode: 32, remoteAddress: session.remoteAddress },
          false,
        );
        socket.write(ldapMessage(messageId, 0x65, ldapResultParts(32, "", "no such object")));
        return;
      }

      const candidates: LdapEntry[] = [];
      for (const [normDn, entry] of entries.entries()) {
        let inScope = false;
        if (scope === 0) {
          inScope = normDn === normBase;
        } else if (scope === 1) {
          if (normBase === "") {
            inScope = !normDn.includes(",");
          } else if (normDn.endsWith(`,${normBase}`)) {
            const prefix = normDn.slice(0, normDn.length - normBase.length - 1);
            inScope = prefix.length > 0 && !prefix.includes(",");
          }
        } else {
          // wholeSubtree (2)
          inScope = normBase === "" || normDn === normBase || normDn.endsWith(`,${normBase}`);
        }
        if (inScope && matchFilter(entry, filterAst)) {
          candidates.push(entry);
        }
      }

      let limitExceeded = false;
      let toSend = candidates;
      if (sizeLimit > 0 && candidates.length > sizeLimit) {
        toSend = candidates.slice(0, sizeLimit);
        limitExceeded = true;
      }

      const responseChunks: Buffer[] = [];
      for (const entry of toSend) {
        const attrBuffers: Buffer[] = [];
        if (!(requestedAttrs.length === 1 && requestedAttrs[0] === "1.1")) {
          const reqLower = requestedAttrs.map((a) => a.toLowerCase());
          for (const [attrName, vals] of Object.entries(entry.attributes)) {
            if (reqLower.length === 0 || reqLower.includes(attrName.toLowerCase()) || reqLower.includes("*")) {
              const valSet = typesOnly ? [] : vals.map((v) => berOctetString(v));
              attrBuffers.push(berSequence([berOctetString(attrName), berSet(valSet)]));
            }
          }
        }
        responseChunks.push(ldapMessage(messageId, 0x64, [berOctetString(entry.dn), berSequence(attrBuffers)]));
      }

      const doneCode = limitExceeded ? 4 : 0;
      responseChunks.push(ldapMessage(messageId, 0x65, ldapResultParts(doneCode, "", limitExceeded ? "size limit exceeded" : "")));
      socket.write(Buffer.concat(responseChunks));

      logLdapEvent(
        {
          type: "search",
          baseDn: baseObject,
          scope,
          filterAst,
          filterRfc4515,
          matchedCount: toSend.length,
          resultCode: doneCode,
          remoteAddress: session.remoteAddress,
        },
        true,
      );
      return;
    }

    // ExtendedRequest (0x77)
    if (op.tag === 0x77) {
      const parts = readAllChildren(op.content);
      const oid = parts[0]?.content.toString("utf8") ?? "";
      if (oid === "1.3.6.1.4.1.4203.1.11.3") {
        // RFC 4532 WhoAmI
        const authzId = session.boundDn ? `dn:${session.boundDn}` : "";
        const resParts = [...ldapResultParts(0, "", "")];
        if (authzId) resParts.push(berTlv(0x8b, Buffer.from(authzId, "utf8")));
        logLdapEvent({ type: "extended", oid, success: true, resultCode: 0, remoteAddress: session.remoteAddress }, true);
        socket.write(ldapMessage(messageId, 0x78, resParts));
        return;
      }
      if (oid === "1.3.6.1.4.1.1466.20037") {
        // StartTLS on plain TCP mock -> unwillingToPerform (53)
        logLdapEvent({ type: "extended", oid, success: false, resultCode: 53, remoteAddress: session.remoteAddress }, false);
        socket.write(ldapMessage(messageId, 0x78, ldapResultParts(53, "", "StartTLS not supported on plain mock TCP")));
        return;
      }
      logLdapEvent({ type: "extended", oid, success: false, resultCode: 2, remoteAddress: session.remoteAddress }, false);
      socket.write(ldapMessage(messageId, 0x78, ldapResultParts(2, "", `unsupported extended op ${oid}`)));
      return;
    }

    socket.write(ldapMessage(messageId, 0x78, ldapResultParts(2, "", `unsupported protocolOp 0x${op.tag.toString(16)}`)));
  }

  const tcpListener = Bun.listen<SocketSession>({
    hostname: "127.0.0.1",
    port: requestedTcpPort,
    socket: {
      open(socket) {
        socket.data = {
          buffer: Buffer.alloc(0),
          boundDn: null,
          remoteAddress: socket.remoteAddress ?? "127.0.0.1",
        };
      },
      async data(socket, chunk) {
        const session = socket.data;
        session.buffer = Buffer.concat([session.buffer, Buffer.from(chunk)]);
        try {
          while (session.buffer.length >= 2) {
            const msgEl = readBerElement(session.buffer, 0);
            if (!msgEl) break;
            session.buffer = session.buffer.subarray(msgEl.totalLength);
            await processMessage(socket, session, msgEl);
          }
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err);
          logLdapEvent({ type: "protocol_error", error: msg, remoteAddress: session.remoteAddress }, false);
          try {
            socket.write(ldapMessage(0, 0x78, ldapResultParts(2, "", msg)));
          } catch {
            // ignore write error on closing socket
          }
          socket.end();
        }
      },
      close() {},
      error() {},
    },
  });

  const ctrlServer = Bun.serve({
    hostname: "127.0.0.1",
    port: requestedCtrlPort,
    async fetch(req): Promise<Response> {
      const url = new URL(req.url);
      const path = url.pathname;
      const method = req.method.toUpperCase();
      const headers = headersToRecord(req.headers);
      const query = queryToRecord(url);

      if (method === "GET" && path === "/__mock/health") {
        return jsonResponse({ ok: true, mock: "ldap", tcpPort: tcpListener.port });
      }
      if (method === "GET" && path === "/__mock/requests") {
        const limitRaw = url.searchParams.get("limit");
        const limit = limitRaw ? Number(limitRaw) : undefined;
        const filtered = filterRequests(requestsLog, {
          limit: limit && Number.isFinite(limit) ? limit : undefined,
          provider: url.searchParams.get("provider") ?? undefined,
          action: url.searchParams.get("action") ?? undefined,
        });
        return jsonResponse({ items: filtered, total: filtered.length });
      }
      if (method === "POST" && path === "/__mock/reset") {
        requestsLog.length = 0;
        seedEntries(defaultDirectoryEntries(), true);
        scenario = {
          allowAnonymous: true,
          requireBindForSearch: false,
          bindDelayMs: 0,
          searchDelayMs: 0,
        };
        return jsonResponse({ ok: true });
      }
      if (method === "POST" && path === "/__mock/scenario") {
        const raw = await req.text();
        const data = raw ? (JSON.parse(raw) as Record<string, unknown>) : {};
        if (typeof data.allowAnonymous === "boolean") scenario.allowAnonymous = data.allowAnonymous;
        if (typeof data.requireBindForSearch === "boolean") scenario.requireBindForSearch = data.requireBindForSearch;
        if (typeof data.bindDelayMs === "number") scenario.bindDelayMs = data.bindDelayMs;
        if (typeof data.searchDelayMs === "number") scenario.searchDelayMs = data.searchDelayMs;
        if (typeof data.forceResultCode === "number") scenario.forceResultCode = data.forceResultCode;
        else if (data.forceResultCode === null) scenario.forceResultCode = undefined;
        if (typeof data.disabledSubcode === "string") scenario.disabledSubcode = data.disabledSubcode;
        return jsonResponse({ ok: true });
      }
      if (method === "POST" && path === "/__mock/ldap/seed") {
        const body = (await req.json()) as { entries: LdapEntry[]; replace?: boolean };
        seedEntries(body.entries ?? [], body.replace ?? false);
        return jsonResponse({ ok: true, count: entries.size });
      }
      if (method === "PATCH" && path === "/__mock/ldap/entry") {
        const body = (await req.json()) as Partial<LdapEntry> & { dn: string };
        const norm = normalizeDn(body.dn);
        const existing = entries.get(norm);
        if (!existing) return jsonResponse({ error: "entry not found" }, 404);
        if (typeof body.disabled === "boolean") existing.disabled = body.disabled;
        if (typeof body.locked === "boolean") existing.locked = body.locked;
        if (typeof body.password === "string") existing.password = body.password;
        if (body.attributes) existing.attributes = { ...existing.attributes, ...body.attributes };
        return jsonResponse({ ok: true, entry: existing });
      }

      void headers;
      void query;
      return jsonResponse({ error: `unknown route ${method} ${path}` }, 404);
    },
  });

  const tcpPort = tcpListener.port;
  const ctrlPort = ctrlServer.port ?? requestedCtrlPort;
  const baseUrl = `ldap://127.0.0.1:${tcpPort}`;
  const controlUrl = `http://127.0.0.1:${ctrlPort}`;

  return {
    name: "ldap",
    baseUrl,
    port: tcpPort,
    controlUrl,
    controlPort: ctrlPort,
    async stop() {
      tcpListener.stop(true);
      ctrlServer.stop(true);
    },
    async reset() {
      const res = await fetch(`${controlUrl}/__mock/reset`, { method: "POST" });
      if (!res.ok) throw new Error(`reset failed: ${res.status}`);
    },
    async requests(filter) {
      const u = new URL(`${controlUrl}/__mock/requests`);
      if (filter?.limit) u.searchParams.set("limit", String(filter.limit));
      if (filter?.provider) u.searchParams.set("provider", filter.provider);
      if (filter?.action) u.searchParams.set("action", filter.action);
      const res = await fetch(u);
      const body = (await res.json()) as { items: MockRequestRecord[] };
      return body.items;
    },
    async setScenario(next) {
      const res = await fetch(`${controlUrl}/__mock/scenario`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(next),
      });
      if (!res.ok) throw new Error(`setScenario failed: ${res.status}`);
    },
  };
}

if (import.meta.main) {
  let port = Number(process.env.MONACA_LDAP_MOCK_PORT ?? DEFAULT_MOCK_PORTS.ldap);
  let controlPort = Number(process.env.MONACA_LDAP_CONTROL_PORT ?? DEFAULT_MOCK_PORTS.ldapControl);
  for (let i = 0; i < process.argv.length; i++) {
    if (process.argv[i] === "--port" && process.argv[i + 1]) port = Number(process.argv[i + 1]);
    if (process.argv[i] === "--control-port" && process.argv[i + 1]) controlPort = Number(process.argv[i + 1]);
  }
  const handle = await startLdapMock({ port, controlPort });
  console.log(JSON.stringify({ mock: handle.name, baseUrl: handle.baseUrl, port: handle.port, controlUrl: handle.controlUrl, controlPort: handle.controlPort }));
}
