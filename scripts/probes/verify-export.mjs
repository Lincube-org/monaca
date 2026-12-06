#!/usr/bin/env node
/**
 * Re-verify an audit export without the server, the console, or this repository's Rust code.
 *
 *   node scripts/probes/verify-export.mjs audit-demo-2026-12-06.ndjson
 *
 * The product claims anyone can re-verify the chain. That claim is only true if the exported file
 * contains enough to do it — so this script deliberately shares nothing with the implementation
 * except the published rule (contract §8.2):
 *
 *   hash = hex(sha256(prev_hash_bytes || jcs(event)))
 *
 * `prev_hash_bytes` is the previous digest as 32 raw bytes (not its hex string), `jcs(event)` is
 * RFC 8785 canonical JSON of the record's `event` member, and genesis is 32 zero bytes.
 *
 * It also cross-checks the manifest's own `integrity` block against what it computes: if the file
 * says `hashes_match: true` but the hashes do not match, the file is lying and that is worth seeing.
 */
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";

const path = process.argv[2];
if (!path) {
  console.error("usage: node scripts/probes/verify-export.mjs <export.ndjson>");
  process.exit(2);
}

/**
 * RFC 8785 canonical JSON.
 *
 * JavaScript is the reference implementation language for this format: `JSON.stringify` already
 * emits the shortest round-trip form of a number, which is exactly what JCS specifies. The only
 * thing it does not do is order object keys, which is the whole job here.
 */
function canonical(value) {
  if (value === null) return "null";
  if (typeof value === "boolean") return value ? "true" : "false";
  if (typeof value === "number") {
    if (!Number.isFinite(value)) throw new Error("JCS cannot represent " + value);
    return JSON.stringify(value);
  }
  if (typeof value === "string") return JSON.stringify(value);
  if (Array.isArray(value)) return "[" + value.map(canonical).join(",") + "]";
  const keys = Object.keys(value).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  return "{" + keys.map((k) => JSON.stringify(k) + ":" + canonical(value[k])).join(",") + "}";
}

const raw = readFileSync(path, "utf8");
const lines = raw.split("\n").filter((l) => l.trim() !== "");
const manifest = JSON.parse(lines[0]);
// The file is manifest, records, trailer. The trailer's digest is over the exact bytes of every
// record line, each followed by its newline, so a truncated or edited file is detectable without
// parsing it.
const hasTrailer = lines.length > 1 && lines[lines.length - 1].includes('"kind":"trailer"');
const body = hasTrailer ? lines.slice(1, -1) : lines.slice(1);
const trailer = hasTrailer ? JSON.parse(lines[lines.length - 1]) : undefined;
const records = body.map((l) => JSON.parse(l));

let pass = 0;
let fail = 0;
const ok = (m) => { pass += 1; console.log("PASS " + m); };
const no = (m) => { fail += 1; console.log("FAIL " + m); };

manifest.kind === "manifest" ? ok("the first line is a manifest") : no("first line is " + manifest.kind);
hasTrailer ? ok("the last line is a trailer") : no("the file has no trailer");
records.every((r) => r.kind === "record") ? ok("every line between them is a record") : no("a line is not a record");
if (trailer) {
  const digest = createHash("sha256");
  for (const line of body) digest.update(line + "\n");
  const computed = digest.digest("hex");
  computed === trailer.records_sha256
    ? ok("the trailer's digest covers the record lines exactly")
    : no(`trailer digest differs: computed ${computed}, file says ${trailer.records_sha256}`);
  trailer.records === records.length
    ? ok("the trailer's record count matches")
    : no(`trailer says ${trailer.records}, file has ${records.length}`);
}
records.length === manifest.records
  ? ok(`the file holds the manifest's ${manifest.records} records`)
  : no(`manifest says ${manifest.records}, file has ${records.length}`);

// Recompute the chain. A full export starts at genesis (32 zero bytes); a range export does not
// contain the predecessor of its first record, so that record's own `prev_hash` is the anchor — its
// hash can still be recomputed from it, but the link into the range cannot be checked from the file.
const startSeq = manifest.from_seq ?? records[0]?.seq ?? 1;
const anchored = startSeq !== 1;
let prev = anchored ? Buffer.from(records[0].prev_hash, "hex") : Buffer.alloc(32);
let hashesMatch = true;
let linksMatch = true;
let firstBroken = null;
for (const [index, record] of records.entries()) {
  const stored = Buffer.from(record.prev_hash, "hex");
  // The first record of a range carries the anchor, so only later links are checkable.
  if ((index > 0 || !anchored) && !stored.equals(prev)) { linksMatch = false; firstBroken ??= record.seq; }
  const digest = createHash("sha256").update(prev).update(Buffer.from(canonical(record.event), "utf8")).digest();
  if (digest.toString("hex") !== record.hash) { hashesMatch = false; firstBroken ??= record.seq; }
  prev = digest;
}
if (anchored) console.log(`note: records begin at seq ${startSeq}, so the link into the range is not checkable from this file`);

hashesMatch ? ok("every record's hash recomputes from its event") : no("hash mismatch at seq " + firstBroken);
linksMatch ? ok("every record links to the one before it") : no("link mismatch at seq " + firstBroken);
prev.toString("hex") === manifest.head.hash
  ? ok("the recomputed head equals the manifest's head")
  : no(`head differs: recomputed ${prev.toString("hex")}, manifest ${manifest.head.hash}`);

// The file's own claim, checked rather than believed.
const claimed = manifest.integrity ?? {};
claimed.hashes_match === hashesMatch
  ? ok("the manifest's integrity claim agrees with this recomputation")
  : no(`manifest claims hashes_match=${claimed.hashes_match}, recomputation says ${hashesMatch}`);

console.log(`PASS=${pass} FAIL=${fail}`);
process.exit(fail === 0 ? 0 : 1);
