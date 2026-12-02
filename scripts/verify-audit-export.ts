#!/usr/bin/env bun
/*
 * A standalone checker for an audit export — R10-01.
 *
 * Deliberately written against the *documented* format (docs/contracts/m0.md §8.6) and with no
 * import from this repository: the point of the export is that a recipient can check it without
 * trusting, or running, the server that produced it. If this file needed Monaca code to work, the
 * format would not be doing its job.
 *
 * usage: bun run audit:verify <export.ndjson>
 * exit:  0 the export verifies, 1 it does not, 2 bad usage
 */
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";

/*
 * RFC 8785 (JCS) canonicalization, which the manifest names as the hashing rule.
 *
 * Only the parts an audit event exercises are implemented, and each is stated rather than assumed:
 * object members sorted by their UTF-16 code units, no insignificant whitespace, strings escaped per
 * RFC 8785 §3.2.2.2, and numbers spelled by ECMAScript's `Number::toString` (which is exactly what
 * `JSON.stringify` emits, so it is reused rather than reimplemented).
 */
function canonicalize(value: unknown): string {
  if (value === null || typeof value !== "object") {
    if (typeof value === "number") {
      if (!Number.isFinite(value)) throw new Error("JCS cannot represent a non-finite number");
      return JSON.stringify(value);
    }
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map(canonicalize).join(",")}]`;
  }
  const record = value as Record<string, unknown>;
  const keys = Object.keys(record).sort();
  const members = keys
    .filter((key) => record[key] !== undefined)
    .map((key) => `${JSON.stringify(key)}:${canonicalize(record[key])}`);
  return `{${members.join(",")}}`;
}

interface Manifest {
  kind: "manifest";
  from_seq: number;
  to_seq: number;
  records: number;
  head: { seq: number; hash: string };
  integrity: {
    records: number;
    hashes_match: boolean;
    links_match: boolean;
    first_broken: unknown;
  };
  genesis_prev_hash: string;
}

interface RecordLine {
  kind: "record";
  seq: number;
  prev_hash: string;
  hash: string;
  event: Record<string, unknown>;
}

const path = process.argv[2];
if (!path) {
  console.error("usage: bun run audit:verify <export.ndjson>");
  process.exit(2);
}

const text = readFileSync(path, "utf8");
const lines = text.split("\n").filter((line) => line.length > 0);
if (lines.length < 2) {
  console.error("an export is at least a manifest and a trailer");
  process.exit(1);
}

const manifest = JSON.parse(lines[0] as string) as Manifest;
const trailer = JSON.parse(lines[lines.length - 1] as string) as {
  kind: string;
  records: number;
  records_sha256: string;
};
if (manifest.kind !== "manifest") {
  console.error(`first line must be a manifest, got ${String(manifest.kind)}`);
  process.exit(1);
}
if (trailer.kind !== "trailer") {
  console.error(`last line must be a trailer, got ${String(trailer.kind)}`);
  process.exit(1);
}

const records = lines.slice(1, -1).map((line) => JSON.parse(line) as RecordLine);
const failures: string[] = [];
const fail = (message: string): void => {
  failures.push(message);
  console.error(`FAIL ${message}`);
};

// The trailer's digest covers the exact bytes of every record line, each including its newline —
// this is what catches truncation and single-byte edits without parsing anything.
const recordBytes = Buffer.from(
  lines.slice(1, -1).map((line) => `${line}\n`).join(""),
  "utf8",
);
const actualSha = createHash("sha256").update(recordBytes).digest("hex");
if (actualSha !== trailer.records_sha256) {
  fail(`records_sha256 mismatch: trailer ${trailer.records_sha256}, computed ${actualSha}`);
}
if (trailer.records !== records.length) {
  fail(`trailer says ${trailer.records} records, found ${records.length}`);
}
if (manifest.records !== records.length) {
  fail(`manifest says ${manifest.records} records, found ${records.length}`);
}

// Then each row: the digest recomputes from the previous digest's raw bytes plus the event's JCS
// bytes, and the rows link to each other.
let expectedPrev = records[0]?.prev_hash ?? manifest.genesis_prev_hash;
let previousSeq = manifest.from_seq - 1;
for (const record of records) {
  if (record.seq !== previousSeq + 1) {
    fail(`seq gap: expected ${previousSeq + 1}, found ${record.seq}`);
  }
  previousSeq = record.seq;

  if (record.prev_hash !== expectedPrev) {
    fail(`seq ${record.seq}: prev_hash ${record.prev_hash} does not link to ${expectedPrev}`);
  }

  const jcs = Buffer.from(canonicalize(record.event), "utf8");
  const recomputed = createHash("sha256")
    .update(Buffer.from(record.prev_hash, "hex"))
    .update(jcs)
    .digest("hex");
  if (recomputed !== record.hash) {
    fail(`seq ${record.seq}: hash mismatch, recomputed ${recomputed} vs stored ${record.hash}`);
  }
  expectedPrev = record.hash;
}

if (records.length > 0) {
  const lastSeq = records[records.length - 1]?.seq;
  if (lastSeq !== manifest.to_seq) {
    fail(`manifest says the range ends at ${manifest.to_seq}, last record is ${lastSeq}`);
  }
}

// The manifest's own claim about itself must agree with what we just computed, otherwise the
// producer and the consumer disagree about what "valid" means — which is worth knowing.
if (manifest.integrity.hashes_match !== true || manifest.integrity.links_match !== true) {
  fail(
    `the manifest already reports an integrity failure: ` +
      `${JSON.stringify(manifest.integrity.first_broken)}`,
  );
}

if (failures.length > 0) {
  console.error(`\nexport does NOT verify: ${failures.length} problem(s)`);
  process.exit(1);
}

console.log(
  `export verifies: ${records.length} records, seq ${manifest.from_seq}–${manifest.to_seq}, ` +
    `head seq ${manifest.head.seq}`,
);
