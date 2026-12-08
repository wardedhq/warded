// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

// Runs the shared conformance vectors (testvectors/index.json) in-process:
//   node test/vectors.ts [path/to/testvectors]
// Inputs are read as raw bytes. Exits 1 on any mismatch or malformed vector.

import { existsSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";
import { canonicalize, firstInvalidUtf8 } from "../src/canonical.ts";
import { isTimestamp } from "../src/identity.ts";
import { resultToJson, verifyBundle } from "../src/verify.ts";

const here = dirname(fileURLToPath(import.meta.url));
const root = process.argv[2] ?? join(here, "..", "..", "..", "testvectors");

function out(s: string): void {
  process.stdout.write(s + "\n");
}

function readText(path: string): string {
  const b = readFileSync(path);
  if (firstInvalidUtf8(b) >= 0) throw new Error("descriptor is not UTF-8: " + path);
  let s = "";
  for (let i = 0; i < b.length; ) {
    const c = b[i]!;
    let cp: number;
    let len: number;
    if (c < 0x80) [cp, len] = [c, 1];
    else if (c < 0xe0) [cp, len] = [c & 0x1f, 2];
    else if (c < 0xf0) [cp, len] = [c & 0x0f, 3];
    else [cp, len] = [c & 0x07, 4];
    for (let k = 1; k < len; k++) cp = (cp << 6) | (b[i + k]! & 0x3f);
    s += String.fromCodePoint(cp);
    i += len;
  }
  return s;
}

// Descriptors are test metadata, not inputs under test: JSON.parse is fine.
function readJson(path: string): any {
  return JSON.parse(readText(path));
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

function show(b: Uint8Array): string {
  const max = 200;
  let s = "";
  for (let i = 0; i < Math.min(b.length, max); i++) {
    const c = b[i]!;
    s += c >= 0x20 && c < 0x7f ? String.fromCharCode(c) : "\\x" + (c < 16 ? "0" : "") + c.toString(16);
  }
  return s + (b.length > max ? `... (${b.length} bytes)` : "");
}

// RFC-0004 §9.3 result keys (warded/0.3).
const FIELDS = [
  "verdict",
  "error",
  "agreement_id",
  "version_id",
  "state",
  "missing_consents",
  "window",
  "key_revocation",
  "delegation_revocation",
  "authority",
] as const;

/**
 * Structural equality of parsed JSON: arrays in order, objects with exactly
 * the same key set (member order irrelevant).
 */
function sameJson(a: unknown, b: unknown): boolean {
  if (a === null || b === null || typeof a !== "object" || typeof b !== "object") return a === b;
  if (Array.isArray(a) || Array.isArray(b)) {
    if (!Array.isArray(a) || !Array.isArray(b) || a.length !== b.length) return false;
    return a.every((x, i) => sameJson(x, b[i]));
  }
  const ka = Object.keys(a as object);
  const kb = Object.keys(b as object);
  if (ka.length !== kb.length) return false;
  for (const k of ka) {
    if (!Object.prototype.hasOwnProperty.call(b, k)) return false;
    if (!sameJson((a as Record<string, unknown>)[k], (b as Record<string, unknown>)[k])) return false;
  }
  return true;
}

if (!existsSync(join(root, "index.json"))) {
  out(`no vectors: ${join(root, "index.json")} does not exist`);
  process.exit(1);
}

const index = readJson(join(root, "index.json"));
let pass = 0;
const failures: string[] = [];

for (const id of (index.canonical ?? []) as string[]) {
  const dir = join(root, id);
  try {
    const desc = readJson(join(dir, "vector.json"));
    const input = readFileSync(join(dir, "input.json"));
    const r = canonicalize(input);
    if (desc.expected_error === null) {
      const expected = readFileSync(join(dir, "output.json"));
      if (!r.ok) failures.push(`${id}: expected canonical output, got ${r.error} (offset ${r.offset})`);
      else if (!bytesEqual(r.bytes, expected))
        failures.push(`${id}: output differs\n    expected: ${show(expected)}\n    got:      ${show(r.bytes)}`);
      else pass++;
    } else {
      if (r.ok) failures.push(`${id}: expected ${desc.expected_error}, got valid output ${show(r.bytes)}`);
      else if (r.error !== desc.expected_error)
        failures.push(`${id}: expected ${desc.expected_error}, got ${r.error} (offset ${r.offset})`);
      else pass++;
    }
  } catch (e) {
    failures.push(`${id}: malformed vector or runner error: ${String(e)}`);
  }
}

for (const id of (index.agreement ?? []) as string[]) {
  const dir = join(root, id);
  try {
    const desc = readJson(join(dir, "vector.json"));
    const at = desc.verification_time;
    if (typeof at !== "string" || !isTimestamp(at)) {
      failures.push(`${id}: malformed vector: invalid verification_time ${JSON.stringify(at)}`);
      continue;
    }
    const input = readFileSync(join(dir, "bundle.json"));
    const got = JSON.parse(resultToJson(verifyBundle(input, at)));
    const expected = desc.expected;
    const diffs: string[] = [];
    for (const f of FIELDS) {
      if (!(f in expected)) {
        diffs.push(`${f}: missing from descriptor`);
        continue;
      }
      if (!sameJson(expected[f], got[f])) {
        diffs.push(`${f}: expected ${JSON.stringify(expected[f])}, got ${JSON.stringify(got[f])}`);
      }
    }
    for (const k of Object.keys(expected)) {
      if (!(FIELDS as readonly string[]).includes(k) && k !== "detail") diffs.push(`${k}: unknown field in descriptor`);
    }
    if (diffs.length > 0) failures.push(`${id}:\n    ` + diffs.join("\n    "));
    else pass++;
  } catch (e) {
    failures.push(`${id}: malformed vector or runner error: ${String(e)}`);
  }
}

const total = (index.canonical?.length ?? 0) + (index.agreement?.length ?? 0);
for (const f of failures) out("FAIL " + f);
out(`vectors: ${pass}/${total} passed, ${failures.length} failed`);
process.exitCode = failures.length === 0 ? 0 : 1;
