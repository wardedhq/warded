// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

// Checks one shared conformance vector (testvectors/) in-process. Used by
// the command-line runner (vectors.ts) and by the node:test suite
// (vectors.test.ts). Inputs are read as raw bytes.

import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { canonicalize, firstInvalidUtf8, hashref, parse, serialize, sha256, toHex, utf8Encode } from "../src/canonical.ts";
import type { JsonObject } from "../src/canonical.ts";
import type { KeyHistoryInput } from "../src/history.ts";
import { isDidWarded, isHashref, isTimestamp } from "../src/identity.ts";
import { keyEventsResultToJson, verifyKeyEvents } from "../src/keylog.ts";
import { negotiationResultToJson, verifyNegotiation } from "../src/negotiation.ts";
import { requestResultToJson, verifyRequest } from "../src/request.ts";
import {
  checkKeySnapshot,
  checkKeySnapshotResultToJson,
  snapshotKeyEvents,
  snapshotKeyEventsResultToJson,
} from "../src/snapshot.ts";
import { SPEC, UsageError, checkAgreement, resultToJson, TAG_AGREEMENT_VERSION, verifyBundle } from "../src/verify.ts";

function textOf(b: Uint8Array): string {
  if (firstInvalidUtf8(b) >= 0) throw new Error("not UTF-8");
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

/**
 * The JSON value of a file that a test reads by itself. Descriptors are test
 * metadata, not inputs under test: JSON.parse is fine.
 */
export function jsonOf(b: Uint8Array): any {
  return JSON.parse(textOf(b));
}

export function readJson(path: string): any {
  try {
    return jsonOf(readFileSync(path));
  } catch (e) {
    throw new Error(`${path}: ${String(e)}`);
  }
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

// RFC-0004 §9.3 result keys (`warded/0.8`).
export const FIELDS = [
  "verdict",
  "error",
  "agreement_id",
  "version_id",
  "lineage",
  "depends_on",
  "state",
  "missing_consents",
  "window",
  "key_revocation",
  "identities",
  "key_basis",
  "key_freshness",
  "key_snapshots",
  "delegation_revocation",
  "authority",
  "dependency_check",
  "supersession",
] as const;

/**
 * Structural equality of parsed JSON: arrays in order, objects with exactly
 * the same key set (member order irrelevant).
 */
export function sameJson(a: unknown, b: unknown): boolean {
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

// RFC-0005 §11.3 result keys, §10.1 candidate keys and §10.4.2 / §10.4.3
// conflict, subject and resolution keys (`warded/0.8`). The outer result has
// no `key_freshness` member (§11.3).
export const NEG_FIELDS = [
  "verdict",
  "error",
  "negotiation_id",
  "state",
  "members",
  "heads",
  "inert",
  "ignored_agreements",
  "candidates",
  "conflicts",
  "key_revocation",
  "identities",
  "key_basis",
  "key_snapshots",
  "conflict_check",
  "time",
] as const;
export const CANDIDATE_FIELDS = [
  "version_id",
  "version",
  "agreement_id",
  "amends_origin",
  "proposals",
  "proposers",
  "counters",
  "participants",
  "unadmitted",
  "rejected_by",
  "withdrawn",
  "status",
  "result",
];
export const CONFLICT_FIELDS = ["versions", "subjects", "declarations", "declared_by", "affected", "resolutions", "status"];
export const SUBJECT_FIELDS = ["version_id", "agreement_id", "later_versions"];
export const RESOLUTION_FIELDS = ["version_id", "outcome", "missing_affected", "missing_instruments", "effective"];
// RFC-0002 §8 VerifyKeyEvents result keys, §7.5 identity report,
// `key_basis` entry and `key_freshness` entry keys.
export const KEYS_FIELDS = ["verdict", "error", "identities"] as const;
export const IDENTITY_FIELDS = ["identity", "tip", "sequence", "terminal", "fork", "compromised"];
export const BASIS_FIELDS = ["actor", "key", "basis"];
export const FRESHNESS_FIELDS = ["identity", "freshness", "witnessed_at"];
// RFC-0007 §9.2 result keys, `authority` keys and `agreement` summary keys
// (`warded/0.8`).
export const REQ_FIELDS = [
  "verdict",
  "error",
  "request_id",
  "owner",
  "agent",
  "server",
  "action",
  "resource",
  "resources",
  "args",
  "authority",
  "delegation_revocation",
  "key_revocation",
  "identities",
  "key_basis",
  "key_freshness",
  "key_snapshots",
  "agreement",
] as const;
export const REQ_AUTHORITY_FIELDS = ["chain", "status_times"];
export const AGREEMENT_SUMMARY_FIELDS = ["verdict", "error", "version_id", "window", "key_snapshots"];
// RFC-0002 §8.1 CheckKeySnapshot and §8.2 SnapshotKeyEvents result keys.
export const CHECK_SNAPSHOT_FIELDS = ["verdict", "error", "snapshot_id"] as const;
export const SNAPSHOT_FIELDS = ["error", "snapshot_id", "sequence"] as const;

/** True if `o` is an object with exactly the keys `want`. */
function hasKeys(o: unknown, want: readonly string[]): boolean {
  if (o === null || typeof o !== "object" || Array.isArray(o)) return false;
  const ks = Object.keys(o);
  return ks.length === want.length && want.every((k) => ks.includes(k));
}

/**
 * Key sets of the `identities`, `key_basis` and `key_freshness` elements of
 * a result (RFC-0002 §7.5), and the rules that tie two lists to the result.
 * `key_freshness`: `null` exactly when `identities` is, identities that have
 * a report, in the order of the reports, and `witnessed_at` a timestamp for
 * `"fresh"` only. `key_snapshots`: `null` exactly when `identities` is, and
 * otherwise distinct `hashref` values in byte order, at most one for each
 * report. Returns the mismatches.
 */
function keyReportShapeErrors(side: string, r: any): string[] {
  const diffs: string[] = [];
  if (r === null || typeof r !== "object") return diffs;
  for (const x of (Array.isArray(r.identities) ? r.identities : []) as unknown[]) {
    if (!hasKeys(x, IDENTITY_FIELDS)) diffs.push(`${side}: identity report key set is not the RFC-0002 §7.5 key set`);
  }
  for (const x of (Array.isArray(r.key_basis) ? r.key_basis : []) as unknown[]) {
    if (!hasKeys(x, BASIS_FIELDS)) diffs.push(`${side}: key_basis entry key set is not the RFC-0002 §7.5 key set`);
  }
  if (r.key_snapshots !== undefined) {
    // Every result but that of VerifyKeyEvents.
    const ids = r.key_snapshots as unknown;
    if ((ids === null) !== (r.identities === null)) diffs.push(`${side}: key_snapshots is not null exactly when identities is`);
    if (ids !== null) {
      const list = Array.isArray(ids) ? (ids as unknown[]) : [null];
      const ascending = list.every((x, i) => typeof x === "string" && isHashref(x) && (i === 0 || (list[i - 1] as string) < x));
      if (!ascending) diffs.push(`${side}: key_snapshots is not a list of distinct hashrefs in byte order`);
      if (list.length > ((r.identities ?? []) as unknown[]).length) diffs.push(`${side}: more key_snapshots than identity reports`);
    }
  }
  if (r.key_freshness === undefined) return diffs; // an RFC-0005 outer result or a VerifyKeyEvents result
  if ((r.key_freshness === null) !== (r.identities === null)) diffs.push(`${side}: key_freshness is not null exactly when identities is`);
  const reported = ((r.identities ?? []) as { identity: string }[]).map((x) => x.identity);
  let previous = -1;
  for (const x of (Array.isArray(r.key_freshness) ? r.key_freshness : []) as any[]) {
    if (!hasKeys(x, FRESHNESS_FIELDS)) diffs.push(`${side}: key_freshness entry key set is not the RFC-0002 §7.5 key set`);
    const position = reported.indexOf(x.identity);
    if (position <= previous) diffs.push(`${side}: key_freshness entry of ${String(x.identity)} has no report, or is not in the order of identities`);
    previous = position;
    const timed = typeof x.witnessed_at === "string" && isTimestamp(x.witnessed_at);
    if (x.freshness === "fresh" ? !timed : !["stale", "conflict"].includes(x.freshness) || x.witnessed_at !== null) {
      diffs.push(`${side}: key_freshness entry of ${String(x.identity)}: freshness ${String(x.freshness)} with witnessed_at ${String(x.witnessed_at)}`);
    }
  }
  return diffs;
}

/** Removes `detail` from a result object (RFC-0005 §11.3 lets runners ignore it). */
function withoutDetail(r: unknown): unknown {
  if (r === null || typeof r !== "object" || Array.isArray(r)) return r;
  const { detail: _d, ...rest } = r as Record<string, unknown>;
  return rest;
}

export type Category = "canonical" | "agreement" | "negotiation" | "keys" | "request" | "snapshots";
export const CATEGORIES: Category[] = ["canonical", "agreement", "negotiation", "keys", "request", "snapshots"];

/** The vector ids of each category listed in `<root>/index.json`. */
export function loadIndex(root: string): Record<Category, string[]> {
  if (!existsSync(join(root, "index.json"))) throw new Error(`no vectors: ${join(root, "index.json")} does not exist`);
  const index = readJson(join(root, "index.json"));
  return {
    canonical: (index.canonical ?? []) as string[],
    agreement: (index.agreement ?? []) as string[],
    negotiation: (index.negotiation ?? []) as string[],
    keys: (index.keys ?? []) as string[],
    request: (index.request ?? []) as string[],
    snapshots: (index.snapshots ?? []) as string[],
  };
}

/** Outcome of one vector: `null` when it passed, else a failure message. */
export interface Outcome {
  failure: string | null;
  /**
   * Standalone versus embedded comparisons made (negotiation candidates,
   * and the `agreement` summary of a request whose run reached QA step 2).
   */
  embeddedChecks: number;
}

/** Outcome of the continuity fixture checks (`checkContinuity`). */
export interface ContinuityOutcome {
  failures: string[];
  /** Fixture directories listed under `continuity` in `index.json`. */
  directories: number;
  /** Fixtures checked, over every directory. */
  fixtures: number;
  /** Vectors whose descriptor names a fixture in its `fixture` member. */
  references: number;
}

/**
 * The checks of testvectors/README.md, "Continuity fixtures" (RFC-0004
 * §4.1.1 S5), in-process: for each directory listed under `continuity` in
 * `index.json`, its manifest (1), each fixture's bytes, digest,
 * `version_id`, `spec`, `version` and `agreement_id`, and that this
 * implementation's canonicalization reproduces the bytes (2); then the
 * vectors that name a fixture (3), and the VALID `agreement/NNN-cont-*`
 * vectors with a non-empty `lineage`, which must name one (4). Beyond the
 * README, each fixture must pass RFC-0004 A1–A5 in continuity mode and,
 * when its `spec` is not the current value, fail A1 in current mode
 * (`E_SCHEMA`): the frozen objects are exactly what continuity mode exists
 * to accept (§4.1). A runner never takes `continuity` for a category.
 */
export function checkContinuity(root: string): ContinuityOutcome {
  const out: ContinuityOutcome = { failures: [], directories: 0, fixtures: 0, references: 0 };
  const fail = (id: string, msg: string): void => {
    out.failures.push(`${id}: ${msg}`);
  };
  const index = readJson(join(root, "index.json"));
  const dirs = index.continuity;
  const known = new Map<string, { agreement_id: unknown }>();
  if (!Array.isArray(dirs) || dirs.length === 0) fail("index.json", "no continuity fixture directories");
  for (const cdir of Array.isArray(dirs) ? (dirs as unknown[]) : []) {
    if (typeof cdir !== "string") {
      fail("index.json", `continuity entry ${JSON.stringify(cdir)} is not a string`);
      continue;
    }
    out.directories++;
    let m: any;
    try {
      m = readJson(join(root, cdir, "manifest.json"));
    } catch (e) {
      fail(cdir, `unreadable manifest.json: ${String(e)}`);
      continue;
    }
    // 1. Manifest.
    if (typeof m?.spec !== "string" || m.hash_tag !== TAG_AGREEMENT_VERSION || !Array.isArray(m.fixtures) || m.fixtures.length === 0) {
      fail(cdir, "manifest: spec, hash_tag or fixtures");
      continue;
    }
    for (const f of m.fixtures as any[]) {
      const id = `${cdir}/${String(f?.name)}`;
      out.fixtures++;
      // 2. Each fixture.
      const path = join(root, cdir, String(f?.file));
      if (typeof f?.file !== "string" || !existsSync(path)) {
        fail(id, `no file ${JSON.stringify(f?.file)}`);
        continue;
      }
      const bytes = readFileSync(path);
      if (toHex(sha256(bytes)) !== f.sha256) fail(id, "sha256 differs from the manifest");
      const tagged = new Uint8Array(m.hash_tag.length + 1 + bytes.length);
      tagged.set(utf8Encode(m.hash_tag), 0);
      tagged[m.hash_tag.length] = 0;
      tagged.set(bytes, m.hash_tag.length + 1);
      const vid = "sha256:" + toHex(sha256(tagged));
      if (vid !== f.version_id) fail(id, `version_id ${vid}, manifest ${String(f.version_id)}`);
      const c = canonicalize(bytes);
      if (!c.ok) {
        fail(id, `not canonicalizable: ${c.error}`);
        continue;
      }
      if (!bytesEqual(c.bytes, bytes)) fail(id, "canonicalize does not reproduce the fixture bytes");
      const p = parse(bytes);
      if (!p.ok || !(p.value instanceof Map)) {
        fail(id, "not a JSON object");
        continue;
      }
      const obj = p.value as JsonObject;
      if (hashref(TAG_AGREEMENT_VERSION, obj) !== f.version_id) fail(id, "hashref of the parsed object differs from the manifest version_id");
      if (obj.get("spec") !== m.spec || obj.get("version") !== f.version) fail(id, "spec or version differs from the manifest");
      if (typeof f.agreement_id !== "string" || (f.version === 1 && f.agreement_id !== f.version_id)) fail(id, "agreement_id");
      const cont = checkAgreement(obj, "continuity");
      if (!cont.ok) fail(id, `fails RFC-0004 A1–A5 in continuity mode: ${cont.code}`);
      const cur = checkAgreement(obj, "current");
      if (m.spec !== SPEC && (cur.ok || cur.code !== "E_SCHEMA")) fail(id, "an earlier-labelled fixture passes A1 in current mode");
      if (f.key_events !== undefined) {
        const kpath = join(root, cdir, String(f.key_events?.file));
        if (!existsSync(kpath)) {
          fail(id, `no file ${JSON.stringify(f.key_events?.file)}`);
        } else {
          const kb = readFileSync(kpath);
          if (toHex(sha256(kb)) !== f.key_events.sha256) fail(id, "key events sha256 differs from the manifest");
          const kp = parse(kb);
          if (!kp.ok || !Array.isArray(kp.value)) fail(id, "key events are not a JSON array");
        }
      }
      known.set(id, f);
    }
  }
  // 3. Vectors that name a fixture carry its agreement_id.
  const refOf = (id: string, desc: any): { agreement_id: unknown } | null => {
    if (desc.fixture === undefined) return null;
    out.references++;
    const f = known.get(desc.fixture);
    if (f === undefined) fail(id, `unknown fixture ${JSON.stringify(desc.fixture)}`);
    return f ?? null;
  };
  for (const id of (index.agreement ?? []) as string[]) {
    const desc = readJson(join(root, id, "vector.json"));
    const f = refOf(id, desc);
    if (desc.expected === undefined) continue; // a usage error has no result
    if (f !== null && desc.expected.agreement_id !== f.agreement_id) fail(id, `agreement_id is not the one recorded for ${desc.fixture}`);
    // 4. A VALID carry-forward names its fixture.
    if (
      /^agreement\/\d+-cont-/.test(id) &&
      desc.expected.verdict === "VALID" &&
      Array.isArray(desc.expected.lineage) &&
      desc.expected.lineage.length > 0 &&
      desc.fixture === undefined
    )
      fail(id, "a VALID carry-forward names no fixture");
  }
  for (const id of (index.negotiation ?? []) as string[]) {
    const desc = readJson(join(root, id, "vector.json"));
    const f = refOf(id, desc);
    if (f === null || desc.expected === undefined) continue;
    const ids = [
      ...((desc.expected.candidates ?? []) as any[]).map((c) => c.agreement_id),
      ...((desc.expected.conflicts ?? []) as any[]).flatMap((k) => (k.subjects as any[]).map((s) => s.agreement_id)),
    ];
    if (!ids.includes(f.agreement_id)) fail(id, `no candidate or subject with the agreement_id recorded for ${desc.fixture}`);
  }
  for (const id of (index.request ?? []) as string[]) {
    // Request vectors carry no `fixture` member (testvectors/README.md).
    if (readJson(join(root, id, "vector.json")).fixture !== undefined) fail(id, "a request vector names a fixture");
  }
  return out;
}

export function checkVector(root: string, category: Category, id: string): Outcome {
  try {
    if (category === "canonical") return { failure: checkCanonical(root, id), embeddedChecks: 0 };
    if (category === "agreement") return { failure: checkAgreementVector(root, id), embeddedChecks: 0 };
    if (category === "keys") return { failure: checkKeysVector(root, id), embeddedChecks: 0 };
    if (category === "snapshots") return { failure: checkSnapshotsVector(root, id), embeddedChecks: 0 };
    if (category === "request") return checkRequestVector(root, id);
    return checkNegotiationVector(root, id);
  } catch (e) {
    return { failure: `${id}: malformed vector or runner error: ${String(e)}`, embeddedChecks: 0 };
  }
}

function checkCanonical(root: string, id: string): string | null {
  const dir = join(root, id);
  const desc = readJson(join(dir, "vector.json"));
  const input = readFileSync(join(dir, "input.json"));
  const r = canonicalize(input);
  if (desc.expected_error === null) {
    const expected = readFileSync(join(dir, "output.json"));
    if (!r.ok) return `${id}: expected canonical output, got ${r.error} (offset ${r.offset})`;
    if (!bytesEqual(r.bytes, expected))
      return `${id}: output differs\n    expected: ${show(expected)}\n    got:      ${show(r.bytes)}`;
    return null;
  }
  if (r.ok) return `${id}: expected ${desc.expected_error}, got valid output ${show(r.bytes)}`;
  if (r.error !== desc.expected_error) return `${id}: expected ${desc.expected_error}, got ${r.error} (offset ${r.offset})`;
  return null;
}

/** Compares `got` with `expected` over exactly `fields`. */
function diffFields(expected: any, got: any, fields: readonly string[]): string[] {
  const diffs: string[] = [];
  for (const f of fields) {
    if (!(f in expected)) {
      diffs.push(`${f}: missing from descriptor`);
      continue;
    }
    if (!sameJson(expected[f], got[f])) {
      diffs.push(`${f}: expected ${JSON.stringify(expected[f])}, got ${JSON.stringify(got[f])}`);
    }
  }
  for (const k of Object.keys(expected)) {
    if (!fields.includes(k) && k !== "detail") diffs.push(`${k}: unknown field in descriptor`);
  }
  return diffs;
}

function verificationTime(desc: any): string {
  const at = desc.verification_time;
  if (typeof at !== "string" || !isTimestamp(at)) {
    throw new Error(`invalid verification_time ${JSON.stringify(at)}`);
  }
  return at;
}

/** The categories whose entry point verifies a bundle, with its file. */
export type BundleCategory = "agreement" | "negotiation" | "request";
export const BUNDLE_FILE: Record<BundleCategory, string> = {
  agreement: "bundle.json",
  negotiation: "negotiation.json",
  request: "request-bundle.json",
};

/** An `agreement/`, `negotiation/` or `request/` vector and its input files. */
export interface BundleVector {
  desc: any;
  at: string;
  input: Uint8Array;
  /** The supplied key history (`key_history`), undefined if there is none. */
  history: KeyHistoryInput | undefined;
  /** `expected_usage_error`: the history fails one of H1–H6; no result. */
  usageError: boolean;
}

/** Anything but a descriptor of the form that testvectors/README.md gives is a malformed vector. */
function need(ok: boolean, what: string): asserts ok {
  if (!ok) throw new Error("malformed descriptor: " + what);
}

/**
 * The descriptor and the inputs of a bundle vector (testvectors/README.md,
 * "Supplied key history"): `key_history`, if present, has exactly `logs` and
 * `snapshots`, not both empty, whose files are numbered in order;
 * `expected_usage_error` is `true` or absent, and goes with a `key_history`,
 * the category `usage` and no `expected`. Every file is read as raw bytes,
 * and a missing one throws.
 */
export function readBundleVector(root: string, category: BundleCategory, id: string): BundleVector {
  const dir = join(root, id);
  const desc = readJson(join(dir, "vector.json"));
  let history: KeyHistoryInput | undefined;
  if ("key_history" in desc) {
    const h = desc.key_history;
    need(hasKeys(h, ["logs", "snapshots"]), "key_history members");
    const files = (names: unknown, stem: string): Uint8Array[] => {
      need(Array.isArray(names), `key_history.${stem}s is not an array`);
      return names.map((name, i) => {
        need(name === `${stem}-${i + 1}.json`, `key_history names ${JSON.stringify(name)}, not ${stem}-${i + 1}.json`);
        return readFileSync(join(dir, name));
      });
    };
    history = { logs: files(h.logs, "log"), snapshots: files(h.snapshots, "snapshot") };
    need(history.logs.length + history.snapshots.length > 0, "an empty key_history");
  }
  const usageError = "expected_usage_error" in desc;
  if (usageError) need(desc.expected_usage_error === true && history !== undefined, "expected_usage_error");
  need(usageError === (desc.category === "usage") && usageError === !("expected" in desc), "category, expected and expected_usage_error");
  return { desc, at: verificationTime(desc), input: readFileSync(join(dir, BUNDLE_FILE[category])), history, usageError };
}

/** The result of the entry point of `category`, as parsed JSON, or null for a usage error. */
export function runEntryPoint(category: BundleCategory, input: Uint8Array, at: string, history?: KeyHistoryInput): any {
  try {
    if (category === "agreement") return JSON.parse(resultToJson(verifyBundle(input, at, history)));
    if (category === "negotiation") return JSON.parse(negotiationResultToJson(verifyNegotiation(input, at, history)));
    return JSON.parse(requestResultToJson(verifyRequest(input, at, history)));
  } catch (e) {
    if (e instanceof UsageError) return null;
    throw e;
  }
}

/**
 * The outcome that a usage error decides: undefined if a result was expected
 * and obtained, which the caller then compares.
 */
function usageOutcome(id: string, v: BundleVector, got: any): string | null | undefined {
  if (v.usageError) return got === null ? null : `${id}: expected a usage error, got ${JSON.stringify(got)}`;
  return got === null ? `${id}: unexpected usage error` : undefined;
}

function checkAgreementVector(root: string, id: string): string | null {
  const v = readBundleVector(root, "agreement", id);
  const { desc } = v;
  const got = runEntryPoint("agreement", v.input, v.at, v.history);
  const usage = usageOutcome(id, v, got);
  if (usage !== undefined) return usage;
  const diffs = diffFields(desc.expected, got, FIELDS);
  if (!hasKeys(desc.expected, FIELDS)) diffs.push("descriptor: expected key set is not the RFC-0004 §9.3 key set");
  if (!hasKeys(withoutDetail(got), FIELDS)) diffs.push(`result key set is not the RFC-0004 §9.3 key set: ${Object.keys(got)}`);
  diffs.push(...keyReportShapeErrors("descriptor", desc.expected), ...keyReportShapeErrors("result", got));
  return diffs.length > 0 ? `${id}:\n    ` + diffs.join("\n    ") : null;
}

/**
 * A key event log vector (RFC-0002 §8): VerifyKeyEvents takes no `at`, and
 * the descriptor has none (testvectors/README.md).
 */
function checkKeysVector(root: string, id: string): string | null {
  const dir = join(root, id);
  const desc = readJson(join(dir, "vector.json"));
  if ("verification_time" in desc) throw new Error("a keys descriptor has no verification_time");
  const input = readFileSync(join(dir, "key-event-log.json"));
  const got = JSON.parse(keyEventsResultToJson(verifyKeyEvents(input)));
  const diffs = diffFields(desc.expected, got, KEYS_FIELDS);
  if (!hasKeys(desc.expected, KEYS_FIELDS)) diffs.push("descriptor: expected key set is not the RFC-0002 §8 key set");
  if (!hasKeys(withoutDetail(got), KEYS_FIELDS)) diffs.push(`result key set is not the RFC-0002 §8 key set: ${Object.keys(got)}`);
  diffs.push(...keyReportShapeErrors("descriptor", desc.expected), ...keyReportShapeErrors("result", got));
  return diffs.length > 0 ? `${id}:\n    ` + diffs.join("\n    ") : null;
}

/**
 * A key snapshot vector (RFC-0002 §8.1, §8.2; testvectors/README.md, "Key
 * snapshot vector descriptor"): the exact result of the entry point that
 * `entry` names, and, for a key snapshot that was made, its exact bytes.
 */
function checkSnapshotsVector(root: string, id: string): string | null {
  const dir = join(root, id);
  const desc = readJson(join(dir, "vector.json"));
  const common = ["id", "description", "category", "invariants", "entry", "expected"];
  const diffs: string[] = [];
  const compare = (got: any, fields: readonly string[], section: string): void => {
    diffs.push(...diffFields(desc.expected, got, fields));
    if (!hasKeys(desc.expected, fields)) diffs.push(`descriptor: expected key set is not the RFC-0002 ${section} key set`);
    if (!hasKeys(withoutDetail(got), fields)) diffs.push(`result key set is not the RFC-0002 ${section} key set: ${Object.keys(got)}`);
  };
  if (desc.entry === "check-snapshot") {
    need(hasKeys(desc, common), "members of a check-snapshot descriptor");
    compare(JSON.parse(checkKeySnapshotResultToJson(checkKeySnapshot(readFileSync(join(dir, "key-snapshot.json"))))), CHECK_SNAPSHOT_FIELDS, "§8.1");
  } else {
    need(desc.entry === "snapshot", "entry");
    need(hasKeys(desc, [...common, "identity", "anchor", "base", "expected_snapshot"]), "members of a snapshot descriptor");
    need(typeof desc.identity === "string" && isDidWarded(desc.identity), "identity");
    need(desc.anchor === null || (typeof desc.anchor === "string" && isHashref(desc.anchor)), "anchor");
    need(desc.base === null || desc.base === "base-snapshot.json", "base");
    need(desc.expected_snapshot === (desc.expected.error === null ? "expected-snapshot.json" : null), "expected_snapshot");
    const base = desc.base === null ? null : readFileSync(join(dir, desc.base));
    const { result, bytes } = snapshotKeyEvents(readFileSync(join(dir, "key-event-log.json")), desc.identity, desc.anchor, base);
    compare(JSON.parse(snapshotKeyEventsResultToJson(result)), SNAPSHOT_FIELDS, "§8.2");
    const want = desc.expected_snapshot === null ? null : readFileSync(join(dir, desc.expected_snapshot));
    if (want === null || bytes === null ? want !== bytes : !bytesEqual(want, bytes)) {
      diffs.push(`key snapshot bytes: expected ${want === null ? "none" : show(want)}, got ${bytes === null ? "none" : show(bytes)}`);
    }
  }
  return diffs.length > 0 ? `${id}:\n    ` + diffs.join("\n    ") : null;
}

function checkNegotiationVector(root: string, id: string): Outcome {
  const v = readBundleVector(root, "negotiation", id);
  const { desc, at, input } = v;
  const got = runEntryPoint("negotiation", input, at, v.history);
  const usage = usageOutcome(id, v, got);
  if (usage !== undefined) return { failure: usage, embeddedChecks: 0 };
  const expected = desc.expected;
  const diffs = diffFields(expected, got, NEG_FIELDS);
  // Key sets, in the descriptor and in this implementation's output alike:
  // candidates (§10.1), candidate results (RFC-0004 §9.3), conflicts,
  // subjects and resolutions (§10.4.2, §10.4.3).
  for (const [side, r] of [
    ["descriptor", expected],
    ["result", got],
  ] as const) {
    if (!hasKeys(withoutDetail(r), NEG_FIELDS)) diffs.push(`${side}: key set is not the RFC-0005 §11.3 key set`);
    diffs.push(...keyReportShapeErrors(side, r));
    for (const c of (Array.isArray(r.candidates) ? r.candidates : []) as Record<string, unknown>[]) {
      if (!hasKeys(c, CANDIDATE_FIELDS)) diffs.push(`${side}: candidate ${String(c.version_id)}: key set is not the RFC-0005 §10.1 key set`);
      if (c.result !== null && !hasKeys(withoutDetail(c.result), FIELDS)) {
        diffs.push(`${side}: candidate ${String(c.version_id)}: result key set is not the RFC-0004 §9.3 key set`);
      }
      diffs.push(...keyReportShapeErrors(`${side}: candidate ${String(c.version_id)}: result`, c.result));
    }
    for (const k of (Array.isArray(r.conflicts) ? r.conflicts : []) as Record<string, unknown>[]) {
      const name = JSON.stringify(k.versions);
      if (!hasKeys(k, CONFLICT_FIELDS)) diffs.push(`${side}: conflict ${name}: key set is not the RFC-0005 §10.4.2 key set`);
      for (const x of (Array.isArray(k.subjects) ? k.subjects : []) as unknown[]) {
        if (!hasKeys(x, SUBJECT_FIELDS)) diffs.push(`${side}: conflict ${name}: subject key set is not the RFC-0005 §10.4.2 key set`);
      }
      for (const x of (Array.isArray(k.resolutions) ? k.resolutions : []) as unknown[]) {
        if (!hasKeys(x, RESOLUTION_FIELDS)) diffs.push(`${side}: conflict ${name}: resolution key set is not the RFC-0005 §10.4.3 key set`);
      }
    }
  }
  // Standalone versus embedded equivalence (RFC-0005 §9.8,
  // testvectors/README.md): each embedded bundle of a candidate, verified
  // alone on its canonical bytes with the RFC-0004 entry point and the same
  // supplied key history, gives exactly the expected result of the candidate
  // with that version_id.
  let embeddedChecks = 0;
  if (Array.isArray(expected.candidates) && expected.candidates.length > 0) {
    const parsed = parse(input);
    if (!parsed.ok) throw new Error("candidates expected for an unparsable bundle");
    const elems = ((parsed.value as JsonObject).get("agreements") as JsonObject[] | undefined) ?? [];
    for (const c of expected.candidates as { version_id: string; result: unknown }[]) {
      const elem = elems.find((a) => hashref(TAG_AGREEMENT_VERSION, a.get("agreement") as JsonObject) === c.version_id);
      if (elem === undefined) {
        if (c.result !== null) diffs.push(`candidate ${c.version_id}: result without an embedded bundle`);
        continue;
      }
      const alone = runEntryPoint("agreement", serialize(elem), at, v.history);
      embeddedChecks++;
      if (!sameJson(withoutDetail(alone), withoutDetail(c.result))) {
        diffs.push(`candidate ${c.version_id}: standalone result ${JSON.stringify(alone)} differs from the expected embedded result`);
      }
    }
  }
  return { failure: diffs.length > 0 ? `${id}:\n    ` + diffs.join("\n    ") : null, embeddedChecks };
}

/**
 * A request vector (RFC-0007, testvectors/README.md "Request vector
 * descriptor"): the exact result of VerifyRequest, its key sets, and the
 * standalone versus embedded equivalence of the `agreement` summary
 * (RFC-0007 §8.7): for a run that reached QA step 2, the embedded bundle
 * verified alone on its canonical bytes with the RFC-0004 entry point, at
 * the same time and with the same supplied key history, gives the
 * `verdict`, `error`, `version_id`, `window` and `key_snapshots` of the
 * summary.
 */
function checkRequestVector(root: string, id: string): Outcome {
  const v = readBundleVector(root, "request", id);
  const { desc, at, input } = v;
  const got = runEntryPoint("request", input, at, v.history);
  const usage = usageOutcome(id, v, got);
  if (usage !== undefined) return { failure: usage, embeddedChecks: 0 };
  const expected = desc.expected;
  const diffs = diffFields(expected, got, REQ_FIELDS);
  for (const [side, r] of [
    ["descriptor", expected],
    ["result", got],
  ] as const) {
    if (!hasKeys(withoutDetail(r), REQ_FIELDS)) diffs.push(`${side}: key set is not the RFC-0007 §9.2 key set`);
    diffs.push(...keyReportShapeErrors(side, r));
    if (r.authority !== null && !hasKeys(r.authority, REQ_AUTHORITY_FIELDS)) {
      diffs.push(`${side}: authority key set is not the RFC-0007 §9.2 key set`);
    }
    if (r.agreement !== null && !hasKeys(r.agreement, AGREEMENT_SUMMARY_FIELDS)) {
      diffs.push(`${side}: agreement summary key set is not the RFC-0007 §9.2 key set`);
    }
    if (r.agreement !== null && r.agreement.verdict === null && !Object.values(r.agreement).every((x) => x === null)) {
      diffs.push(`${side}: agreement summary without an embedded run, but not all null`);
    }
  }
  // A summary with a non-null verdict comes from QA step 2 (step 1 gives
  // five nulls; a run that failed at QA is INVALID, without a summary). The
  // expected summary is checked, and this implementation's own summary too
  // when it differs from it.
  let embeddedChecks = 0;
  const fromQA = (r: any): boolean => r.agreement !== null && typeof r.agreement === "object" && r.agreement.verdict !== null;
  if (fromQA(expected) || fromQA(got)) {
    const parsed = parse(input);
    if (!parsed.ok) throw new Error("an agreement summary for an unparsable request bundle");
    const embedded = (parsed.value as JsonObject).get("agreement");
    if (embedded === undefined) {
      diffs.push("agreement summary from QA step 2 without an embedded bundle");
    } else {
      const alone = runEntryPoint("agreement", serialize(embedded), at, v.history);
      embeddedChecks++;
      const fromAlone = {
        verdict: alone.verdict,
        error: alone.error,
        version_id: alone.version_id,
        window: alone.window,
        key_snapshots: alone.key_snapshots,
      };
      for (const [side, r] of [
        ["expected", expected],
        ["result", got],
      ] as const) {
        if (!fromQA(r) || (side === "result" && sameJson(got.agreement, expected.agreement))) continue;
        if (!sameJson(fromAlone, r.agreement)) {
          diffs.push(
            `${side}: agreement summary ${JSON.stringify(r.agreement)} differs from the standalone RFC-0004 result ${JSON.stringify(fromAlone)}`,
          );
        }
      }
    }
  }
  return { failure: diffs.length > 0 ? `${id}:\n    ` + diffs.join("\n    ") : null, embeddedChecks };
}
