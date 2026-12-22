// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

// The properties that testvectors/README.md ("Required coverage for M6 key
// snapshots", "Properties") requires of every implementation, in-process, on
// inputs built from the shared vectors:
//   E1       a supplied key event log equals inlining (RFC-0002 §5.12, E1);
//   E2       a key snapshot equals the history it summarizes, but for
//            `key_snapshots` and for seals (RFC-0002 §5.12, E2);
//   rolling  a key snapshot extended log by log is that of the whole log
//            (RFC-0002 §8.2);
//   order    the order of the supplied logs and key snapshots changes nothing
//            but which error an INVALID result reports (RFC-0002 §6.6).
// Used by the command-line runner (vectors.ts) and by vectors.test.ts.

import { readFileSync } from "node:fs";
import { join } from "node:path";
import { MAX_INPUT_BYTES, parse, serialize, sha256, toHex } from "../src/canonical.ts";
import type { JsonObject, JsonValue } from "../src/canonical.ts";
import { MAX_KEY_EVENTS, identityOf, keyEventId, verifyKeyEvents } from "../src/keylog.ts";
import { snapshotKeyEvents } from "../src/snapshot.ts";
import type { SnapshotKeyEventsOutcome } from "../src/snapshot.ts";
import { readBundleVector, readJson, runEntryPoint, sameJson } from "./vector-runner.ts";
import type { BundleCategory } from "./vector-runner.ts";

/** E2 is checked on the vectors whose distinct key events are at most this many. */
const E2_MAX_EVENTS = 32;
/**
 * Rolling is checked here at every key event of a log of at most this many,
 * and at a sample of those of a longer one, whose cost is quadratic (each cut
 * verifies the whole log again). interop/conformance.mjs checks every cut of
 * every log on both command-line tools.
 */
const ROLLING_EVERY_CUT = 64;

/** Outcome of the checks of one property on one vector. */
export interface PropertyOutcome {
  /** Comparisons made; 0 when the property does not apply to the vector. */
  checks: number;
  /** Among them, those whose expected outcome is a usage error. */
  usageErrors: number;
  failures: string[];
}

function outcome(): PropertyOutcome {
  return { checks: 0, usageErrors: 0, failures: [] };
}

/** One comparison: `got` and `want` are results, or null for a usage error. */
function compare(out: PropertyOutcome, what: string, got: unknown, want: unknown): void {
  out.checks++;
  if (want === null) out.usageErrors++;
  if (!sameJson(got, want)) {
    const text = (r: unknown): string => (r === null ? "a usage error" : JSON.stringify(r));
    out.failures.push(`${what}:\n    expected ${text(want)}\n    got      ${text(got)}`);
  }
}

function isObject(v: JsonValue | undefined): v is JsonObject {
  return v instanceof Map;
}

/** A string that two JSON values share if and only if they are equal. */
function fingerprint(v: JsonValue): string {
  return toHex(sha256(serialize(v)));
}

/** The bytes of a key event log (RFC-0002 §8). */
function logOf(events: readonly JsonValue[]): Uint8Array {
  return serialize(
    new Map<string, JsonValue>([
      ["type", "warded.key-event-log"],
      ["key_events", [...events]],
    ]),
  );
}

/**
 * The bundles of an input: the bundle itself and the bundles embedded in it,
 * the elements of `agreements` in a negotiation bundle and the `agreement` of
 * a request bundle.
 */
function bundlesOf(category: BundleCategory, input: JsonObject): JsonObject[] {
  let embedded: JsonValue | undefined;
  if (category === "negotiation") embedded = input.get("agreements");
  else if (category === "request") embedded = [input.get("agreement") ?? null];
  return [input, ...(Array.isArray(embedded) ? embedded.filter(isObject) : [])];
}

/** The input with `events` as the `key_events` of each of its bundles, or without any. */
function withKeyEvents(category: BundleCategory, input: Uint8Array, events: readonly JsonValue[] | null): Uint8Array {
  const parsed = parse(input);
  if (!parsed.ok || !isObject(parsed.value)) throw new Error("not a JSON object");
  for (const b of bundlesOf(category, parsed.value)) {
    if (events === null) b.delete("key_events");
    else b.set("key_events", [...events]);
  }
  return serialize(parsed.value);
}

/** A vector without `key_history` on which E1 and E2 are checked. */
interface Presented {
  at: string;
  input: Uint8Array;
  expected: any;
  /** `U`: the distinct key events of the bundles of the input, in order of appearance. */
  events: JsonValue[];
  /** True if the input itself has `events` as its `key_events`, and no other bundle. */
  plain: boolean;
}

function presented(root: string, category: BundleCategory, id: string): Presented | null {
  const v = readBundleVector(root, category, id);
  if (v.history !== undefined) return null;
  const parsed = parse(v.input);
  if (!parsed.ok || !isObject(parsed.value)) return null;
  const events: JsonValue[] = [];
  const elementOf = new Map<string, string>();
  let count = 0;
  for (const b of bundlesOf(category, parsed.value)) {
    const list = b.get("key_events");
    if (list === undefined) continue;
    if (!Array.isArray(list)) return null;
    for (const e of list) {
      count++;
      // Two elements with equal `payload` members are equal, or the vector is
      // left out: which copy counts depends on the bundle that holds it.
      const payload = isObject(e) ? e.get("payload") : undefined;
      const name = payload === undefined ? "element " + fingerprint(e) : "payload " + fingerprint(payload);
      const known = elementOf.get(name);
      if (known === undefined) {
        elementOf.set(name, fingerprint(e));
        events.push(e);
      } else if (known !== fingerprint(e)) {
        return null;
      }
    }
  }
  if (events.length < 1 || events.length > MAX_KEY_EVENTS) return null;
  return { at: v.at, input: v.input, expected: v.desc.expected, events, plain: category === "agreement" && count === events.length };
}

/**
 * The result that E1 gives for `U`: that of the input, with no history, when
 * `U` is the `key_events` of each of its bundles; undefined if that input is
 * over 1 MiB. For an agreement vector whose key events are `U` already, the
 * expected result of the vector.
 */
function inlined(category: BundleCategory, p: Presented): any {
  if (p.plain) return p.expected;
  const input = withKeyEvents(category, p.input, p.events);
  return input.length > MAX_INPUT_BYTES ? undefined : runEntryPoint(category, input, p.at);
}

/**
 * E1 on one vector: the input without any `key_events`, with `U` supplied as
 * two logs, its second half first, gives the result of inlining `U`. If the
 * log of `U` is INVALID, supplying it is a usage error instead.
 */
export function checkLogEqualsInlining(root: string, category: BundleCategory, id: string): PropertyOutcome {
  const out = outcome();
  const p = presented(root, category, id);
  if (p === null) return out;
  const half = Math.ceil(p.events.length / 2);
  const logs = [logOf(p.events.slice(half)), logOf(p.events.slice(0, half))];
  const want = verifyKeyEvents(logOf(p.events)).verdict === "INVALID" ? null : inlined(category, p);
  if (want === undefined) return out;
  const got = runEntryPoint(category, withKeyEvents(category, p.input, null), p.at, { logs, snapshots: [] });
  compare(out, `${id}: E1`, got, want);
  return out;
}

/** The identity and the `sequence` of a key event that K1 accepts. */
function placeOf(e: JsonValue): { id: string; identity: string; sequence: number; seals: boolean } {
  const p = (e as JsonObject).get("payload") as JsonObject;
  const id = keyEventId(p);
  return {
    id,
    identity: p.get("kind") === "inception" ? identityOf(id) : (p.get("identity") as string),
    sequence: p.get("sequence") as number,
    seals: p.has("seals"),
  };
}

/**
 * The RFC-0004 result of the `agreement` of a request bundle, with `events`
 * as its `key_events`, or null if there is none. An `agreement` summary
 * does not say which identities its run judged; this result does.
 */
function embeddedAlone(category: BundleCategory, p: Presented): any {
  if (category !== "request") return null;
  const parsed = parse(withKeyEvents(category, p.input, p.events));
  const embedded = parsed.ok ? (parsed.value as JsonObject).get("agreement") : undefined;
  return embedded === undefined ? null : runEntryPoint("agreement", serialize(embedded), p.at);
}

/**
 * `r` with `key_snapshots` as the supplied key snapshot `sid` of `X` makes
 * it, in every result object; `alone` is that of `embeddedAlone`.
 */
function withKeySnapshots(category: BundleCategory, r: any, alone: any, X: string, sid: string): any {
  const one = (x: any): any => {
    if (x === null) return null;
    const judged = x.identities?.some((i: { identity: string }) => i.identity === X) ?? false;
    return { ...x, key_snapshots: x.identities === null ? null : judged ? [sid] : [] };
  };
  const out = one(r);
  if (category === "negotiation" && out.candidates !== null) {
    out.candidates = out.candidates.map((c: any) => ({ ...c, result: one(c.result) }));
  }
  if (category === "request" && out.agreement !== null) {
    out.agreement = { ...out.agreement, key_snapshots: one(alone)?.key_snapshots ?? null };
  }
  return out;
}

/**
 * E2 on one vector whose `U` is a VALID log of at most 32 elements: for each
 * identity it holds and each key event of its chain, the key snapshot up to
 * that event, with one log of the elements that it does not summarize and of
 * those that have `seals`, gives the result of E1 but for `key_snapshots`.
 */
export function checkSnapshotEqualsHistory(root: string, category: BundleCategory, id: string): PropertyOutcome {
  const out = outcome();
  const p = presented(root, category, id);
  if (p === null || p.events.length > E2_MAX_EVENTS) return out;
  const whole = logOf(p.events);
  if (verifyKeyEvents(whole).verdict !== "VALID") return out;
  const want = inlined(category, p);
  if (want === undefined) return out;
  const alone = embeddedAlone(category, p);
  const bare = withKeyEvents(category, p.input, null);
  for (const e of p.events) {
    const cut = placeOf(e);
    const { result, bytes } = snapshotKeyEvents(whole, cut.identity, cut.id);
    if (bytes === null || result.sequence !== cut.sequence) {
      out.failures.push(`${id}: E2: no key snapshot up to ${cut.id}: ${String(result.error)}`);
      continue;
    }
    const rest = p.events.filter((x) => {
      const place = placeOf(x);
      return place.identity !== cut.identity || place.sequence > cut.sequence || place.seals;
    });
    const got = runEntryPoint(category, bare, p.at, { logs: [logOf(rest)], snapshots: [bytes] });
    compare(out, `${id}: E2 up to ${cut.id}`, got, withKeySnapshots(category, want, alone, cut.identity, result.snapshot_id!));
  }
  return out;
}

/**
 * Rolling, on one `keys/` vector whose log is VALID: the key snapshot up to
 * a key event, extended with the later key events of the identity only, is
 * the key snapshot of the whole log, byte for byte.
 */
export function checkRolling(root: string, id: string): PropertyOutcome {
  const out = outcome();
  const log = readFileSync(join(root, id, "key-event-log.json"));
  if (verifyKeyEvents(log).verdict !== "VALID") return out;
  const parsed = parse(log);
  if (!parsed.ok) throw new Error("a VALID log that does not parse");
  const events = (parsed.value as JsonObject).get("key_events") as JsonValue[];
  const sampled = (i: number): boolean => i < 4 || i >= events.length - 4 || i % 16 === 0;
  const cuts = events.length <= ROLLING_EVERY_CUT ? events : events.filter((_, i) => sampled(i));
  const wholes = new Map<string, SnapshotKeyEventsOutcome>();
  for (const e of cuts) {
    const cut = placeOf(e);
    const whole = wholes.get(cut.identity) ?? snapshotKeyEvents(log, cut.identity);
    wholes.set(cut.identity, whole);
    const base = snapshotKeyEvents(log, cut.identity, cut.id);
    const later = events.filter((x) => {
      const place = placeOf(x);
      return place.identity === cut.identity && place.sequence > cut.sequence;
    });
    const rolled = base.bytes === null ? base : snapshotKeyEvents(logOf(later), cut.identity, null, base.bytes);
    compare(out, `${id}: rolling from ${cut.id}`, rolled.result, whole.result);
    if (whole.bytes === null || rolled.bytes === null || toHex(rolled.bytes) !== toHex(whole.bytes)) {
      out.failures.push(`${id}: rolling from ${cut.id}: the bytes differ from the key snapshot of the whole log`);
    }
  }
  return out;
}

/**
 * Order, on one vector with a `key_history`: two or more logs in reverse
 * order give the same verdict and, unless it is INVALID, the same result; two
 * or more key snapshots in reverse order change nothing; a usage error stays
 * one.
 */
export function checkHistoryOrder(root: string, category: BundleCategory, id: string): PropertyOutcome {
  const out = outcome();
  if (!("key_history" in readJson(join(root, id, "vector.json")))) return out;
  const v = readBundleVector(root, category, id);
  const { logs, snapshots } = v.history!;
  const want = v.usageError ? null : v.desc.expected;
  if (logs.length >= 2) {
    const got = runEntryPoint(category, v.input, v.at, { logs: [...logs].reverse(), snapshots });
    const invalid = want !== null && want.verdict === "INVALID";
    compare(out, `${id}: logs in reverse order`, invalid ? (got?.verdict ?? null) : got, invalid ? "INVALID" : want);
  }
  if (snapshots.length >= 2) {
    const got = runEntryPoint(category, v.input, v.at, { logs, snapshots: [...snapshots].reverse() });
    compare(out, `${id}: key snapshots in reverse order`, got, want);
  }
  return out;
}

/** The outcomes of one property over a set of vectors, added up. */
export interface PropertyTotals extends PropertyOutcome {
  name: string;
  /** Vectors on which the property applies. */
  vectors: number;
}

const BUNDLE_CATEGORIES: readonly BundleCategory[] = ["agreement", "negotiation", "request"];

/** The four properties over the vectors of `index` (`loadIndex`). */
export function checkProperties(root: string, index: Record<BundleCategory | "keys", string[]>): PropertyTotals[] {
  const overBundles = (check: (root: string, category: BundleCategory, id: string) => PropertyOutcome): PropertyOutcome[] =>
    BUNDLE_CATEGORIES.flatMap((category) => index[category].map((id) => check(root, category, id)));
  const total = (name: string, outcomes: PropertyOutcome[]): PropertyTotals => ({
    name,
    vectors: outcomes.filter((o) => o.checks > 0).length,
    checks: outcomes.reduce((n, o) => n + o.checks, 0),
    usageErrors: outcomes.reduce((n, o) => n + o.usageErrors, 0),
    failures: outcomes.flatMap((o) => o.failures),
  });
  return [
    total("E1 (a log equals inlining)", overBundles(checkLogEqualsInlining)),
    total("E2 (a key snapshot equals the history it summarizes)", overBundles(checkSnapshotEqualsHistory)),
    total("rolling", index.keys.map((id) => checkRolling(root, id))),
    total("order", overBundles(checkHistoryOrder)),
  ];
}
