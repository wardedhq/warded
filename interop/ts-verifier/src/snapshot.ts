// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

// Key snapshots (RFC-0002 §5.12, ADR-0013): the format and its `snapshot_id`,
// and the two entry points that check one, CheckKeySnapshot (§8.1), and make
// one, SnapshotKeyEvents (§8.2). Both read no protocol version, no `at` and no
// bundle. A key snapshot is a trust input of the verifier: a run reads it only
// as part of the supplied key history (history.ts, §6.6), never from a bundle.

import { MAX_INPUT_BYTES, hashref, parse, serialize } from "./canonical.ts";
import type { JsonObject, JsonValue } from "./canonical.ts";
import { isDidWarded, isHashref } from "./identity.ts";
import {
  NO_HISTORY,
  compromisedOk,
  identityOf,
  keysOf,
  keysOk,
  nextOk,
  readCommonMembers,
  readKeyEventLog,
  runKeyEvents,
  witnessesOk,
} from "./keylog.ts";
import type { KeyNode, KeySnapshot } from "./keylog.ts";
import { hasExactMembers, isDidWardedValue, isHashrefValue, isIdentifier, isNonce, isObject } from "./schema.ts";
import { UsageError } from "./usage.ts";

/** Hash tag of `snapshot_id` (RFC-0002 §5.12, RFC-0006 §5). */
export const TAG_KEY_SNAPSHOT_ID = "warded/v1/key-snapshot-id";
/** `records` holds 1–1024 records, one per key event (RFC-0002 §5.12, §8.2 N5). */
export const MAX_RECORDS = 1024;

const KEY_SNAPSHOT_TYPE = "warded.key-snapshot";

/** `snapshot_id = hashref("warded/v1/key-snapshot-id", S)`, over the parsed object. */
export function keySnapshotId(S: JsonObject): string {
  return hashref(TAG_KEY_SNAPSHOT_ID, S);
}

// ---------------------------------------------------------------------------
// CheckKeySnapshot (RFC-0002 §8.1)

/**
 * §5.12, one record: exactly its members, with the syntax of the payload
 * members of the same names (§5.4, §5.10). `key` and `next` go together, and
 * only the last record may lack them, never `records[0]`, which also never
 * has `compromised`.
 */
function recordOk(r: JsonValue, i: number, count: number): r is JsonObject {
  if (!isObject(r) || !hasExactMembers(r, ["event", "nonce"], ["key", "next", "compromised", "witnesses"])) return false;
  if (r.has("key") !== r.has("next")) return false;
  if (!r.has("key") && (i === 0 || i !== count - 1)) return false;
  if (i === 0 && r.has("compromised")) return false;
  if (!isHashrefValue(r.get("event"))) return false;
  if (!isNonce(r.get("nonce"), 16, 64)) return false;
  if (r.has("key") && !(isIdentifier(r.get("key")) && nextOk(r.get("next")))) return false;
  if (r.has("compromised") && !compromisedOk(r.get("compromised"))) return false;
  if (r.has("witnesses") && !witnessesOk(r.get("witnesses"))) return false;
  return true;
}

/**
 * Steps P1 and S1–S4 of CheckKeySnapshot on raw bytes: the key snapshot,
 * with the node that K8a (§6.2) gives to each record, or the code of the
 * first failing step.
 */
export function readKeySnapshot(input: Uint8Array): { ok: false; code: string } | { ok: true; snapshot: KeySnapshot } {
  const fail = (code: string): { ok: false; code: string } => ({ ok: false, code });
  // P1
  const parsed = parse(input);
  if (!parsed.ok) return fail(parsed.error);
  const S = parsed.value;

  // S1: the whole object, every record included, before any key is judged.
  if (!isObject(S) || !hasExactMembers(S, ["type", "identity", "records"])) return fail("E_SCHEMA");
  if (S.get("type") !== KEY_SNAPSHOT_TYPE) return fail("E_SCHEMA");
  const identity = S.get("identity");
  if (!isDidWardedValue(identity)) return fail("E_SCHEMA");
  const list = S.get("records");
  if (!Array.isArray(list) || list.length < 1 || list.length > MAX_RECORDS) return fail("E_SCHEMA");
  const records: KeyNode[] = [];
  for (let i = 0; i < list.length; i++) {
    const r = list[i]!;
    if (!recordOk(r, i, list.length)) return fail("E_SCHEMA");
    records.push({
      id: r.get("event") as string,
      kind: i === 0 ? "inception" : "rotation",
      identity,
      sequence: i,
      prev: i === 0 ? null : records[i - 1]!.id,
      ...readCommonMembers(r),
      seals: [],
    });
  }

  // S2: rules 5–6 for the keys of each record, in order.
  for (const r of records) if (!keysOk(keysOf(r))) return fail("E_KEY");

  // S3: `records[0]` is the inception that `identity` names (§2.2).
  if (identityOf(records[0]!.id) !== identity) return fail("E_KEY_SNAPSHOT");

  // S4: distinct events.
  if (new Set(records.map((r) => r.id)).size !== records.length) return fail("E_KEY_SNAPSHOT");

  return { ok: true, snapshot: { id: keySnapshotId(S), identity, records } };
}

/** Result of CheckKeySnapshot (RFC-0002 §8.1): exactly these three keys. */
export interface CheckKeySnapshotResult {
  verdict: "VALID" | "INVALID";
  error: string | null;
  snapshot_id: string | null;
}

/**
 * CheckKeySnapshot (RFC-0002 §8.1) on the raw bytes of a key snapshot. VALID
 * says that the bytes are a key snapshot and nothing more: its records are
 * claims, which only making it again from the logs checks (§8.2, Audit).
 */
export function checkKeySnapshot(input: Uint8Array): CheckKeySnapshotResult {
  const r = readKeySnapshot(input);
  if (!r.ok) return { verdict: "INVALID", error: r.code, snapshot_id: null };
  return { verdict: "VALID", error: null, snapshot_id: r.snapshot.id };
}

/** Serializes a CheckKeySnapshot result as one line of JSON (§8.1 key order). */
export function checkKeySnapshotResultToJson(r: CheckKeySnapshotResult): string {
  return JSON.stringify({ verdict: r.verdict, error: r.error, snapshot_id: r.snapshot_id });
}

// ---------------------------------------------------------------------------
// SnapshotKeyEvents (RFC-0002 §8.2)

/** Result object of SnapshotKeyEvents (RFC-0002 §8.2): exactly these three keys. */
export interface SnapshotKeyEventsResult {
  error: string | null;
  snapshot_id: string | null;
  /** `sequence` of the anchor. */
  sequence: number | null;
}

export interface SnapshotKeyEventsOutcome {
  result: SnapshotKeyEventsResult;
  /** The key snapshot as its exact `warded-jcs-v1` bytes; null on an error. */
  bytes: Uint8Array | null;
}

/** `Rec(n)` (§8.2): `event`, and each other member if and only if `n` has it. */
function recordOf(n: KeyNode): JsonObject {
  const r: JsonObject = new Map<string, JsonValue>([
    ["event", n.id],
    ["nonce", n.nonce],
  ]);
  if (n.key !== null) r.set("key", n.key);
  if (n.next !== null) {
    r.set("next", new Map<string, JsonValue>([["threshold", n.next.threshold], ["digests", n.next.digests]]));
  }
  if (n.compromised.length > 0) r.set("compromised", n.compromised);
  if (n.witnesses !== null) {
    const { threshold, keys, maxAge } = n.witnesses;
    r.set("witnesses", new Map<string, JsonValue>([["threshold", threshold], ["keys", keys], ["max_age", maxAge]]));
  }
  return r;
}

/**
 * SnapshotKeyEvents (RFC-0002 §8.2): the key snapshot of `identity`, from its
 * inception to `anchor` (null for the tip), made from the raw bytes of a key
 * event log and, if `base` is not null, from those of an earlier key snapshot
 * of the same identity. Throws UsageError if `identity` fails W1 or `anchor`
 * is not a `hashref`.
 */
export function snapshotKeyEvents(
  log: Uint8Array,
  identity: string,
  anchor: string | null = null,
  base: Uint8Array | null = null,
): SnapshotKeyEventsOutcome {
  if (!isDidWarded(identity)) throw new UsageError("identity " + JSON.stringify(identity) + " is not a did:warded");
  if (anchor !== null && !isHashref(anchor)) throw new UsageError("anchor " + JSON.stringify(anchor) + " is not a hashref");
  const fail = (error: string): SnapshotKeyEventsOutcome => ({
    result: { error, snapshot_id: null, sequence: null },
    bytes: null,
  });

  // N0. Base, whatever the log holds.
  const snapshots: KeySnapshot[] = [];
  if (base !== null) {
    const b = readKeySnapshot(base);
    if (!b.ok || b.snapshot.identity !== identity) return fail("E_KEY_SNAPSHOT");
    snapshots.push(b.snapshot);
  }

  // N1. Verification: the elements of the log are own elements, and the base
  // is the only supplied key history. The first note is a K1 note if there is
  // one, and a K4 note otherwise.
  const elements = readKeyEventLog(log);
  if (!elements.ok) return fail(elements.code);
  const run = runKeyEvents(elements.elements, { ...NO_HISTORY, snapshots });
  if (!run.ok) return fail(run.code);
  if (run.notes.length > 0) return fail(run.notes[0]!);
  const state = run.log;

  // N2. Presence. E(identity) is defined under a conflict too (§6.4).
  if (!state.hasEvents(identity)) return fail("E_KEL_MISSING");

  // N3. One established chain.
  if (state.inConflict(identity)) return fail("E_KEY_SNAPSHOT_CONFLICT");
  if (state.hasGap(identity)) return fail("E_KEL_MISSING");
  if (state.fork(identity) !== null) return fail("E_KEL_DUPLICITY");

  // N4. Anchor.
  const chain = state.chainTo(identity, anchor);
  if (chain === null) return fail("E_KEL_MISSING");

  // N5. Limits, and N6. Result.
  if (chain.length > MAX_RECORDS) return fail("E_KEY_SNAPSHOT_LIMIT");
  const S: JsonObject = new Map<string, JsonValue>([
    ["type", KEY_SNAPSHOT_TYPE],
    ["identity", identity],
    ["records", chain.map(recordOf)],
  ]);
  const bytes = serialize(S);
  if (bytes.length > MAX_INPUT_BYTES) return fail("E_KEY_SNAPSHOT_LIMIT");
  return {
    result: { error: null, snapshot_id: keySnapshotId(S), sequence: chain[chain.length - 1]!.sequence },
    bytes,
  };
}

/** Serializes a SnapshotKeyEvents result as one line of JSON (§8.2 key order). */
export function snapshotKeyEventsResultToJson(r: SnapshotKeyEventsResult): string {
  return JSON.stringify({ error: r.error, snapshot_id: r.snapshot_id, sequence: r.sequence });
}
