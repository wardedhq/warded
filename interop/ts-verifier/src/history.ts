// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

// The supplied key history (RFC-0002 §6.6, ADR-0013): key event logs, which
// prove themselves, and key snapshots, for which the verifier vouches, given
// to Verify (RFC-0004 §8.1), VerifyNegotiation (RFC-0005 §9.1) and
// VerifyRequest (RFC-0007 §8.1) beside the bundle and `at`. H1–H6 run once per
// call, after the check of `at` and before step P1, and read the history
// alone. Every run of the call then receives the same checked history, the
// embedded RFC-0004 runs included.

import { serialize } from "./canonical.ts";
import type { JsonValue } from "./canonical.ts";
import { NO_HISTORY, closeElement, openElement, readKeyEventLog, resolveKeyEvents } from "./keylog.ts";
import type { CheckedElement, KeyEvent, KeyHistory, KeySnapshot } from "./keylog.ts";
import { readKeySnapshot } from "./snapshot.ts";
import { UsageError } from "./usage.ts";

/** At most 16 logs and at most 16 key snapshots (H1). */
export const MAX_HISTORY_LOGS = 16;
export const MAX_HISTORY_SNAPSHOTS = 16;
/** At most 768 supplied elements (H5). */
export const MAX_SUPPLIED_ELEMENTS = 768;

/**
 * The input: the raw bytes of each key event log and of each key snapshot.
 * The order of the logs fixes the order of the supplied elements; that of the
 * key snapshots has no meaning. An absent history is an empty one.
 */
export interface KeyHistoryInput {
  logs: readonly Uint8Array[];
  snapshots: readonly Uint8Array[];
}

/**
 * H1–H6 on a supplied key history. A check that fails is a usage error
 * (UsageError): the caller gives no result, whatever the bundle.
 */
export function checkKeyHistory(input?: KeyHistoryInput): KeyHistory {
  if (input === undefined || (input.logs.length === 0 && input.snapshots.length === 0)) return NO_HISTORY;
  const refuse = (message: string): never => {
    throw new UsageError("supplied key history: " + message);
  };

  // H1. Counts.
  if (input.logs.length > MAX_HISTORY_LOGS) refuse(`more than ${MAX_HISTORY_LOGS} key event logs (H1)`);
  if (input.snapshots.length > MAX_HISTORY_SNAPSHOTS) refuse(`more than ${MAX_HISTORY_SNAPSHOTS} key snapshots (H1)`);

  // H2. Logs: P1 and L1.
  const list: { log: number; element: JsonValue }[] = [];
  for (const [i, bytes] of input.logs.entries()) {
    const r = readKeyEventLog(bytes);
    if (!r.ok) return refuse(`key event log ${i + 1}: ${r.code} (H2)`);
    for (const element of r.elements) list.push({ log: i + 1, element });
  }

  // H3. Key snapshots: each VALID, one per identity, no event in two of them.
  const snapshots: KeySnapshot[] = [];
  const snapshotOf = new Map<string, number>();
  for (const [i, bytes] of input.snapshots.entries()) {
    const r = readKeySnapshot(bytes);
    if (!r.ok) return refuse(`key snapshot ${i + 1}: ${r.code} (H3)`);
    const S = r.snapshot;
    // An identity and an event never have the same value: "did:warded:…", "sha256:…".
    for (const name of [S.identity, ...S.records.map((x) => x.id)]) {
      const other = snapshotOf.get(name);
      if (other !== undefined) refuse(`key snapshots ${other} and ${i + 1} both hold ${name} (H3)`);
      snapshotOf.set(name, i + 1);
    }
    snapshots.push(S);
  }

  // H4. Elements: K1–K7 on the elements of all the logs, as one list. A
  // repeated `event_id` must be the same element, byte for byte in canonical
  // form, and is dropped; the marks of K1 and K4 are kept.
  // H5. Volume: checked as the elements are kept, which bounds the signatures
  // that H4 verifies. Which of the two fails first makes no difference: a
  // usage error has no code.
  const elements: CheckedElement[] = [];
  const keep = (c: CheckedElement): void => {
    if (elements.length === MAX_SUPPLIED_ELEMENTS) refuse(`more than ${MAX_SUPPLIED_ELEMENTS} key events (H5)`);
    elements.push(c);
  };
  const first = new Map<string, JsonValue>();
  for (const { log, element } of list) {
    const o = openElement(element);
    if (o.mark === "failed") return refuse(`key event log ${log}: a key event fails ${o.code} (H4)`);
    if (o.mark === "K1") {
      keep(o);
      continue;
    }
    const copy = first.get(o.id);
    if (copy !== undefined) {
      if (!sameJson(copy, element)) refuse(`key event log ${log}: two different copies of key event ${o.id} (H4)`);
      continue;
    }
    first.set(o.id, element);
    const c = closeElement(o);
    if (c.mark === "failed") return refuse(`key event log ${log}: key event ${o.id} fails ${c.code} (H4)`);
    keep(c);
  }

  // H6. The history alone: K8, K8a, KC and K9 with no bundle. Dangling
  // rotations and forks are information, not defects.
  const usable: KeyEvent[] = [];
  for (const c of elements) if (c.mark === null) usable.push(c.event);
  const r = resolveKeyEvents(usable, snapshots, NO_HISTORY.examined);
  if (!r.ok) return refuse(`a key event fails ${r.code} (H6)`);
  const { nodes, conflicts } = r.resolution;
  if (conflicts.size > 0) refuse(`the key events and the key snapshots of ${[...conflicts].join(", ")} disagree (H6)`);

  return { elements, snapshots, examined: new Set(usable.filter((e) => nodes.has(e.id))) };
}

/** Equal `warded-jcs-v1` bytes (RFC-0006 §3). */
function sameJson(a: JsonValue, b: JsonValue): boolean {
  const x = serialize(a);
  const y = serialize(b);
  return x.length === y.length && x.every((byte, i) => byte === y[i]);
}
