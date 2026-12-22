// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

// Key events of rotatable `did:warded` identities (RFC-0002 §5–§8,
// `warded/0.8`), of both defined types: `"warded.key-event"`, whose
// outcomes are those of `warded/0.6` (§5.8), and the witnessed key events of
// ADR-0012, `"warded.key-event.witnessed"` (§5.10). The constructions of
// §5.5 (`event_id`, `nextdigest`, `seal`), the same for both types; steps
// K1–K7 per element with their pending notes; the resolution of the elements
// (K8) and of the records of the supplied key snapshots (K8a, ADR-0013); the
// chain checks KC and K9; the derived state of §6.4 (`Conflict(X)` and
// `Witnesses(X)` included); the judgement KeyState and InChain (§7); the
// identity reports, `key_basis` entries and `key_snapshots` (§7.5); and the
// standalone entry point VerifyKeyEvents (§8). RFC-0004 (verify.ts),
// RFC-0005 (negotiation.ts) and RFC-0007 (request.ts) run the same steps
// through `runKeyEvents`, with the supplied key history that history.ts has
// checked (H1–H6, §6.6). The two entry points on key snapshots (§8.1, §8.2)
// are in snapshot.ts, witness checkpoints (§6.5) and key-state freshness
// (§7.6) in witness.ts.

import { hashref, hashrefOfCanonicalText, parse, taggedInput } from "./canonical.ts";
import type { JsonObject, JsonValue } from "./canonical.ts";
import { checkSignatureEncoding, ed25519Verify, fullMatch, isValidKey, parseDidKey } from "./identity.ts";
import {
  ALG_RE,
  SIG_VALUE_RE,
  byteCompare,
  hasExactMembers,
  isAscendingStringArray,
  isDidWardedValue,
  isHashrefValue,
  isIdentifier,
  isIntegerIn,
  isNonce,
  isObject,
  isString,
} from "./schema.ts";

export const TAG_KEY_EVENT_ID = "warded/v1/key-event-id";
export const TAG_NEXT_KEY = "warded/v1/next-key";
export const TAG_STATEMENT_SEAL = "warded/v1/statement-seal";
export const TAG_KEY_EVENT = "warded/v1/key-event";

/** `key_events` holds at most 256 elements (RFC-0002 §5.9, §8). */
export const MAX_KEY_EVENTS = 256;
const MAX_SIGNATURES = 9;
const MAX_DIGESTS = 8;
const MAX_COMPROMISED = 16;
const MAX_SEALS = 256;
/** `sequence` is at most 65535 (RFC-0002 §5.4, and §5.11 for checkpoints). */
export const MAX_SEQUENCE = 65535;
/** `witnesses.keys` holds 1–8 `did:key` (RFC-0002 §5.10). */
const MAX_WITNESSES = 8;
/** Range of `witnesses.max_age` in seconds (RFC-0002 §5.10). */
const MIN_WITNESS_MAX_AGE = 60;
const MAX_WITNESS_MAX_AGE = 31536000;

const KEY_EVENT_TYPE = "warded.key-event";
/** A witnessed key event (RFC-0002 §5.10, ADR-0012). */
const WITNESSED_KEY_EVENT_TYPE = "warded.key-event.witnessed";
const KEY_EVENT_LOG_TYPE = "warded.key-event-log";
/**
 * The reserved key event types of later versions (RFC-0002 §5.8, K1). The
 * pattern also matches the witnessed type, which `warded/0.8` defines: K1
 * tests that one first.
 */
const RESERVED_TYPE_RE = /^warded\.key-event\.[a-z0-9][a-z0-9-]{0,31}$/;
const HASHREF_PREFIX = "sha256:";
const DID_WARDED_PREFIX = "did:warded:";

// ---------------------------------------------------------------------------
// Constructions (RFC-0002 §2.2, §5.5)

/** `event_id = hashref("warded/v1/key-event-id", payload)`. */
export function keyEventId(payload: JsonObject): string {
  return hashref(TAG_KEY_EVENT_ID, payload);
}

/** The `did:warded` identifier of the inception whose `event_id` is `id`. */
export function identityOf(id: string): string {
  return DID_WARDED_PREFIX + id.slice(HASHREF_PREFIX.length);
}

/**
 * `nextdigest(k, E) = hashref("warded/v1/next-key", {"key": k, "nonce": E.nonce})`.
 * One run can need more than a million of them (§6.4, Bounds), so the
 * canonical text is written directly: a `did:key` and a `b64url` nonce hold
 * no character that `warded-jcs-v1` escapes.
 */
export function nextDigest(key: string, nonce: string): string {
  return hashrefOfCanonicalText(TAG_NEXT_KEY, `{"key":"${key}","nonce":"${nonce}"}`);
}

/** `seal(T, P) = hashref("warded/v1/statement-seal", {"tag": T, "payload": P})`. */
export function seal(tag: string, payload: JsonObject): string {
  return hashref(
    TAG_STATEMENT_SEAL,
    new Map<string, JsonValue>([
      ["tag", tag],
      ["payload", payload],
    ]),
  );
}

// ---------------------------------------------------------------------------
// Objects

/**
 * The `witnesses` member of a witnessed key event (RFC-0002 §5.10): the
 * designated witness keys (`did:key`, strictly ascending), how many of them
 * must vouch, and the maximum age in seconds of a checkpoint that counts.
 */
export interface WitnessConfig {
  threshold: number;
  keys: string[];
  maxAge: number;
}

/** The `next` member: the commitment to the next rotation keys (RFC-0002 §5.4). */
export interface NextCommitment {
  threshold: number;
  digests: string[];
}

/**
 * A node (RFC-0002 §6.2, K8a): a key event presented as an element, or a
 * **pure record node**, which stands for the event that a record of a
 * supplied key snapshot summarizes and that no usable element is. K9, the
 * derived state, KeyState and KeyFresh read nodes, whichever they are.
 */
export interface KeyNode {
  /** `event_id(e)`, or the `event` of the record. */
  id: string;
  kind: "inception" | "rotation";
  /** `Id(e)` (RFC-0002 §6.2). */
  identity: string;
  sequence: number;
  prev: string | null;
  nonce: string;
  key: string | null;
  next: NextCommitment | null;
  /** `[]` when absent (§5.4 allows no empty array). */
  compromised: string[];
  /** `[]` when absent, and always for a pure record node. */
  seals: string[];
  /** `witnesses` of a witnessed key event, null for the plain type. */
  witnesses: WitnessConfig | null;
}

/** A key event that passed K1–K7 (a usable element, RFC-0002 §6.1). */
export interface KeyEvent extends KeyNode {
  /** `sigkeys(e)`, in signature order (strictly ascending). */
  sigkeys: string[];
}

/**
 * A key snapshot that CheckKeySnapshot accepts (RFC-0002 §5.12, §8.1), with
 * each record read as its pure record node (§6.2, K8a).
 */
export interface KeySnapshot {
  /** `snapshot_id` (§5.12). */
  id: string;
  identity: string;
  /** `records[i]` is the node of `sequence` i. */
  records: readonly KeyNode[];
}

/**
 * An element after K1–K7, unless it failed: marked unusable at K1 (it then
 * has no `event_id`) or at K4, or usable.
 */
export type CheckedElement =
  | { mark: "K1" }
  | { mark: "K4"; id: string }
  | { mark: null; id: string; event: KeyEvent };

/**
 * A supplied key history that passed H1–H6 (RFC-0002 §6.6, history.ts), as
 * every run of one call reads it.
 */
export interface KeyHistory {
  /** The supplied elements that H4 kept, in order. */
  elements: readonly CheckedElement[];
  /** The supplied key snapshots: distinct identities, distinct events (H3). */
  snapshots: readonly KeySnapshot[];
  /** The supplied rotations that K9 examined at H6; all of them passed. */
  examined: ReadonlySet<KeyNode>;
}

/** No supplied key history, which is the same as an empty one. */
export const NO_HISTORY: KeyHistory = { elements: [], snapshots: [], examined: new Set() };

/** A rotation with neither `key` nor `next` (RFC-0002 §5.3; §6.2 for a record). */
function isTerminal(e: KeyNode): boolean {
  return e.kind === "rotation" && e.key === null;
}

/** Identity report (RFC-0002 §7.5): exactly these six keys. */
export interface IdentityReport {
  identity: string;
  tip: string | null;
  sequence: number | null;
  terminal: boolean | null;
  fork: number | null;
  compromised: string[];
}

/** `key_basis` entry (RFC-0002 §7.5): exactly these three keys. */
export interface KeyBasisEntry {
  actor: string;
  key: string;
  basis: "superseded" | "sealed";
}

/** Outcome of KeyState (RFC-0002 §7.1). */
export type KeyStateResult = { ok: true; basis: "current" | "superseded" | "sealed" } | { ok: false; code: string };

// ---------------------------------------------------------------------------
// K1: schema (RFC-0002 §5.4, §5.6, §5.10)

/**
 * K1 rule 2: an element of a reserved key event type, that is, whose
 * `payload.type` is in the reserved family and is not the witnessed type,
 * which rule 1 tests first. `"warded.key-event.witness"` stays reserved.
 */
function isReservedType(e: JsonValue): boolean {
  if (!isObject(e)) return false;
  const p = e.get("payload");
  if (!isObject(p)) return false;
  const t = p.get("type");
  return isString(t) && t !== WITNESSED_KEY_EVENT_TYPE && fullMatch(RESERVED_TYPE_RE, t);
}

/** §5.6: 1–9 signature objects, strictly ascending by `key`. */
function signaturesOk(v: JsonValue | undefined): v is JsonObject[] {
  if (!Array.isArray(v) || v.length < 1 || v.length > MAX_SIGNATURES) return false;
  let previous: string | null = null;
  for (const s of v) {
    if (!isObject(s) || !hasExactMembers(s, ["alg", "key", "value"])) return false;
    const alg = s.get("alg");
    if (!isString(alg) || !fullMatch(ALG_RE, alg)) return false;
    const key = s.get("key");
    if (!isIdentifier(key)) return false;
    const value = s.get("value");
    if (!isString(value) || !fullMatch(SIG_VALUE_RE, value)) return false;
    if (previous !== null && !(byteCompare(previous, key) < 0)) return false;
    previous = key;
  }
  return true;
}

/** `next`: exactly `threshold` and `digests`; 1–8 digests strictly ascending; 1 ≤ threshold ≤ |digests|. */
export function nextOk(v: JsonValue | undefined): boolean {
  if (!isObject(v) || !hasExactMembers(v, ["threshold", "digests"])) return false;
  const digests = v.get("digests");
  if (!isAscendingStringArray(digests, 1, MAX_DIGESTS, isHashrefValue)) return false;
  return isIntegerIn(v.get("threshold"), 1, digests.length);
}

/** `compromised`: 1–16 `did:key` (rules 1–4), strictly ascending (§5.4). */
export function compromisedOk(v: JsonValue | undefined): boolean {
  return isAscendingStringArray(v, 1, MAX_COMPROMISED, isIdentifier);
}

/**
 * `witnesses` (§5.10): exactly `threshold`, `keys` and `max_age`; 1–8
 * `did:key` (rules 1–4) strictly ascending; 1 ≤ threshold ≤ |keys|;
 * `max_age` from 60 to 31536000.
 */
export function witnessesOk(v: JsonValue | undefined): boolean {
  if (!isObject(v) || !hasExactMembers(v, ["threshold", "keys", "max_age"])) return false;
  const keys = v.get("keys");
  if (!isAscendingStringArray(keys, 1, MAX_WITNESSES, isIdentifier)) return false;
  if (!isIntegerIn(v.get("threshold"), 1, keys.length)) return false;
  return isIntegerIn(v.get("max_age"), MIN_WITNESS_MAX_AGE, MAX_WITNESS_MAX_AGE);
}

/**
 * §5.4 for the payload's `kind` (no `spec` member, §5.8), for either
 * defined type; the witnessed type has one more member, `witnesses`, which
 * is required there and not allowed in the plain type (§5.10).
 */
function payloadOk(p: JsonObject): boolean {
  const type = p.get("type");
  if (type !== KEY_EVENT_TYPE && type !== WITNESSED_KEY_EVENT_TYPE) return false;
  const typeMembers = type === WITNESSED_KEY_EVENT_TYPE ? ["witnesses"] : [];
  const kind = p.get("kind");
  if (kind === "inception") {
    if (!hasExactMembers(p, ["type", "kind", "sequence", "nonce", "key", "next", ...typeMembers])) return false;
    if (!isIntegerIn(p.get("sequence"), 0, 0)) return false;
  } else if (kind === "rotation") {
    if (
      !hasExactMembers(
        p,
        ["type", "kind", "identity", "sequence", "prev", "nonce", ...typeMembers],
        ["key", "next", "compromised", "seals"],
      )
    )
      return false;
    // `key` is required if and only if `next` is present.
    if (p.has("key") !== p.has("next")) return false;
    if (!isDidWardedValue(p.get("identity"))) return false;
    if (!isIntegerIn(p.get("sequence"), 1, MAX_SEQUENCE)) return false;
    if (!isHashrefValue(p.get("prev"))) return false;
    if (p.has("compromised") && !compromisedOk(p.get("compromised"))) return false;
    if (p.has("seals") && !isAscendingStringArray(p.get("seals"), 1, MAX_SEALS, isHashrefValue)) return false;
  } else {
    return false;
  }
  if (!isNonce(p.get("nonce"), 16, 64)) return false;
  if (p.has("key") && !isIdentifier(p.get("key"))) return false;
  if (p.has("next") && !nextOk(p.get("next"))) return false;
  if (p.has("witnesses") && !witnessesOk(p.get("witnesses"))) return false;
  return true;
}

/** K1 rules 1 and 3: the envelope (§5.6) and the payload (§5.4, §5.10) of a defined type. */
function keyEventSchemaOk(e: JsonValue): e is JsonObject {
  if (!isObject(e) || !hasExactMembers(e, ["payload", "signatures"])) return false;
  const p = e.get("payload");
  if (!isObject(p)) return false;
  if (!signaturesOk(e.get("signatures"))) return false;
  return payloadOk(p);
}

/**
 * The members that a payload (§5.4, §5.10) and a record (§5.12) have in
 * common, under the same names and with the same rules, once those hold.
 */
export function readCommonMembers(o: JsonObject): Pick<KeyNode, "nonce" | "key" | "next" | "compromised" | "witnesses"> {
  const next = o.get("next");
  const witnesses = o.get("witnesses");
  return {
    nonce: o.get("nonce") as string,
    key: o.has("key") ? (o.get("key") as string) : null,
    next: isObject(next)
      ? { threshold: next.get("threshold") as number, digests: next.get("digests") as string[] }
      : null,
    compromised: (o.get("compromised") as string[] | undefined) ?? [],
    witnesses: isObject(witnesses)
      ? {
          threshold: witnesses.get("threshold") as number,
          keys: witnesses.get("keys") as string[],
          maxAge: witnesses.get("max_age") as number,
        }
      : null,
  };
}

function readKeyEvent(id: string, p: JsonObject, sigs: readonly JsonObject[]): KeyEvent {
  const kind = p.get("kind") as "inception" | "rotation";
  return {
    id,
    kind,
    identity: kind === "inception" ? identityOf(id) : (p.get("identity") as string),
    sequence: p.get("sequence") as number,
    prev: kind === "rotation" ? (p.get("prev") as string) : null,
    ...readCommonMembers(p),
    seals: (p.get("seals") as string[] | undefined) ?? [],
    sigkeys: sigs.map((s) => s.get("key") as string),
  };
}

// ---------------------------------------------------------------------------
// K1–K7, one element (RFC-0002 §6.1)

type FailedElement = { mark: "failed"; code: string };

/** An element that passed K1 and K2, with the `event_id` that K3 compares. */
export interface OpenedElement {
  mark: "opened";
  id: string;
  payload: JsonObject;
  signatures: readonly JsonObject[];
}

/**
 * K1, K2 and the `event_id` of one element. What K3 does with an `event_id`
 * that an earlier element has depends on where the element comes from (§6.1,
 * and H4 of §6.6), so the caller decides between this and `closeElement`.
 */
export function openElement(e: JsonValue): FailedElement | { mark: "K1" } | OpenedElement {
  // K1
  if (isReservedType(e)) return { mark: "K1" };
  if (!keyEventSchemaOk(e)) return { mark: "failed", code: "E_SCHEMA" };
  const payload = e.get("payload") as JsonObject;
  const signatures = e.get("signatures") as JsonObject[];

  // K2: `key`, then `compromised` entries, then `witnesses.keys` entries
  // (witnessed type), then signature keys.
  const keys = keysOf(readCommonMembers(payload));
  for (const s of signatures) keys.push(s.get("key") as string);
  if (!keysOk(keys)) return { mark: "failed", code: "E_KEY" };

  return { mark: "opened", id: keyEventId(payload), payload, signatures };
}

/** The keys that a payload and a record name, in the order of K2 and S2. */
export function keysOf(n: Pick<KeyNode, "key" | "compromised" | "witnesses">): string[] {
  return [...(n.key === null ? [] : [n.key]), ...n.compromised, ...(n.witnesses?.keys ?? [])];
}

/** Rules 5–6 (§3.1) for `did:key` strings that satisfy rules 1–4. */
export function keysOk(keys: readonly string[]): boolean {
  return keys.every((k) => isValidKey(parseDidKey(k)!));
}

/** K4–K7 for an element that K3 let through. */
export function closeElement(o: OpenedElement): FailedElement | CheckedElement {
  const { id, payload, signatures: sigs } = o;
  const failed = (code: string): FailedElement => ({ mark: "failed", code });

  // K4
  if (sigs.some((s) => s.get("alg") !== "Ed25519")) return { mark: "K4", id };

  // K5: every signature's encoding before any verification.
  const sigBytes: Uint8Array[] = [];
  for (const s of sigs) {
    const b = checkSignatureEncoding(s.get("value") as string);
    if (b === null) return failed("E_SIGNATURE_ENCODING");
    sigBytes.push(b);
  }

  // K6
  const message = taggedInput(TAG_KEY_EVENT, payload);
  for (let j = 0; j < sigs.length; j++) {
    if (!ed25519Verify(parseDidKey(sigs[j]!.get("key") as string)!, message, sigBytes[j]!)) return failed("E_SIGNATURE");
  }

  const ev = readKeyEvent(id, payload, sigs);
  // K7
  if (ev.kind === "inception") {
    if (!(ev.sigkeys.length === 1 && ev.sigkeys[0] === ev.key)) return failed("E_KEL_AUTHORITY");
    if (ev.next!.digests.includes(nextDigest(ev.key!, ev.nonce))) return failed("E_KEL");
    // Role separation (§5.10): no witness is the op key, nor a rotation key
    // that the inception commits to.
    for (const w of ev.witnesses?.keys ?? []) {
      if (w === ev.key || ev.next!.digests.includes(nextDigest(w, ev.nonce))) return failed("E_KEL");
    }
  }
  return { mark: null, id, event: ev };
}

// ---------------------------------------------------------------------------
// K8, K8a, KC and K9 (RFC-0002 §6.2, §6.3)

/** The resolved events of a run and the marks of KC and K9. */
export interface Resolution {
  /** `R1` by `event_id`: usable elements, and pure record nodes. */
  nodes: ReadonlyMap<string, KeyNode>;
  /** The usable rotations that are not resolved (dangling). */
  dangling: readonly KeyEvent[];
  /** The identities `X` with `Conflict(X)`. */
  conflicts: ReadonlySet<string>;
  /** The supplied key snapshots. */
  snapshots: readonly KeySnapshot[];
}

function sameStrings(a: readonly string[], b: readonly string[]): boolean {
  return a.length === b.length && a.every((x, i) => x === b[i]);
}

function sameNext(a: NextCommitment | null, b: NextCommitment | null): boolean {
  if (a === null || b === null) return a === b;
  return a.threshold === b.threshold && sameStrings(a.digests, b.digests);
}

function sameWitnesses(a: WitnessConfig | null, b: WitnessConfig | null): boolean {
  if (a === null || b === null) return a === b;
  return a.threshold === b.threshold && a.maxAge === b.maxAge && sameStrings(a.keys, b.keys);
}

/**
 * KC for one covered record: the element `e` has the identity, `sequence`,
 * kind and `prev` that K8a gives to the record `r`, and the same `nonce`,
 * `key`, `next`, `compromised` and `witnesses`, or none where `r` has none.
 * Seals are not compared: a record does not say what its event sealed.
 */
function agreesWithRecord(e: KeyEvent, r: KeyNode): boolean {
  return (
    e.identity === r.identity &&
    e.sequence === r.sequence &&
    e.kind === r.kind &&
    e.prev === r.prev &&
    e.nonce === r.nonce &&
    e.key === r.key &&
    sameNext(e.next, r.next) &&
    sameStrings(e.compromised, r.compromised) &&
    sameWitnesses(e.witnesses, r.witnesses)
  );
}

/**
 * `Anc(R)` for a rotation whose parent is `P`: `P` and every resolved event
 * reachable from `P` through `prev`. It is a set, and the walk stops at an
 * event it has already met: an element that contradicts a false key snapshot
 * can close a loop (§6.3). No resolved event is reachable through an
 * unresolved one, since a rotation whose parent is resolved is resolved.
 */
function ancestors(P: KeyNode, nodes: ReadonlyMap<string, KeyNode>): KeyNode[] {
  const met = new Set<string>();
  const anc: KeyNode[] = [];
  let x: KeyNode | undefined = P;
  while (x !== undefined && !met.has(x.id)) {
    met.add(x.id);
    anc.push(x);
    x = x.prev === null ? undefined : nodes.get(x.prev);
  }
  return anc;
}

/** Clause 1 of K9: `R` continues the chain of its parent `P`. It reads no other ancestor. */
function continuesChain(R: KeyEvent, P: KeyNode): boolean {
  return R.identity === P.identity && R.sequence === P.sequence + 1 && !isTerminal(P);
}

/**
 * K9 for one resolved rotation `R` with parent `P`: the four clauses in
 * order, and the code of the first that fails, or null. No clause compares
 * `type`: a rotation of either type may have a parent of either type
 * (§5.10).
 */
function checkRotation(R: KeyEvent, P: KeyNode, nodes: ReadonlyMap<string, KeyNode>): string | null {
  // Clause 1.
  if (!continuesChain(R, P)) return "E_KEL";
  const anc = ancestors(P, nodes);
  const ancKeys = new Set<string>();
  for (const a of anc) if (a.key !== null) ancKeys.add(a.key);
  // Clause 2: signer rules 1–4 of §5.7 with respect to P.
  const committed = P.next!;
  const C = R.sigkeys.filter((k) => committed.digests.includes(nextDigest(k, P.nonce)));
  let authorized = C.length >= committed.threshold; // rule 1
  if (R.key !== null && (!R.sigkeys.includes(R.key) || C.includes(R.key))) authorized = false; // rule 2
  for (const k of R.sigkeys) if (!C.includes(k) && k !== R.key) authorized = false; // rule 3
  if (C.some((k) => ancKeys.has(k))) authorized = false; // rule 4
  if (!authorized) return "E_KEL_AUTHORITY";
  // Clause 3.
  for (const c of R.compromised) if (!ancKeys.has(c)) return "E_KEL";
  if (R.key !== null) {
    if (R.compromised.includes(R.key)) return "E_KEL";
    for (const a of anc) if (a.compromised.includes(R.key)) return "E_KEL";
  }
  // No self-commitment.
  if (R.next !== null && R.next.digests.includes(nextDigest(R.key!, R.nonce))) return "E_KEL";
  // No promotion (§5.7): no event of Anc(R) that has a `next`, the inception
  // included, committed R.key as a rotation key, revealed or not. For A = P,
  // rule 2 of clause 2 has already failed. An ancestor other than P can be a
  // terminal rotation (no `next`) while K9 has not yet examined its child,
  // which comes later in the order of U.
  if (R.key !== null) {
    for (const a of anc) {
      if (a.next !== null && a.next.digests.includes(nextDigest(R.key, a.nonce))) return "E_KEL";
    }
  }
  // Clause 4, for a witnessed rotation only: role separation (§5.10). No
  // witness is the new op key, the op key of an event of Anc(R), or a
  // rotation key that R commits to. A plain rotation may take a former
  // witness as its op key.
  for (const w of R.witnesses?.keys ?? []) {
    if (w === R.key || ancKeys.has(w)) return "E_KEL";
    if (R.next !== null && R.next.digests.includes(nextDigest(w, R.nonce))) return "E_KEL";
  }
  return null;
}

/**
 * K8, K8a, KC and K9 over the usable elements, in the order of `U`, and the
 * supplied key snapshots. A rotation whose chain of elements reaches an
 * inception (`R0`) fails the run when it fails K9; an anchored one, whose
 * chain goes through a pure record node, marks a conflict instead.
 *
 * `examined` holds supplied rotations that already passed K9 at H6. Unless KC
 * marks a conflict here, they need no second check (§6.4, Bounds): each
 * ancestor of such a rotation has the same `event_id` as at H6, hence the
 * same members, whether an element or a record stands for it. The set holds
 * the event objects of the history, so a copy that the bundle holds, whose
 * signers may differ, is always checked.
 *
 * Conflict marks form a set, and do not depend on the order of the checks
 * (§6.3). So an anchored rotation is not examined once the identities that it
 * would mark are both in conflict, and where KC marked one, the marks of
 * clause 1 come first. This keeps every run within the bounds of §6.4:
 * elements that contradict false key snapshots can join the chains of all of
 * them into one, but a rotation that is still examined then descends from
 * elements and from the records of one key snapshot at most.
 */
export function resolveKeyEvents(
  usable: readonly KeyEvent[],
  snapshots: readonly KeySnapshot[],
  examined: ReadonlySet<KeyNode>,
): { ok: false; code: string } | { ok: true; resolution: Resolution } {
  const elements = new Map<string, KeyEvent>();
  const childrenOf = new Map<string, KeyEvent[]>();
  for (const e of usable) {
    elements.set(e.id, e);
    if (e.prev !== null) {
      const c = childrenOf.get(e.prev);
      if (c === undefined) childrenOf.set(e.prev, [e]);
      else c.push(e);
    }
  }
  const nodes = new Map<string, KeyNode>();
  // Adds the given nodes, and every usable rotation whose `prev` is the
  // `event_id` of a node already added.
  const close = (roots: readonly KeyNode[]): void => {
    const queue = roots.slice();
    for (const n of queue) nodes.set(n.id, n);
    for (let q = 0; q < queue.length; q++) {
      for (const c of childrenOf.get(queue[q]!.id) ?? []) {
        if (nodes.has(c.id)) continue;
        nodes.set(c.id, c);
        queue.push(c);
      }
    }
  };

  // K8: R0, from the usable inceptions.
  close(usable.filter((e) => e.kind === "inception"));
  const r0 = new Set(nodes.keys());

  // K8a and KC: a usable element with the `event_id` of a record covers it
  // and is the node, resolved or not; it then has to agree with the record.
  // Every other record is a pure record node, and R1 grows from those too.
  const conflicts = new Set<string>();
  const pure: KeyNode[] = [];
  for (const S of snapshots) {
    for (const r of S.records) {
      const e = elements.get(r.id);
      if (e === undefined) pure.push(r);
      else if (!agreesWithRecord(e, r)) conflicts.add(S.identity);
    }
  }
  close(pure);

  // K9: each resolved rotation that is an element, in the order of U, all
  // four clauses before the next rotation.
  const rotations = usable.filter((e) => e.kind === "rotation" && nodes.has(e.id));
  const mark = (R: KeyEvent, P: KeyNode): void => {
    conflicts.add(R.identity);
    conflicts.add(P.identity);
  };
  const contradicted = conflicts.size > 0;
  if (contradicted) {
    for (const R of rotations) {
      const P = nodes.get(R.prev!)!;
      if (!r0.has(R.id) && !continuesChain(R, P)) mark(R, P);
    }
  }
  for (const R of rotations) {
    if (!contradicted && examined.has(R)) continue;
    const P = nodes.get(R.prev!)!;
    const anchored = !r0.has(R.id);
    if (anchored && conflicts.has(R.identity) && conflicts.has(P.identity)) continue;
    const code = checkRotation(R, P, nodes);
    if (code === null) continue;
    if (!anchored) return { ok: false, code };
    mark(R, P);
  }

  const dangling = usable.filter((e) => !nodes.has(e.id));
  return { ok: true, resolution: { nodes, dangling, conflicts, snapshots } };
}

// ---------------------------------------------------------------------------
// Derived state (RFC-0002 §6.4) and judgements (§7)

/** The derived state of an identity `X` that is not in conflict and has a resolved event. */
interface IdentityState {
  /** `Fork(X)`, or null. */
  fork: number | null;
  /** `Tip(X)`. */
  tip: KeyNode;
  /** `Current(X)`, or null for none. */
  current: string | null;
  compromised: Set<string>;
  seals: Set<string>;
}

const EMPTY: ReadonlySet<string> = new Set<string>();

function deriveState(events: readonly KeyNode[]): IdentityState {
  // Fork(X): the smallest `sequence` at which two distinct events share a `prev`.
  const childrenOf = new Map<string, KeyNode[]>();
  for (const e of events) {
    if (e.prev === null) continue;
    const c = childrenOf.get(e.prev);
    if (c === undefined) childrenOf.set(e.prev, [e]);
    else c.push(e);
  }
  let fork: number | null = null;
  for (const siblings of childrenOf.values()) {
    if (siblings.length < 2) continue;
    for (const s of siblings) if (fork === null || s.sequence < fork) fork = s.sequence;
  }
  const prefix = fork === null ? events : events.filter((e) => e.sequence < fork!);
  let tip = prefix[0]!;
  for (const e of prefix) if (e.sequence > tip.sequence) tip = e;
  const compromised = new Set<string>();
  for (const e of events) for (const c of e.compromised) compromised.add(c);
  const seals = new Set<string>();
  for (const e of prefix) for (const s of e.seals) seals.add(s);
  return { fork, tip, current: fork === null && !isTerminal(tip) ? tip.key : null, compromised, seals };
}

/**
 * The key state of one run after K1–K9: the derived state of every
 * identity, and the record of the judgements made during the run
 * (`judged` and the ok(superseded) / ok(sealed) triples, RFC-0004 §8.1).
 * Under `Conflict(X)` only `OpKeys(X)` is defined, `Seals(X)` is empty and
 * `Witnesses(X)` is none (RFC-0002 §6.4).
 */
export class KeyLog {
  private readonly nodes: ReadonlyMap<string, KeyNode>;
  private readonly conflicts: ReadonlySet<string>;
  private readonly snapshots: readonly KeySnapshot[];
  /** `E(X)` for each identity that has a resolved event. */
  private readonly events = new Map<string, KeyNode[]>();
  /** Identities named by a dangling rotation (`Gap`). */
  private readonly gaps: ReadonlySet<string>;
  /** The states computed so far: a run judges few of the identities it holds. */
  private readonly states = new Map<string, IdentityState>();
  private readonly judged = new Set<string>();
  private readonly basis = new Map<string, KeyBasisEntry>();

  constructor(r: Resolution) {
    this.nodes = r.nodes;
    this.conflicts = r.conflicts;
    this.snapshots = r.snapshots;
    this.gaps = new Set(r.dangling.map((e) => e.identity));
    for (const n of r.nodes.values()) {
      const list = this.events.get(n.identity);
      if (list === undefined) this.events.set(n.identity, [n]);
      else list.push(n);
    }
  }

  /** A log with no key events. */
  static empty(): KeyLog {
    return new KeyLog({ nodes: new Map(), dangling: [], conflicts: EMPTY, snapshots: [] });
  }

  /** The state of `X`, or null if `Conflict(X)` or if `E(X)` is empty. */
  private state(X: string): IdentityState | null {
    const known = this.states.get(X);
    if (known !== undefined) return known;
    const events = this.events.get(X);
    if (events === undefined || this.conflicts.has(X)) return null;
    const st = deriveState(events);
    this.states.set(X, st);
    return st;
  }

  /** `Conflict(X)`: KC or K9 marked a conflict with a supplied key snapshot. */
  inConflict(X: string): boolean {
    return this.conflicts.has(X);
  }

  /** `E(X)` is not empty. */
  hasEvents(X: string): boolean {
    return this.events.has(X);
  }

  /** `Gap(X)`: some dangling rotation names `X`. */
  hasGap(X: string): boolean {
    return this.gaps.has(X);
  }

  /** `Fork(X)`, or null for none (and where it is not defined). */
  fork(X: string): number | null {
    return this.state(X)?.fork ?? null;
  }

  /** True if some usable rotation is not resolved. */
  get hasDangling(): boolean {
    return this.gaps.size > 0;
  }

  /** True if some identity has a fork. */
  get hasFork(): boolean {
    return [...this.events.keys()].some((X) => this.fork(X) !== null);
  }

  /**
   * The chain from the inception of `X` to `Tip(X)`, or to the event of
   * `E(X)` whose `event_id` is `anchor`; null if there is no such event
   * (SnapshotKeyEvents, §8.2, N4). For an `X` with resolved events and
   * neither conflict nor fork, so that `E(X)` is one chain.
   */
  chainTo(X: string, anchor: string | null): KeyNode[] | null {
    const end = anchor === null ? this.state(X)?.tip : this.nodes.get(anchor);
    if (end === undefined || end.identity !== X) return null;
    return ancestors(end, this.nodes).reverse();
  }

  /** `OpKeys(X)`, on every branch, and under a conflict too. */
  opKeys(X: string): ReadonlySet<string> {
    const keys = new Set<string>();
    for (const e of this.events.get(X) ?? []) if (e.key !== null) keys.add(e.key);
    return keys;
  }

  /**
   * `InChain(X, k)` (RFC-0002 §7.3): `E(X)` is not empty and `k` is in
   * `OpKeys(X)`, whether or not `X` is in conflict.
   */
  inChain(X: string, k: string): boolean {
    return this.events.get(X)?.some((e) => e.key === k) ?? false;
  }

  /**
   * `Witnesses(X)` (RFC-0002 §6.4): the configuration of `Tip(X)`, or null
   * for none, which is the case when `E(X)` is empty (always so for a
   * `did:key`), when the tip is not a witnessed key event, and under a
   * conflict. Under a fork the tip is the last event before it.
   */
  witnesses(X: string): WitnessConfig | null {
    return this.state(X)?.tip.witnesses ?? null;
  }

  /**
   * True if some event of `E(X)`, on any branch and not only the tip,
   * presented or summarized by a record, has this `event_id` and this
   * `sequence` (the consistency of a witness checkpoint, RFC-0002 §7.6,
   * KF2).
   */
  holdsEvent(X: string, id: string, sequence: number): boolean {
    const e = this.nodes.get(id);
    return e !== undefined && e.identity === X && e.sequence === sequence;
  }

  /**
   * `KeyState(X, k, s)` (RFC-0002 §7.1), first matching rule wins; `sealOf`
   * computes `s`, needed only at KS5. Records `X` as judged and the
   * ok(superseded) and ok(sealed) triples (§7.5).
   */
  keyState(X: string, k: string, sealOf: () => string): KeyStateResult {
    this.judged.add(X);
    const r = this.judge(X, k, sealOf);
    if (r.ok && r.basis !== "current") {
      this.basis.set(X + " " + k + " " + r.basis, { actor: X, key: k, basis: r.basis });
    }
    return r;
  }

  private judge(X: string, k: string, sealOf: () => string): KeyStateResult {
    // KS0: a key event contradicts a supplied key snapshot, or fails against it.
    if (this.conflicts.has(X)) return { ok: false, code: "E_KEY_SNAPSHOT_CONFLICT" };
    // KS1: no inception of X, presented or summarized.
    const st = this.state(X);
    if (st === null) return { ok: false, code: "E_KEL_MISSING" };
    // KS2: a gap.
    if (this.gaps.has(X)) return { ok: false, code: "E_KEL_MISSING" };
    // KS3: unknown key.
    if (!this.inChain(X, k)) return { ok: false, code: "E_KEY_UNKNOWN" };
    // KS4: every event introducing k is at or after the fork.
    const f = st.fork;
    if (f !== null && this.events.get(X)!.every((e) => e.key !== k || e.sequence >= f)) {
      return { ok: false, code: "E_KEL_DUPLICITY" };
    }
    // KS5: declared compromised; sealed in the prefix or not. Only presented
    // rotations have seals.
    if (st.compromised.has(k)) {
      return st.seals.has(sealOf()) ? { ok: true, basis: "sealed" } : { ok: false, code: "E_KEY_COMPROMISED" };
    }
    // KS6
    return k === st.current ? { ok: true, basis: "current" } : { ok: true, basis: "superseded" };
  }

  /**
   * The identity report of `X` (RFC-0002 §7.5); it names no state if `E(X)`
   * is empty or `X` is in conflict.
   */
  report(X: string): IdentityReport {
    const st = this.state(X);
    if (st === null) return { identity: X, tip: null, sequence: null, terminal: null, fork: null, compromised: [] };
    return {
      identity: X,
      tip: st.tip.id,
      sequence: st.tip.sequence,
      terminal: isTerminal(st.tip),
      fork: st.fork,
      compromised: [...st.compromised].sort(byteCompare),
    };
  }

  /** One report per actor on which KeyState was called, sorted by identifier. */
  judgedReports(): IdentityReport[] {
    return [...this.judged].sort(byteCompare).map((X) => this.report(X));
  }

  /** The distinct ok(superseded) and ok(sealed) triples, sorted by actor, key, basis. */
  keyBasis(): KeyBasisEntry[] {
    return [...this.basis.values()].sort(
      (a, b) => byteCompare(a.actor, b.actor) || byteCompare(a.key, b.key) || byteCompare(a.basis, b.basis),
    );
  }

  /**
   * `key_snapshots` (§7.5): the `snapshot_id` of each supplied key snapshot
   * whose identity has a report, in byte order.
   */
  judgedSnapshots(): string[] {
    return this.snapshots
      .filter((s) => this.judged.has(s.identity))
      .map((s) => s.id)
      .sort(byteCompare);
  }

  /** One report per identity with resolved events, sorted by identifier (VerifyKeyEvents, §8). */
  resolvedReports(): IdentityReport[] {
    return [...this.events.keys()].sort(byteCompare).map((X) => this.report(X));
  }
}

// ---------------------------------------------------------------------------
// K1–K9 (RFC-0002 §6)

export type KeyEventsOutcome = { ok: false; code: string } | { ok: true; notes: string[]; log: KeyLog };

/**
 * Steps K1–K9 on the presented key events `U`: the elements that the bundle
 * or the log holds (`own`), in their order, then the supplied elements of
 * `history`. Returns the failing code, or the pending notes (every K1 note,
 * then every K4 note, each in the order of `U`) and the derived key state. No
 * step reads `at`.
 */
export function runKeyEvents(own: readonly JsonValue[], history: KeyHistory = NO_HISTORY): KeyEventsOutcome {
  const fail = (code: string): KeyEventsOutcome => ({ ok: false, code });
  let k1Notes = 0;
  let k4Notes = 0;
  const ids = new Set<string>();
  const usable: KeyEvent[] = [];
  const keep = (c: CheckedElement): void => {
    if (c.mark === "K1") k1Notes++;
    else if (c.mark === "K4") k4Notes++;
    else usable.push(c.event);
  };

  // K1–K7, each own element in array order.
  for (const e of own) {
    const o = openElement(e);
    if (o.mark === "failed") return fail(o.code);
    if (o.mark === "K1") {
      keep(o);
      continue;
    }
    // K3
    if (ids.has(o.id)) return fail("E_DUPLICATE_KEY_EVENT");
    ids.add(o.id);
    const c = closeElement(o);
    if (c.mark === "failed") return fail(c.code);
    keep(c);
  }

  // The supplied elements: H4 has run K1–K7 on them, and none failed. K3
  // merges one whose event the bundle holds, even in an unusable copy: it
  // takes no further part and adds no note.
  for (const c of history.elements) {
    if (c.mark !== "K1") {
      if (ids.has(c.id)) continue;
      ids.add(c.id);
    }
    keep(c);
  }

  // Pending notes: K1 first, then K4, each in the order of U.
  const notes: string[] = [];
  for (let n = 0; n < k1Notes; n++) notes.push("E_UNSUPPORTED_KEY_EVENT");
  for (let n = 0; n < k4Notes; n++) notes.push("E_UNSUPPORTED_ALG");

  // K8, K8a, KC and K9.
  const r = resolveKeyEvents(usable, history.snapshots, history.examined);
  if (!r.ok) return fail(r.code);
  return { ok: true, notes, log: new KeyLog(r.resolution) };
}

// ---------------------------------------------------------------------------
// VerifyKeyEvents (RFC-0002 §8)

export interface KeyEventsResult {
  verdict: "VALID" | "INVALID" | "INDETERMINATE";
  error: string | null;
  identities: IdentityReport[] | null;
}

/**
 * Steps P1 and L1 (RFC-0002 §8) on the raw bytes of a key event log: its
 * elements, or the failing code.
 */
export function readKeyEventLog(input: Uint8Array): { ok: false; code: string } | { ok: true; elements: readonly JsonValue[] } {
  const schema = { ok: false as const, code: "E_SCHEMA" };
  // P1
  const parsed = parse(input);
  if (!parsed.ok) return { ok: false, code: parsed.error };
  const log = parsed.value;
  // L1
  if (!isObject(log) || !hasExactMembers(log, ["type", "key_events"])) return schema;
  if (log.get("type") !== KEY_EVENT_LOG_TYPE) return schema;
  const elements = log.get("key_events");
  if (!Array.isArray(elements) || elements.length > MAX_KEY_EVENTS) return schema;
  return { ok: true, elements };
}

/**
 * Verifies a key event log given as raw bytes (RFC-0002 §8), with key events
 * of either defined type. A log has no `witness_checkpoints` member and the
 * entry point takes no `at`: it does not judge freshness (§7.6), and the
 * result is the same object for witnessed key events. It takes no supplied
 * key history either (§6.6): it judges one log alone.
 */
export function verifyKeyEvents(input: Uint8Array): KeyEventsResult {
  const invalid = (error: string): KeyEventsResult => ({ verdict: "INVALID", error, identities: null });
  // P1, L1
  const log = readKeyEventLog(input);
  if (!log.ok) return invalid(log.code);
  // K1–K9
  const r = runKeyEvents(log.elements);
  if (!r.ok) return invalid(r.code);
  const identities = r.log.resolvedReports();
  if (r.notes.length > 0) return { verdict: "INDETERMINATE", error: r.notes[0]!, identities };
  if (r.log.hasDangling) return { verdict: "INDETERMINATE", error: "E_KEL_MISSING", identities };
  if (r.log.hasFork) return { verdict: "INDETERMINATE", error: "E_KEL_DUPLICITY", identities };
  return { verdict: "VALID", error: null, identities };
}

/** An identity report as a plain object with the key order of RFC-0002 §7.5. */
export function reportToPlain(r: IdentityReport): Record<string, unknown> {
  return {
    identity: r.identity,
    tip: r.tip,
    sequence: r.sequence,
    terminal: r.terminal,
    fork: r.fork,
    compromised: r.compromised,
  };
}

/** A `key_basis` entry as a plain object with the key order of RFC-0002 §7.5. */
export function basisToPlain(b: KeyBasisEntry): Record<string, unknown> {
  return { actor: b.actor, key: b.key, basis: b.basis };
}

/** Serializes a VerifyKeyEvents result as one line of JSON (RFC-0002 §8 key order). */
export function keyEventsResultToJson(r: KeyEventsResult): string {
  return JSON.stringify({
    verdict: r.verdict,
    error: r.error,
    identities: r.identities === null ? null : r.identities.map(reportToPlain),
  });
}
