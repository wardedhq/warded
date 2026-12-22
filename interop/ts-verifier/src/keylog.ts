// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

// Key events of rotatable `did:warded` identities (RFC-0002 §5–§8,
// `warded/0.8`), of both defined types: `"warded.key-event"`, whose
// outcomes are those of `warded/0.6` (§5.8), and the witnessed key events of
// ADR-0012, `"warded.key-event.witnessed"` (§5.10). The constructions of
// §5.5 (`event_id`, `nextdigest`, `seal`), the same for both types; steps
// K1–K7 per element with their pending notes, resolution K8, chain checks
// K9, the derived state of §6.4 (`Witnesses(X)` included), the judgement
// KeyState and InChain (§7), the identity reports and `key_basis` entries
// (§7.5), and the standalone entry point VerifyKeyEvents (§8). RFC-0004
// (verify.ts), RFC-0005 (negotiation.ts) and RFC-0007 (request.ts) run the
// same steps through `runKeyEvents`. Witness checkpoints (§6.5) and
// key-state freshness (§7.6) are in witness.ts.

import { hashref, parse, taggedInput } from "./canonical.ts";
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

/** `nextdigest(k, E) = hashref("warded/v1/next-key", {"key": k, "nonce": E.nonce})`. */
export function nextDigest(key: string, nonce: string): string {
  return hashref(
    TAG_NEXT_KEY,
    new Map<string, JsonValue>([
      ["key", key],
      ["nonce", nonce],
    ]),
  );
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

/** A key event that passed K1–K7 (a usable element, RFC-0002 §6.1). */
export interface KeyEvent {
  /** Position in the presented array. */
  index: number;
  id: string;
  kind: "inception" | "rotation";
  /** `Id(e)` (RFC-0002 §6.2). */
  identity: string;
  sequence: number;
  prev: string | null;
  nonce: string;
  key: string | null;
  next: { threshold: number; digests: string[] } | null;
  compromised: string[];
  seals: string[];
  /** `witnesses` of a witnessed key event, null for the plain type. */
  witnesses: WitnessConfig | null;
  /** `sigkeys(e)`, in signature order (strictly ascending). */
  sigkeys: string[];
}

/** A rotation with neither `key` nor `next` (RFC-0002 §5.3). */
function isTerminal(e: KeyEvent): boolean {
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
function nextOk(v: JsonValue | undefined): boolean {
  if (!isObject(v) || !hasExactMembers(v, ["threshold", "digests"])) return false;
  const digests = v.get("digests");
  if (!isAscendingStringArray(digests, 1, MAX_DIGESTS, isHashrefValue)) return false;
  return isIntegerIn(v.get("threshold"), 1, digests.length);
}

/**
 * `witnesses` (§5.10): exactly `threshold`, `keys` and `max_age`; 1–8
 * `did:key` (rules 1–4) strictly ascending; 1 ≤ threshold ≤ |keys|;
 * `max_age` from 60 to 31536000.
 */
function witnessesOk(v: JsonValue | undefined): boolean {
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
    if (p.has("compromised") && !isAscendingStringArray(p.get("compromised"), 1, MAX_COMPROMISED, isIdentifier)) {
      return false;
    }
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

function readKeyEvent(index: number, id: string, p: JsonObject, sigs: readonly JsonObject[]): KeyEvent {
  const kind = p.get("kind") as "inception" | "rotation";
  const next = p.get("next");
  const witnesses = p.get("witnesses");
  return {
    index,
    id,
    kind,
    identity: kind === "inception" ? identityOf(id) : (p.get("identity") as string),
    sequence: p.get("sequence") as number,
    prev: kind === "rotation" ? (p.get("prev") as string) : null,
    nonce: p.get("nonce") as string,
    key: p.has("key") ? (p.get("key") as string) : null,
    next: isObject(next)
      ? { threshold: next.get("threshold") as number, digests: next.get("digests") as string[] }
      : null,
    compromised: (p.get("compromised") as string[] | undefined) ?? [],
    seals: (p.get("seals") as string[] | undefined) ?? [],
    witnesses: isObject(witnesses)
      ? {
          threshold: witnesses.get("threshold") as number,
          keys: witnesses.get("keys") as string[],
          maxAge: witnesses.get("max_age") as number,
        }
      : null,
    sigkeys: sigs.map((s) => s.get("key") as string),
  };
}

// ---------------------------------------------------------------------------
// Derived state (RFC-0002 §6.4) and judgements (§7)

/** The derived state of one identity `X` with a resolved inception. */
interface IdentityState {
  /** `E(X)`. */
  events: KeyEvent[];
  /** `Fork(X)`, or null. */
  fork: number | null;
  /** `Tip(X)`. */
  tip: KeyEvent;
  /** `Current(X)`, or null for none. */
  current: string | null;
  opKeys: Set<string>;
  compromised: Set<string>;
  seals: Set<string>;
}

const EMPTY: ReadonlySet<string> = new Set<string>();

/**
 * The key state of one run after K1–K9: the derived state of every
 * identity, and the record of the judgements made during the run
 * (`judged` and the ok(superseded) / ok(sealed) triples, RFC-0004 §8.1).
 */
export class KeyLog {
  private readonly states = new Map<string, IdentityState>();
  /** Identities named by a dangling rotation (`Gap`). */
  private readonly gaps = new Set<string>();
  /** True if some usable rotation is not resolved. */
  readonly hasDangling: boolean;
  /** True if some identity has a fork. */
  readonly hasFork: boolean;
  private readonly judged = new Set<string>();
  private readonly basis = new Map<string, KeyBasisEntry>();

  constructor(usable: readonly KeyEvent[], resolved: ReadonlySet<string>) {
    const byIdentity = new Map<string, KeyEvent[]>();
    let dangling = false;
    for (const e of usable) {
      if (!resolved.has(e.id)) {
        // Only rotations can be dangling: every usable inception is resolved.
        dangling = true;
        this.gaps.add(e.identity);
        continue;
      }
      const list = byIdentity.get(e.identity);
      if (list === undefined) byIdentity.set(e.identity, [e]);
      else list.push(e);
    }
    this.hasDangling = dangling;
    let anyFork = false;
    for (const [X, events] of byIdentity) {
      // Fork(X): the smallest `sequence` at which two distinct events share a `prev`.
      const childrenOf = new Map<string, KeyEvent[]>();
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
      if (fork !== null) anyFork = true;
      const prefix = fork === null ? events : events.filter((e) => e.sequence < fork!);
      let tip = prefix[0]!;
      for (const e of prefix) if (e.sequence > tip.sequence) tip = e;
      const opKeys = new Set<string>();
      const compromised = new Set<string>();
      for (const e of events) {
        if (e.key !== null) opKeys.add(e.key);
        for (const c of e.compromised) compromised.add(c);
      }
      const seals = new Set<string>();
      for (const e of prefix) for (const s of e.seals) seals.add(s);
      this.states.set(X, {
        events,
        fork,
        tip,
        current: fork === null && !isTerminal(tip) ? tip.key : null,
        opKeys,
        compromised,
        seals,
      });
    }
    this.hasFork = anyFork;
  }

  /** A log with no key events. */
  static empty(): KeyLog {
    return new KeyLog([], new Set());
  }

  /** `OpKeys(X)` (empty for an identity without a resolved inception). */
  opKeys(X: string): ReadonlySet<string> {
    return this.states.get(X)?.opKeys ?? EMPTY;
  }

  /** `InChain(X, k)` (RFC-0002 §7.3). */
  inChain(X: string, k: string): boolean {
    const st = this.states.get(X);
    return st !== undefined && st.opKeys.has(k);
  }

  /**
   * `Witnesses(X)` (RFC-0002 §6.4): the configuration of `Tip(X)`, or null
   * for none, which is the case when `E(X)` is empty (always so for a
   * `did:key`) and when the tip is not a witnessed key event. Under a fork
   * the tip is the last event before it.
   */
  witnesses(X: string): WitnessConfig | null {
    return this.states.get(X)?.tip.witnesses ?? null;
  }

  /**
   * True if some event of `E(X)`, on any branch and not only the tip, has
   * this `event_id` and this `sequence` (the consistency of a witness
   * checkpoint, RFC-0002 §7.6, KF2).
   */
  holdsEvent(X: string, id: string, sequence: number): boolean {
    return this.states.get(X)?.events.some((e) => e.id === id && e.sequence === sequence) ?? false;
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
    const st = this.states.get(X);
    // KS1: no resolved inception.
    if (st === undefined) return { ok: false, code: "E_KEL_MISSING" };
    // KS2: a gap.
    if (this.gaps.has(X)) return { ok: false, code: "E_KEL_MISSING" };
    // KS3: unknown key.
    if (!st.opKeys.has(k)) return { ok: false, code: "E_KEY_UNKNOWN" };
    // KS4: every event introducing k is at or after the fork.
    const f = st.fork;
    if (f !== null && st.events.every((e) => e.key !== k || e.sequence >= f)) {
      return { ok: false, code: "E_KEL_DUPLICITY" };
    }
    // KS5: declared compromised; sealed in the prefix or not.
    if (st.compromised.has(k)) {
      return st.seals.has(sealOf()) ? { ok: true, basis: "sealed" } : { ok: false, code: "E_KEY_COMPROMISED" };
    }
    // KS6
    return k === st.current ? { ok: true, basis: "current" } : { ok: true, basis: "superseded" };
  }

  /** The identity report of `X` (RFC-0002 §7.5). */
  report(X: string): IdentityReport {
    const st = this.states.get(X);
    if (st === undefined) return { identity: X, tip: null, sequence: null, terminal: null, fork: null, compromised: [] };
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

  /** One report per resolved inception, sorted by identifier (VerifyKeyEvents, §8). */
  resolvedReports(): IdentityReport[] {
    return [...this.states.keys()].sort(byteCompare).map((X) => this.report(X));
  }
}

// ---------------------------------------------------------------------------
// K1–K9 (RFC-0002 §6)

export type KeyEventsOutcome = { ok: false; code: string } | { ok: true; notes: string[]; log: KeyLog };

const fail = (code: string): KeyEventsOutcome => ({ ok: false, code });

/**
 * Steps K1–K9 on the presented key events, in their order. Returns the
 * failing code, or the pending notes (every K1 note, then every K4 note,
 * each in array order) and the derived key state. No step reads `at`.
 */
export function runKeyEvents(elements: readonly JsonValue[]): KeyEventsOutcome {
  let k1Notes = 0;
  let k4Notes = 0;
  const ids = new Set<string>();
  const usable: KeyEvent[] = [];

  // K1–K7, each element in array order.
  for (let i = 0; i < elements.length; i++) {
    const e = elements[i]!;
    // K1
    if (isReservedType(e)) {
      k1Notes++;
      continue;
    }
    if (!keyEventSchemaOk(e)) return fail("E_SCHEMA");
    const payload = e.get("payload") as JsonObject;
    const sigs = e.get("signatures") as JsonObject[];

    // K2: `key`, then `compromised` entries, then `witnesses.keys` entries
    // (witnessed type), then signature keys.
    const keys: string[] = [];
    if (payload.has("key")) keys.push(payload.get("key") as string);
    for (const c of (payload.get("compromised") as string[] | undefined) ?? []) keys.push(c);
    const witnesses = payload.get("witnesses");
    if (isObject(witnesses)) keys.push(...(witnesses.get("keys") as string[]));
    for (const s of sigs) keys.push(s.get("key") as string);
    for (const k of keys) if (!isValidKey(parseDidKey(k)!)) return fail("E_KEY");

    // K3
    const id = keyEventId(payload);
    if (ids.has(id)) return fail("E_DUPLICATE_KEY_EVENT");
    ids.add(id);

    // K4
    if (sigs.some((s) => s.get("alg") !== "Ed25519")) {
      k4Notes++;
      continue;
    }

    // K5: every signature's encoding before any verification.
    const sigBytes: Uint8Array[] = [];
    for (const s of sigs) {
      const b = checkSignatureEncoding(s.get("value") as string);
      if (b === null) return fail("E_SIGNATURE_ENCODING");
      sigBytes.push(b);
    }

    // K6
    const message = taggedInput(TAG_KEY_EVENT, payload);
    for (let j = 0; j < sigs.length; j++) {
      if (!ed25519Verify(parseDidKey(sigs[j]!.get("key") as string)!, message, sigBytes[j]!)) return fail("E_SIGNATURE");
    }

    const ev = readKeyEvent(i, id, payload, sigs);
    // K7
    if (ev.kind === "inception") {
      if (!(ev.sigkeys.length === 1 && ev.sigkeys[0] === ev.key)) return fail("E_KEL_AUTHORITY");
      if (ev.next!.digests.includes(nextDigest(ev.key!, ev.nonce))) return fail("E_KEL");
      // Role separation (§5.10): no witness is the op key, nor a rotation
      // key that the inception commits to.
      for (const w of ev.witnesses?.keys ?? []) {
        if (w === ev.key || ev.next!.digests.includes(nextDigest(w, ev.nonce))) return fail("E_KEL");
      }
    }
    usable.push(ev);
  }

  // Pending notes: K1 first, then K4, each in array order.
  const notes: string[] = [];
  for (let n = 0; n < k1Notes; n++) notes.push("E_UNSUPPORTED_KEY_EVENT");
  for (let n = 0; n < k4Notes; n++) notes.push("E_UNSUPPORTED_ALG");

  // K8: the smallest set containing every usable inception and every usable
  // rotation whose `prev` is the `event_id` of a resolved event.
  const byId = new Map<string, KeyEvent>();
  const childrenOf = new Map<string, KeyEvent[]>();
  for (const e of usable) {
    byId.set(e.id, e);
    if (e.prev !== null) {
      const c = childrenOf.get(e.prev);
      if (c === undefined) childrenOf.set(e.prev, [e]);
      else c.push(e);
    }
  }
  const resolved = new Set<string>();
  const queue: KeyEvent[] = usable.filter((e) => e.kind === "inception");
  for (const e of queue) resolved.add(e.id);
  for (let q = 0; q < queue.length; q++) {
    for (const c of childrenOf.get(queue[q]!.id) ?? []) {
      if (resolved.has(c.id)) continue;
      resolved.add(c.id);
      queue.push(c);
    }
  }

  // K9: each resolved rotation in array order, all four clauses before the
  // next rotation. No clause compares `type`: a rotation of either type may
  // have a parent of either type (§5.10).
  for (const R of usable) {
    if (R.kind !== "rotation" || !resolved.has(R.id)) continue;
    const P = byId.get(R.prev!)!;
    // Clause 1.
    if (R.identity !== P.identity || R.sequence !== P.sequence + 1 || isTerminal(P)) return fail("E_KEL");
    // Anc(R): P and every event reachable from P through `prev`.
    const anc: KeyEvent[] = [];
    for (let x: KeyEvent | undefined = P; x !== undefined; x = x.prev === null ? undefined : byId.get(x.prev)) {
      anc.push(x);
    }
    const ancKeys = new Set<string>();
    for (const a of anc) if (a.key !== null) ancKeys.add(a.key);
    // Clause 2: signer rules 1–4 of §5.7 with respect to P.
    const committed = P.next!;
    const C = R.sigkeys.filter((k) => committed.digests.includes(nextDigest(k, P.nonce)));
    let authorized = C.length >= committed.threshold; // rule 1
    if (R.key !== null && (!R.sigkeys.includes(R.key) || C.includes(R.key))) authorized = false; // rule 2
    for (const k of R.sigkeys) if (!C.includes(k) && k !== R.key) authorized = false; // rule 3
    if (C.some((k) => ancKeys.has(k))) authorized = false; // rule 4
    if (!authorized) return fail("E_KEL_AUTHORITY");
    // Clause 3.
    for (const c of R.compromised) if (!ancKeys.has(c)) return fail("E_KEL");
    if (R.key !== null) {
      if (R.compromised.includes(R.key)) return fail("E_KEL");
      for (const a of anc) if (a.compromised.includes(R.key)) return fail("E_KEL");
    }
    // No self-commitment.
    if (R.next !== null && R.next.digests.includes(nextDigest(R.key!, R.nonce))) return fail("E_KEL");
    // No promotion (§5.7): no event of Anc(R) that has a `next`, the
    // inception included, committed R.key as a rotation key, revealed or
    // not. For A = P, rule 2 of clause 2 has already failed. An ancestor
    // other than P can be a terminal rotation (no `next`) while K9 has not
    // yet examined its child, which comes later in array order.
    if (R.key !== null) {
      for (const a of anc) {
        if (a.next !== null && a.next.digests.includes(nextDigest(R.key, a.nonce))) return fail("E_KEL");
      }
    }
    // Clause 4, for a witnessed rotation only: role separation (§5.10). No
    // witness is the new op key, the op key of an event of Anc(R), or a
    // rotation key that R commits to. A plain rotation may take a former
    // witness as its op key.
    for (const w of R.witnesses?.keys ?? []) {
      if (w === R.key || ancKeys.has(w)) return fail("E_KEL");
      if (R.next !== null && R.next.digests.includes(nextDigest(w, R.nonce))) return fail("E_KEL");
    }
  }

  return { ok: true, notes, log: new KeyLog(usable, resolved) };
}

// ---------------------------------------------------------------------------
// VerifyKeyEvents (RFC-0002 §8)

export interface KeyEventsResult {
  verdict: "VALID" | "INVALID" | "INDETERMINATE";
  error: string | null;
  identities: IdentityReport[] | null;
}

/**
 * Verifies a key event log given as raw bytes (RFC-0002 §8), with key events
 * of either defined type. A log has no `witness_checkpoints` member and the
 * entry point takes no `at`: it does not judge freshness (§7.6), and the
 * result is the same object for witnessed key events.
 */
export function verifyKeyEvents(input: Uint8Array): KeyEventsResult {
  const invalid = (error: string): KeyEventsResult => ({ verdict: "INVALID", error, identities: null });
  // P1
  const parsed = parse(input);
  if (!parsed.ok) return invalid(parsed.error);
  const log = parsed.value;
  // L1
  if (!isObject(log) || !hasExactMembers(log, ["type", "key_events"])) return invalid("E_SCHEMA");
  if (log.get("type") !== KEY_EVENT_LOG_TYPE) return invalid("E_SCHEMA");
  const elements = log.get("key_events");
  if (!Array.isArray(elements) || elements.length > MAX_KEY_EVENTS) return invalid("E_SCHEMA");
  // K1–K9
  const r = runKeyEvents(elements);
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
