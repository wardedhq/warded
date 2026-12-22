// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

// Witness checkpoints and key-state freshness of `did:warded` identities
// (RFC-0002, `warded/0.8`, ADR-0012): the checkpoint object and its
// constructions (§5.11), steps CP1–CP7 per element (§6.5), KeyFresh (§7.6),
// the `key_freshness` entries (§7.5) and the `key_revocation` of a result
// that reads a verification time (§9.4). RFC-0004 (verify.ts) and RFC-0007
// (request.ts) run them after K1–K9 (keylog.ts) and before D1. RFC-0005
// never does for its outer record, which reads no verification time, and
// neither does VerifyKeyEvents (RFC-0002 §8).

import { hashref, taggedInput } from "./canonical.ts";
import type { JsonObject, JsonValue } from "./canonical.ts";
import { checkSignatureEncoding, ed25519Verify, isValidKey, isWardedActor, parseDidKey, secs } from "./identity.ts";
import { MAX_SEQUENCE } from "./keylog.ts";
import type { IdentityReport, KeyLog } from "./keylog.ts";
import {
  byteCompare,
  envelopeOk,
  hasExactMembers,
  isDidWardedValue,
  isHashrefValue,
  isIdentifier,
  isIntegerIn,
  isTimestampValue,
} from "./schema.ts";

/** Hash tag of `checkpoint_id` (RFC-0002 §5.11, RFC-0006 §5). */
export const TAG_WITNESS_CHECKPOINT_ID = "warded/v1/witness-checkpoint-id";
/** Signature tag of witness checkpoints (RFC-0002 §5.11, RFC-0006 §6.2). */
export const TAG_WITNESS_CHECKPOINT = "warded/v1/witness-checkpoint";

/** `witness_checkpoints` holds at most 256 elements (RFC-0004 B2, RFC-0007 QB2). */
export const MAX_WITNESS_CHECKPOINTS = 256;

const WITNESS_CHECKPOINT_TYPE = "warded.witness-checkpoint";

// ---------------------------------------------------------------------------
// Objects

/** `checkpoint_id = hashref("warded/v1/witness-checkpoint-id", payload)`: it does not cover the signature. */
export function checkpointId(payload: JsonObject): string {
  return hashref(TAG_WITNESS_CHECKPOINT_ID, payload);
}

/** A checkpoint that passed CP1–CP7 (a usable element, RFC-0002 §6.5). */
export interface Checkpoint {
  identity: string;
  sequence: number;
  head: string;
  witness: string;
  issuedAt: string;
}

/** `key_freshness` entry (RFC-0002 §7.5): exactly these three keys. */
export interface KeyFreshnessEntry {
  identity: string;
  freshness: "fresh" | "stale" | "conflict";
  /** `t` of `fresh(t)`, null for `stale` and `conflict`. */
  witnessed_at: string | null;
}

// ---------------------------------------------------------------------------
// CP1–CP7 (RFC-0002 §6.5)

/**
 * CP1: §5.11, the envelope with the syntax of RFC-0004 §6.2 (`signature.key`
 * rules 1–4) and a payload with exactly the six members, no `spec` (§5.8).
 */
function checkpointSchemaOk(c: JsonValue): c is JsonObject {
  if (!envelopeOk(c)) return false;
  const p = c.get("payload") as JsonObject;
  if (!hasExactMembers(p, ["type", "identity", "sequence", "head", "witness", "issued_at"])) return false;
  if (p.get("type") !== WITNESS_CHECKPOINT_TYPE) return false;
  if (!isDidWardedValue(p.get("identity"))) return false;
  if (!isIntegerIn(p.get("sequence"), 0, MAX_SEQUENCE)) return false;
  if (!isHashrefValue(p.get("head"))) return false;
  if (!isIdentifier(p.get("witness"))) return false;
  return isTimestampValue(p.get("issued_at"));
}

export type CheckpointsOutcome = { ok: false; code: string } | { ok: true; notes: string[]; usable: Checkpoint[] };

/**
 * Steps CP1–CP7 on the presented checkpoints: every step for one element
 * before the next element is examined, in array order, so the first failing
 * element decides the code. Returns the failing code, or the CP5 notes
 * (appended at once, hence in array order) and the usable checkpoints. No
 * step reads `at` or the key state: a checkpoint for an identity the bundle
 * does not judge, by a key no key event designates, for a `head` the bundle
 * lacks, or dated after `at` is not an error here.
 */
export function runCheckpoints(elements: readonly JsonValue[]): CheckpointsOutcome {
  const fail = (code: string): CheckpointsOutcome => ({ ok: false, code });
  const notes: string[] = [];
  const usable: Checkpoint[] = [];
  const ids = new Set<string>();
  for (const c of elements) {
    // CP1
    if (!checkpointSchemaOk(c)) return fail("E_SCHEMA");
    const payload = c.get("payload") as JsonObject;
    const sig = c.get("signature") as JsonObject;
    const witness = payload.get("witness") as string;
    // CP2
    const witnessKey = parseDidKey(witness)!;
    if (!isValidKey(witnessKey)) return fail("E_KEY");
    // CP3: against every earlier element, those unusable at CP5 included.
    const id = checkpointId(payload);
    if (ids.has(id)) return fail("E_DUPLICATE_CHECKPOINT");
    ids.add(id);
    // CP4
    if (sig.get("key") !== witness) return fail("E_SIGNER_MISMATCH");
    // CP5: noted, not ignored; CP6 and CP7 are skipped.
    if (sig.get("alg") !== "Ed25519") {
      notes.push("E_UNSUPPORTED_ALG");
      continue;
    }
    // CP6
    const sigBytes = checkSignatureEncoding(sig.get("value") as string);
    if (sigBytes === null) return fail("E_SIGNATURE_ENCODING");
    // CP7
    if (!ed25519Verify(witnessKey, taggedInput(TAG_WITNESS_CHECKPOINT, payload), sigBytes)) return fail("E_SIGNATURE");
    usable.push({
      identity: payload.get("identity") as string,
      sequence: payload.get("sequence") as number,
      head: payload.get("head") as string,
      witness,
      issuedAt: payload.get("issued_at") as string,
    });
  }
  return { ok: true, notes, usable };
}

// ---------------------------------------------------------------------------
// KeyFresh (RFC-0002 §7.6)

/** Outcome of KeyFresh: **unwitnessed**, **fresh(t)**, **stale** or **conflict**. */
export type KeyFreshResult =
  | { kind: "unwitnessed" }
  | { kind: "fresh"; t: string }
  | { kind: "stale" }
  | { kind: "conflict" };

/**
 * KeyFresh for one run: a function of the derived key state (keylog.ts), the
 * usable checkpoints and `at` only, computed at most once per identity. It
 * depends neither on the order of the checkpoints nor on that of the key
 * events.
 */
export class KeyFreshness {
  private readonly log: KeyLog;
  private readonly checkpoints: readonly Checkpoint[];
  private readonly at: string;
  private readonly results = new Map<string, KeyFreshResult>();

  constructor(log: KeyLog, checkpoints: readonly Checkpoint[], at: string) {
    this.log = log;
    this.checkpoints = checkpoints;
    this.at = at;
  }

  /** `KeyFresh(X, at)` for a `did:warded` identity `X`. */
  keyFresh(X: string): KeyFreshResult {
    let r = this.results.get(X);
    if (r === undefined) {
      r = this.compute(X);
      this.results.set(X, r);
    }
    return r;
  }

  private compute(X: string): KeyFreshResult {
    // KF1
    const W = this.log.witnesses(X);
    if (W === null) return { kind: "unwitnessed" };
    // KF2: the relevant checkpoints. One by any other key, a removed witness
    // included, or dated after `at` is ignored: neither counted nor in
    // conflict.
    const relevant = this.checkpoints.filter(
      (c) => c.identity === X && W.keys.includes(c.witness) && c.issuedAt <= this.at,
    );
    // KF3: a relevant checkpoint that names no event of `E(X)`, whatever its
    // age.
    if (relevant.some((c) => !this.log.holdsEvent(X, c.head, c.sequence))) return { kind: "conflict" };
    // KF4: `t_w`, the greatest `issued_at` of each witness inside the
    // window, both bounds inclusive; the lower one is a signed integer.
    const lower = secs(this.at) - W.maxAge;
    const times: string[] = [];
    for (const w of W.keys) {
      let latest: string | null = null;
      for (const c of relevant) {
        if (c.witness !== w || secs(c.issuedAt) < lower) continue;
        if (latest === null || c.issuedAt > latest) latest = c.issuedAt;
      }
      if (latest !== null) times.push(latest);
    }
    if (times.length < W.threshold) return { kind: "stale" };
    // The `threshold`-th greatest of the `t_w`, equal values counted
    // separately.
    times.sort((a, b) => byteCompare(b, a));
    return { kind: "fresh", t: times[W.threshold - 1]! };
  }

  /**
   * The note of RFC-0004 step C9b and RFC-0003 step C15.2 for the
   * `did:warded` identity `X`, or null when the consent or the chain may
   * count (unwitnessed or fresh).
   */
  note(X: string): string | null {
    switch (this.keyFresh(X).kind) {
      case "stale":
        return "E_KEY_STATE_STALE";
      case "conflict":
        return "E_KEY_STATE_CONFLICT";
      default:
        return null;
    }
  }

  /**
   * `key_freshness` (RFC-0002 §7.5): one entry per element of `identities`
   * that is witnessed, in the order of `identities`, whether or not a step
   * needed its freshness.
   */
  entries(identities: readonly IdentityReport[]): KeyFreshnessEntry[] {
    const out: KeyFreshnessEntry[] = [];
    for (const { identity } of identities) {
      const r = this.keyFresh(identity);
      if (r.kind === "unwitnessed") continue;
      out.push({ identity, freshness: r.kind, witnessed_at: r.kind === "fresh" ? r.t : null });
    }
    return out;
  }
}

/** A `key_freshness` entry as a plain object with the key order of RFC-0002 §7.5. */
export function freshnessToPlain(f: KeyFreshnessEntry): Record<string, unknown> {
  return { identity: f.identity, freshness: f.freshness, witnessed_at: f.witnessed_at };
}

// ---------------------------------------------------------------------------
// `key_revocation` (RFC-0002 §9.4)

/** `key_revocation` of an RFC-0004 or RFC-0007 result; RFC-0005 never has `"fresh"`. */
export type KeyRevocation = "unsupported" | "unchecked" | "fresh";

/**
 * `key_revocation` over the actors whose signatures a run relied on:
 * `"unsupported"` if there is none or one of them is a `did:key`; `"fresh"`
 * if every one of them is a witnessed `did:warded`, each of which the
 * callers count only when KeyFresh found it fresh (RFC-0004 step C9b,
 * RFC-0003 step C15.2); `"unchecked"` otherwise.
 */
export function keyRevocation(reliedOn: Iterable<string>, log: KeyLog): KeyRevocation {
  const actors = [...reliedOn];
  if (actors.length === 0 || !actors.every(isWardedActor)) return "unsupported";
  return actors.every((X) => log.witnesses(X) !== null) ? "fresh" : "unchecked";
}
