// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

// Unit tests for witnessed key events and witness checkpoints (M6,
// warded/0.8, ADR-0012): the type `"warded.key-event.witnessed"` (RFC-0002
// §5.10: K1, K2, K7, K9 clause 4) and `Witnesses(X)` (§6.4); checkpoints
// (§5.11) and steps CP1–CP7 (§6.5); KeyFresh (§7.6), `key_freshness` (§7.5)
// and `key_revocation` (§9.4); and their wiring into RFC-0004 (B2, §8.4a,
// C9b, C15.2), RFC-0007 (QB2, §8.5, QA, QT) and RFC-0005 (B2, §9.8, §11.3).
// Everything is built and signed here with node:crypto Ed25519 keys derived
// as in testvectors/README.md; the first tests pin the builders to constants
// published by the vectors, and the last ones run over the shared vectors.

import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { hashref, parse, serialize, sha256, toHex, utf8Encode } from "../src/canonical.ts";
import type { JsonObject, JsonValue } from "../src/canonical.ts";
import { TAG_REVOCATION_STATUS } from "../src/authority.ts";
import { b64urlDecode, b64urlEncode, didKeyFromPublicKey } from "../src/identity.ts";
import { keyEventsResultToJson, runKeyEvents, verifyKeyEvents } from "../src/keylog.ts";
import type { KeyEventsResult, KeyLog, WitnessConfig } from "../src/keylog.ts";
import type { KeyHistoryInput } from "../src/history.ts";
import {
  TAG_NEGOTIATION_EVENT,
  TAG_NEGOTIATION_EVENT_ID,
  TAG_NEGOTIATION_ID,
  negotiationResultToJson,
  verifyNegotiation,
} from "../src/negotiation.ts";
import type { NegotiationResult } from "../src/negotiation.ts";
import { TAG_REQUEST, requestResultToJson, verifyRequest } from "../src/request.ts";
import type { RequestResult } from "../src/request.ts";
import { SPEC, resultToJson, verifyBundle } from "../src/verify.ts";
import type { Result } from "../src/verify.ts";
import { KeyFreshness, TAG_WITNESS_CHECKPOINT, checkpointId, keyRevocation, runCheckpoints } from "../src/witness.ts";
import type { Checkpoint, KeyFreshResult } from "../src/witness.ts";
import {
  agreementVersionId,
  bytesOf,
  envelope,
  hex,
  keyEventLog,
  makeAgreementOf,
  makeBundle,
  makeCheckpoint,
  makeConsentOf,
  makeDelegationOf,
  makeInception,
  makeRotation,
  makeStatusOf,
  signKeyEvent,
  testKey,
  toJson,
  witnessedBy,
} from "./helpers.ts";
import type { Envelope, Head, KeyEvent, Link, Plain, TestKey } from "./helpers.ts";
import { FIELDS, REQ_FIELDS, loadIndex, readBundleVector } from "./vector-runner.ts";
import type { BundleCategory } from "./vector-runner.ts";

type Obj = { [k: string]: Plain };

const AT = "2026-12-08T12:00:00Z";
const T9 = "2026-12-08T09:00:00Z";
const T11 = "2026-12-08T11:00:00Z";
const T1130 = "2026-12-08T11:30:00Z";
const DAY = 86400;

const aliceOp = [1, 2, 3, 4].map((i) => testKey("alice-op-" + i)) as [TestKey, TestKey, TestKey, TestKey];
const aliceRot = Array.from({ length: 12 }, (_, i) => testKey("alice-rot-" + (i + 1)));
const rot = (...ns: number[]): TestKey[] => ns.map((n) => aliceRot[n - 1]!);
const bobOp = testKey("bob-op-1");
const bobRot = [1, 2, 3].map((i) => testKey("bob-rot-" + i));
const malloryOp = testKey("mallory-op");
const alice = testKey("alice");
const bob = testKey("bob");
const agentA = testKey("agent-a");
const agentB = testKey("agent-b");
const [w1, w2, w3, w4] = [1, 2, 3, 4].map((i) => testKey("witness-" + i)) as [TestKey, TestKey, TestKey, TestKey];

/** The configuration of alice-x and bob-x: witness-1 to witness-3, threshold 2, one day. */
const W123 = witnessedBy([w1, w2, w3], 2);
/** A `did:key` that satisfies rules 1–4 and that rule 6 rejects: the small-order point of RFC-0006 §6.5, entry 1. */
const REJECTED = didKeyFromPublicKey(hex("01" + "00".repeat(31)));
/** A syntactically valid `hashref` that names nothing. */
const H = (byte: string): string => "sha256:" + byte.repeat(32);
/** A fixed 16-byte nonce per label. */
const nonceOf = (label: string): string => b64urlEncode(sha256(utf8Encode("witness.test: " + label)).slice(0, 16));
/** The timestamp `seconds` after `at`. */
const shift = (at: string, seconds: number): string => new Date(Date.parse(at) + seconds * 1000).toISOString().slice(0, 19) + "Z";

// alice-x and bob-x, as in the vectors.
const AX = makeInception(aliceOp[0], rot(1, 2, 3), 2, "7TpsFY9uLMAaQRKQjLY-dw", { over: W123 });
const BX = makeInception(bobOp, bobRot, 2, "6L8wIh2D_p4aXQklKxnaVQ", { over: W123 });
// alice-w: the same keys, without witnesses.
const AW = makeInception(aliceOp[0], rot(1, 2, 3), 2, "11LY9Uefh8RfC_q8b2fRQg");

/** The soft rotation 1 of `parent` to alice-op-2, or `key`; plain unless `over` says otherwise. */
function rotation1(parent: KeyEvent, over: Obj = {}, opts: { key?: TestKey; signers?: TestKey[]; compromised?: string[]; label?: string } = {}): KeyEvent {
  const key = opts.key ?? aliceOp[1];
  return makeRotation(parent, {
    nonce: nonceOf(opts.label ?? "rotation 1"),
    key,
    rot: rot(4, 5, 6),
    signers: opts.signers ?? [...rot(1, 2), key],
    compromised: opts.compromised,
    over,
  });
}

/** A rotation 2 of a `rotation1`, to alice-op-3. */
function rotation2(parent: KeyEvent, over: Obj = {}, opts: { key?: TestKey; compromised?: string[] } = {}): KeyEvent {
  const key = opts.key ?? aliceOp[2];
  return makeRotation(parent, {
    nonce: nonceOf("rotation 2"),
    key,
    rot: rot(7, 8, 9),
    signers: [...rot(4, 5), key],
    compromised: opts.compromised,
    over,
  });
}

/** A terminal rotation 1 of `parent`. */
const terminal1 = (parent: KeyEvent, over: Obj = {}): KeyEvent => makeRotation(parent, { nonce: nonceOf("terminal"), signers: rot(1, 2), over });

/** The two checkpoints that make a head of alice-x or bob-x fresh at `AT`, `witnessed_at` 11:00. */
const freshCps = (head: Head): Envelope[] => [makeCheckpoint(w1, head, T11), makeCheckpoint(w2, head, T1130)];
/** `e` as a head with members replaced (a `KeyEvent` holds them as non-enumerable properties). */
const headOf = (e: Head, over: Partial<Head> = {}): Head => ({ identity: e.identity, id: e.id, sequence: e.sequence, ...over });
/** A head of the identity of `X` that no key event has. */
const unknownHead = (X: Head): Head => headOf(X, { id: H("77"), sequence: X.sequence + 1 });

function keys(events: Plain[]): KeyEventsResult {
  return verifyKeyEvents(bytesOf(keyEventLog(events)));
}

function expectKeys(events: Plain[], verdict: string, error: string | null, msg = ""): void {
  const r = keys(events);
  assert.equal(r.verdict, verdict, `${msg} ${keyEventsResultToJson(r)}`);
  assert.equal(r.error, error, `${msg} ${keyEventsResultToJson(r)}`);
}

function logOf(events: Plain[]): KeyLog {
  const r = runKeyEvents(events.map((e) => toJson(e)));
  if (!r.ok) throw new Error("key events fail " + r.code);
  return r.log;
}

function usableOf(checkpoints: Plain[]): Checkpoint[] {
  const r = runCheckpoints(checkpoints.map((c) => toJson(c)));
  if (!r.ok) throw new Error("checkpoints fail " + r.code);
  return r.usable;
}

/** `KeyFresh(X, at)` over the given key events and checkpoints. */
function keyFresh(events: Plain[], checkpoints: Plain[], at = AT, X = AX.identity): KeyFreshResult {
  return new KeyFreshness(logOf(events), usableOf(checkpoints), at).keyFresh(X);
}

const FRESH = (t: string): KeyFreshResult => ({ kind: "fresh", t });
const STALE: KeyFreshResult = { kind: "stale" };
const CONFLICT: KeyFreshResult = { kind: "conflict" };
const UNWITNESSED: KeyFreshResult = { kind: "unwitnessed" };

// ---------------------------------------------------------------------------
// Constructions

describe("fixed values published by the vectors (RFC-0002 §5.5, §5.10, §5.11)", () => {
  test("keys/118: a witnessed inception, with the tags of any key event", () => {
    assert.equal(AX.id, "sha256:7667a13ac2a43d188c7c2482a3c50d0eb86cc0e529652afe75492adfdd46f67a");
    assert.equal(AX.identity, "did:warded:7667a13ac2a43d188c7c2482a3c50d0eb86cc0e529652afe75492adfdd46f67a");
    assert.equal(BX.identity, "did:warded:6cd10cd0e11893320991f918a700969240bb5219addd26ab34ac1ad129a3a432");
    expectKeys([AX, BX], "VALID", null);
    // `type` is inside the hashed payload: the plain inception with the same
    // members is another identity (§5.8, §5.10).
    assert.notEqual(makeInception(aliceOp[0], rot(1, 2, 3), 2, "7TpsFY9uLMAaQRKQjLY-dw").identity, AX.identity);
  });

  test("agreement/564: checkpoint_id and signature of its first checkpoint", () => {
    const c = makeCheckpoint(w1, AX, T11);
    const jcs =
      '{"head":"sha256:7667a13ac2a43d188c7c2482a3c50d0eb86cc0e529652afe75492adfdd46f67a",' +
      '"identity":"did:warded:7667a13ac2a43d188c7c2482a3c50d0eb86cc0e529652afe75492adfdd46f67a",' +
      '"issued_at":"2026-12-08T11:00:00Z","sequence":0,"type":"warded.witness-checkpoint",' +
      '"witness":"did:key:z6MkgH4KGPMGngsxAyaKnTdj6mNBsEb6eifKSQxfHhgsgNZu"}';
    const id = "sha256:1989e9a6758113ca4bd84315773d464755b3c798a92ef829fdfdc286393e107c";
    assert.deepEqual(serialize(toJson(c.payload)), utf8Encode(jcs));
    assert.equal(checkpointId(toJson(c.payload) as JsonObject), id);
    // From scratch: SHA-256 over the tag, a zero byte and the JCS bytes.
    assert.equal("sha256:" + toHex(sha256(utf8Encode("warded/v1/witness-checkpoint-id\u0000" + jcs))), id);
    assert.equal(TAG_WITNESS_CHECKPOINT, "warded/v1/witness-checkpoint");
    assert.equal(c.signature.value, "5bPYvHloedLzpTYnOjQLw0xdmHWl5JnAWZjI8I_-t8TMTIItUWSFfzUY7zo98uEUWbjk21TH8RDfdvZrwgPMBA");
  });
});

// ---------------------------------------------------------------------------
// Witnessed key events

describe("witnessed key events: K1, K2 (RFC-0002 §5.10)", () => {
  /** An inception like alice-x's with these `witnesses` (undefined: none). */
  const withWitnesses = (witnesses: Plain | undefined, type = "warded.key-event.witnessed"): KeyEvent =>
    makeInception(aliceOp[0], rot(1, 2, 3), 2, nonceOf("K1"), { over: { type, witnesses } });
  const dids = (...ks: TestKey[]): string[] => ks.map((k) => k.did).sort();
  const three = dids(w1, w2, w3);

  test("the witnesses object is closed: threshold, keys and max_age, all required", () => {
    const good: Obj = { threshold: 2, keys: three, max_age: DAY };
    expectKeys([withWitnesses(good)], "VALID", null);
    const { threshold: _t, ...noThreshold } = good;
    const { keys: _k, ...noKeys } = good;
    const { max_age: _m, ...noMaxAge } = good;
    const bad: [string, Plain | undefined][] = [
      ["absent", undefined],
      ["null", null],
      ["an array", [good]],
      ["a string", "witnesses"],
      ["empty", {}],
      ["no threshold", noThreshold],
      ["no keys", noKeys],
      ["no max_age", noMaxAge],
      ["a fourth member", { ...good, note: "x" }],
    ];
    for (const [label, w] of bad) expectKeys([withWitnesses(w)], "INVALID", "E_SCHEMA", label);
  });

  test("keys: 1 to 8 did:key that satisfy rules 1–4, strictly ascending", () => {
    const pool = [w1, w2, w3, w4, alice, bob, agentA, agentB, testKey("charlie")];
    const cfg = (list: Plain, threshold: Plain = 1): Obj => ({ threshold, keys: list, max_age: DAY });
    expectKeys([withWitnesses(cfg(dids(w1)))], "VALID", null, "one key");
    expectKeys([withWitnesses(cfg(dids(...pool.slice(0, 8)), 8))], "VALID", null, "eight keys");
    const bad: [string, Plain][] = [
      ["no key", []],
      ["nine keys", dids(...pool)],
      ["descending", [...three].reverse()],
      ["a repeated key", [three[0]!, three[0]!, three[1]!]],
      ["a did:warded", [three[0]!, AW.identity].sort()],
      ["not a string", [1]],
      ["null", [null]],
      ["a truncated did:key", [w1.did.slice(0, -1)]],
      ["another multicodec", ["did:key:zQ3shokFTS3brHcDQrn82RUDfCZESWL1ZdCEJwekUDPQiYBme"]],
      ["not an array", w1.did],
    ];
    for (const [label, list] of bad) expectKeys([withWitnesses(cfg(list))], "INVALID", "E_SCHEMA", label);
  });

  test("threshold: 1 to the number of keys; max_age: 60 to 31536000", () => {
    const cfg = (threshold: Plain, maxAge: Plain): Obj => ({ threshold, keys: three, max_age: maxAge });
    for (const t of [1, 2, 3]) expectKeys([withWitnesses(cfg(t, DAY))], "VALID", null, "threshold " + t);
    for (const t of [0, -1, 4, "2", null, true]) expectKeys([withWitnesses(cfg(t, DAY))], "INVALID", "E_SCHEMA", "threshold " + String(t));
    for (const m of [60, 31536000]) expectKeys([withWitnesses(cfg(2, m))], "VALID", null, "max_age " + m);
    for (const m of [59, 0, -60, 31536001, "86400", null]) expectKeys([withWitnesses(cfg(2, m))], "INVALID", "E_SCHEMA", "max_age " + String(m));
  });

  test("the type decides: a plain event has no witnesses, a witnessed event of any kind has them", () => {
    expectKeys([withWitnesses(W123.witnesses, "warded.key-event")], "INVALID", "E_SCHEMA", "plain inception");
    expectKeys([AW, rotation1(AW, { witnesses: W123.witnesses! })], "INVALID", "E_SCHEMA", "plain rotation");
    expectKeys([AW, terminal1(AW, { witnesses: W123.witnesses! })], "INVALID", "E_SCHEMA", "plain terminal rotation");
    const type = "warded.key-event.witnessed";
    expectKeys([AW, rotation1(AW, { type })], "INVALID", "E_SCHEMA", "witnessed rotation without witnesses");
    expectKeys([AW, terminal1(AW, { type })], "INVALID", "E_SCHEMA", "witnessed terminal rotation without witnesses");
    expectKeys([AW, rotation1(AW, W123)], "VALID", null, "witnessed rotation");
    expectKeys([AW, terminal1(AW, W123)], "VALID", null, "witnessed terminal rotation");
    // The rules of §5.4 for the kind still apply to the witnessed type.
    const { next: _n, ...noNext } = rotation1(AW, W123).payload;
    expectKeys([AW, signKeyEvent(noNext, [...rot(1, 2), aliceOp[1]])], "INVALID", "E_SCHEMA", "key without next");
    expectKeys([rotation1(AX, { ...W123, sequence: 0 })], "INVALID", "E_SCHEMA", "rotation at sequence 0");
  });

  test("the witnessed type is not reserved: a malformed one is E_SCHEMA; its neighbours stay reserved", () => {
    const junk = (type: string): Plain => ({ payload: { type }, signatures: [] });
    expectKeys([junk("warded.key-event.witnessed")], "INVALID", "E_SCHEMA");
    for (const t of ["witness", "witnessed2", "witnessed-2", "witnesses", "w"]) {
      expectKeys([AX, junk("warded.key-event." + t)], "INDETERMINATE", "E_UNSUPPORTED_KEY_EVENT", t);
    }
    // Outside the pattern of the reserved family.
    for (const t of ["", "Witnessed", "witnessed.", "witnessed_2"]) {
      expectKeys([AX, junk("warded.key-event." + t)], "INVALID", "E_SCHEMA", JSON.stringify(t));
    }
  });

  test("K2: every witness satisfies rules 5–6, judged before K3 to K7", () => {
    const bad = withWitnesses({ threshold: 1, keys: [REJECTED], max_age: DAY });
    expectKeys([bad], "INVALID", "E_KEY");
    // K4 would only note the same element with another alg.
    expectKeys([signKeyEvent(bad.payload, [aliceOp[0]], { alg: "X" })], "INVALID", "E_KEY");
    // K3 would fail on a second copy; the first copy already fails K2.
    expectKeys([bad, bad], "INVALID", "E_KEY");
  });
});

describe("witnessed key events: role separation, K7 and K9 clause 4 (RFC-0002 §5.10)", () => {
  test("K7: a witness is neither the op key nor a committed rotation key of the inception", () => {
    const make = (ws: TestKey[], signers?: TestKey[]): KeyEvent =>
      makeInception(aliceOp[0], rot(1, 2, 3), 2, nonceOf("K7"), { over: witnessedBy(ws, 1), signers });
    expectKeys([make([w1, aliceOp[0]])], "INVALID", "E_KEL", "op key");
    for (const n of [1, 2, 3]) expectKeys([make([w1, ...rot(n)])], "INVALID", "E_KEL", "alice-rot-" + n);
    expectKeys([make([w1, ...rot(4)])], "VALID", null, "a key that the inception does not commit");
    // The signer rule comes first.
    expectKeys([make([w1, aliceOp[0]], [aliceOp[0], malloryOp])], "INVALID", "E_KEL_AUTHORITY");
  });

  test("K9 clause 4: not the new op key, an ancestor's op key, or a rotation key that the event commits", () => {
    const by = (...ws: TestKey[]): Obj => witnessedBy(ws, 1);
    const R1 = rotation1(AX, W123);
    const cases: [string, Plain[]][] = [
      ["its own op key", [AX, rotation1(AX, by(w1, aliceOp[1]))]],
      ["the parent's op key", [AX, rotation1(AX, by(w1, aliceOp[0]))]],
      ["the op key of an older ancestor", [AX, R1, rotation2(R1, by(w1, aliceOp[0]))]],
      ["its own commitment", [AX, rotation1(AX, by(w1, ...rot(5)))]],
      ["an ancestor's op key, in a terminal rotation", [AX, terminal1(AX, by(w1, aliceOp[0]))]],
    ];
    for (const [label, events] of cases) expectKeys(events, "INVALID", "E_KEL", label);
    // Clause 4 reads the event's own commitments only, not those of its
    // ancestors: a rotation key revealed by the event, or committed by an
    // ancestor and never revealed, is not excluded.
    expectKeys([AX, rotation1(AX, by(w1, ...rot(1)))], "VALID", null, "a revealed rotation key");
    expectKeys([AX, rotation1(AX, by(w1, ...rot(3)))], "VALID", null, "an unrevealed one of the parent");
  });

  test("clause 4 comes after clause 2, and the first failing rotation in array order decides", () => {
    const selfWitness = witnessedBy([aliceOp[1]], 1);
    expectKeys([AX, rotation1(AX, selfWitness, { signers: [...rot(1), aliceOp[1]] })], "INVALID", "E_KEL_AUTHORITY");
    const badRole = rotation1(AX, selfWitness);
    const badSigners = rotation1(AX, {}, { key: aliceOp[3], signers: [...rot(3), aliceOp[3]], label: "sibling" });
    expectKeys([AX, badRole, badSigners], "INVALID", "E_KEL");
    expectKeys([AX, badSigners, badRole], "INVALID", "E_KEL_AUTHORITY");
  });

  test("a plain rotation may take a former witness as its op key; no later event designates it again", () => {
    const former = rotation1(AX, {}, { key: w1 });
    expectKeys([AX, former], "VALID", null);
    expectKeys([AX, former, rotation2(former, witnessedBy([w2, w3], 2))], "VALID", null);
    expectKeys([AX, former, rotation2(former, W123)], "INVALID", "E_KEL");
  });

  test("the same key may witness one identity and be the op key of another", () => {
    const other = makeInception(w1, bobRot, 2, nonceOf("witness-1 as an identity"));
    expectKeys([AX, other], "VALID", null);
  });
});

describe("Witnesses(X) and E(X) (RFC-0002 §6.4)", () => {
  const config = (events: Plain[], X = AX.identity): WitnessConfig | null => logOf(events).witnesses(X);
  const C123: WitnessConfig = { threshold: 2, keys: [w1.did, w2.did, w3.did].sort(), maxAge: DAY };
  const W4 = witnessedBy([w4], 1, 60);
  const C4: WitnessConfig = { threshold: 1, keys: [w4.did], maxAge: 60 };

  test("the configuration of the tip: adopted, changed and dropped by rotations, never inherited", () => {
    assert.deepEqual(config([AX]), C123);
    assert.equal(config([AW], AW.identity), null);
    const adopted = rotation1(AW, W123);
    assert.deepEqual(config([AW, adopted], AW.identity), C123);
    const R1 = rotation1(AX, W4);
    assert.deepEqual(config([AX, R1]), C4);
    assert.deepEqual(config([rotation2(R1, W123), R1, AX]), C123);
    assert.equal(config([AX, R1, rotation2(R1)]), null);
    assert.equal(config([AX, rotation1(AX)]), null);
  });

  test("a terminal tip designates witnesses if it is a witnessed event", () => {
    assert.deepEqual(config([AX, terminal1(AX, W4)]), C4);
    assert.equal(config([AX, terminal1(AX)]), null);
  });

  test("none without a resolved inception, for a did:key, and unaffected by a dangling rotation", () => {
    const R1 = rotation1(AX, W4);
    const R2 = rotation2(R1, W123);
    assert.equal(config([]), null);
    assert.equal(config([R1]), null);
    assert.equal(config([AX], alice.did), null);
    const gap = logOf([AX, R2]);
    assert.deepEqual(gap.witnesses(AX.identity), C123);
    assert.equal(gap.holdsEvent(AX.identity, R2.id, 2), false);
  });

  test("under a fork, the configuration before it; E(X) holds every branch", () => {
    const R1 = rotation1(AX, W4);
    const left = rotation2(R1, W123);
    const right = rotation2(R1, {}, { key: aliceOp[3] });
    const log = logOf([AX, left, right, R1]);
    assert.deepEqual(log.witnesses(AX.identity), C4);
    for (const e of [AX, R1, left, right]) {
      assert.ok(log.holdsEvent(AX.identity, e.id, e.sequence));
      assert.equal(log.holdsEvent(AX.identity, e.id, e.sequence + 1), false);
      assert.equal(log.holdsEvent(BX.identity, e.id, e.sequence), false);
    }
    // A fork at sequence 1: the configuration of the inception.
    assert.deepEqual(config([AX, rotation1(AX, W4), rotation1(AX, {}, { key: aliceOp[3] })]), C123);
  });
});

// ---------------------------------------------------------------------------
// CP1–CP7

describe("witness checkpoints: CP1–CP7 (RFC-0002 §6.5)", () => {
  const cp = (over: { [k: string]: Plain | undefined } = {}, opts: { alg?: string; signer?: TestKey; tag?: string } = {}): Envelope =>
    makeCheckpoint(w1, AX, T11, { ...opts, over });
  /** `c` with members of its `signature` replaced (undefined: removed). */
  const resigned = (c: Envelope, over: { [k: string]: Plain | undefined }): Plain => {
    const signature: Obj = {};
    for (const [k, v] of Object.entries({ ...c.signature, ...over })) if (v !== undefined) signature[k] = v;
    return { payload: c.payload, signature };
  };
  const outcome = (cs: Plain[]): { code: string } | { notes: string[]; usable: number } => {
    const r = runCheckpoints(cs.map((c) => toJson(c)));
    return r.ok ? { notes: r.notes, usable: r.usable.length } : { code: r.code };
  };
  const OK = { notes: [], usable: 1 };

  test("CP1: exactly the six payload members, and no spec", () => {
    assert.deepEqual(outcome([cp()]), OK);
    for (const member of ["type", "identity", "sequence", "head", "witness", "issued_at"]) {
      assert.deepEqual(outcome([cp({ [member]: undefined })]), { code: "E_SCHEMA" }, "no " + member);
      assert.deepEqual(outcome([cp({ [member]: null })]), { code: "E_SCHEMA" }, member + " null");
      assert.deepEqual(outcome([cp({ [member]: [cp().payload[member]!] })]), { code: "E_SCHEMA" }, member + " in an array");
    }
    assert.deepEqual(outcome([cp({ spec: SPEC })]), { code: "E_SCHEMA" }, "spec");
    assert.deepEqual(outcome([cp({ note: "x" })]), { code: "E_SCHEMA" }, "a seventh member");
  });

  test("CP1: the rules of each payload member", () => {
    const upper = AX.identity.replace("7667a13a", "7667A13A");
    const bad: [string, Plain][] = [
      ["type", "warded.witness-checkpoint.v2"],
      ["type", "warded.checkpoint"],
      ["identity", w1.did],
      ["identity", upper],
      ["identity", AX.identity.slice(0, -1)],
      ["identity", AX.id],
      ["sequence", -1],
      ["sequence", 65536],
      ["sequence", "0"],
      ["head", AX.identity],
      ["head", AX.id.slice(0, -1)],
      ["head", AX.id.replace("7667a13a", "7667A13A")],
      ["head", AX.id.replace("sha256:", "sha512:")],
      ["witness", AX.identity],
      ["witness", w1.did.slice(0, -1)],
      ["witness", w1.did + "#key"],
      ["issued_at", "2026-02-29T00:00:00Z"],
      ["issued_at", "2026-12-08T11:00:60Z"],
      ["issued_at", "2026-12-08T11:00:00.0Z"],
      ["issued_at", "2026-12-08T11:00:00+00:00"],
      ["issued_at", "2026-12-08T11:00:00z"],
      ["issued_at", "2026-12-08 11:00:00Z"],
    ];
    for (const [member, v] of bad) assert.deepEqual(outcome([cp({ [member]: v })]), { code: "E_SCHEMA" }, `${member} ${String(v)}`);
    assert.deepEqual(outcome([cp({ sequence: 65535 })]), OK);
    assert.deepEqual(outcome([cp({ issued_at: "0001-01-01T00:00:00Z" })]), OK);
  });

  test("CP1: the envelope, with the signature syntax of RFC-0004 §6.2", () => {
    const c = cp();
    const value = c.signature.value;
    const bad: [string, Plain][] = [
      ["null", null],
      ["a string", "checkpoint"],
      ["an array", [c]],
      ["no signature", { payload: c.payload }],
      ["no payload", { signature: c.signature }],
      ["a third member", { ...c, id: H("11") }],
      ["the signatures of a key event", { payload: c.payload, signatures: [c.signature] }],
      ["payload not an object", { ...c, payload: "x" }],
      ["signature not an object", { ...c, signature: value }],
      ["no alg", resigned(c, { alg: undefined })],
      ["no key", resigned(c, { key: undefined })],
      ["no value", resigned(c, { value: undefined })],
      ["a fourth signature member", resigned(c, { kid: "1" })],
      ["empty alg", resigned(c, { alg: "" })],
      ["alg of 33 characters", resigned(c, { alg: "a".repeat(33) })],
      ["alg with a space", resigned(c, { alg: "Ed 25519" })],
      ["a did:warded signature key", resigned(c, { key: AX.identity })],
      ["empty value", resigned(c, { value: "" })],
      ["padded value", resigned(c, { value: value + "==" })],
      ["value of 129 characters", resigned(c, { value: "A".repeat(129) })],
      ["value null", resigned(c, { value: null })],
    ];
    for (const [label, x] of bad) assert.deepEqual(outcome([x]), { code: "E_SCHEMA" }, label);
    assert.deepEqual(outcome([resigned(c, { alg: "a".repeat(32) })]), { notes: ["E_UNSUPPORTED_ALG"], usable: 0 });
  });

  test("CP2: rules 5–6 for payload.witness, before CP3 to CP7", () => {
    // Signed by witness-1 under another alg: CP4 would fail, CP5 would note.
    assert.deepEqual(outcome([cp({ witness: REJECTED }, { alg: "X" })]), { code: "E_KEY" });
    // Only `payload.witness` is judged here: a signature key that fails
    // rules 5–6 differs from it, which is CP4.
    assert.deepEqual(outcome([resigned(cp(), { key: REJECTED })]), { code: "E_SIGNER_MISMATCH" });
  });

  test("CP3: checkpoint_id does not cover the signature, and unusable elements count", () => {
    const c = cp();
    const x = cp({}, { alg: "X" });
    assert.deepEqual(outcome([c, c]), { code: "E_DUPLICATE_CHECKPOINT" });
    assert.deepEqual(outcome([x, c]), { code: "E_DUPLICATE_CHECKPOINT" });
    assert.deepEqual(outcome([c, x]), { code: "E_DUPLICATE_CHECKPOINT" });
    // Before CP4, CP6 and CP7 for the second copy.
    assert.deepEqual(outcome([c, resigned(c, { key: w2.did })]), { code: "E_DUPLICATE_CHECKPOINT" });
    assert.deepEqual(outcome([c, resigned(c, { value: "AA" })]), { code: "E_DUPLICATE_CHECKPOINT" });
    // Any other payload is another checkpoint: a second later, another
    // witness in the same second, another sequence.
    const others = [cp({ issued_at: shift(T11, 1) }), makeCheckpoint(w2, AX, T11), cp({ sequence: 1 })];
    assert.deepEqual(outcome([c, ...others]), { notes: [], usable: 4 });
  });

  test("CP4: signature.key equals payload.witness, before CP5", () => {
    assert.deepEqual(outcome([cp({}, { signer: w2 })]), { code: "E_SIGNER_MISMATCH" });
    // Decided on the signer whatever the alg: never only a note.
    assert.deepEqual(outcome([cp({}, { signer: w2, alg: "X" })]), { code: "E_SIGNER_MISMATCH" });
    // The op key of the identity is no exception.
    assert.deepEqual(outcome([cp({}, { signer: aliceOp[0] })]), { code: "E_SIGNER_MISMATCH" });
  });

  test("CP5: another alg is noted once per element, in array order, and skips CP6 and CP7", () => {
    const bad = resigned(cp(), { alg: "X", value: "AA" });
    assert.deepEqual(outcome([bad]), { notes: ["E_UNSUPPORTED_ALG"], usable: 0 });
    assert.deepEqual(outcome([resigned(cp(), { alg: "ed25519" })]), { notes: ["E_UNSUPPORTED_ALG"], usable: 0 });
    const second = makeCheckpoint(w2, AX, T11, { alg: "X" });
    assert.deepEqual(outcome([bad, makeCheckpoint(w3, AX, T11), second]), {
      notes: ["E_UNSUPPORTED_ALG", "E_UNSUPPORTED_ALG"],
      usable: 1,
    });
  });

  test("CP6 before CP7: encoding, then verification", () => {
    const c = cp();
    const sig = b64urlDecode(c.signature.value)!;
    const patched = (f: (b: Uint8Array) => void): Plain => {
      const b = sig.slice();
      f(b);
      return resigned(c, { value: b64urlEncode(b) });
    };
    // S = L, and R a rejected encoding.
    const L = hex("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010");
    assert.deepEqual(outcome([patched((b) => b.set(L, 32))]), { code: "E_SIGNATURE_ENCODING" });
    assert.deepEqual(outcome([patched((b) => b.set(hex("01" + "00".repeat(31)), 0))]), { code: "E_SIGNATURE_ENCODING" });
    assert.deepEqual(outcome([resigned(c, { value: b64urlEncode(sig.slice(0, 63)) })]), { code: "E_SIGNATURE_ENCODING" });
    // Same 64 bytes with non-zero trailing bits in the last character.
    const last = c.signature.value.slice(-1);
    const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    const twin = c.signature.value.slice(0, -1) + alphabet[alphabet.indexOf(last) + 1]!;
    assert.deepEqual(outcome([resigned(c, { value: twin })]), { code: "E_SIGNATURE_ENCODING" });
    // Well encoded, but over another payload, by another key, under another tag.
    assert.deepEqual(outcome([resigned(c, { value: cp({ sequence: 1 }).signature.value })]), { code: "E_SIGNATURE" });
    assert.deepEqual(outcome([resigned(c, { value: cp({}, { signer: w2 }).signature.value })]), { code: "E_SIGNATURE" });
    for (const tag of [TAG_REVOCATION_STATUS, "warded/v1/witness-checkpoint-id", "warded/v1/key-event"]) {
      assert.deepEqual(outcome([cp({}, { tag })]), { code: "E_SIGNATURE" }, tag);
    }
  });

  test("every step for one element before the next: the first failing element decides", () => {
    const forged = cp({}, { tag: "warded/v1/consent" }); // CP7
    const malformed = makeCheckpoint(w2, AX, T11, { over: { spec: SPEC } }); // CP1
    const mismatch = makeCheckpoint(w3, AX, T11, { signer: w4 }); // CP4
    assert.deepEqual(outcome([forged, malformed, mismatch]), { code: "E_SIGNATURE" });
    assert.deepEqual(outcome([malformed, mismatch, forged]), { code: "E_SCHEMA" });
    assert.deepEqual(outcome([mismatch, forged, malformed]), { code: "E_SIGNER_MISMATCH" });
  });

  test("no step reads the key state or a time: what KeyFresh ignores is not an error", () => {
    const list = [
      makeCheckpoint(malloryOp, AX, T11), // a key that nothing designates
      makeCheckpoint(w1, unknownHead(AX), T11), // a head that no event has
      makeCheckpoint(w1, headOf(AX, { identity: "did:warded:" + "0".repeat(64) }), T11), // an unknown identity
      makeCheckpoint(w1, AX, "9999-12-31T23:59:59Z"), // a far future
    ];
    assert.deepEqual(outcome(list), { notes: [], usable: 4 });
    assert.deepEqual(outcome([]), { notes: [], usable: 0 });
  });
});

// ---------------------------------------------------------------------------
// KeyFresh

describe("KeyFresh (RFC-0002 §7.6)", () => {
  test("KF1: an identity without witnesses is unwitnessed, whatever the checkpoints say", () => {
    const cps = [...freshCps(AW), makeCheckpoint(w3, unknownHead(AW), T11)];
    assert.deepEqual(keyFresh([AW], cps, AT, AW.identity), UNWITNESSED);
    // A dropped configuration, and an identity without key events.
    const R1 = rotation1(AX);
    assert.deepEqual(keyFresh([AX, R1], freshCps(R1)), UNWITNESSED);
    assert.deepEqual(keyFresh([], freshCps(AX)), UNWITNESSED);
  });

  test("the worked example", () => {
    const at = "2026-12-10T12:00:00Z";
    const cps = [
      makeCheckpoint(w1, AX, "2026-12-10T09:00:00Z"),
      makeCheckpoint(w1, AX, "2026-12-10T11:00:00Z"),
      makeCheckpoint(w2, AX, "2026-12-09T13:00:00Z"),
      makeCheckpoint(w3, AX, "2026-12-09T11:59:59Z"),
    ];
    assert.deepEqual(keyFresh([AX], cps, at), FRESH("2026-12-09T13:00:00Z"));
    // "If w3 had also signed, at any time up to `at`, a checkpoint naming an
    // event that the bundle does not hold, the result would be conflict."
    for (const t of [at, "2026-12-10T00:00:00Z", "0001-01-01T00:00:00Z"]) {
      assert.deepEqual(keyFresh([AX], [...cps, makeCheckpoint(w3, unknownHead(AX), t)], at), CONFLICT, t);
    }
    assert.deepEqual(keyFresh([AX], [...cps, makeCheckpoint(w3, unknownHead(AX), shift(at, 1))], at), FRESH("2026-12-09T13:00:00Z"));
  });

  test("KF4: t is the threshold-th greatest of the t_w, equal values counted separately", () => {
    const [a, b] = ["2026-12-08T11:00:00Z", "2026-12-08T11:30:00Z"];
    const cps = [makeCheckpoint(w1, AX, a), makeCheckpoint(w2, AX, b), makeCheckpoint(w3, AX, b)];
    const withThreshold = (t: number): KeyEvent => makeInception(aliceOp[0], rot(1, 2, 3), 2, nonceOf("t" + t), { over: witnessedBy([w1, w2, w3], t) });
    for (const [t, expected] of [
      [1, b],
      [2, b],
      [3, a],
    ] as const) {
      const I = withThreshold(t);
      const own = cps.map((c) => makeCheckpoint([w1, w2, w3].find((w) => w.did === c.payload.witness)!, I, c.payload.issued_at as string));
      assert.deepEqual(keyFresh([I], own, AT, I.identity), FRESH(expected), "threshold " + t);
    }
  });

  test("KF4: distinct witnesses count, each once, by its latest checkpoint in the window", () => {
    const twice = [makeCheckpoint(w1, AX, T11), makeCheckpoint(w1, AX, T1130)];
    assert.deepEqual(keyFresh([AX], twice), STALE);
    assert.deepEqual(keyFresh([AX], [...twice, makeCheckpoint(w2, AX, T1130)]), FRESH(T1130));
    assert.deepEqual(keyFresh([AX], []), STALE);
    // The latest one dated after `at` does not hide an older one that counts.
    const later = makeCheckpoint(w2, AX, shift(AT, 1));
    assert.deepEqual(keyFresh([AX], [makeCheckpoint(w1, AX, T1130), makeCheckpoint(w2, AX, T9), later]), FRESH(T9));
  });

  test("both bounds of the window are inclusive", () => {
    const pair = (t: string): Envelope[] => [makeCheckpoint(w1, AX, t), makeCheckpoint(w2, AX, t)];
    assert.deepEqual(keyFresh([AX], pair(AT)), FRESH(AT));
    assert.deepEqual(keyFresh([AX], pair(shift(AT, 1))), STALE);
    assert.deepEqual(keyFresh([AX], pair(shift(AT, -DAY))), FRESH(shift(AT, -DAY)));
    assert.deepEqual(keyFresh([AX], pair(shift(AT, -DAY - 1))), STALE);
  });

  test("the lower bound is a signed integer: no underflow at the first seconds of year 1", () => {
    const first = "0001-01-01T00:00:00Z";
    const cps = [w1, w2].map((w) => makeCheckpoint(w, AX, first));
    assert.deepEqual(keyFresh([AX], cps, "0001-01-01T00:00:10Z"), FRESH(first));
  });

  test("KF3: a conflict has no lower time bound, and beats any quorum", () => {
    const full = [...freshCps(AX), makeCheckpoint(w3, AX, T1130)];
    for (const t of [AT, T9, shift(AT, -400 * DAY)]) {
      assert.deepEqual(keyFresh([AX], [...full, makeCheckpoint(w1, unknownHead(AX), t)]), CONFLICT, t);
    }
    assert.deepEqual(keyFresh([AX], [...full, makeCheckpoint(w1, unknownHead(AX), shift(AT, 1))]), FRESH(T1130));
  });

  test("KF2: consistent only with an event of E(X) at that sequence", () => {
    const R1 = rotation1(AX, W123);
    const R2 = rotation2(R1, W123);
    const with3 = (head: Head): Envelope[] => [...freshCps(AX), makeCheckpoint(w3, head, T1130)];
    // The right head under a wrong sequence, and the reverse.
    assert.deepEqual(keyFresh([AX], with3(headOf(AX, { sequence: 1 }))), CONFLICT);
    assert.deepEqual(keyFresh([AX, R1], with3(headOf(R1, { sequence: 0 }))), CONFLICT);
    // An event of another identity that the bundle holds.
    assert.deepEqual(keyFresh([AX, BX], with3(headOf(BX, { identity: AX.identity }))), CONFLICT);
    // A dangling rotation is not in E(X), although the bundle holds it.
    assert.deepEqual(keyFresh([AX, R2], with3(R2)), CONFLICT);
    assert.deepEqual(keyFresh([AX, R1, R2], with3(R2)), FRESH(T1130));
  });

  test("KF2: a checkpoint by another key or for another identity is ignored, for freshness and for conflict", () => {
    const strangers = [
      makeCheckpoint(w4, unknownHead(AX), T11),
      makeCheckpoint(aliceOp[0], unknownHead(AX), T11),
      makeCheckpoint(w1, unknownHead(BX), T11),
    ];
    assert.deepEqual(keyFresh([AX, BX], [...freshCps(AX), ...strangers]), FRESH(T11));
    const undesignated = [makeCheckpoint(w1, AX, T11), makeCheckpoint(w4, AX, T11), makeCheckpoint(malloryOp, AX, T11)];
    assert.deepEqual(keyFresh([AX], undesignated), STALE);
  });

  test("matching against E(X): a newer event that keeps the witnesses never costs freshness", () => {
    const R1 = rotation1(AX, W123);
    const R2 = rotation2(R1, W123);
    const cps = freshCps(AX);
    for (const events of [[AX], [AX, R1], [AX, R1, R2]]) assert.deepEqual(keyFresh(events, cps), FRESH(T11));
    // Each checkpoint may name another event of the chain.
    assert.deepEqual(keyFresh([AX, R1, R2], [makeCheckpoint(w1, AX, T11), makeCheckpoint(w2, R2, T1130)]), FRESH(T11));
  });

  test("only the witnesses of the tip count: a reconfiguration needs checkpoints by the new ones", () => {
    const R1 = rotation1(AX, witnessedBy([w3, w4], 2));
    const byOld = [makeCheckpoint(w1, AX, T11), makeCheckpoint(w2, AX, T11)];
    assert.deepEqual(keyFresh([AX, R1], byOld), STALE);
    // A removed witness that names an unknown event no longer conflicts.
    assert.deepEqual(keyFresh([AX, R1], [...byOld, makeCheckpoint(w1, unknownHead(R1), T1130)]), STALE);
    const byNew = [makeCheckpoint(w3, R1, T11), makeCheckpoint(w4, R1, T1130)];
    assert.deepEqual(keyFresh([AX, R1], [...byOld, ...byNew]), FRESH(T11));
    // Withholding the reconfiguration: w3 is designated by both events, and
    // its checkpoint of R1 is evidence against the presenter; w4's is not.
    assert.deepEqual(keyFresh([AX], [...byOld, byNew[0]!]), CONFLICT);
    assert.deepEqual(keyFresh([AX], [...byOld, byNew[1]!]), FRESH(T11));
  });

  test("the threshold and max_age of the tip apply", () => {
    const strict = rotation1(AX, witnessedBy([w1, w2, w3], 3, 60));
    const recent = shift(AT, -60);
    const cps = [w1, w2, w3].map((w) => makeCheckpoint(w, strict, recent));
    assert.deepEqual(keyFresh([AX, strict], cps), FRESH(recent));
    assert.deepEqual(keyFresh([AX, strict], cps, shift(AT, 1)), STALE);
    assert.deepEqual(keyFresh([AX, strict], cps.slice(1)), STALE);
  });

  test("under a fork, the witnesses before it, whose checkpoints may name any branch", () => {
    const left = rotation1(AX, witnessedBy([w4], 1));
    const right = rotation1(AX, {}, { key: aliceOp[3], signers: [...rot(2, 3), aliceOp[3]] });
    const cps = [makeCheckpoint(w1, left, T11), makeCheckpoint(w2, right, T1130)];
    assert.deepEqual(keyFresh([AX, left, right], cps), FRESH(T11));
    // Without one of the branches, its witness conflicts.
    assert.deepEqual(keyFresh([AX, right], cps), UNWITNESSED);
    assert.deepEqual(keyFresh([AX, left], [makeCheckpoint(w4, right, T11)]), CONFLICT);
    // Dropped, adopted again and forked at 1: the inception decides (§7.6,
    // Forks), not the re-adoption, which designates another witness.
    const drop = rotation1(AX);
    const again = rotation2(drop, witnessedBy([w4], 1));
    const forked = [AX, drop, again, right];
    assert.deepEqual(keyFresh(forked, freshCps(AX)), FRESH(T11));
    assert.deepEqual(keyFresh(forked, [makeCheckpoint(w4, again, T11)]), STALE);
    assert.deepEqual(keyFresh(forked, [...freshCps(AX), makeCheckpoint(w4, unknownHead(again), T11)]), FRESH(T11));
    assert.deepEqual(keyFresh(forked, [...freshCps(AX), makeCheckpoint(w3, unknownHead(again), T11)]), CONFLICT);
    // Without the fork, the re-adoption is the tip and decides.
    assert.deepEqual(keyFresh([AX, drop, again], freshCps(AX)), STALE);
    assert.deepEqual(keyFresh([AX, drop, again], [makeCheckpoint(w4, again, T11)]), FRESH(T11));
  });

  test("fresh until t plus max_age, then stale; a conflict stays one at any later time", () => {
    const cps = freshCps(AX);
    assert.deepEqual(keyFresh([AX], cps, shift(T11, DAY)), FRESH(T11));
    assert.deepEqual(keyFresh([AX], cps, shift(T11, DAY + 1)), STALE);
    const conflicting = [...cps, makeCheckpoint(w3, unknownHead(AX), T11)];
    for (const at of [T11, AT, shift(AT, DAY), shift(AT, 1000 * DAY)]) assert.deepEqual(keyFresh([AX], conflicting, at), CONFLICT, at);
    assert.deepEqual(keyFresh([AX], conflicting, shift(T11, -1)), STALE);
  });

  test("the bound of §9.3: withholding stops helping max_age after n - t + 1 witnesses accepted the event", () => {
    // The rotation 1 of alice-x is delivered at `tau` to witness-1 and
    // witness-2 (n - t + 1 = 2). Honest witnesses sign their head at least
    // every max_age / 2: until `tau` all of them attest the inception; then
    // two of them only the rotation, and witness-3 the inception for ever.
    const tau = "2026-12-08T00:00:00Z";
    const R1 = rotation1(AX, W123);
    const every = DAY / 2;
    const signed: Envelope[] = [];
    for (const w of [w1, w2, w3]) {
      for (let k = -2; k <= 6; k++) signed.push(makeCheckpoint(w, k <= 0 || w === w3 ? AX : R1, shift(tau, k * every)));
    }
    // The presenter withholds the rotation and every checkpoint that names it.
    const presented = signed.filter((c) => c.payload.head === AX.id);
    for (let s = 0; s <= 3 * DAY; s += 3600) {
      const at = shift(tau, s);
      const expected = s <= DAY ? "fresh" : "stale";
      assert.equal(keyFresh([AX], presented, at).kind, expected, at);
      // One checkpoint that names the rotation is evidence at any time.
      if (s >= every) assert.equal(keyFresh([AX], signed, at).kind, "conflict", at);
      // With the rotation, the same checkpoints vouch for alice-x.
      assert.equal(keyFresh([AX, R1], signed, at).kind, "fresh", at);
    }
  });

  test("agrees with a restatement of KF1–KF4 on random checkpoints, in any order", () => {
    // t is the greatest time T at which at least `threshold` witnesses have
    // a relevant checkpoint dated T or later, T being the date of one of
    // them inside the window.
    const pool = [w1, w2, w3, w4, alice, bob, agentA, agentB];
    const at = Date.parse(AT);
    const iso = (ms: number): string => new Date(ms).toISOString().slice(0, 19) + "Z";
    let s = 0x2545f491;
    const rand = (n: number): number => {
      s ^= s << 13;
      s >>>= 0;
      s ^= s >>> 17;
      s ^= s << 5;
      s >>>= 0;
      return s % n;
    };
    const seen = { fresh: 0, stale: 0, conflict: 0, unwitnessed: 0 };
    for (let round = 0; round < 40; round++) {
      const n = 1 + rand(8);
      const threshold = 1 + rand(n);
      const maxAge = 60 + rand(600);
      const designated = pool.slice(0, n);
      const I = makeInception(aliceOp[0], rot(1, 2, 3), 2, nonceOf("round " + round), { over: witnessedBy(designated, threshold, maxAge) });
      const R = rotation1(I, witnessedBy(designated, threshold, maxAge));
      const log = logOf([I, R, AW]);
      for (let i = 0; i < 50; i++) {
        const cps: Checkpoint[] = Array.from({ length: rand(24) }, () => {
          const head = [I, R][rand(2)]!;
          const wrong = rand(60);
          return {
            identity: rand(12) === 0 ? AW.identity : I.identity,
            sequence: wrong === 0 ? 1 - head.sequence : head.sequence,
            head: wrong === 1 ? H("77") : head.id,
            witness: pool[rand(pool.length)]!.did,
            issuedAt: iso(at + (rand(maxAge + 40) - maxAge - 20) * 1000),
          };
        });
        const relevant = cps.filter((c) => c.identity === I.identity && designated.some((w) => w.did === c.witness) && Date.parse(c.issuedAt) <= at);
        const bad = relevant.some((c) => !(c.head === I.id && c.sequence === 0) && !(c.head === R.id && c.sequence === 1));
        const vouched = relevant
          .map((c) => Date.parse(c.issuedAt))
          .filter((T) => at - T <= maxAge * 1000)
          .filter((T) => new Set(relevant.filter((c) => Date.parse(c.issuedAt) >= T).map((c) => c.witness)).size >= threshold);
        const expected = bad ? CONFLICT : vouched.length > 0 ? FRESH(iso(Math.max(...vouched))) : STALE;
        assert.deepEqual(new KeyFreshness(log, cps, AT).keyFresh(I.identity), expected, `round ${round}.${i}`);
        assert.deepEqual(new KeyFreshness(log, [...cps].reverse(), AT).keyFresh(I.identity), expected, `round ${round}.${i} reversed`);
        assert.deepEqual(new KeyFreshness(log, cps, AT).keyFresh(AW.identity), UNWITNESSED);
        seen[expected.kind]++;
      }
    }
    for (const kind of ["fresh", "stale", "conflict"] as const) assert.ok(seen[kind] > 100, `${kind}: ${seen[kind]}`);
  });
});

describe("key_revocation (RFC-0002 §9.4)", () => {
  test("over the relied-on actors", () => {
    const log = logOf([AX, BX, AW]);
    const [x, y, u] = [AX.identity, BX.identity, AW.identity];
    const cases: [string[], string][] = [
      [[], "unsupported"],
      [[alice.did], "unsupported"],
      [[x, alice.did], "unsupported"],
      [[u, alice.did], "unsupported"],
      [[x], "fresh"],
      [[x, y], "fresh"],
      [[u], "unchecked"],
      [[x, u], "unchecked"],
      [[u, x, y], "unchecked"],
    ];
    for (const [actors, expected] of cases) assert.equal(keyRevocation(actors, log), expected, actors.join(" "));
  });
});

// ---------------------------------------------------------------------------
// RFC-0004

const agXY = makeAgreementOf([
  { actor: AX.identity, role: "resource-owner" },
  { actor: BX.identity, role: "counterparty" },
]);
const cA = makeConsentOf(agXY, AX.identity, "resource-owner", aliceOp[0]);
const cB = makeConsentOf(agXY, BX.identity, "counterparty", bobOp);

interface Parts {
  agreement?: Plain;
  consents?: Plain[];
  keyEvents?: Plain[];
  /** Fresh ones of alice-x and bob-x by default; null: no such member. */
  checkpoints?: Plain | null;
  delegations?: Plain[];
  revocations?: Plain[];
}

function bundle(p: Parts = {}): Obj {
  const b: Obj = makeBundle(p.agreement ?? agXY, p.consents ?? [cA, cB], p.delegations, p.revocations);
  b.key_events = p.keyEvents ?? [AX, BX];
  if (p.checkpoints !== null) b.witness_checkpoints = p.checkpoints ?? [...freshCps(AX), ...freshCps(BX)];
  return b;
}

function run(b: Plain, at = AT): Result {
  return verifyBundle(bytesOf(b), at);
}

function expectError(r: Result, verdict: string, error: string | null, msg = ""): void {
  assert.equal(r.verdict, verdict, `${msg} ${resultToJson(r)}`);
  assert.equal(r.error, error, `${msg} ${resultToJson(r)}`);
}

const freshAt = (X: Head, t: string): Obj => ({ identity: X.identity, freshness: "fresh", witnessed_at: t });
const staleOf = (X: Head): Obj => ({ identity: X.identity, freshness: "stale", witnessed_at: null });
const conflictOf = (X: Head): Obj => ({ identity: X.identity, freshness: "conflict", witnessed_at: null });

describe("RFC-0004: self-signed consents of witnessed participants (C9b, §9.3)", () => {
  test("both fresh: VALID, key_revocation fresh, key_freshness in the order of identities", () => {
    const r = JSON.parse(resultToJson(run(bundle())));
    assert.deepEqual(Object.keys(r), [...FIELDS]);
    assert.equal(r.verdict, "VALID");
    assert.equal(r.error, null);
    assert.equal(r.key_revocation, "fresh");
    assert.deepEqual(r.identities.map((x: Obj) => x.identity), [BX.identity, AX.identity]);
    assert.deepEqual(r.key_basis, []);
    assert.deepEqual(r.key_freshness, [freshAt(BX, T11), freshAt(AX, T11)]);
    assert.deepEqual(Object.keys(r.key_freshness[0]), ["identity", "freshness", "witnessed_at"]);
  });

  test("stale or in conflict: noted, not counted; the other consent still is", () => {
    const stale = run(bundle({ checkpoints: freshCps(BX) }));
    expectError(stale, "INDETERMINATE", "E_KEY_STATE_STALE");
    assert.equal(stale.state, "PROPOSED");
    assert.deepEqual(stale.missing_consents, [AX.identity]);
    assert.equal(stale.window, null);
    assert.equal(stale.key_revocation, "fresh"); // relied on: bob-x only
    assert.deepEqual(stale.key_freshness, [freshAt(BX, T11), staleOf(AX)]);
    const conflict = run(bundle({ checkpoints: [...freshCps(AX), ...freshCps(BX), makeCheckpoint(w3, unknownHead(AX), T9)] }));
    expectError(conflict, "INDETERMINATE", "E_KEY_STATE_CONFLICT");
    assert.deepEqual(conflict.missing_consents, [AX.identity]);
    assert.deepEqual(conflict.key_freshness, [freshAt(BX, T11), conflictOf(AX)]);
    // Neither is counted: no relied-on actor.
    const none = run(bundle({ checkpoints: null }));
    expectError(none, "INDETERMINATE", "E_KEY_STATE_STALE");
    assert.equal(none.key_revocation, "unsupported");
    assert.deepEqual(none.missing_consents, [AX.identity, BX.identity]);
  });

  test("notes follow the order of the consents", () => {
    const cps = [...freshCps(BX), makeCheckpoint(w3, unknownHead(BX), T9)]; // alice-x stale, bob-x in conflict
    expectError(run(bundle({ checkpoints: cps })), "INDETERMINATE", "E_KEY_STATE_STALE");
    expectError(run(bundle({ checkpoints: cps, consents: [cB, cA] })), "INDETERMINATE", "E_KEY_STATE_CONFLICT");
  });

  test("C9a before C9b: a key-state note hides the freshness of that consent, not its entry", () => {
    const R1 = rotation1(AX, W123, { compromised: [aliceOp[0].did] });
    const cps = freshCps(BX);
    const r = run(bundle({ keyEvents: [AX, R1, BX], checkpoints: cps }));
    expectError(r, "INDETERMINATE", "E_KEY_COMPROMISED");
    assert.deepEqual(r.key_freshness, [freshAt(BX, T11), staleOf(AX)]);
    const unknown = run(bundle({ consents: [makeConsentOf(agXY, AX.identity, "resource-owner", malloryOp), cB], checkpoints: cps }));
    expectError(unknown, "INDETERMINATE", "E_KEY_UNKNOWN");
    // A superseded key counts while the identity is fresh, and is listed.
    const soft = rotation1(AX, W123);
    const superseded = run(bundle({ keyEvents: [AX, soft, BX] }));
    expectError(superseded, "VALID", null);
    assert.equal(superseded.key_revocation, "fresh");
    assert.deepEqual(superseded.key_basis, [{ actor: AX.identity, key: aliceOp[0].did, basis: "superseded" }]);
  });

  test("key_revocation with an unwitnessed participant or a did:key one; entries for the witnessed only", () => {
    const withActor = (actor: string, signer: TestKey, keyEvents: Plain[]): Result => {
      const ag = makeAgreementOf([
        { actor: AX.identity, role: "resource-owner" },
        { actor, role: "counterparty" },
      ]);
      const consents = [makeConsentOf(ag, AX.identity, "resource-owner", aliceOp[0]), makeConsentOf(ag, actor, "counterparty", signer)];
      return run(bundle({ agreement: ag, consents, keyEvents, checkpoints: freshCps(AX) }));
    };
    const BW = makeInception(bobOp, bobRot, 2, nonceOf("bob without witnesses"));
    const unwitnessed = withActor(BW.identity, bobOp, [AX, BW]);
    expectError(unwitnessed, "VALID", null);
    assert.equal(unwitnessed.key_revocation, "unchecked");
    assert.equal(unwitnessed.identities!.length, 2);
    assert.deepEqual(unwitnessed.key_freshness, [freshAt(AX, T11)]);
    const didKey = withActor(bob.did, bob, [AX]);
    expectError(didKey, "VALID", null);
    assert.equal(didKey.key_revocation, "unsupported");
    assert.deepEqual(didKey.key_freshness, [freshAt(AX, T11)]);
  });

  test("a withheld adoption is judged as an unwitnessed identity: unchecked, never fresh", () => {
    const ag = makeAgreementOf([
      { actor: AW.identity, role: "resource-owner" },
      { actor: BX.identity, role: "counterparty" },
    ]);
    const consents = [makeConsentOf(ag, AW.identity, "resource-owner", aliceOp[0]), makeConsentOf(ag, BX.identity, "counterparty", bobOp)];
    const adoption = rotation1(AW, W123);
    const checkpoints = [...freshCps(adoption), ...freshCps(BX)];
    const full = run(bundle({ agreement: ag, consents, keyEvents: [AW, adoption, BX], checkpoints }));
    expectError(full, "VALID", null);
    assert.equal(full.key_revocation, "fresh");
    assert.deepEqual(full.key_freshness, [freshAt(BX, T11), freshAt(AW, T11)]);
    const withheld = run(bundle({ agreement: ag, consents, keyEvents: [AW, BX], checkpoints }));
    expectError(withheld, "VALID", null);
    assert.equal(withheld.key_revocation, "unchecked");
    assert.deepEqual(withheld.key_freshness, [freshAt(BX, T11)]);
  });

  test("INVALID and halted runs: key_freshness null; another consent rule does not hide it", () => {
    assert.equal(run(bundle({ consents: [cA, cA] })).key_freshness, null);
    assert.equal(run({ ...bundle(), spec: "warded/0.7" }).key_freshness, null);
    const majority = { ...agXY, consent: { rule: "majority" } };
    const consents = [makeConsentOf(majority, AX.identity, "resource-owner", aliceOp[0])];
    const r = run(bundle({ agreement: majority, consents }));
    expectError(r, "INDETERMINATE", "E_UNSUPPORTED_CONSENT_RULE");
    assert.equal(r.key_revocation, "fresh");
    assert.deepEqual(r.key_freshness, [freshAt(AX, T11)]);
  });
});

describe("RFC-0004: the checkpoints of a bundle (B2, §8.1, §8.4a)", () => {
  test("B2: an array of at most 256 elements; absent is []", () => {
    for (const bad of [null, {}, "x", 1, freshCps(AX)[0]!] as Plain[]) {
      expectError(run({ ...bundle(), witness_checkpoints: bad }), "INVALID", "E_SCHEMA", JSON.stringify(bad).slice(0, 20));
    }
    const absent = resultToJson(run(bundle({ checkpoints: null })));
    assert.equal(resultToJson(run(bundle({ checkpoints: [] }))), absent);
    // 256 elements are read, 257 valid ones are not.
    const many = Array.from({ length: 257 }, (_, i) => makeCheckpoint(i % 2 === 0 ? w1 : w2, AX, shift(T11, -(i >> 1))));
    assert.deepEqual(run(bundle({ checkpoints: many.slice(0, 256) })).key_freshness, [staleOf(BX), freshAt(AX, T11)]);
    expectError(run(bundle({ checkpoints: many })), "INVALID", "E_SCHEMA");
  });

  test("step order: A1–A8, K1–K9, CP1–CP7, D1; notes K1, CP5, C9a, C9b", () => {
    const forged = makeCheckpoint(w1, AX, T11, { tag: "warded/v1/consent" }); // CP7: E_SIGNATURE
    const cps = [...freshCps(BX), forged];
    const badKel = rotation1(AX, W123, { signers: [...rot(1), aliceOp[1]] }); // K9: E_KEL_AUTHORITY
    expectError(run(bundle({ checkpoints: cps, keyEvents: [AX, badKel, BX] })), "INVALID", "E_KEL_AUTHORITY");
    const author = { ...agXY, commitments: [{ id: "c1", by: bob.did, text: "x" }] };
    expectError(run(bundle({ agreement: author, checkpoints: cps, consents: [] })), "INVALID", "E_UNKNOWN_PARTICIPANT");
    expectError(run(bundle({ checkpoints: cps, delegations: [{ junk: 1 }] })), "INVALID", "E_SIGNATURE");
    expectError(run(bundle({ delegations: [{ junk: 1 }] })), "INVALID", "E_SCHEMA");
    // Notes.
    const reserved = { payload: { type: "warded.key-event.witness" }, signatures: [] };
    const algX = makeCheckpoint(w1, AX, T11, { alg: "X" });
    const unknownKey = [makeConsentOf(agXY, AX.identity, "resource-owner", malloryOp), cB];
    const notes = (over: Parts): string | null => run(bundle(over)).error;
    assert.equal(notes({ keyEvents: [AX, BX, reserved], checkpoints: [algX], consents: unknownKey }), "E_UNSUPPORTED_KEY_EVENT");
    assert.equal(notes({ checkpoints: [algX], consents: unknownKey }), "E_UNSUPPORTED_ALG");
    assert.equal(notes({ checkpoints: [], consents: unknownKey }), "E_KEY_UNKNOWN");
    assert.equal(notes({ checkpoints: [] }), "E_KEY_STATE_STALE");
  });

  test("CP5: an unsupported checkpoint is noted and counts neither for freshness nor for conflict", () => {
    const x = makeCheckpoint(w2, unknownHead(AX), T11, { alg: "X" });
    const r = run(bundle({ checkpoints: [...freshCps(AX), ...freshCps(BX), x] }));
    expectError(r, "INDETERMINATE", "E_UNSUPPORTED_ALG");
    assert.equal(r.state, "ACCEPTED");
    assert.deepEqual(r.key_freshness, [freshAt(BX, T11), freshAt(AX, T11)]);
    const one = [makeCheckpoint(w1, AX, T11), makeCheckpoint(w2, AX, T11, { alg: "X" }), ...freshCps(BX)];
    assert.deepEqual(run(bundle({ checkpoints: one })).key_freshness, [freshAt(BX, T11), staleOf(AX)]);
  });

  test("every element is validated, whether or not the bundle judges its identity", () => {
    const parts = (extra: Plain): Parts => {
      const ag = makeAgreementOf([
        { actor: alice.did, role: "resource-owner" },
        { actor: bob.did, role: "counterparty" },
      ]);
      const consents = [makeConsentOf(ag, alice.did, "resource-owner", alice), makeConsentOf(ag, bob.did, "counterparty", bob)];
      return { agreement: ag, consents, keyEvents: [], checkpoints: [extra] };
    };
    const good = run(bundle(parts(makeCheckpoint(w1, AX, T11))));
    expectError(good, "VALID", null);
    assert.deepEqual(good.key_freshness, []);
    assert.equal(good.key_revocation, "unsupported");
    expectError(run(bundle(parts(makeCheckpoint(w1, AX, T11, { signer: w2 })))), "INVALID", "E_SIGNER_MISMATCH");
  });
});

describe("RFC-0004: chains and statuses of witnessed issuers (RFC-0003 C15, §7.4)", () => {
  // Only alice-x is a did:warded, so that the chain's note is the first one.
  const ag = makeAgreementOf([
    { actor: AX.identity, role: "resource-owner" },
    { actor: bob.did, role: "counterparty" },
  ]);
  const AID = agreementVersionId(ag);
  const cBob = makeConsentOf(ag, bob.did, "counterparty", bob);
  const root = (over: { [k: string]: Plain | undefined } = {}, audience = agentA): Link =>
    makeDelegationOf(AX.identity, aliceOp[0], audience, { agreements: [AID], ...over });
  const delegated = (leaf: Link, signer = agentA): Envelope => makeConsentOf(ag, AX.identity, "resource-owner", signer, { authority: leaf.id });
  const status = (active: Link[], revoked: Link[] = [], issuedAt = T9): Envelope =>
    makeStatusOf(AX.identity, aliceOp[0], issuedAt, active.map((l) => l.id).sort(), revoked.map((l) => l.id).sort());
  const chainRun = (links: Link[], statuses: Plain[], checkpoints: Plain[], at = AT, over: Parts = {}): Result =>
    run(
      bundle({ agreement: ag, consents: [delegated(links[links.length - 1]!), cBob], keyEvents: [AX], delegations: links, revocations: statuses, checkpoints, ...over }),
      at,
    );
  const conflicting = [...freshCps(AX), makeCheckpoint(w3, unknownHead(AX), T9)];

  test("C15.2: a stale or conflicting root issuer; fresh, the chain counts", () => {
    const l = root();
    const ok = chainRun([l], [status([l])], freshCps(AX));
    expectError(ok, "VALID", null);
    assert.equal(ok.key_revocation, "unsupported"); // bob is a did:key
    assert.equal(ok.delegation_revocation, "fresh");
    assert.deepEqual(ok.authority, [{ participant: AX.identity, signer: agentA.did, chain: [l.id], status_times: [T9] }]);
    const stale = chainRun([l], [status([l])], []);
    expectError(stale, "INDETERMINATE", "E_KEY_STATE_STALE");
    assert.deepEqual(stale.authority, []);
    assert.deepEqual(stale.missing_consents, [AX.identity]);
    assert.deepEqual(stale.key_freshness, [staleOf(AX)]);
    expectError(chainRun([l], [status([l])], conflicting), "INDETERMINATE", "E_KEY_STATE_CONFLICT");
  });

  test("C15 order: the leaf window, the key state, then the statuses; one note", () => {
    const l = root();
    // One second before the leaf window opens, and at its end.
    expectError(chainRun([l], [], [], "2026-11-30T23:59:59Z"), "INDETERMINATE", "E_AUTHORITY_NOT_YET_VALID");
    expectError(chainRun([l], [], conflicting, "2027-01-01T00:00:00Z"), "INDETERMINATE", "E_AUTHORITY_EXPIRED");
    // No status is fresh.
    expectError(chainRun([l], [], []), "INDETERMINATE", "E_KEY_STATE_STALE");
    expectError(chainRun([l], [], conflicting), "INDETERMINATE", "E_KEY_STATE_CONFLICT");
    expectError(chainRun([l], [], freshCps(AX)), "INDETERMINATE", "E_REVOCATION_STALE");
  });

  test("C15.2 applies to check=none chains, and to the root's issuer only", () => {
    const unchecked = { revocation: { check: "none" }, validity: { not_before: "2026-12-08T00:00:00Z", not_after: "2026-12-09T00:00:00Z" } };
    const none = root(unchecked);
    expectError(chainRun([none], [], []), "INDETERMINATE", "E_KEY_STATE_STALE");
    const counted = chainRun([none], [], freshCps(AX));
    expectError(counted, "VALID", null);
    assert.equal(counted.delegation_revocation, "unchecked");
    // A second link, issued by the did:key agent-b.
    const top = root({ delegate: 1, ...unchecked }, agentB);
    const leaf = makeDelegationOf(agentB.did, agentB, agentA, { parent: top.id, agreements: [AID], ...unchecked });
    expectError(chainRun([top, leaf], [], freshCps(AX)), "VALID", null);
    expectError(chainRun([top, leaf], [], []), "INDETERMINATE", "E_KEY_STATE_STALE");
    // An unwitnessed root issuer needs no checkpoint.
    const agW = makeAgreementOf([
      { actor: AW.identity, role: "resource-owner" },
      { actor: BX.identity, role: "counterparty" },
    ]);
    const lw = makeDelegationOf(AW.identity, aliceOp[0], agentA, { agreements: [agreementVersionId(agW)], ...unchecked });
    const consents = [makeConsentOf(agW, AW.identity, "resource-owner", agentA, { authority: lw.id }), makeConsentOf(agW, BX.identity, "counterparty", bobOp)];
    const r = run(bundle({ agreement: agW, consents, keyEvents: [AW, BX], delegations: [lw], checkpoints: freshCps(BX) }));
    expectError(r, "VALID", null);
    assert.equal(r.key_revocation, "unchecked");
    assert.deepEqual(r.key_freshness, [freshAt(BX, T11)]);
  });

  test("a chain of a fresh issuer in an agreement of witnessed participants: key_revocation fresh", () => {
    const l = makeDelegationOf(AX.identity, aliceOp[0], agentA, { agreements: [agreementVersionId(agXY)] });
    const consents = [makeConsentOf(agXY, AX.identity, "resource-owner", agentA, { authority: l.id }), cB];
    const r = run(bundle({ consents, delegations: [l], revocations: [status([l])] }));
    expectError(r, "VALID", null);
    assert.equal(r.key_revocation, "fresh");
    assert.equal(r.delegation_revocation, "fresh");
  });

  test("C10 to C14a never read a checkpoint: they decide before the key state", () => {
    const l = root();
    // C10: the key state of D9.
    const byMallory = makeDelegationOf(AX.identity, malloryOp, agentA, { agreements: [AID] });
    expectError(chainRun([byMallory], [], []), "INDETERMINATE", "E_KEY_UNKNOWN");
    // C13, C14: INVALID whatever the freshness.
    const otherRole = root({ roles: ["counterparty"] });
    for (const cps of [[], freshCps(AX), conflicting]) {
      expectError(chainRun([otherRole], [status([otherRole])], cps), "INVALID", "E_SCOPE");
      expectError(chainRun([l], [status([], [l])], cps), "INVALID", "E_REVOKED");
    }
    // C14a: the delegate is the op key of a participant.
    const toOpKey = root({}, aliceOp[0]);
    expectError(chainRun([toOpKey], [], [], AT, { consents: [delegated(toOpKey, aliceOp[0]), cBob] }), "INDETERMINATE", "E_PARTY_KEY");
  });

  test("an identity judged only for a delegation or a status has an entry; its staleness is not noted", () => {
    const plain = makeAgreementOf([
      { actor: alice.did, role: "resource-owner" },
      { actor: bob.did, role: "counterparty" },
    ]);
    const consents = [makeConsentOf(plain, alice.did, "resource-owner", alice), makeConsentOf(plain, bob.did, "counterparty", bob)];
    const l = root();
    for (const extra of [{ revocations: [status([l])] }, { delegations: [l] }]) {
      const r = run(bundle({ agreement: plain, consents, keyEvents: [AX, BX], checkpoints: [], ...extra }));
      expectError(r, "VALID", null);
      assert.equal(r.key_revocation, "unsupported");
      assert.deepEqual(r.key_freshness, [staleOf(AX)]); // bob-x is not judged
    }
  });
});

// ---------------------------------------------------------------------------
// RFC-0007

describe("RFC-0007: requests of a witnessed owner (QB2, §8.5, QA, QT, §9.2)", () => {
  const RAT = "2026-12-10T09:03:00Z";
  const EXPIRES = "2026-12-10T09:07:00Z";
  const T0 = "2026-12-10T09:00:00Z";
  const serverG = testKey("server-g");
  const R1 = "wa:12025550101@s.whatsapp.net";
  const ownerCps = (head: Head = AX): Envelope[] => [makeCheckpoint(w1, head, "2026-12-10T08:00:00Z"), makeCheckpoint(w2, head, "2026-12-10T08:30:00Z")];
  const leafOf = (over: { [k: string]: Plain | undefined } = {}): Link =>
    makeDelegationOf(AX.identity, aliceOp[0], agentA, {
      actions: ["msg.send"],
      roles: undefined,
      servers: [serverG.did],
      resources: [R1],
      validity: { not_before: T0, not_after: "2026-12-10T10:00:00Z" },
      revocation: { check: "status", max_age: 3600 },
      ...over,
    });
  const plainLeaf = leafOf();
  const statusOf = (l: Link, revoked = false): Envelope => makeStatusOf(AX.identity, aliceOp[0], T0, revoked ? [] : [l.id], revoked ? [l.id] : []);
  function requestBundle(over: { [k: string]: Plain | undefined } = {}, l = plainLeaf, named: Obj = {}): Obj {
    const payload: Obj = {
      type: "warded.request",
      spec: SPEC,
      issuer: agentA.did,
      server: serverG.did,
      action: "msg.send",
      resource: R1,
      authority: l.id,
      nonce: "8Q7c2Zr1Hn0J4kVbXy3a9w",
      issued_at: "2026-12-10T09:02:00Z",
      expires_at: EXPIRES,
      ...named, // `args` or `agreement`
    };
    const base: { [k: string]: Plain | undefined } = {
      type: "warded.request-bundle",
      spec: SPEC,
      request: envelope(agentA, payload, TAG_REQUEST),
      delegations: [l],
      revocations: [statusOf(l)],
      key_events: [AX],
      witness_checkpoints: ownerCps(),
      ...over,
    };
    const b: Obj = {};
    for (const [k, v] of Object.entries(base)) if (v !== undefined) b[k] = v;
    return b;
  }
  const rrun = (b: Plain, at = RAT): RequestResult => verifyRequest(bytesOf(b), at);
  function expectRequest(r: RequestResult, verdict: string, error: string | null, msg = ""): void {
    assert.equal(r.verdict, verdict, `${msg} ${requestResultToJson(r)}`);
    assert.equal(r.error, error, `${msg} ${requestResultToJson(r)}`);
  }

  test("a fresh owner: VALID, key_revocation fresh, key_freshness after key_basis", () => {
    const r = JSON.parse(requestResultToJson(rrun(requestBundle())));
    assert.deepEqual(Object.keys(r), [...REQ_FIELDS]);
    assert.equal(r.verdict, "VALID");
    assert.equal(r.owner, AX.identity);
    assert.equal(r.key_revocation, "fresh");
    assert.deepEqual(r.key_freshness, [freshAt(AX, "2026-12-10T08:00:00Z")]);
  });

  test("a stale or conflicting owner: the chain is resolved but not counted", () => {
    for (const [cps, code, entry] of [
      [undefined, "E_KEY_STATE_STALE", staleOf(AX)],
      [[...ownerCps(), makeCheckpoint(w3, unknownHead(AX), T9)], "E_KEY_STATE_CONFLICT", conflictOf(AX)],
    ] as [Plain | undefined, string, Obj][]) {
      const r = rrun(requestBundle({ witness_checkpoints: cps }));
      expectRequest(r, "INDETERMINATE", code);
      assert.equal(r.owner, AX.identity);
      assert.deepEqual(r.resources, [R1]);
      assert.equal(r.authority, null);
      assert.equal(r.delegation_revocation, null);
      assert.equal(r.key_revocation, "unsupported");
      assert.deepEqual(r.key_freshness, [entry]);
    }
  });

  test("QT: the lifetime of the request, then C15 with the leaf window, the key state and the statuses", () => {
    const stale = requestBundle({ witness_checkpoints: [] });
    expectRequest(rrun(stale, EXPIRES), "INDETERMINATE", "E_REQUEST_EXPIRED");
    expectRequest(rrun(stale, "2026-12-10T09:00:59Z"), "INDETERMINATE", "E_REQUEST_NOT_YET_VALID");
    const expired = leafOf({ validity: { not_before: "2026-12-10T08:00:00Z", not_after: "2026-12-10T09:03:00Z" } });
    expectRequest(rrun(requestBundle({ witness_checkpoints: [] }, expired)), "INDETERMINATE", "E_AUTHORITY_EXPIRED");
    expectRequest(rrun(requestBundle({ witness_checkpoints: [], revocations: [] })), "INDETERMINATE", "E_KEY_STATE_STALE");
    expectRequest(rrun(requestBundle({ revocations: [] })), "INDETERMINATE", "E_REVOCATION_STALE");
    // An expired request of a fresh owner: the chain is still counted.
    const late = rrun(requestBundle(), EXPIRES);
    expectRequest(late, "INDETERMINATE", "E_REQUEST_EXPIRED");
    assert.equal(late.key_revocation, "fresh");
    // C14 never reads a checkpoint.
    for (const cps of [undefined, ownerCps()]) {
      expectRequest(rrun(requestBundle({ witness_checkpoints: cps, revocations: [statusOf(plainLeaf, true)] })), "INVALID", "E_REVOKED");
    }
  });

  test("QB2 and the order of steps: Q5, K1–K9, CP1–CP7, D1", () => {
    const many = Array.from({ length: 257 }, (_, i) => makeCheckpoint(i % 2 === 0 ? w1 : w2, AX, shift(T0, -(i >> 1))));
    for (const bad of [null, {}, many]) expectRequest(rrun(requestBundle({ witness_checkpoints: bad })), "INVALID", "E_SCHEMA");
    expectRequest(rrun(requestBundle({ witness_checkpoints: many.slice(0, 256) })), "VALID", null);
    const forged = [makeCheckpoint(w1, AX, T0, { tag: "warded/v1/consent" })];
    expectRequest(rrun(requestBundle({ witness_checkpoints: forged })), "INVALID", "E_SIGNATURE");
    const mismatch = requestBundle({ witness_checkpoints: forged, args: { text: "x" } }, plainLeaf, { args: H("11") });
    expectRequest(rrun(mismatch), "INVALID", "E_REQUEST_ARGS");
    const badKel = rotation1(AX, W123, { signers: [...rot(1), aliceOp[1]] });
    expectRequest(rrun(requestBundle({ witness_checkpoints: forged, key_events: [AX, badKel] })), "INVALID", "E_KEL_AUTHORITY");
    expectRequest(rrun(requestBundle({ witness_checkpoints: forged, delegations: [{ junk: 1 }] })), "INVALID", "E_SIGNATURE");
    // INVALID and halted runs have no entries.
    assert.equal(rrun(requestBundle({ witness_checkpoints: forged })).key_freshness, null);
    assert.equal(rrun(requestBundle({ spec: "warded/0.7" })).key_freshness, null);
    // CP5 notes before the notes of C10 and QT.
    const algX = [makeCheckpoint(w1, AX, T0, { alg: "X" })];
    expectRequest(rrun(requestBundle({ witness_checkpoints: algX, delegations: [] })), "INDETERMINATE", "E_UNSUPPORTED_ALG");
  });

  test("an unresolved chain: no note about the key state, the entries are still computed", () => {
    // The status of alice-x is judged at S8; her delegation is missing.
    const r = rrun(requestBundle({ delegations: [], witness_checkpoints: [] }));
    expectRequest(r, "INDETERMINATE", "E_AUTHORITY_MISSING");
    assert.equal(r.owner, null);
    assert.deepEqual(r.key_freshness, [staleOf(AX)]);
  });

  test("QA: each run reads the checkpoints of its own bundle only", () => {
    const ag = makeAgreementOf([
      { actor: AX.identity, role: "resource-owner" },
      { actor: bob.did, role: "counterparty" },
    ]);
    const V = agreementVersionId(ag);
    const l = leafOf({ agreements: [V], counterparties: [bob.did] });
    const consents = [makeConsentOf(ag, AX.identity, "resource-owner", aliceOp[0]), makeConsentOf(ag, bob.did, "counterparty", bob)];
    const embedded = (cps: Plain | null): Obj => bundle({ agreement: ag, consents, keyEvents: [AX], checkpoints: cps });
    const bound = (own: Plain | undefined, cps: Plain | null): RequestResult => rrun(requestBundle({ witness_checkpoints: own, agreement: embedded(cps) }, l, { agreement: V }));

    const both = bound(ownerCps(), ownerCps());
    expectRequest(both, "VALID", null);
    assert.deepEqual(both.agreement, { verdict: "VALID", error: null, version_id: V, window: "WITHIN_VALIDITY", key_snapshots: [] });

    const embeddedStale = bound(ownerCps(), null);
    expectRequest(embeddedStale, "INDETERMINATE", "E_AGREEMENT_UNCONFIRMED");
    assert.deepEqual(embeddedStale.agreement, { verdict: "INDETERMINATE", error: "E_KEY_STATE_STALE", version_id: V, window: null, key_snapshots: [] });
    assert.equal(embeddedStale.key_revocation, "fresh"); // the chain is counted
    assert.deepEqual(embeddedStale.key_freshness, [freshAt(AX, "2026-12-10T08:00:00Z")]);

    const requestStale = bound(undefined, ownerCps());
    expectRequest(requestStale, "INDETERMINATE", "E_KEY_STATE_STALE");
    assert.deepEqual(requestStale.agreement, { verdict: "VALID", error: null, version_id: V, window: "WITHIN_VALIDITY", key_snapshots: [] });
    assert.equal(requestStale.authority, null);

    // A defective checkpoint fails its own run: E_AGREEMENT for the embedded one.
    const forged = [makeCheckpoint(w1, AX, T0, { tag: "warded/v1/consent" })];
    expectRequest(bound(ownerCps(), forged), "INVALID", "E_AGREEMENT");
    expectRequest(bound(forged, ownerCps()), "INVALID", "E_SIGNATURE");
  });
});

// ---------------------------------------------------------------------------
// RFC-0005

describe("RFC-0005: negotiations of witnessed actors (B2, §9.8, §11.3)", () => {
  type Ev = Envelope & { readonly id: string };
  const genesis: Obj = {
    type: "warded.negotiation",
    spec: SPEC,
    nonce: nonceOf("negotiation"),
    created_at: "2026-12-08T10:00:00Z",
    title: "Witnessed founders",
    founders: [AX.identity, BX.identity],
    admission: { policy: "member-invite" },
  };
  const NID = hashref(TAG_NEGOTIATION_ID, toJson(genesis));
  function ev(actor: string, signer: TestKey, kind: string, prev: Ev[], extra: Obj = {}): Ev {
    const payload: Obj = {
      type: "warded.negotiation-event",
      spec: SPEC,
      negotiation_id: NID,
      actor,
      kind,
      prev: prev.map((p) => p.id).sort(),
      signed_at: "2026-12-08T10:20:00Z",
      ...extra,
    };
    const e = envelope(signer, payload, TAG_NEGOTIATION_EVENT) as Ev;
    Object.defineProperty(e, "id", { value: hashref(TAG_NEGOTIATION_EVENT_ID, toJson(payload)), enumerable: false });
    return e;
  }
  const jA = ev(AX.identity, aliceOp[0], "join", []);
  const jB = ev(BX.identity, bobOp, "join", []);
  const p = ev(BX.identity, bobOp, "propose", [jA, jB], { agreement: agreementVersionId(agXY) });
  const nbundle = (embedded: Plain, over: Obj = {}): Obj => ({
    type: "warded.negotiation-bundle",
    spec: SPEC,
    negotiation: genesis,
    events: [jA, jB, p],
    agreements: [embedded],
    key_events: [AX, BX],
    ...over,
  });
  const nrun = (b: Plain, at = AT): NegotiationResult => verifyNegotiation(bytesOf(b), at);
  const candidateResult = (r: NegotiationResult): any => JSON.parse(negotiationResultToJson(r)).candidates[0].result;

  test("the outer record is never fresh and has no key_freshness; the candidate result has its own", () => {
    const r = nrun(nbundle(bundle()));
    assert.equal(r.verdict, "VALID", String(r.error));
    assert.equal(r.state, "RESOLVED");
    assert.equal(r.key_revocation, "unchecked");
    assert.equal("key_freshness" in JSON.parse(negotiationResultToJson(r)), false);
    const result = candidateResult(r);
    assert.equal(result.key_revocation, "fresh");
    assert.deepEqual(result.key_freshness, [freshAt(BX, T11), freshAt(AX, T11)]);
  });

  test("without checkpoints the candidate is PENDING; the outer record is unaffected", () => {
    const r = nrun(nbundle(bundle({ checkpoints: null })));
    assert.equal(r.verdict, "VALID", String(r.error));
    assert.equal(r.state, "UNDER_DISCUSSION");
    assert.equal(r.candidates![0]!.status, "PENDING");
    assert.equal(candidateResult(r).error, "E_KEY_STATE_STALE");
    // The status of a candidate depends on `at` through its own checkpoints.
    assert.equal(nrun(nbundle(bundle()), shift(T11, DAY + 1)).candidates![0]!.status, "PENDING");
    // A defective checkpoint makes the embedded result INVALID only.
    const forged = nrun(nbundle(bundle({ checkpoints: [makeCheckpoint(w1, AX, T11, { signer: w2 })] })));
    assert.equal(forged.verdict, "VALID", String(forged.error));
    assert.equal(candidateResult(forged).error, "E_SIGNER_MISMATCH");
  });

  test("B2: a witness_checkpoints member of the negotiation bundle itself is E_SCHEMA", () => {
    for (const cps of [[], freshCps(AX)]) {
      const r = nrun(nbundle(bundle(), { witness_checkpoints: cps }));
      assert.equal(r.verdict, "INVALID");
      assert.equal(r.error, "E_SCHEMA");
    }
  });
});

// ---------------------------------------------------------------------------
// Over the shared vectors

const vectorRoot = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "..", "testvectors");
const vectorIndex = loadIndex(vectorRoot);

/** The checkpoint lists to try for `list` (testvectors/README.md, "Permutations"): reversed, first element last, and two shuffles. */
function permutations(list: JsonValue[]): JsonValue[][] {
  const out = [list.slice().reverse(), [...list.slice(1), list[0]!]];
  for (let seed = 1; seed <= 2; seed++) {
    let s = 0x9e3779b9 * seed;
    const shuffled = list.slice();
    for (let i = shuffled.length - 1; i > 0; i--) {
      s = (Math.imul(s, 1103515245) + 12345) >>> 0;
      const j = (s >>> 8) % (i + 1);
      [shuffled[i], shuffled[j]] = [shuffled[j]!, shuffled[i]!];
    }
    out.push(shuffled);
  }
  return out;
}

/**
 * The vectors of `category` whose bundle parses to an object and which have a
 * result (no usage error), with their bundle, time and supplied key history.
 */
function* parsedVectors(
  category: BundleCategory,
): Generator<{ id: string; bundle: JsonObject; at: string; history: KeyHistoryInput | undefined }> {
  for (const id of vectorIndex[category]) {
    const { input, at, history, usageError } = readBundleVector(vectorRoot, category, id);
    const parsed = parse(input);
    if (usageError || !parsed.ok || !(parsed.value instanceof Map)) continue;
    yield { id, bundle: parsed.value, at, history };
  }
}

const checkpointsOf = (m: JsonValue | undefined): JsonValue[] => {
  const v = m instanceof Map ? m.get("witness_checkpoints") : undefined;
  return Array.isArray(v) ? v : [];
};
const withCheckpoints = (m: JsonObject, list: JsonValue[]): JsonObject => new Map(m).set("witness_checkpoints", list);

describe("the order of witness_checkpoints over the shared vectors (testvectors/README.md, Permutations)", () => {
  test("agreement/: error is the only member that can depend on it", () => {
    let vectors = 0;
    for (const { id, bundle: b, at, history } of parsedVectors("agreement")) {
      const list = checkpointsOf(b);
      if (list.length < 2) continue;
      vectors++;
      const base = verifyBundle(serialize(b), at, history);
      for (const [i, order] of permutations(list).entries()) {
        const r = verifyBundle(serialize(withCheckpoints(b, order)), at, history);
        assert.equal(resultToJson({ ...r, error: null }), resultToJson({ ...base, error: null }), `${id} order ${i}`);
      }
    }
    assert.ok(vectors >= 62, "vectors " + vectors);
  });

  test("request/: the same, for the request bundle's list and for the embedded one", () => {
    let vectors = 0;
    let embedded = 0;
    for (const { id, bundle: b, at, history } of parsedVectors("request")) {
      const base = verifyRequest(serialize(b), at, history);
      const list = checkpointsOf(b);
      if (list.length >= 2) {
        vectors++;
        for (const [i, order] of permutations(list).entries()) {
          const r = verifyRequest(serialize(withCheckpoints(b, order)), at, history);
          assert.equal(requestResultToJson({ ...r, error: null }), requestResultToJson({ ...base, error: null }), `${id} order ${i}`);
        }
      }
      const inner = b.get("agreement");
      const innerList = checkpointsOf(inner);
      if (innerList.length < 2) continue;
      embedded++;
      const noErrors = (r: RequestResult): string =>
        requestResultToJson({ ...r, error: null, agreement: r.agreement === null ? null : { ...r.agreement, error: null } });
      for (const [i, order] of permutations(innerList).entries()) {
        const r = verifyRequest(serialize(new Map(b).set("agreement", withCheckpoints(inner as JsonObject, order))), at, history);
        assert.equal(noErrors(r), noErrors(base), `${id} embedded order ${i}`);
      }
    }
    assert.ok(vectors >= 8, "vectors " + vectors);
    assert.ok(embedded >= 2, "embedded " + embedded);
  });

  test("negotiation/: the same, for the list of each embedded bundle", () => {
    let vectors = 0;
    const noErrors = (r: NegotiationResult): string => {
      const o = JSON.parse(negotiationResultToJson(r));
      for (const c of o.candidates ?? []) if (c.result !== null) c.result.error = null;
      return JSON.stringify(o);
    };
    for (const { id, bundle: b, at, history } of parsedVectors("negotiation")) {
      const elements = b.get("agreements");
      if (!Array.isArray(elements)) continue;
      const base = noErrors(verifyNegotiation(serialize(b), at, history));
      elements.forEach((element, k) => {
        const list = checkpointsOf(element);
        if (list.length < 2) return;
        vectors++;
        for (const [i, order] of permutations(list).entries()) {
          const changed = elements.slice();
          changed[k] = withCheckpoints(element as JsonObject, order);
          const r = verifyNegotiation(serialize(new Map(b).set("agreements", changed)), at, history);
          assert.equal(noErrors(r), base, `${id} order ${i}`);
        }
      });
    }
    assert.ok(vectors >= 3, "vectors " + vectors);
  });
});

describe("the verification time over the vectors with checkpoints (RFC-0004 §8.1, §9.1; RFC-0007 §8.1)", () => {
  test("whether the verdict is INVALID, and its code, never depend on it", () => {
    const times = ["0001-01-01T00:00:00Z", T9, AT, shift(AT, DAY), "2027-06-01T00:00:00Z", "9999-12-31T23:59:59Z"];
    let runs = 0;
    const check = (id: string, results: { verdict: string; error: string | null }[]): void => {
      const invalid = results.map((r) => (r.verdict === "INVALID" ? r.error : null));
      for (const code of invalid) assert.equal(code, invalid[0], id);
      runs++;
    };
    for (const { id, bundle: b, at, history } of parsedVectors("agreement")) {
      if (b.has("witness_checkpoints")) check(id, [at, ...times].map((t) => verifyBundle(serialize(b), t, history)));
    }
    for (const { id, bundle: b, at, history } of parsedVectors("request")) {
      if (b.has("witness_checkpoints")) check(id, [at, ...times].map((t) => verifyRequest(serialize(b), t, history)));
    }
    assert.ok(runs >= 70, "runs " + runs);
  });
});
