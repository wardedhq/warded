// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

// Unit tests for the supplied key history (M6, warded/0.8, ADR-0013): steps
// H1–H6 (RFC-0002 §6.6); the presented key events and the merge at K3
// (§6.1); the records of a key snapshot in K8a, KC and K9 (§6.2, §6.3); the
// derived state, KeyState (KS0), InChain and KeyFresh over them (§6.4, §7);
// and their wiring into RFC-0004, RFC-0005 and RFC-0007 (`key_snapshots`,
// usage errors, the same history in every embedded run). Everything is built
// and signed here with node:crypto Ed25519 keys derived as in
// testvectors/README.md. The last tests draw histories and bundles from a
// pool of sound key events and check the properties E1, E2 and F of §5.12;
// key-history.ts checks E1 and E2 over the shared vectors.

import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { MAX_INPUT_BYTES, hashref, sha256, utf8Encode } from "../src/canonical.ts";
import type { JsonObject } from "../src/canonical.ts";
import { TAG_DELEGATION, TAG_REVOCATION_STATUS } from "../src/authority.ts";
import { MAX_HISTORY_LOGS, MAX_HISTORY_SNAPSHOTS, MAX_SUPPLIED_ELEMENTS, checkKeyHistory } from "../src/history.ts";
import type { KeyHistoryInput } from "../src/history.ts";
import { b64urlEncode } from "../src/identity.ts";
import { NO_HISTORY, runKeyEvents, seal } from "../src/keylog.ts";
import type { KeyHistory, KeyLog } from "../src/keylog.ts";
import {
  TAG_NEGOTIATION_EVENT,
  TAG_NEGOTIATION_EVENT_ID,
  TAG_NEGOTIATION_ID,
  negotiationResultToJson,
  verifyNegotiation,
} from "../src/negotiation.ts";
import { TAG_REQUEST, requestResultToJson, verifyRequest } from "../src/request.ts";
import { keySnapshotId } from "../src/snapshot.ts";
import { SPEC, TAG_CONSENT, UsageError, resultToJson, verifyBundle } from "../src/verify.ts";
import type { Result } from "../src/verify.ts";
import { KeyFreshness, runCheckpoints } from "../src/witness.ts";
import {
  Rng,
  agreementVersionId,
  ascii,
  bytesOf,
  digestsFor,
  envelope,
  keyEventLog,
  makeAgreementOf,
  makeBundle,
  makeCheckpoint,
  makeConsentOf,
  makeDelegationOf,
  makeInception,
  makeKeySnapshot,
  makeRotation,
  makeStatusOf,
  recordOf,
  signKeyEvent,
  testKey,
  toJson,
  witnessedBy,
} from "./helpers.ts";
import type { Envelope, KeyEvent, KeyEventEnvelope, Link, Plain, TestKey } from "./helpers.ts";

type Obj = { [k: string]: Plain };

const AT = "2026-12-08T12:00:00Z";
const T9 = "2026-12-08T09:00:00Z";
const T11 = "2026-12-08T11:00:00Z";

const aliceOp = [1, 2, 3, 4].map((i) => testKey("alice-op-" + i)) as [TestKey, TestKey, TestKey, TestKey];
const aliceRot = Array.from({ length: 12 }, (_, i) => testKey("alice-rot-" + (i + 1)));
const rot = (...ns: number[]): TestKey[] => ns.map((n) => aliceRot[n - 1]!);
const bobOp = [1, 2].map((i) => testKey("bob-op-" + i)) as [TestKey, TestKey];
const bobRot = Array.from({ length: 6 }, (_, i) => testKey("bob-rot-" + (i + 1)));
const charlie = testKey("charlie");
const mallory = testKey("mallory");
const agentA = testKey("agent-a");
const witnesses = [1, 2, 3].map((i) => testKey("witness-" + i)) as [TestKey, TestKey, TestKey];
const W123 = witnessedBy(witnesses, 2);

/** A fixed 16-byte nonce per label. */
const nonceOf = (label: string): string => b64urlEncode(sha256(utf8Encode("history.test: " + label)).slice(0, 16));
/** A syntactically valid `hashref` that names nothing. */
const H = (byte: string): string => "sha256:" + byte.repeat(32);

// alice-w and bob-w, as in m2b.test.ts.
const I = makeInception(aliceOp[0], rot(1, 2, 3), 2, "11LY9Uefh8RfC_q8b2fRQg");
const R1 = makeRotation(I, { nonce: "E5KiR0UG90Mgl1AGlJZkRg", key: aliceOp[1], rot: rot(4, 5, 6), signers: [...rot(1, 2), aliceOp[1]] });
/** The hard rotation 2 of alice-w, which declares alice-op-1, with these seals. */
const hard = (seals?: string[]): KeyEvent =>
  makeRotation(R1, {
    nonce: "FvZj4VMNDHbXhcBgEpKiAw",
    key: aliceOp[2],
    rot: rot(7, 8, 9),
    compromised: [aliceOp[0].did],
    seals,
    signers: [...rot(4, 5), aliceOp[2]],
  });
const R2 = hard();
const R3 = makeRotation(R2, { nonce: "2siSgnAe537s__IGQDZoKg", signers: rot(7, 8) });
const R1b = makeRotation(I, { nonce: nonceOf("fork"), key: aliceOp[3], rot: rot(10, 11, 12), signers: [...rot(2, 3), aliceOp[3]] });
const ALICE = I.identity;
const BI = makeInception(bobOp[0], bobRot.slice(0, 3), 2, "q83vEjRWeJCrze8SNFZ4kA");
const BOB = BI.identity;
/** A rotation 1 of alice-w that its rotation keys never authorized. */
const stolen = makeRotation(I, { nonce: nonceOf("stolen"), key: mallory, rot: [mallory], threshold: 1, signers: [aliceOp[0], mallory] });

const reserved: Obj = { payload: { type: "warded.key-event.v9" }, signatures: [] };
/** `e` with an unsupported `alg` on every signature (K4): another copy of the same event. */
const withAlgX = (e: KeyEvent): KeyEventEnvelope => ({ payload: e.payload, signatures: e.signatures.map((s) => ({ ...s, alg: "X" })) });

const logOf = (events: Plain[]): Uint8Array => bytesOf(keyEventLog(events));
const historyOf = (logs: Plain[][], snapshots: Plain[] = []): KeyHistoryInput => ({ logs: logs.map(logOf), snapshots: snapshots.map(bytesOf) });
const idOf = (S: Plain): string => keySnapshotId(toJson(S) as JsonObject);

/** A key snapshot of `chain` with the members of record `i` replaced (undefined removes one). */
function falseSnapshot(chain: KeyEvent[], i: number, over: { [k: string]: Plain | undefined }): Obj {
  const S = makeKeySnapshot(chain);
  const r: Obj = {};
  for (const [k, v] of Object.entries({ ...(S.records as Obj[])[i]!, ...over })) if (v !== undefined) r[k] = v as Plain;
  (S.records as Obj[])[i] = r;
  return S;
}

/** The outcome of K1–K9 on own elements and a supplied history that passes H1–H6. */
function outcome(own: Plain[], history: KeyHistoryInput): ReturnType<typeof runKeyEvents> {
  return runKeyEvents(own.map((e) => toJson(e)), checkKeyHistory(history));
}

function keyRun(own: Plain[], history: KeyHistoryInput): KeyLog {
  const r = outcome(own, history);
  if (!r.ok) throw new Error("key events fail " + r.code);
  return r.log;
}

const NO_SEAL = (): string => {
  throw new Error("the seal is not needed");
};
/** KeyState(X, k) reduced to its basis, or to the code of its note. */
function judge(log: KeyLog, k: TestKey, X = ALICE): string {
  const r = log.keyState(X, k.did, () => H("5e"));
  return r.ok ? r.basis : r.code;
}

const NULL_REPORT = (identity: string): Obj => ({ identity, tip: null, sequence: null, terminal: null, fork: null, compromised: [] });

/** The history is refused at this step (the message names it; only the refusal is normative). */
function refused(history: KeyHistoryInput, step: string, label: string): void {
  assert.throws(() => checkKeyHistory(history), UsageError, label);
  assert.throws(() => checkKeyHistory(history), new RegExp(`\\(${step}\\)`), label);
}

// An agreement of alice-w and charlie (a did:key), and one of alice-w and bob-w.
const agC = makeAgreementOf([{ actor: ALICE, role: "resource-owner" }, { actor: charlie.did, role: "counterparty" }]);
const agB = makeAgreementOf([{ actor: ALICE, role: "resource-owner" }, { actor: BOB, role: "counterparty" }]);
const VC = agreementVersionId(agC);
const cCharlie = makeConsentOf(agC, charlie.did, "counterparty", charlie);
const cAlice = (signer: TestKey): Envelope => makeConsentOf(agC, ALICE, "resource-owner", signer);

/** The bundle of `agC`, with alice-w's consent signed by `signer`; `over` adds or replaces members. */
function bundleC(signer: TestKey, over: Obj = {}): Obj {
  return { ...makeBundle(agC, [cAlice(signer), cCharlie]), ...over };
}

function run(b: Plain, history?: KeyHistoryInput, at = AT): Result {
  return verifyBundle(bytesOf(b), at, history);
}

function expectResult(r: Result, verdict: string, error: string | null, snapshots: string[] | null, label = ""): void {
  assert.deepEqual([r.verdict, r.error, r.key_snapshots], [verdict, error, snapshots], label + " " + resultToJson(r));
}

// ---------------------------------------------------------------------------
describe("H1–H6: a supplied key history that fails is a usage error (RFC-0002 §6.6)", () => {
  test("an absent history is an empty one", () => {
    assert.equal(checkKeyHistory(), NO_HISTORY);
    assert.equal(checkKeyHistory({ logs: [], snapshots: [] }), NO_HISTORY);
    const none = checkKeyHistory(historyOf([[], []]));
    assert.deepEqual([none.elements.length, none.snapshots.length, none.examined.size], [0, 0, 0]);
    const b = bundleC(aliceOp[2], { key_events: [I, R1, R2] });
    const want = resultToJson(run(b));
    for (const h of [historyOf([]), historyOf([[]]), historyOf([[], []])]) assert.equal(resultToJson(run(b, h)), want);
  });

  test("no result, whatever the input: after `at`, before the bundle is read, in the three entry points", () => {
    const bad = historyOf([[I, I], [stolen]]);
    for (const input of [bytesOf(bundleC(aliceOp[0])), ascii("not JSON"), new Uint8Array(MAX_INPUT_BYTES + 1)]) {
      for (const verify of [verifyBundle, verifyNegotiation, verifyRequest]) {
        assert.throws(() => verify(input, AT, bad), UsageError);
        assert.throws(() => verify(input, "2026-02-30T00:00:00Z", bad), /invalid verification time/);
        assert.equal(typeof verify(input, AT, historyOf([[I]])).verdict, "string");
      }
    }
  });

  test("H1: at most 16 logs and 16 key snapshots", () => {
    assert.deepEqual([MAX_HISTORY_LOGS, MAX_HISTORY_SNAPSHOTS], [16, 16]);
    const snapshots = Array.from({ length: 17 }, (_, i) => makeKeySnapshot([makeInception(testKey("h1-" + i), rot(1), 1, nonceOf("h1"))]));
    checkKeyHistory(historyOf(new Array(16).fill([]), snapshots.slice(0, 16)));
    refused(historyOf(new Array(17).fill([])), "H1", "17 logs");
    refused(historyOf([], snapshots), "H1", "17 key snapshots");
    refused({ logs: new Array(17).fill(ascii("x")), snapshots: [] }, "H1", "counts before contents");
  });

  test("H2: each log passes P1 and L1, with its own limits", () => {
    const bad: [string, Uint8Array][] = [
      ["empty", ascii("")],
      ["not JSON", ascii("{")],
      ["a repeated member", ascii('{"type":"warded.key-event-log","key_events":[],"key_events":[]}')],
      ["over 1 MiB", new Uint8Array(MAX_INPUT_BYTES + 1).fill(0x20)],
      ["another type", bytesOf({ type: "warded.key-events", key_events: [] })],
      ["a bundle", bytesOf(bundleC(aliceOp[0], { key_events: [I] }))],
      ["a key snapshot", bytesOf(makeKeySnapshot([I]))],
      ["checkpoints", bytesOf({ ...keyEventLog([I]), witness_checkpoints: [] })],
      ["257 elements", logOf(new Array(257).fill(reserved))],
    ];
    for (const [label, bytes] of bad) refused({ logs: [logOf([I]), bytes], snapshots: [] }, "H2", label);
    checkKeyHistory(historyOf([[I], new Array(256).fill(reserved)]));
  });

  test("H3: key snapshots are VALID, one per identity, and no event is in two of them", () => {
    const [a, b] = [makeKeySnapshot([I, R1]), makeKeySnapshot([BI])];
    checkKeyHistory(historyOf([], [a, b]));
    refused(historyOf([], [a, { ...b, spec: SPEC }]), "H3", "E_SCHEMA");
    refused(historyOf([], [a, { ...b, identity: ALICE }]), "H3", "E_KEY_SNAPSHOT");
    refused({ logs: [], snapshots: [bytesOf(a), logOf([BI])] }, "H3", "a log");
    refused(historyOf([], [a, a]), "H3", "the same key snapshot twice");
    refused(historyOf([], [a, makeKeySnapshot([I])]), "H3", "two anchors of one identity");
    // A made-up record of bob-w with an event of alice-w.
    const shared = { ...b, records: [recordOf(BI), { ...recordOf(R1) }] };
    checkKeyHistory(historyOf([], [shared]));
    refused(historyOf([], [a, shared]), "H3", "an event in two key snapshots");
  });

  test("H4: no element fails K1, K2 or K5–K7; the marks of K1 and K4 are kept", () => {
    const flip = (v: string): string => (v[0] === "A" ? "B" : "A") + v.slice(1);
    const sig = (e: KeyEvent, value: string): Plain => ({
      payload: e.payload,
      signatures: e.signatures.map((s, i) => (i === 0 ? { ...s, value } : s)),
    });
    const bad: [string, Plain][] = [
      ["K1", { payload: I.payload, signatures: [] }],
      ["K1, a key snapshot", makeKeySnapshot([I])],
      ["K5", sig(R1, "AAAA")],
      ["K6", sig(R1, flip(R1.signatures[0]!.value))],
      ["K7", makeInception(aliceOp[0], [aliceOp[0]], 1, nonceOf("self"))],
    ];
    for (const [label, e] of bad) {
      refused(historyOf([[BI], [I, e]]), "H4", label);
      refused(historyOf([[reserved, withAlgX(BI)], [e]]), "H4", label + " after marks");
    }
    const h = checkKeyHistory(historyOf([[reserved, withAlgX(R1)], [I, reserved]]));
    assert.deepEqual(h.elements.map((e) => e.mark), ["K1", "K4", null, "K1"]);
  });

  test("H4: copies of one event must be identical, signatures included, within a log and between logs", () => {
    // Whatever the member order and the white space.
    const reversed = { signatures: R1.signatures, payload: Object.fromEntries(Object.entries(R1.payload).reverse()) };
    const spaced = utf8Encode(JSON.stringify({ key_events: [reversed], type: "warded.key-event-log" }, null, 2));
    const same = checkKeyHistory({ logs: [logOf([I, R1, I]), spaced], snapshots: [] });
    assert.equal(same.elements.length, 2);
    // Another valid quorum: the signer sets differ, so do the copies.
    const other = signKeyEvent(R1.payload, [...rot(2, 3), aliceOp[1]]);
    checkKeyHistory(historyOf([[I, other]]));
    for (const logs of [[[I, R1], [other]], [[other], [I, R1]], [[I, R1, other]], [[I, withAlgX(R1)], [R1]], [[I, R1], [withAlgX(R1)]]]) {
      refused(historyOf(logs), "H4", "different copies");
    }
    // A different copy is refused even if it fails nothing else, or fails K5.
    refused(historyOf([[I, R1], [{ payload: R1.payload, signatures: [R1.signatures[0]!] }]]), "H4", "fewer signatures");
  });

  test("H5: at most 768 supplied elements; repeated events count once, reserved ones each time", () => {
    assert.equal(MAX_SUPPLIED_ELEMENTS, 768);
    const full = new Array(256).fill(reserved);
    assert.equal(checkKeyHistory(historyOf([full, full, full])).elements.length, 768);
    refused(historyOf([full, full, full, [reserved]]), "H5", "769");
    refused(historyOf([full, full, full, [I]]), "H5", "768 and a key event");
    assert.equal(checkKeyHistory(historyOf([full, full, full.slice(1), [I], [I], [I, I]])).elements.length, 768);
    // Key snapshots do not count.
    checkKeyHistory(historyOf([full, full, full], [makeKeySnapshot([I, R1, R2, R3])]));
  });

  test("H6: the logs contradict one another, or a key snapshot", () => {
    refused(historyOf([[I, stolen]]), "H6", "one unsound log");
    checkKeyHistory(historyOf([[I], [R1]]));
    checkKeyHistory(historyOf([[stolen]])); // alone, it is dangling
    refused(historyOf([[I], [stolen]]), "H6", "two sound logs, unsound together");
    refused(historyOf([[stolen]], [makeKeySnapshot([I])]), "H6", "an anchored rotation that fails K9");
    refused(historyOf([[R1]], [falseSnapshot([I, R1], 1, { key: mallory.did })]), "H6", "KC");
    checkKeyHistory(historyOf([], [falseSnapshot([I, R1], 1, { key: mallory.did })])); // nothing contradicts it
    checkKeyHistory(historyOf([[BI]], [falseSnapshot([I, R1], 1, { key: mallory.did })]));
  });

  test("H6: dangling rotations and forks are information, not defects", () => {
    const h = historyOf([[R1b, R2], [I]], [makeKeySnapshot([BI])]);
    const log = keyRun([], h);
    assert.deepEqual([log.hasGap(ALICE), judge(log, aliceOp[0])], [true, "E_KEL_MISSING"]);
    const forked = keyRun([], historyOf([[I, R1], [R1b]]));
    assert.deepEqual([forked.fork(ALICE), judge(forked, aliceOp[0]), judge(forked, aliceOp[1])], [1, "superseded", "E_KEL_DUPLICITY"]);
  });
});

// ---------------------------------------------------------------------------
describe("the presented key events: own elements, then supplied ones (RFC-0002 §6, §6.1)", () => {
  test("K3: a supplied copy is merged, while a second own copy fails", () => {
    const h = historyOf([[I, R1, R2]]);
    assert.equal(judge(keyRun([], h), aliceOp[2]), "current");
    assert.equal(judge(keyRun([I, R1, R2], h), aliceOp[2]), "current");
    assert.equal(judge(keyRun([R2], h), aliceOp[2]), "current");
    assert.deepEqual(outcome([I, R1, I], h), { ok: false, code: "E_DUPLICATE_KEY_EVENT" });
    // A merged copy need not be identical: the own one has another quorum.
    const other = signKeyEvent(R1.payload, [...rot(2, 3), aliceOp[1]]);
    assert.equal(judge(keyRun([other], h), aliceOp[2]), "current");
  });

  test("the copy that the bundle holds decides: an own copy with too few signers fails, though the supplied one is sound", () => {
    const poor = signKeyEvent(R1.payload, [aliceRot[0]!, aliceOp[1]]);
    assert.deepEqual(outcome([poor], historyOf([[I, R1]])), { ok: false, code: "E_KEL_AUTHORITY" });
    // Over a record, the same copy is anchored: a conflict.
    const log = keyRun([poor], historyOf([], [makeKeySnapshot([I, R1])]));
    assert.equal(judge(log, aliceOp[1]), "E_KEY_SNAPSHOT_CONFLICT");
  });

  test("an own copy that K4 marks unusable is not repaired; a supplied one is merged without a note", () => {
    const own = outcome([withAlgX(R1)], historyOf([[I, R1, R2]]));
    assert.ok(own.ok);
    assert.deepEqual(own.notes, ["E_UNSUPPORTED_ALG"]);
    assert.deepEqual([own.log.hasGap(ALICE), own.log.report(ALICE).tip], [true, I.id]); // R2 is dangling
    const supplied = outcome([I, R1, R2], historyOf([[withAlgX(R1)]]));
    assert.ok(supplied.ok);
    assert.deepEqual([supplied.notes, judge(supplied.log, aliceOp[2])], [[], "current"]);
  });

  test("pending notes: every K1 note, then every K4 note, own or supplied; a failure precedes them", () => {
    const h = historyOf([[reserved, withAlgX(BI)]]);
    const notes = (own: Plain[]): string[] => {
      const r = outcome(own, h);
      return r.ok ? r.notes : [r.code];
    };
    const [k1, k4] = ["E_UNSUPPORTED_KEY_EVENT", "E_UNSUPPORTED_ALG"];
    assert.deepEqual(notes([]), [k1, k4]);
    assert.deepEqual(notes([withAlgX(I)]), [k1, k4, k4]);
    assert.deepEqual(notes([reserved, withAlgX(I), reserved]), [k1, k1, k1, k4, k4]);
    assert.deepEqual(notes([BI]), [k1]); // the supplied unusable copy is merged
    assert.deepEqual(notes([I, stolen]), ["E_KEL_AUTHORITY"]);
  });

  test("a failure of the bundle's own events with the history is INVALID, as it is inline", () => {
    const r = run(bundleC(aliceOp[0], { key_events: [stolen] }), historyOf([[I]]));
    expectResult(r, "INVALID", "E_KEL_AUTHORITY", null);
    assert.equal(resultToJson(r), resultToJson(run(bundleC(aliceOp[0], { key_events: [stolen, I] }))));
    // Alone, the rotation only dangles; whether the bundle holds the inception
    // or the history does makes no difference.
    expectResult(run(bundleC(aliceOp[0], { key_events: [stolen] })), "INDETERMINATE", "E_KEL_MISSING", []);
  });

  test("the newest event governs: a declaration, a fork or a terminal rotation from the history applies", () => {
    const own = { key_events: [I, R1] };
    expectResult(run(bundleC(aliceOp[0], own)), "VALID", null, []);
    expectResult(run(bundleC(aliceOp[0], own), historyOf([[R2]])), "INDETERMINATE", "E_KEY_COMPROMISED", []);
    expectResult(run(bundleC(aliceOp[1], own), historyOf([[R1b]])), "INDETERMINATE", "E_KEL_DUPLICITY", []);
    const ended = run(bundleC(aliceOp[2], own), historyOf([[R2], [R3]]));
    expectResult(ended, "VALID", null, []);
    assert.deepEqual(ended.identities![0], { identity: ALICE, tip: R3.id, sequence: 3, terminal: true, fork: null, compromised: [aliceOp[0].did] });
    assert.deepEqual(ended.key_basis, [{ actor: ALICE, key: aliceOp[2].did, basis: "superseded" }]);
  });
});

// ---------------------------------------------------------------------------
describe("records as nodes (RFC-0002 §6.2, K8a; §6.4)", () => {
  const snapshotOf = (...chain: KeyEvent[]): KeyHistoryInput => historyOf([], [makeKeySnapshot(chain)]);

  test("the state of a key snapshot is that of the events it summarizes, at every anchor", () => {
    const LIFE = [I, R1, R2, R3];
    for (let n = 1; n <= LIFE.length; n++) {
      const [records, events] = [keyRun([], snapshotOf(...LIFE.slice(0, n))), keyRun(LIFE.slice(0, n), historyOf([]))];
      assert.deepEqual(records.report(ALICE), events.report(ALICE));
      assert.deepEqual([...records.opKeys(ALICE)].sort(), [...events.opKeys(ALICE)].sort());
      for (const k of [...aliceOp, mallory]) {
        assert.equal(judge(records, k), judge(events, k), `anchor ${n - 1}, ${k.name}`);
        assert.equal(records.inChain(ALICE, k.did), events.inChain(ALICE, k.did));
      }
    }
    // And of the events that follow it, own or supplied.
    for (const log of [keyRun([R2, R3], snapshotOf(I, R1)), keyRun([R3], historyOf([[R2]], [makeKeySnapshot([I, R1])]))]) {
      assert.deepEqual(log.report(ALICE), keyRun(LIFE, historyOf([])).report(ALICE));
    }
  });

  test("a fork below the anchor, a gap above it, and a dangling rotation of an identity without events", () => {
    const fork = keyRun([R1b], snapshotOf(I, R1, R2));
    assert.deepEqual(fork.report(ALICE), { identity: ALICE, tip: I.id, sequence: 0, terminal: false, fork: 1, compromised: [aliceOp[0].did] });
    assert.deepEqual([judge(fork, aliceOp[1]), judge(fork, aliceOp[3])], ["E_KEL_DUPLICITY", "E_KEL_DUPLICITY"]);
    assert.equal(judge(keyRun([R3], snapshotOf(I, R1)), aliceOp[1]), "E_KEL_MISSING");
    assert.equal(judge(keyRun([R1], snapshotOf(BI)), aliceOp[1]), "E_KEL_MISSING");
    assert.deepEqual(keyRun([R1], snapshotOf(BI)).report(ALICE), NULL_REPORT(ALICE));
  });

  test("an unusable element covers nothing: its note stays, and the record stands for the event", () => {
    const r = outcome([withAlgX(R1)], snapshotOf(I, R1, R2));
    assert.ok(r.ok);
    assert.deepEqual([r.notes, judge(r.log, aliceOp[2])], [["E_UNSUPPORTED_ALG"], "current"]);
    // Without the record, the same element cuts the chain.
    const cut = outcome([withAlgX(R1), R2], snapshotOf(I));
    assert.ok(cut.ok);
    assert.equal(judge(cut.log, aliceOp[2]), "E_KEL_MISSING");
  });

  test("Witnesses(X) and KeyFresh read a record as they read the event (§7.6)", () => {
    const X0 = makeInception(aliceOp[0], rot(1, 2, 3), 2, nonceOf("witnessed"), { over: W123 });
    const X1 = makeRotation(X0, { nonce: nonceOf("plain"), key: aliceOp[1], rot: rot(4, 5, 6), signers: [...rot(1, 2), aliceOp[1]] });
    const X = X0.identity;
    const fresh = (own: Plain[], h: KeyHistoryInput, cps: Envelope[]): string => {
      const c = runCheckpoints(cps.map((x) => toJson(x)));
      assert.ok(c.ok);
      const r = new KeyFreshness(keyRun(own, h), c.usable, AT).keyFresh(X);
      return r.kind === "fresh" ? "fresh " + r.t : r.kind;
    };
    const cps = [makeCheckpoint(witnesses[0], X0, T11), makeCheckpoint(witnesses[1], X0, T9)];
    assert.equal(fresh([], snapshotOf(X0), cps), "fresh " + T9); // the head is a record only
    assert.equal(fresh([], snapshotOf(X0), cps.slice(0, 1)), "stale");
    const ahead = makeCheckpoint(witnesses[2], X1, T9);
    assert.equal(fresh([], snapshotOf(X0), [...cps, ahead]), "conflict");
    // With the event that the checkpoint names, supplied or in a record, the
    // tip is a plain event, and X is not witnessed.
    assert.equal(fresh([], historyOf([[X1]], [makeKeySnapshot([X0])]), [...cps, ahead]), "unwitnessed");
    assert.equal(fresh([], snapshotOf(X0, X1), [...cps, ahead]), "unwitnessed");
    // The right event at another sequence is not what the witness signed.
    const shifted = makeCheckpoint(witnesses[0], { identity: X, id: X0.id, sequence: 1 }, T11);
    assert.equal(fresh([], snapshotOf(X0), [shifted, ...cps]), "conflict");
  });
});

// ---------------------------------------------------------------------------
describe("KC and K9 against records: conflicts (RFC-0002 §6.3)", () => {
  /** The identities that `own` puts in conflict over key snapshots that pass H1–H6. */
  const conflicts = (own: Plain[], ...snapshots: Plain[]): string[] => {
    const log = keyRun(own, historyOf([], snapshots));
    return [ALICE, BOB].filter((X) => log.inConflict(X)).map((X) => (X === ALICE ? "alice-w" : "bob-w"));
  };

  test("KC: every member that a record keeps is compared, and absence with absence", () => {
    const next = R1.payload.next as { threshold: number; digests: string[] };
    const cases: [string, KeyEvent[], number, { [k: string]: Plain | undefined }][] = [
      ["nonce", [I, R1], 1, { nonce: nonceOf("another") }],
      ["key", [I, R1], 1, { key: mallory.did }],
      ["next.threshold", [I, R1], 1, { next: { ...next, threshold: 1 } }],
      ["next.digests", [I, R1], 1, { next: { ...next, digests: next.digests.slice(1) } }],
      ["compromised, absent from the event", [I, R1], 1, { compromised: [aliceOp[0].did] }],
      ["compromised, absent from the record", [I, R1, R2], 2, { compromised: undefined }],
      ["compromised, another key", [I, R1, R2], 2, { compromised: [aliceOp[1].did] }],
      ["witnesses, absent from the event", [I, R1], 1, { witnesses: W123.witnesses }],
      ["key and next, absent from the record", [I, R1], 1, { key: undefined, next: undefined }],
      ["key and next, absent from the event", [I, R1, R2, R3], 3, { key: mallory.did, next }],
      ["a member of record 0", [I, R1], 0, { nonce: nonceOf("another") }],
    ];
    for (const [label, chain, i, over] of cases) {
      const S = falseSnapshot(chain, i, over);
      assert.deepEqual(conflicts([chain[i]!], S), ["alice-w"], label);
      refused(historyOf([[chain[i]!]], [S]), "H6", label);
      // Only an element that covers the record shows it. With any other, the
      // state is that of the claims.
      assert.deepEqual(conflicts([BI], S), [], label);
    }
    const W = W123.witnesses as Obj;
    const X0 = makeInception(aliceOp[0], rot(1, 2, 3), 2, nonceOf("witnessed"), { over: W123 });
    for (const w of [undefined, { ...W, threshold: 1 }, { ...W, max_age: 60 }, { ...W, keys: (W.keys as string[]).slice(1) }]) {
      const log = keyRun([X0], historyOf([], [falseSnapshot([X0], 0, { witnesses: w })]));
      assert.ok(log.inConflict(X0.identity), JSON.stringify(w));
    }
    assert.ok(!keyRun([X0], historyOf([], [makeKeySnapshot([X0])])).inConflict(X0.identity));
  });

  test("KC: the identity, the index, the kind and the parent of the covering element", () => {
    const S = makeKeySnapshot([I, R1, R2]);
    const [r0, r1, r2] = S.records as [Obj, Obj, Obj];
    const claim = (records: Obj[]): Obj => ({ ...S, records });
    const filler = { ...r1, event: H("f1") };
    assert.deepEqual(conflicts([R1], claim([r0, filler, r1])), ["alice-w"], "one place too far");
    assert.deepEqual(conflicts([R2], claim([r0, r2])), ["alice-w"], "one place too near: the parent is another event");
    assert.deepEqual(conflicts([R2], claim([r0, filler, r2])), ["alice-w"], "the same place after another event");
    // Record 1 is the inception of bob-w: KC marks the identity of the key
    // snapshot, and bob-w, whose own events are sound, is judged as usual.
    const log = keyRun([BI], historyOf([], [claim([r0, recordOf(BI)])]));
    assert.deepEqual([log.inConflict(ALICE), log.inConflict(BOB), judge(log, bobOp[0], BOB)], [true, false, "current"]);
    // Seals are not compared: a record does not say what its event sealed.
    const sealing = hard([H("5e")]);
    assert.deepEqual(conflicts([sealing], makeKeySnapshot([I, R1, sealing])), []);
  });

  test("KC never fails the run, and the node keeps the members of the element", () => {
    const S = falseSnapshot([I, R1], 1, { key: mallory.did });
    const believed = keyRun([], historyOf([], [S]));
    assert.deepEqual([judge(believed, mallory), judge(believed, aliceOp[1])], ["current", "E_KEY_UNKNOWN"]);
    const shown = keyRun([R1], historyOf([], [S]));
    assert.deepEqual([shown.inChain(ALICE, mallory.did), shown.inChain(ALICE, aliceOp[1].did)], [false, true]);
    // An element that covers a record without being resolved contradicts it too.
    const orphan = makeRotation(R1, { nonce: nonceOf("orphan"), signers: rot(4, 5), over: { prev: H("0f") } });
    const made = { ...S, records: [recordOf(I), { event: orphan.id, nonce: orphan.nonce }] };
    const dangling = keyRun([orphan], historyOf([], [made]));
    assert.deepEqual([dangling.inConflict(ALICE), dangling.hasGap(ALICE), judge(dangling, aliceOp[0])], [true, true, "E_KEY_SNAPSHOT_CONFLICT"]);
  });

  test("K9: each clause reads the records of the chain, and a rotation that fails marks a conflict", () => {
    const S1 = makeKeySnapshot([I, R1]);
    const S2 = makeKeySnapshot([I, R1, R2]);
    const after1 = (over: Partial<Parameters<typeof makeRotation>[1]>): KeyEvent =>
      makeRotation(R1, { nonce: nonceOf("after 1"), key: aliceOp[2], rot: rot(7, 8, 9), signers: [...rot(4, 5), aliceOp[2]], ...over });
    const after2 = (over: Partial<Parameters<typeof makeRotation>[1]>): KeyEvent =>
      makeRotation(R2, { nonce: nonceOf("after 2"), key: aliceOp[3], rot: rot(10, 11, 12), signers: [...rot(7, 8), aliceOp[3]], ...over });
    const by = (k: TestKey): Partial<Parameters<typeof makeRotation>[1]> => ({ key: k, signers: [...rot(7, 8), k] });
    assert.deepEqual(conflicts([after1({})], S1), []);
    assert.deepEqual(conflicts([after2({ over: W123 })], S2), []);
    assert.deepEqual(conflicts([after2(by(aliceOp[2]))], S2), [], "the same op key again");
    const recommitted = makeRotation(I, {
      nonce: nonceOf("recommitted"),
      key: aliceOp[1],
      rot: [aliceOp[0], ...rot(4, 5)],
      signers: [...rot(1, 2), aliceOp[1]],
    });
    const cases: [string, KeyEvent, Obj][] = [
      ["1: the sequence", after1({ over: { sequence: 3 } }), S1],
      ["1: a terminal parent", makeRotation(R3, { nonce: nonceOf("late"), signers: rot(10) }), makeKeySnapshot([I, R1, R2, R3])],
      ["2: one signature short", after1({ signers: [...rot(4), aliceOp[2]] }), S1],
      ["2: the new op key does not sign", after1({ signers: rot(4, 5) }), S1],
      ["2: a stranger signs", after1({ signers: [...rot(4, 5), aliceOp[2], mallory] }), S1],
      ["2: the new op key is a revealed rotation key", after1({ key: aliceRot[5]!, signers: rot(4, 5, 6) }), S1],
      [
        "2: a revealed rotation key is the op key of a record",
        makeRotation(recommitted, {
          nonce: nonceOf("rule 4"),
          key: aliceOp[2],
          rot: rot(7),
          threshold: 1,
          signers: [aliceOp[0], aliceRot[3]!, aliceOp[2]],
        }),
        makeKeySnapshot([I, recommitted]),
      ],
      ["3: it declares a key that no record has", after1({ compromised: [mallory.did] }), S1],
      ["3: it declares its own new op key", after2({ ...by(aliceOp[1]), compromised: [aliceOp[1].did] }), S2],
      ["3: its op key is declared by a record", after2(by(aliceOp[0])), S2],
      ["3: a self-commitment", after1({ rot: [aliceOp[2], ...rot(7, 8)] }), S1],
      ["3: a promotion: record 0 committed its op key", after2(by(aliceRot[2]!)), S2],
      ["4: a witness is its op key", after2({ over: witnessedBy([witnesses[0], aliceOp[3]], 1) }), S2],
      ["4: a witness is the op key of a record", after2({ over: witnessedBy([witnesses[0], aliceOp[0]], 1) }), S2],
      ["4: a witness is a key that it commits to", after2({ over: witnessedBy([witnesses[0], aliceRot[9]!], 1) }), S2],
    ];
    for (const [label, R, S] of cases) {
      assert.deepEqual(conflicts([R], S), ["alice-w"], label);
      refused(historyOf([[R]], [S]), "H6", label);
      // With the whole history as key events, the same rotation fails the run.
      const chain = [I, R1, R2, R3, recommitted].filter((e) => (S.records as Obj[]).some((r) => r.event === e.id));
      const inline = outcome([...chain, R], historyOf([]));
      assert.equal(inline.ok, false, label);
      // So it does over the key snapshot, once elements alone lead to it.
      assert.deepEqual(outcome([...chain, R], historyOf([], [S])), inline, label);
    }
  });

  test("a rotation that names another identity marks both, and both are INDETERMINATE", () => {
    // It names bob-w as its identity and chains to a record of alice-w.
    const crossed = makeRotation(R1, {
      nonce: nonceOf("crossed"),
      key: mallory,
      rot: rot(7, 8, 9),
      signers: [...rot(4, 5), mallory],
      over: { identity: BOB },
    });
    assert.deepEqual(conflicts([crossed, BI], makeKeySnapshot([I, R1])), ["alice-w", "bob-w"]);
    const log = keyRun([crossed, BI], historyOf([], [makeKeySnapshot([I, R1])]));
    assert.deepEqual([judge(log, aliceOp[1]), judge(log, bobOp[0], BOB)], ["E_KEY_SNAPSHOT_CONFLICT", "E_KEY_SNAPSHOT_CONFLICT"]);
    // Its key is in E(bob-w) although no rotation key of bob-w authorized it:
    // this is why bob-w is marked (§7.3).
    assert.ok(log.inChain(BOB, mallory.did));
    // Where only elements lead to it, it fails the run.
    assert.deepEqual(outcome([I, R1, crossed, BI], historyOf([], [makeKeySnapshot([I, R1])])), { ok: false, code: "E_KEL" });
  });

  test("K9 goes on after a conflict: a later rotation of R0 still fails the run, in the order of U", () => {
    const S = makeKeySnapshot([BI]);
    const badBob = makeRotation(BI, { nonce: nonceOf("bad bob"), key: mallory, rot: bobRot, signers: [bobOp[0], mallory] });
    const selfCommitted = makeRotation(I, {
      nonce: nonceOf("bad alice"),
      key: aliceOp[1],
      rot: [aliceOp[1], ...rot(4)],
      signers: [...rot(1, 2), aliceOp[1]],
    });
    assert.deepEqual(conflicts([badBob], S), ["bob-w"]);
    for (const own of [[badBob, I, selfCommitted], [selfCommitted, badBob, I], [I, selfCommitted, badBob]]) {
      assert.deepEqual(outcome(own, historyOf([], [S])), { ok: false, code: "E_KEL" });
    }
    assert.deepEqual(outcome([I, selfCommitted, stolen], historyOf([], [S])), { ok: false, code: "E_KEL" });
    assert.deepEqual(outcome([I, stolen, selfCommitted], historyOf([], [S])), { ok: false, code: "E_KEL_AUTHORITY" });
  });

  test("an element that contradicts a false key snapshot can close a loop: the walk ends, in conflict", () => {
    // `e` covers record 1, and its parent is the event of record 2.
    const e = makeRotation(R1, {
      nonce: nonceOf("loop"),
      key: aliceOp[2],
      rot: rot(7, 8, 9),
      signers: [...rot(4, 5), aliceOp[2]],
      over: { prev: H("a2") },
    });
    const made = (event: string): Obj => ({ ...recordOf(R1), event });
    const loop = { ...makeKeySnapshot([I]), records: [recordOf(I), recordOf(e), made(H("a2"))] };
    checkKeyHistory(historyOf([], [loop]));
    const log = keyRun([e], historyOf([], [loop]));
    assert.equal(judge(log, aliceOp[2]), "E_KEY_SNAPSHOT_CONFLICT");
    assert.deepEqual([...log.opKeys(ALICE)].sort(), [aliceOp[0].did, aliceOp[1].did, aliceOp[2].did].sort());
    refused(historyOf([[e]], [loop]), "H6", "supplied");
    // Its own parent.
    const long = { ...loop, records: [recordOf(I), made(H("a1")), recordOf(e), made(H("a2")), made(H("a3"))] };
    assert.equal(judge(keyRun([e], historyOf([], [long])), aliceOp[2]), "E_KEY_SNAPSHOT_CONFLICT");
  });

  test("a rotation found sound at H6 is examined again when the bundle's copy of an ancestor is another one", () => {
    // Supplied: I, R1, R2. The bundle's copy of R1 has too few signers: R1
    // fails, whatever H6 found for the supplied copy.
    const poor = signKeyEvent(R1.payload, [aliceRot[0]!, aliceOp[1]]);
    assert.deepEqual(outcome([poor], historyOf([[I, R1, R2]])), { ok: false, code: "E_KEL_AUTHORITY" });
    // A forgery that H6 accepts because a false key snapshot commits to the
    // forger's key; the bundle holds the true R1, whose commitments do not.
    const S = falseSnapshot([I, R1], 1, { next: { threshold: 1, digests: digestsFor([mallory], R1.nonce) } });
    const forged = makeRotation(R1, { nonce: nonceOf("forged"), key: charlie, rot: rot(7), threshold: 1, signers: [mallory, charlie] });
    const h = historyOf([[forged]], [S]);
    assert.equal(judge(keyRun([], h), charlie), "current"); // believed: S is a trust input
    assert.equal(judge(keyRun([R1], h), charlie), "E_KEY_SNAPSHOT_CONFLICT");
    assert.deepEqual(outcome([I, R1], h), { ok: false, code: "E_KEL_AUTHORITY" }); // now of R0
  });
});

// ---------------------------------------------------------------------------
describe("judgements and results (RFC-0002 §7; RFC-0004 §8.6, §9.3)", () => {
  const S = makeKeySnapshot([I, R1]);
  /** A rotation that fails K9 over the record of rotation 1. */
  const bad = makeRotation(R1, { nonce: nonceOf("bad"), key: mallory, rot: [mallory], threshold: 1, signers: [aliceOp[1], mallory] });

  test("KS0 comes first: in conflict, every key is noted, and the report names no state", () => {
    const S2 = makeKeySnapshot([I, R1, R2]);
    // With a gap, a fork, a declared key and an unknown one.
    const own = [bad, R1b, makeRotation(R1, { nonce: nonceOf("gap"), signers: rot(4, 5), over: { prev: H("0f") } })];
    const log = keyRun(own, historyOf([], [S2]));
    for (const k of [...aliceOp, mallory, charlie]) assert.equal(judge(log, k), "E_KEY_SNAPSHOT_CONFLICT", k.name);
    assert.deepEqual(log.keyState(ALICE, aliceOp[0].did, NO_SEAL), { ok: false, code: "E_KEY_SNAPSHOT_CONFLICT" });
    assert.deepEqual([log.report(ALICE), log.keyBasis(), log.witnesses(ALICE)], [NULL_REPORT(ALICE), [], null]);
    // OpKeys and InChain are still defined (§6.4, §7.3).
    assert.ok(log.inChain(ALICE, aliceOp[0].did) && log.inChain(ALICE, mallory.did) && !log.inChain(ALICE, charlie.did));
  });

  test("a bundle whose event contradicts the key snapshot: INDETERMINATE, exact result", () => {
    const r = run(bundleC(aliceOp[1], { key_events: [bad] }), historyOf([], [S]));
    assert.deepEqual(JSON.parse(resultToJson(r)), {
      verdict: "INDETERMINATE",
      error: "E_KEY_SNAPSHOT_CONFLICT",
      agreement_id: VC,
      version_id: VC,
      lineage: [],
      depends_on: [],
      state: "PROPOSED",
      missing_consents: [ALICE],
      window: null,
      key_revocation: "unsupported",
      identities: [NULL_REPORT(ALICE)],
      key_basis: [],
      key_freshness: [],
      key_snapshots: [idOf(S)],
      delegation_revocation: "none",
      authority: [],
      dependency_check: "unsupported",
      supersession: "unchecked",
    });
    // Identities that nothing contradicts are judged as usual.
    const SB = makeKeySnapshot([BI]);
    const consents = [makeConsentOf(agB, ALICE, "resource-owner", aliceOp[1]), makeConsentOf(agB, BOB, "counterparty", bobOp[0])];
    expectResult(run(makeBundle(agB, consents), historyOf([], [S, SB])), "VALID", null, [idOf(S), idOf(SB)].sort());
  });

  test("a witnessed identity in conflict has no key_freshness entry", () => {
    const X0 = makeInception(aliceOp[0], rot(1, 2, 3), 2, nonceOf("witnessed"), { over: W123 });
    const ag = makeAgreementOf([{ actor: X0.identity, role: "resource-owner" }, { actor: charlie.did, role: "counterparty" }]);
    const consents = [makeConsentOf(ag, X0.identity, "resource-owner", aliceOp[0]), makeConsentOf(ag, charlie.did, "counterparty", charlie)];
    const checkpoints = witnesses.slice(0, 2).map((w) => makeCheckpoint(w, X0, T11));
    const b = { ...makeBundle(ag, consents), witness_checkpoints: checkpoints };
    const good = run(b, historyOf([], [makeKeySnapshot([X0])]));
    expectResult(good, "VALID", null, [idOf(makeKeySnapshot([X0]))]);
    assert.deepEqual(good.key_freshness, [{ identity: X0.identity, freshness: "fresh", witnessed_at: T11 }]);
    const S0 = falseSnapshot([X0], 0, { nonce: nonceOf("another") });
    const r = run({ ...b, key_events: [X0] }, historyOf([], [S0]));
    expectResult(r, "INDETERMINATE", "E_KEY_SNAPSHOT_CONFLICT", [idOf(S0)]);
    assert.deepEqual([r.key_freshness, r.identities], [[], [NULL_REPORT(X0.identity)]]);
  });

  test("key_snapshots lists the key snapshots of the judged identities only, in byte order; null with identities", () => {
    const [a, b, x] = [makeKeySnapshot([I]), makeKeySnapshot([BI]), makeKeySnapshot([makeInception(mallory, rot(1), 1, nonceOf("mallory"))])];
    const h = historyOf([], [x, b, a]);
    expectResult(run(bundleC(aliceOp[0]), h), "VALID", null, [idOf(a)]);
    expectResult(run(bundleC(aliceOp[0], { key_events: [I] }), h), "VALID", null, [idOf(a)], "a covered record");
    expectResult(run(bundleC(aliceOp[0], { key_events: [I] })), "VALID", null, []);
    expectResult(run(bundleC(aliceOp[0]), historyOf([[I]])), "VALID", null, [], "a log is not reported");
    const both = makeBundle(agB, [makeConsentOf(agB, ALICE, "resource-owner", aliceOp[0]), makeConsentOf(agB, BOB, "counterparty", bobOp[0])]);
    const ids = [idOf(a), idOf(b)].sort();
    for (const order of [[a, b, x], [x, b, a], [b, x, a]]) expectResult(run(both, historyOf([], order)), "VALID", null, ids);
    // KeyState is called, whatever it returns: an unknown key.
    expectResult(run(bundleC(mallory), h), "INDETERMINATE", "E_KEY_UNKNOWN", [idOf(a)]);
    // Nothing judged; halted; INVALID.
    expectResult(run(makeBundle(agC, []), h), "INDETERMINATE", "E_CONSENT_MISSING", []);
    expectResult(run({ ...bundleC(aliceOp[0]), spec: "warded/0.9" }, h), "INDETERMINATE", "E_UNSUPPORTED_SPEC", null);
    expectResult(run({ ...bundleC(aliceOp[0]), note: 1 }, h), "INVALID", "E_SCHEMA", null);
  });

  test("a key snapshot has no place in a bundle", () => {
    expectResult(run(bundleC(aliceOp[1], { key_events: [S] })), "INVALID", "E_SCHEMA", null);
    expectResult(run(bundleC(aliceOp[1], { key_snapshots: [S] })), "INVALID", "E_SCHEMA", null);
  });

  test("seals on demand: a summarized seal counts once its rotation is presented, by the bundle or a log", () => {
    const sealing = hard([seal(TAG_CONSENT, toJson(cAlice(aliceOp[0]).payload) as JsonObject)]);
    const chain = [I, R1, sealing];
    const S2 = makeKeySnapshot(chain);
    const b = bundleC(aliceOp[0]);
    expectResult(run({ ...b, key_events: chain }), "VALID", null, []);
    expectResult(run(b, historyOf([], [S2])), "INDETERMINATE", "E_KEY_COMPROMISED", [idOf(S2)]);
    for (const r of [run({ ...b, key_events: [sealing] }, historyOf([], [S2])), run(b, historyOf([[sealing]], [S2]))]) {
      expectResult(r, "VALID", null, [idOf(S2)]);
      assert.deepEqual(r.key_basis, [{ actor: ALICE, key: aliceOp[0].did, basis: "sealed" }]);
    }
  });

  /** The bundle of `agC` whose consent for alice-w is signed by agent-a under `d`. */
  const delegated = (d: Link, revocations: Envelope[], over: Obj = {}): Obj => ({
    ...makeBundle(agC, [makeConsentOf(agC, ALICE, "resource-owner", agentA, { authority: d.id }), cCharlie], [d], revocations),
    ...over,
  });
  const root = (signer: TestKey): Link => makeDelegationOf(ALICE, signer, agentA, { agreements: [VC] });

  test("D9 and C10: a delegation by an identity in conflict is noted when a chain reaches it", () => {
    const d = root(aliceOp[1]);
    const status = makeStatusOf(ALICE, aliceOp[1], T11, [d.id]);
    const h = historyOf([], [S]);
    expectResult(run(delegated(d, [status]), h), "VALID", null, [idOf(S)]);
    expectResult(run(delegated(d, [status], { key_events: [bad] }), h), "INDETERMINATE", "E_KEY_SNAPSHOT_CONFLICT", [idOf(S)]);
    // No chain reaches it: judged, not noted.
    const unused = { ...makeBundle(agC, [cCharlie], [d]), key_events: [bad] };
    expectResult(run(unused, h), "INDETERMINATE", "E_CONSENT_MISSING", [idOf(S)]);
  });

  test("S8: under a conflict, a status whose key is in the chain is not noted, and one of a stranger is", () => {
    const d = root(aliceOp[1]);
    const revoke = (signer: TestKey): Envelope => makeStatusOf(ALICE, signer, T11, [], [d.id]);
    const own = { key_events: [bad] };
    const h = historyOf([], [S]);
    // Without a conflict, a summarized key that counts revokes the delegation.
    for (const k of [aliceOp[0], aliceOp[1]]) expectResult(run(delegated(d, [revoke(k)]), h), "INVALID", "E_REVOKED", null, k.name);
    // Under a conflict no delegation of alice-w is usable either: C10 notes it
    // before C14 reads RevokedSet, whichever key signed the status (§7.3).
    for (const k of [aliceOp[0], aliceOp[1]]) {
      const r = run(delegated(d, [revoke(k)], own), h);
      expectResult(r, "INDETERMINATE", "E_KEY_SNAPSHOT_CONFLICT", [idOf(S)], k.name);
      assert.deepEqual(r.identities, [NULL_REPORT(ALICE)]);
    }
    // With no chain, S8 is the only source of a note. A key of a record, and
    // the key of the rotation that fails over it, are in the chain; charlie's
    // key is not.
    const only = (signer: TestKey): Obj => ({ ...makeBundle(agC, [cCharlie], [], [revoke(signer)]), ...own });
    for (const k of [aliceOp[0], aliceOp[1], mallory]) expectResult(run(only(k), h), "INDETERMINATE", "E_CONSENT_MISSING", [idOf(S)], k.name);
    expectResult(run(only(charlie), h), "INDETERMINATE", "E_KEY_SNAPSHOT_CONFLICT", [idOf(S)]);
  });

  test("C14a: a delegate's key that a record names as the counterparty's op key is E_PARTY_KEY, in conflict too", () => {
    // bob-w's op key signs as alice-w's delegate.
    const d = makeDelegationOf(ALICE, aliceOp[1], bobOp[0], { agreements: [agreementVersionId(agB)] });
    const b = makeBundle(
      agB,
      [makeConsentOf(agB, ALICE, "resource-owner", bobOp[0], { authority: d.id }), makeConsentOf(agB, BOB, "counterparty", bobOp[0])],
      [d],
      [makeStatusOf(ALICE, aliceOp[1], T11, [d.id])],
    );
    const SB = makeKeySnapshot([BI]);
    expectResult(run(b, historyOf([], [S, SB])), "INDETERMINATE", "E_PARTY_KEY", [idOf(S), idOf(SB)].sort());
    const badBob = makeRotation(BI, { nonce: nonceOf("bad bob"), key: mallory, rot: bobRot, signers: [bobOp[0], mallory] });
    const r = run({ ...b, key_events: [badBob] }, historyOf([], [S, SB]));
    expectResult(r, "INDETERMINATE", "E_PARTY_KEY", [idOf(S), idOf(SB)].sort());
    assert.deepEqual(r.missing_consents, [ALICE, BOB]);
  });
});

// ---------------------------------------------------------------------------
describe("the same history in every run of a call (RFC-0005 §9.8, RFC-0007 §8.7)", () => {
  const S = makeKeySnapshot([I, R1]);
  const bad = makeRotation(R1, { nonce: nonceOf("bad"), key: mallory, rot: [mallory], threshold: 1, signers: [aliceOp[1], mallory] });

  const genesis: Obj = {
    type: "warded.negotiation",
    spec: SPEC,
    nonce: "q83vEjRWeJq8vN7wEjRWeA",
    created_at: "2026-12-08T10:10:00Z",
    title: "Calendar coordination",
    founders: [charlie.did, ALICE],
    admission: { policy: "member-invite" },
  };
  const NID = hashref(TAG_NEGOTIATION_ID, toJson(genesis));
  type Ev = Envelope & { readonly id: string };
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

  test("VerifyNegotiation: the outer record and each candidate read it; each lists its own key_snapshots", () => {
    const joins = [ev(charlie.did, charlie, "join", []), ev(ALICE, aliceOp[1], "join", [])];
    const propose = ev(ALICE, aliceOp[1], "propose", joins, { agreement: VC });
    const negotiation = (outer: Obj, inner: Obj): Obj => ({
      type: "warded.negotiation-bundle",
      spec: SPEC,
      negotiation: genesis,
      events: [...joins, propose],
      agreements: [bundleC(aliceOp[1], inner)],
      ...outer,
    });
    const verify = (outer: Obj, inner: Obj, h?: KeyHistoryInput): any =>
      JSON.parse(negotiationResultToJson(verifyNegotiation(bytesOf(negotiation(outer, inner)), AT, h)));
    const h = historyOf([], [S, makeKeySnapshot([BI])]);
    const good = verify({}, {}, h);
    assert.deepEqual([good.verdict, good.error, good.key_snapshots], ["VALID", null, [idOf(S)]]);
    assert.deepEqual([good.candidates[0].status, good.candidates[0].result.key_snapshots], ["ACCEPTED", [idOf(S)]]);
    assert.deepEqual(good.identities, good.candidates[0].result.identities);
    // A contradiction in one place is a conflict there only: the key events of
    // the outer bundle and of an embedded one stay apart (§7.1).
    const outer = verify({ key_events: [bad] }, {}, h);
    assert.deepEqual([outer.verdict, outer.error], ["INDETERMINATE", "E_KEY_SNAPSHOT_CONFLICT"]);
    assert.deepEqual([outer.key_snapshots, outer.identities], [[idOf(S)], [NULL_REPORT(ALICE)]]);
    const inner = verify({}, { key_events: [bad] }, h);
    assert.deepEqual([inner.verdict, inner.error, inner.candidates[0].status], ["VALID", null, "PENDING"]);
    assert.deepEqual([inner.candidates[0].result.error, inner.candidates[0].result.identities], ["E_KEY_SNAPSHOT_CONFLICT", [NULL_REPORT(ALICE)]]);
    // A log counts for both, as if each bundle held it.
    const log = historyOf([[I, R1]]);
    assert.deepEqual(verify({}, {}, log), verify({ key_events: [I, R1] }, { key_events: [I, R1] }));
    assert.deepEqual(verify({}, {}).error, "E_KEL_MISSING");
    // Each candidate's result is the standalone one with the same history.
    assert.deepEqual(good.candidates[0].result, JSON.parse(resultToJson(run(bundleC(aliceOp[1]), h))));
  });

  test("VerifyRequest: the owner's chain and the bound agreement read it", () => {
    const server = testKey("server-g");
    const resource = "wa:12025550101@s.whatsapp.net";
    const d = makeDelegationOf(ALICE, aliceOp[1], agentA, {
      actions: ["msg.send"],
      roles: undefined,
      servers: [server.did],
      resources: [resource],
      agreements: [VC],
      counterparties: [charlie.did],
      validity: { not_before: T11, not_after: "2026-12-08T13:00:00Z" },
      revocation: { check: "status", max_age: 7200 },
    });
    const payload: Obj = {
      type: "warded.request",
      spec: SPEC,
      issuer: agentA.did,
      server: server.did,
      action: "msg.send",
      resource,
      authority: d.id,
      agreement: VC,
      nonce: "8Q7c2Zr1Hn0J4kVbXy3a9w",
      issued_at: "2026-12-08T11:59:00Z",
      expires_at: "2026-12-08T12:03:00Z",
    };
    const request = (outer: Obj, inner: Obj): Obj => ({
      type: "warded.request-bundle",
      spec: SPEC,
      request: envelope(agentA, payload, TAG_REQUEST),
      delegations: [d],
      revocations: [makeStatusOf(ALICE, aliceOp[1], T11, [d.id])],
      agreement: bundleC(aliceOp[1], inner),
      ...outer,
    });
    const verify = (outer: Obj, inner: Obj, h?: KeyHistoryInput): any =>
      JSON.parse(requestResultToJson(verifyRequest(bytesOf(request(outer, inner)), AT, h)));
    const h = historyOf([], [S]);
    const good = verify({}, {}, h);
    assert.deepEqual([good.verdict, good.error, good.owner, good.key_snapshots], ["VALID", null, ALICE, [idOf(S)]]);
    assert.equal(good.agreement.verdict, "VALID");
    const outer = verify({ key_events: [bad] }, {}, h);
    assert.deepEqual([outer.verdict, outer.error], ["INDETERMINATE", "E_KEY_SNAPSHOT_CONFLICT"]);
    assert.deepEqual([outer.key_snapshots, outer.identities], [[idOf(S)], [NULL_REPORT(ALICE)]]);
    const inner = verify({}, { key_events: [bad] }, h);
    assert.deepEqual([inner.verdict, inner.error, inner.key_snapshots], ["INDETERMINATE", "E_AGREEMENT_UNCONFIRMED", [idOf(S)]]);
    assert.deepEqual([inner.agreement.verdict, inner.agreement.error, inner.agreement.key_snapshots], ["INDETERMINATE", "E_KEY_SNAPSHOT_CONFLICT", [idOf(S)]]);
    assert.deepEqual(verify({}, {}, historyOf([[I, R1]])), verify({ key_events: [I, R1] }, { key_events: [I, R1] }));
    assert.equal(verify({}, {}).error, "E_KEL_MISSING");
  });

  test("VerifyRequest: key_snapshots and agreement.key_snapshots each list what their own run judged (RFC-0007 §9.2)", () => {
    const server = testKey("server-g");
    const daveKey = testKey("dave");
    type Party = [actor: string, key: TestKey];
    const [aliceW, bobW] = [[ALICE, aliceOp[0]], [BOB, bobOp[0]]] as [Party, Party];
    const [dave, carol] = [[daveKey.did, daveKey], [charlie.did, charlie]] as [Party, Party];
    const [SA, SB] = [makeKeySnapshot([I]), makeKeySnapshot([BI])];
    const strange = makeStatusOf(ALICE, aliceOp[0], T11, []);
    /** The embedded bundle of a version between `owner` and `other`. */
    const versionOf = (owner: Party, other: Party): { V: string; embedded: Obj } => {
      const ag = makeAgreementOf([{ actor: owner[0], role: "resource-owner" }, { actor: other[0], role: "counterparty" }]);
      const consents = [makeConsentOf(ag, owner[0], "resource-owner", owner[1]), makeConsentOf(ag, other[0], "counterparty", other[1])];
      return { V: agreementVersionId(ag), embedded: makeBundle(ag, consents) };
    };
    /** `over` replaces members of the embedded bundle; `null`: no embedded bundle. */
    const verify = (owner: Party, other: Party, snapshots: Plain[], statuses: Plain[] = [], over: Obj | null = {}): any => {
      const { V, embedded } = versionOf(owner, other);
      const d = makeDelegationOf(owner[0], owner[1], agentA, {
        actions: ["msg.send"],
        roles: undefined,
        servers: [server.did],
        resources: ["wa:12025550101@s.whatsapp.net"],
        agreements: [V],
        counterparties: [other[0]],
        validity: { not_before: T11, not_after: "2026-12-08T13:00:00Z" },
        revocation: { check: "status", max_age: 7200 },
      });
      const payload: Obj = {
        type: "warded.request",
        spec: SPEC,
        issuer: agentA.did,
        server: server.did,
        action: "msg.send",
        resource: "wa:12025550101@s.whatsapp.net",
        authority: d.id,
        agreement: V,
        nonce: "8Q7c2Zr1Hn0J4kVbXy3a9w",
        issued_at: "2026-12-08T11:59:00Z",
        expires_at: "2026-12-08T12:03:00Z",
      };
      const b: Obj = {
        type: "warded.request-bundle",
        spec: SPEC,
        request: envelope(agentA, payload, TAG_REQUEST),
        delegations: [d],
        revocations: [makeStatusOf(owner[0], owner[1], T11, [d.id]), ...statuses],
      };
      if (over !== null) b.agreement = { ...embedded, ...over };
      const h = historyOf([], snapshots);
      const r = JSON.parse(requestResultToJson(verifyRequest(bytesOf(b), AT, h)));
      if (r.agreement !== null) {
        assert.deepEqual(Object.keys(r.agreement), ["verdict", "error", "version_id", "window", "key_snapshots"]);
        if (over !== null) assert.deepEqual(r.agreement.key_snapshots, run(b.agreement as Obj, h).key_snapshots);
      }
      return r;
    };
    const [a, b] = [idOf(SA), idOf(SB)];
    const ascending = [a, b].sort();
    const descending = ascending[0] === a ? [SB, SA] : [SA, SB];

    const cases: [label: string, r: any, own: string[], embedded: string[]][] = [
      ["the embedded run only", verify(dave, bobW, [SB]), [], [b]],
      ["the run of the request only", verify(dave, carol, [SA], [strange]), [a], []],
      ["each its own", verify(dave, bobW, [SA, SB], [strange]), [a], [b]],
      ["both, one in common, in byte order", verify(aliceW, bobW, descending), [a], ascending],
      ["neither", verify(dave, carol, [SA, SB]), [], []],
    ];
    for (const [label, r, own, embedded] of cases) {
      assert.deepEqual([r.verdict, r.error, r.agreement.verdict], ["VALID", null, "VALID"], label);
      assert.deepEqual([r.key_snapshots, r.agreement.key_snapshots], [own, embedded], label);
    }

    // `null` without an embedded bundle, and if its run halted.
    const unconfirmed = (r: any): unknown => {
      assert.deepEqual([r.verdict, r.error, r.key_snapshots], ["INDETERMINATE", "E_AGREEMENT_UNCONFIRMED", [a]]);
      return r.agreement;
    };
    assert.deepEqual(unconfirmed(verify(aliceW, bobW, [SA, SB], [], null)), { verdict: null, error: null, version_id: null, window: null, key_snapshots: null });
    assert.deepEqual(unconfirmed(verify(aliceW, bobW, [SA, SB], [], { spec: "warded/0.9" })), {
      verdict: "INDETERMINATE",
      error: "E_UNSUPPORTED_SPEC",
      version_id: null,
      window: null,
      key_snapshots: null,
    });
    // An INDETERMINATE run that did not halt lists them.
    const partial = unconfirmed(verify(aliceW, bobW, [SA, SB], [], { consents: (versionOf(aliceW, bobW).embedded.consents as Plain[]).slice(0, 1) })) as any;
    assert.deepEqual([partial.verdict, partial.error, partial.key_snapshots], ["INDETERMINATE", "E_CONSENT_MISSING", [a]]);
    // INVALID shows neither list.
    const invalid = verify(aliceW, bobW, [SA, SB], [], { unknown: 1 });
    assert.deepEqual([invalid.verdict, invalid.error, invalid.key_snapshots, invalid.agreement], ["INVALID", "E_AGREEMENT", null, null]);
  });
});

// ---------------------------------------------------------------------------
describe("properties on histories and bundles drawn from a pool (RFC-0002 §5.12, E1, E2, F; §6.4)", () => {
  // Seals of alice-w's hard rotation: the consent, delegation and status below.
  const d0 = makeDelegationOf(ALICE, aliceOp[0], agentA, { agreements: [VC] });
  const seals = [
    seal(TAG_CONSENT, toJson(cAlice(aliceOp[0]).payload) as JsonObject),
    seal(TAG_DELEGATION, toJson(d0.payload) as JsonObject),
    seal(TAG_REVOCATION_STATUS, toJson(makeStatusOf(ALICE, aliceOp[0], T11, [d0.id]).payload) as JsonObject),
  ];
  const A2 = hard(seals);
  const A3 = makeRotation(A2, { nonce: nonceOf("A3"), key: aliceOp[3], rot: rot(10, 11, 12), signers: [...rot(7, 8), aliceOp[3]], over: W123 });
  const A4 = makeRotation(A3, { nonce: nonceOf("A4"), signers: rot(10, 11) });
  const A1b = makeRotation(I, { nonce: nonceOf("A1b"), key: charlie, rot: rot(10, 11), signers: [...rot(2, 3), charlie] });
  const A3b = makeRotation(A2, {
    nonce: nonceOf("A3b"),
    key: aliceOp[1],
    rot: rot(10, 11),
    compromised: [aliceOp[2].did],
    signers: [...rot(8, 9), aliceOp[1]],
  });
  const B1 = makeRotation(BI, { nonce: nonceOf("B1"), key: bobOp[1], rot: bobRot.slice(3), signers: [...bobRot.slice(0, 2), bobOp[1]] });
  const chain = [I, R1, A2, A3, A4];
  const sound = [...chain, A1b, A3b, BI, B1];
  /** Rotations that fail K9 as soon as their parent is resolved. */
  const unsound: Plain[] = [
    stolen,
    makeRotation(R1, { nonce: nonceOf("U2"), key: mallory, rot: [mallory], threshold: 1, signers: [...rot(4), mallory] }),
    makeRotation(A3, { nonce: nonceOf("U4"), signers: rot(10) }),
    makeRotation(BI, { nonce: nonceOf("U1"), signers: bobRot.slice(0, 1) }),
  ];
  const signers = [...aliceOp, charlie, mallory];
  const checkpoints = [A3, A4, R1].flatMap((e) => witnesses.map((w) => makeCheckpoint(w, e, T11)));

  function someBundle(r: Rng, own: Plain[]): Obj {
    const extra: Obj = { key_events: own, witness_checkpoints: r.some(checkpoints, 3) };
    if (r.int(2) === 0) return bundleC(r.pick(signers), extra);
    const d = makeDelegationOf(ALICE, r.pick(signers), agentA, { agreements: [VC] });
    const statuses = [makeStatusOf(ALICE, r.pick(signers), T11, [d.id]), makeStatusOf(ALICE, r.pick(signers), T9, [], r.int(4) === 0 ? [d.id] : [])];
    return { ...makeBundle(agC, [makeConsentOf(agC, ALICE, "resource-owner", agentA, { authority: d.id }), cCharlie], [d], statuses), ...extra };
  }
  const ids = (events: Plain[]): Set<string> => new Set(events.map((e) => (e as unknown as KeyEvent).id));
  const without = (r: Result): string => resultToJson({ ...r, key_snapshots: null });

  test("E1: supplied logs give the result of the bundle that holds their events", () => {
    const verdicts = new Set<string>();
    for (let seed = 1; seed <= 250; seed++) {
      const r = new Rng(seed);
      const logs = Array.from({ length: 1 + r.int(3) }, () => r.some(sound, 5));
      const own = [...r.some(sound, 5), ...(r.int(4) === 0 ? [r.pick(unsound)] : [])];
      const b = someBundle(r, own);
      const held = ids(own);
      const added: Plain[] = [];
      for (const e of logs.flat()) if (!held.has(e.id)) added.push(e), held.add(e.id);
      const got = run(b, historyOf(logs));
      assert.equal(resultToJson(got), resultToJson(run({ ...b, key_events: [...own, ...added] })), "seed " + seed);
      verdicts.add(got.verdict + " " + got.error);
    }
    for (const v of ["VALID null", "INVALID E_KEL_AUTHORITY", "INDETERMINATE E_KEL_MISSING", "INDETERMINATE E_KEL_DUPLICITY"]) {
      assert.ok(verdicts.has(v), v);
    }
  });

  test("E2: a key snapshot gives the result of the logs it summarizes, but for key_snapshots, K9 failures and seals", () => {
    let listed = 0;
    let conflicts = 0;
    for (let seed = 1; seed <= 250; seed++) {
      const r = new Rng(1000 + seed);
      const n = 1 + r.int(chain.length);
      const S = makeKeySnapshot(chain.slice(0, n));
      const others = r.some(sound, 5);
      const own = [...r.some(sound, 5), ...(r.int(4) === 0 ? [r.pick(unsound)] : [])];
      // The sealing rotation is presented to both, or to neither: the third
      // difference is tested above.
      if (n > 2 && !ids([...own, ...others]).has(A2.id)) others.push(A2);
      const b = someBundle(r, own);
      const records = run(b, historyOf([others], [S]));
      const events = run(b, historyOf([others, chain.slice(0, n)]));
      if (events.error === "E_KEL_AUTHORITY" && records.verdict !== "INVALID") {
        // The second difference: K9 failed for a rotation chained to a record.
        assert.ok(own.some((e) => unsound.includes(e)), "seed " + seed);
        if (records.error === "E_KEY_SNAPSHOT_CONFLICT") conflicts++;
        continue;
      }
      assert.equal(without(records), without(events), "seed " + seed);
      const judged = records.identities?.some((x) => x.identity === ALICE) ?? null;
      assert.deepEqual(records.key_snapshots, judged === null ? null : judged ? [idOf(S)] : [], "seed " + seed);
      if (judged === true) listed++;
    }
    assert.ok(listed > 100 && conflicts > 5, `${listed} listed, ${conflicts} conflicts`);
  });

  test("F: a history that passes H1–H6 fails nothing and marks no conflict without a key event of the bundle", () => {
    for (let seed = 1; seed <= 100; seed++) {
      const r = new Rng(2000 + seed);
      const lie = r.pick<{ [k: string]: Plain | undefined }>([{ nonce: nonceOf("false") }, { key: mallory.did }, { witnesses: W123.witnesses }]);
      const S = falseSnapshot(chain.slice(0, 3), 1 + r.int(2), lie);
      const logs = [r.some(sound, 4), r.some(unsound, 3)];
      let h: KeyHistoryInput;
      try {
        checkKeyHistory((h = historyOf(logs, [S])));
      } catch (e) {
        assert.ok(e instanceof UsageError);
        continue;
      }
      const o = outcome([], h);
      assert.ok(o.ok && !o.log.inConflict(ALICE) && !o.log.inConflict(BOB), "seed " + seed);
      assert.notEqual(run(someBundle(r, []), h).error, "E_KEY_SNAPSHOT_CONFLICT", "seed " + seed);
    }
  });

  test("the rotations that H6 examined change no outcome when a run skips them (§6.4, Bounds)", () => {
    let skipped = 0;
    for (let seed = 1; seed <= 250; seed++) {
      const r = new Rng(3000 + seed);
      const some = [makeKeySnapshot(chain.slice(0, 1 + r.int(5))), falseSnapshot(chain.slice(0, 3), 1, { key: mallory.did })];
      const snapshots = r.int(3) === 0 ? [] : [some[r.int(3) === 0 ? 1 : 0]!];
      let history: KeyHistory;
      try {
        history = checkKeyHistory(historyOf([r.some(sound, 5), r.some(sound, 5)], snapshots));
      } catch (e) {
        assert.ok(e instanceof UsageError);
        continue;
      }
      const own = [...r.some(sound, 4), ...r.some(unsound, 2), ...(r.int(5) === 0 ? [withAlgX(r.pick(sound))] : [])];
      const seen = new Set<Plain>();
      const distinct = own.filter((e) => !seen.has((e as Obj).payload!) && seen.add((e as Obj).payload!)).map((e) => toJson(e));
      const [a, b] = [runKeyEvents(distinct, history), runKeyEvents(distinct, { ...history, examined: new Set() })];
      const facts = (o: typeof a): unknown => {
        if (!o.ok) return o.code;
        const { log, notes } = o;
        const of = (X: string): unknown[] => [log.inConflict(X), log.hasGap(X), log.report(X), [...log.opKeys(X)].sort(), signers.map((k) => judge(log, k, X))];
        return [notes, of(ALICE), of(BOB)];
      };
      assert.deepEqual(facts(a), facts(b), "seed " + seed);
      skipped += history.examined.size;
    }
    assert.ok(skipped > 200, "examined " + skipped);
  });

  test("bounds: 256 own rotations over 1024 records are verified in seconds", () => {
    // Records with commitments of their own; the last one is the parent of a
    // chain of 256 rotations, each with every record as an ancestor.
    const records: Obj[] = [recordOf(I)];
    for (let i = 1; i < 1024; i++) {
      records.push({ ...recordOf(R1), event: "sha256:" + i.toString(16).padStart(64, "0"), nonce: nonceOf("record " + i) });
    }
    const last = records[1023]!;
    const next = (i: number): TestKey => testKey("bound-" + i);
    last.next = { threshold: 1, digests: digestsFor([next(0)], last.nonce as string) };
    const own: KeyEvent[] = [];
    let parent = { id: last.event, identity: ALICE, nonce: last.nonce, sequence: 1023 } as KeyEvent;
    for (let i = 0; i < 256; i++) {
      const nonce = nonceOf("own " + i);
      parent = makeRotation(parent, { nonce, key: aliceOp[2], rot: [next(i + 1)], threshold: 1, signers: [next(i), aliceOp[2]] });
      own.push(parent);
    }
    const started = Date.now();
    const log = keyRun(own, historyOf([], [{ ...makeKeySnapshot([I]), records }]));
    assert.deepEqual([judge(log, aliceOp[2]), log.report(ALICE).sequence], ["current", 1279]);
    assert.ok(Date.now() - started < 10000);
  });
});
