// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

// Tests of the parts of M6 together (warded/0.8): agreement continuity
// (ADR-0011), witness checkpoints (ADR-0012), key snapshots and the supplied
// key history (ADR-0013). Their integration adds no rule, so three things
// are left to test:
//
// - the list "Required coverage for M6 integration" of
//   testvectors/README.md: each item and its vector, both ways, which vectors
//   are one input at several times, what one input has that another has not,
//   and which members of their results differ (vectors.test.ts checks that
//   this implementation gives those results);
// - the first note of a run, for every combination of causes, which the order
//   of the steps decides (RFC-0004 §8.1, RFC-0005 §9.1, RFC-0007 §8.1);
// - the bounds of RFC-0002 §6.4 on the `nextdigest` computations of a run,
//   also when key snapshots are false, and K9, which takes shortcuts to hold
//   them, against its text taken word for word.

import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { hashref, sha256, toHex, utf8Encode } from "../src/canonical.ts";
import type { JsonObject } from "../src/canonical.ts";
import type { KeyHistoryInput } from "../src/history.ts";
import { b64urlEncode } from "../src/identity.ts";
import { keyEventId, nextDigest, resolveKeyEvents } from "../src/keylog.ts";
import type { KeyEvent as Element, KeyNode, KeySnapshot } from "../src/keylog.ts";
import { TAG_NEGOTIATION_EVENT, TAG_NEGOTIATION_EVENT_ID, TAG_NEGOTIATION_ID } from "../src/negotiation.ts";
import { TAG_REQUEST } from "../src/request.ts";
import { keySnapshotId, snapshotKeyEvents } from "../src/snapshot.ts";
import { SPEC } from "../src/verify.ts";
import {
  Rng,
  agreementVersionId,
  bytesOf,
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
  testKey,
  toJson,
  witnessedBy,
} from "./helpers.ts";
import type { Envelope, KeyEvent, Plain, TestKey } from "./helpers.ts";
import { jsonOf, loadIndex, readBundleVector, runEntryPoint, sameJson } from "./vector-runner.ts";
import type { BundleCategory, BundleVector } from "./vector-runner.ts";

type Obj = { [k: string]: Plain };

/** The usual verification times of the vectors: for requests, and for the rest. */
const REQUEST_TIME = "2026-12-10T09:03:00Z";
const USUAL = "2026-12-08T12:00:00Z";
const T11 = "2026-12-08T11:00:00Z";

const some = (stem: string, ...ns: number[]): TestKey[] => ns.map((n) => testKey(`${stem}-${n}`));
const [w1, w2, w3] = some("witness", 1, 2, 3) as [TestKey, TestKey, TestKey];
const W123 = witnessedBy([w1, w2, w3], 2);
const [aliceOp, bobOp] = [testKey("alice-op-1"), testKey("bob-op-1")];
const [mallory, malloryOp, malloryRot] = [testKey("mallory"), testKey("mallory-op"), testKey("mallory-rot-1")];
const charlie = testKey("charlie");

// The inceptions of testvectors/README.md: alice-w and bob-w, and the
// witnessed alice-x and bob-x.
const AW = makeInception(aliceOp, some("alice-rot", 1, 2, 3), 2, "11LY9Uefh8RfC_q8b2fRQg");
const BW = makeInception(bobOp, some("bob-rot", 1, 2, 3), 2, "z-KGMgVj6jmQdeglO_wBzw");
const AX = makeInception(aliceOp, some("alice-rot", 1, 2, 3), 2, "7TpsFY9uLMAaQRKQjLY-dw", { over: W123 });
const BX = makeInception(bobOp, some("bob-rot", 1, 2, 3), 2, "6L8wIh2D_p4aXQklKxnaVQ", { over: W123 });

const nullReport = (I: KeyEvent): Obj => ({ identity: I.identity, tip: null, sequence: null, terminal: null, fork: null, compromised: [] });
const reportOf = (I: KeyEvent): Obj => ({ identity: I.identity, tip: I.id, sequence: 0, terminal: false, fork: null, compromised: [] });
const freshAt = (I: KeyEvent, t: string): Obj => ({ identity: I.identity, freshness: "fresh", witnessed_at: t });
const notFresh = (I: KeyEvent, freshness: "stale" | "conflict"): Obj => ({ identity: I.identity, freshness, witnessed_at: null });
const snapshotIdOf = (I: KeyEvent): string => keySnapshotId(toJson(makeKeySnapshot([I])) as JsonObject);
const byIdentity = (...xs: Obj[]): Obj[] => xs.sort((a, b) => (a.identity! < b.identity! ? -1 : 1));

// ---------------------------------------------------------------------------
describe("the vectors of the M6 integration (testvectors/README.md, Required coverage for M6 integration)", () => {
  const root = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "..", "testvectors");
  const index = loadIndex(root);
  const nameOf = (id: string): string => id.replace(/^[a-z]+\/\d+-/, "");
  const IN_2031 = "2031-01-01T00:00:00Z";
  const CONTINUITY = "cont-carry-forward-f3-snapshots";

  /** One line for each vector that the list requires: its time, verdict and first code. */
  const REQUIRED: Record<BundleCategory, { [name: string]: [at: string, verdict: string, error: string | null] }> = {
    agreement: {
      "x-snapshot-and-witnesses": [USUAL, "VALID", null],
      "x-conflicts-snapshot-first": [USUAL, "INDETERMINATE", "E_KEY_SNAPSHOT_CONFLICT"],
      "x-conflicts-witness-first": [USUAL, "INDETERMINATE", "E_KEY_STATE_CONFLICT"],
      "x-conflicts-status-first": [USUAL, "INDETERMINATE", "E_KEY_SNAPSHOT_CONFLICT"],
      "x-conflicts-checkpoint-alg-first": [USUAL, "INDETERMINATE", "E_UNSUPPORTED_ALG"],
      "x-conflicts-supplied-event-first": [USUAL, "INDETERMINATE", "E_UNSUPPORTED_KEY_EVENT"],
      "x-conflicts-one-identity": [USUAL, "INDETERMINATE", "E_KEY_SNAPSHOT_CONFLICT"],
      "x-invalid-duplicate-checkpoint": [USUAL, "INVALID", "E_DUPLICATE_CHECKPOINT"],
      "x-invalid-duplicate-checkpoint-later": [IN_2031, "INVALID", "E_DUPLICATE_CHECKPOINT"],
      "x-invalid-joint-authority": [USUAL, "INVALID", "E_KEL_AUTHORITY"],
      "x-invalid-joint-authority-later": [IN_2031, "INVALID", "E_KEL_AUTHORITY"],
      "x-flip-fresh": ["2026-12-09T11:00:00Z", "VALID", null],
      "x-flip-stale": ["2026-12-09T11:00:01Z", "INDETERMINATE", "E_KEY_STATE_STALE"],
      "x-flip-stale-before": ["2026-12-08T11:29:59Z", "INDETERMINATE", "E_KEY_STATE_STALE"],
      [CONTINUITY]: [USUAL, "VALID", null],
    },
    negotiation: {
      "x-negotiation-conflicts": [USUAL, "INDETERMINATE", "E_KEY_SNAPSHOT_CONFLICT"],
      "x-negotiation-flip-fresh": ["2026-12-09T11:00:00Z", "VALID", null],
      "x-negotiation-flip-stale": ["2026-12-09T11:00:01Z", "VALID", null],
    },
    request: {
      "x-request-conflicts": [REQUEST_TIME, "INDETERMINATE", "E_KEY_SNAPSHOT_CONFLICT"],
      "x-request-bound-conflicts": [REQUEST_TIME, "INDETERMINATE", "E_AGREEMENT_UNCONFIRMED"],
      "x-request-flip-fresh": [REQUEST_TIME, "VALID", null],
      "x-request-flip-stale": ["2026-12-10T09:03:01Z", "INDETERMINATE", "E_KEY_STATE_STALE"],
      "x-request-duplicate-checkpoint": [REQUEST_TIME, "INVALID", "E_DUPLICATE_CHECKPOINT"],
      "x-request-duplicate-checkpoint-later": [IN_2031, "INVALID", "E_DUPLICATE_CHECKPOINT"],
    },
  };
  const CATEGORIES = Object.keys(REQUIRED) as BundleCategory[];

  /** A vector by its name, with its bundle read as plain JSON. */
  const read = (name: string): BundleVector & { bundle: any; expected: any } => {
    const [category, id] = CATEGORIES.flatMap((c) => index[c].filter((x) => nameOf(x) === name).map((x) => [c, x] as const))[0]!;
    const v = readBundleVector(root, category, id);
    return { ...v, bundle: jsonOf(v.input), expected: v.desc.expected };
  };
  const inputOf = ({ input, history }: BundleVector): string =>
    [[input], history?.logs ?? [], history?.snapshots ?? []].map((files) => files.map((b) => toHex(sha256(b))).join()).join(" ");
  /** The members of the expected results of `a` and `b` that differ. */
  const differing = (a: string, b: string): string[] => {
    const [x, y] = [read(a).expected, read(b).expected];
    return Object.keys(x).filter((k) => !sameJson(x[k], y[k]));
  };
  const CONFLICTS = ["snapshot", "witness", "status", "checkpoint-alg", "supplied-event"].map((x) => `x-conflicts-${x}-first`);

  test("one named vector for each item, and one item for each, with its time, verdict and first code", () => {
    for (const category of CATEGORIES) {
      const required = REQUIRED[category];
      const present = index[category].map(nameOf).filter((n) => n.startsWith("x-") || n === CONTINUITY);
      assert.deepEqual(present.sort(), Object.keys(required).sort());
      for (const [name, line] of Object.entries(required)) {
        const { at, expected } = read(name);
        assert.deepEqual([at, expected.verdict, expected.error], line, name);
      }
    }
  });

  test("the vectors of one input: which they are, and which members of their results differ", () => {
    const groups = new Map<string, string[]>();
    for (const category of CATEGORIES) {
      for (const name of Object.keys(REQUIRED[category])) {
        const key = inputOf(read(name));
        groups.set(key, [...(groups.get(key) ?? []), name]);
      }
    }
    const later = (name: string): string[] => [name, name + "-later"];
    assert.deepEqual(
      [...groups.values()].filter((g) => g.length > 1),
      [
        later("x-invalid-duplicate-checkpoint"),
        later("x-invalid-joint-authority"),
        ["x-flip-fresh", "x-flip-stale", "x-flip-stale-before"],
        ["x-negotiation-flip-fresh", "x-negotiation-flip-stale"],
        ["x-request-flip-fresh", "x-request-flip-stale"],
        later("x-request-duplicate-checkpoint"),
      ],
    );
    for (const name of ["x-invalid-duplicate-checkpoint", "x-invalid-joint-authority", "x-request-duplicate-checkpoint"]) {
      assert.deepEqual(differing(name, name + "-later"), [], name);
    }
    assert.deepEqual(differing("x-flip-fresh", "x-flip-stale"), ["verdict", "error", "state", "missing_consents", "window", "key_freshness"]);
    assert.deepEqual(differing("x-flip-stale", "x-flip-stale-before"), ["key_freshness"]);
    assert.deepEqual(differing("x-negotiation-flip-fresh", "x-negotiation-flip-stale"), ["state", "candidates"]);
    assert.deepEqual(
      differing("x-request-flip-fresh", "x-request-flip-stale"),
      ["verdict", "error", "authority", "delegation_revocation", "key_revocation", "key_freshness"],
    );
    // The five vectors of the two conflicts, whose inputs differ.
    for (const name of CONFLICTS) assert.deepEqual(differing(name, CONFLICTS[0]!).filter((k) => k !== "error"), [], name);
  });

  test("the results that the items describe", () => {
    const has = (name: string, members: Obj): void => {
      const { expected } = read(name);
      for (const [k, v] of Object.entries(members)) assert.deepEqual(expected[k], v, `${name}: ${k}`);
    };
    const [sAW, sAX] = [snapshotIdOf(AW), snapshotIdOf(AX)];
    has("x-snapshot-and-witnesses", {
      key_revocation: "unchecked",
      identities: byIdentity(reportOf(AW), reportOf(BX)),
      key_freshness: [freshAt(BX, T11)],
      key_snapshots: [sAW],
    });
    has(CONFLICTS[0]!, {
      state: "PROPOSED",
      missing_consents: [AW.identity, BX.identity],
      key_revocation: "unsupported",
      identities: byIdentity(nullReport(AW), reportOf(BX)),
      key_freshness: [notFresh(BX, "conflict")],
      key_snapshots: [sAW],
    });
    has("x-conflicts-one-identity", {
      state: "PROPOSED",
      missing_consents: [AX.identity],
      key_revocation: "fresh",
      identities: byIdentity(nullReport(AX), reportOf(BX)),
      key_freshness: [freshAt(BX, T11)],
    });
    // alice-x is known only from the supplied files, up to her rotation 1.
    has("x-flip-fresh", { key_revocation: "fresh", key_snapshots: [sAX] });
    for (const [name, t] of [["x-flip-stale", "2026-12-08T11:30:00Z"], ["x-flip-stale-before", "2026-12-08T10:30:00Z"]] as const) {
      has(name, { missing_consents: [AX.identity], key_revocation: "fresh", key_freshness: byIdentity(notFresh(AX, "stale"), freshAt(BX, t)) });
    }

    const conflicts = read("x-negotiation-conflicts").expected;
    const candidate = conflicts.candidates[0];
    assert.deepEqual([conflicts.members, conflicts.key_snapshots], [[BX.identity], [sAW]]);
    assert.deepEqual([candidate.status, candidate.result.verdict, candidate.result.error], ["PENDING", "INDETERMINATE", "E_KEY_STATE_CONFLICT"]);
    assert.deepEqual(candidate.result.key_snapshots, [sAW]);
    const flips = ["fresh", "stale"].map((x) => read("x-negotiation-flip-" + x).expected);
    assert.deepEqual(
      flips.map((r) => [r.state, r.candidates[0].status, r.candidates[0].result.verdict, r.candidates[0].result.error]),
      [["RESOLVED", "ACCEPTED", "VALID", null], ["UNDER_DISCUSSION", "PENDING", "INDETERMINATE", "E_KEY_STATE_STALE"]],
    );

    has("x-request-conflicts", {
      owner: AX.identity,
      authority: null,
      identities: byIdentity(reportOf(AX), nullReport(BW)),
      key_freshness: [notFresh(AX, "conflict")],
      key_snapshots: [snapshotIdOf(BW)],
    });
    has("x-request-bound-conflicts", { owner: AX.identity, key_revocation: "fresh", key_snapshots: [] });
    const summary = read("x-request-bound-conflicts").expected.agreement;
    assert.deepEqual([summary.verdict, summary.error, summary.key_snapshots], ["INDETERMINATE", "E_KEY_STATE_CONFLICT", [snapshotIdOf(BW)]]);
    has("x-request-flip-stale", { owner: AX.identity, authority: null, key_revocation: "unsupported", key_freshness: [notFresh(AX, "stale")] });
  });

  /** True if `e` is a takeover rotation of the identity of `I`. */
  const isTakeover = (e: any, I: KeyEvent): boolean =>
    sameJson([e.payload.identity, e.payload.sequence, e.payload.prev, e.payload.key], [I.identity, 1, I.id, malloryOp.did]) &&
    sameJson(e.signatures.map((s: any) => s.key), [malloryOp.did, malloryRot.did].sort());
  /** Asserts that `list` is `base` with one more element, which it returns. */
  const added = (list: any[], base: any[]): any => {
    const extra = list.filter((x) => !base.some((y) => sameJson(x, y)));
    assert.deepEqual([extra.length, list.length], [1, base.length + 1]);
    return extra[0];
  };

  test("the inputs of the two conflicts: each has what its item adds to the one before", () => {
    const [none, ...five] = ["x-snapshot-and-witnesses", ...CONFLICTS].map(read) as [ReturnType<typeof read>, ...ReturnType<typeof read>[]];
    const [snapshot, witness, status, alg, supplied] = five.map((v) => v.bundle);
    assert.deepEqual(none.bundle.key_events, [BX]);
    assert.deepEqual([none.history!.logs, none.history!.snapshots.map(jsonOf)], [[], [makeKeySnapshot([AW])]]);
    for (const v of five.slice(0, 4)) assert.deepEqual(v.history, none.history);

    assert.ok(isTakeover(added(snapshot.key_events, none.bundle.key_events), AW));
    const withheld = added(snapshot.witness_checkpoints, none.bundle.witness_checkpoints);
    assert.deepEqual([withheld.payload.witness, withheld.payload.identity], [w3.did, BX.identity]);
    assert.notEqual(withheld.payload.head, BX.id);
    assert.deepEqual({ ...snapshot, key_events: 0, witness_checkpoints: 0 }, { ...none.bundle, key_events: 0, witness_checkpoints: 0 });

    assert.deepEqual(witness, { ...snapshot, consents: snapshot.consents.slice().reverse() });
    const { revocations, delegations, ...others } = status;
    assert.deepEqual([others, delegations ?? []], [witness, []]);
    assert.deepEqual(revocations.map((s: any) => [s.payload.issuer, s.signature.key]), [[AW.identity, mallory.did]]);
    const unsupported = added(alg.witness_checkpoints, status.witness_checkpoints);
    assert.deepEqual([unsupported.payload.witness, unsupported.payload.identity, unsupported.signature.alg], [w3.did, BX.identity, "X"]);
    assert.deepEqual({ ...alg, witness_checkpoints: 0 }, { ...status, witness_checkpoints: 0 });
    assert.deepEqual(supplied, alg);
    const { logs, snapshots } = five[4]!.history!;
    assert.deepEqual(snapshots, none.history!.snapshots);
    assert.deepEqual(logs.map((b) => jsonOf(b).key_events.map((e: any) => e.payload.type)), [["warded.key-event.witness"]]);
  });

  test("the inputs that are INVALID at any time, and those of the carry-forward", () => {
    const [once, twice] = [read(CONFLICTS[0]!).bundle, read("x-invalid-duplicate-checkpoint").bundle];
    const again = twice.witness_checkpoints.filter((c: any, i: number, all: any[]) => all.findIndex((d) => sameJson(c, d)) < i);
    assert.deepEqual(again.map((c: any) => [c.payload.witness, c.payload.identity]), [[w1.did, BX.identity]]);
    assert.deepEqual({ ...twice, witness_checkpoints: 0 }, { ...once, witness_checkpoints: 0 });
    assert.equal(twice.witness_checkpoints.length, once.witness_checkpoints.length + 1);

    const [alone, joint] = [read("witness-fresh"), read("x-invalid-joint-authority")];
    assert.deepEqual([alone.expected.verdict, alone.history, joint.bundle], ["VALID", undefined, alone.bundle]);
    const { logs, snapshots } = joint.history!;
    const events = logs.flatMap((b) => jsonOf(b).key_events);
    assert.deepEqual([logs.length, snapshots.length, events.length, isTakeover(events[0], AX)], [1, 0, 1, true]);

    const [inline, summarized] = [read("cont-carry-forward-f3-witnessed"), read(CONTINUITY)];
    const { key_events, ...rest } = inline.bundle;
    assert.deepEqual([summarized.bundle, summarized.desc.fixture], [rest, inline.desc.fixture]);
    assert.deepEqual(differing("cont-carry-forward-f3-witnessed", CONTINUITY), ["key_snapshots"]);
    const made = [AW, BW].map((I) => snapshotKeyEvents(bytesOf(keyEventLog(key_events)), I.identity, null, null));
    assert.deepEqual(made.map((m) => m.result.sequence), [1, 1]);
    const contents = (files: readonly Uint8Array[]): string[] => files.map((b) => JSON.stringify(jsonOf(bytesOf(jsonOf(b))))).sort();
    assert.deepEqual(contents(summarized.history!.snapshots), contents(made.map((m) => m.bytes!)));
    assert.deepEqual([summarized.history!.logs, summarized.expected.key_snapshots], [[], made.map((m) => m.result.snapshot_id).sort()]);
  });

  test("the inputs that are read at several times, and those of the negotiations and of the requests", () => {
    const flip = read("x-flip-fresh");
    const [rotation] = flip.history!.logs.flatMap((b) => jsonOf(b).key_events);
    assert.deepEqual(rotation.payload.witnesses, W123.witnesses);
    const rotationId = keyEventId(toJson(rotation.payload) as JsonObject);
    const names = new Map([
      ...[w1, w2, w3].map((w) => [w.did, w.name] as const),
      ...([[AX, "alice-x"], [BX, "bob-x"]] as const).flatMap(([I, name]) => [[I.identity, name], [I.id, name + " 0"]] as const),
      [rotationId, "alice-x 1"],
    ]);
    /** Each checkpoint of a bundle: its witness, its head, or the identity of an unknown one, and its time. */
    const checkpoints = (b: any): string[] =>
      b.witness_checkpoints
        .map(({ payload: c }: any) => `${names.get(c.witness)}: ${names.get(c.head) ?? "unknown head of " + names.get(c.identity)} ${c.issued_at.slice(8, 16)}`)
        .sort();
    const summaries = (v: BundleVector): Plain[] => v.history!.snapshots.map(jsonOf);
    /** Asserts that `events` are the given inceptions, and the takeover rotation of `X`. */
    const holds = (events: any[], X: KeyEvent, ...inceptions: KeyEvent[]): void => {
      assert.deepEqual(events.filter((e) => !isTakeover(e, X)), inceptions);
      assert.equal(events.length, inceptions.length + 1);
    };

    assert.deepEqual([flip.bundle.key_events, summaries(flip), flip.history!.logs.length], [[BX], [makeKeySnapshot([AX])], 1]);
    assert.deepEqual([rotation.payload.identity, rotation.payload.prev], [AX.identity, AX.id]);
    assert.deepEqual(checkpoints(flip.bundle), [
      "witness-1: alice-x 1 08T11:00",
      "witness-1: bob-x 0 08T10:30",
      "witness-1: bob-x 0 08T11:30",
      "witness-2: alice-x 1 08T11:30",
      "witness-2: bob-x 0 08T10:30",
      "witness-2: bob-x 0 08T11:30",
    ]);

    const both = read("x-negotiation-conflicts");
    assert.deepEqual([summaries(both), both.bundle.agreements.length], [[makeKeySnapshot([AW])], 1]);
    for (const b of [both.bundle, both.bundle.agreements[0]]) holds(b.key_events, AW, BX);
    assert.equal(both.bundle.agreements[0].consents[0].payload.participant, BX.identity);
    const [unknown, ...fresh] = checkpoints(both.bundle.agreements[0]).sort((a, b) => Number(b.includes("unknown")) - Number(a.includes("unknown")));
    assert.match(unknown!, /unknown head of bob-x/);
    assert.deepEqual(fresh, ["witness-1: bob-x 0 08T11:00", "witness-2: bob-x 0 08T11:30"]);
    const times = read("x-negotiation-flip-fresh");
    assert.deepEqual([summaries(times), times.bundle.key_events], [[makeKeySnapshot([AX])], [BX]]);
    assert.deepEqual(checkpoints(times.bundle.agreements[0]), [
      "witness-1: alice-x 0 08T11:00",
      "witness-1: bob-x 0 08T11:30",
      "witness-2: alice-x 0 08T11:30",
      "witness-2: bob-x 0 08T11:30",
    ]);

    const [outer, bound] = [read("x-request-conflicts"), read("x-request-bound-conflicts")];
    const strangers = (b: any): any[] => b.revocations.filter((r: any) => r.payload.issuer === BW.identity).map((r: any) => r.signature.key);
    for (const [v, b] of [[outer, outer.bundle], [bound, bound.bundle.agreement]] as const) {
      assert.deepEqual(summaries(v), [makeKeySnapshot([BW])]);
      holds(b.key_events, BW, AX);
      assert.ok(checkpoints(b).some((c) => c.startsWith("witness-2: unknown head of alice-x")));
    }
    assert.deepEqual([strangers(outer.bundle), strangers(bound.bundle)], [[mallory.did], []]);
    assert.equal(bound.bundle.agreement.consents[0].payload.participant, AX.identity);
    assert.deepEqual(checkpoints(bound.bundle), ["witness-1: alice-x 0 10T08:00", "witness-2: alice-x 0 10T08:30"]);
    const oldest = read("x-request-flip-fresh");
    assert.deepEqual([summaries(oldest), oldest.bundle.key_events ?? []], [[makeKeySnapshot([AX])], []]);
    // Exactly `max_age`, a day, before the first of the two times.
    assert.deepEqual(checkpoints(oldest.bundle), ["witness-1: alice-x 0 09T09:03", "witness-2: alice-x 0 10T08:30"]);
    const duplicate = read("x-request-duplicate-checkpoint");
    assert.equal(duplicate.history, undefined);
    assert.deepEqual(checkpoints(duplicate.bundle), ["witness-1: alice-x 0 10T08:00", "witness-1: alice-x 0 10T08:00", "witness-2: alice-x 0 10T08:30"]);
  });

  test("what a carry-forward continues does not depend on the key state of its participants (RFC-0004 §4.1)", () => {
    const { bundle, history, expected } = read(CONTINUITY);
    const verify = (over: Obj, h = history, at = USUAL): any => runEntryPoint("agreement", bytesOf({ ...bundle, ...over }), at, h);
    const runs: [any, string | null][] = [
      [verify({}), null],
      [verify({}, { logs: [], snapshots: [] }), "E_KEL_MISSING"],
      [verify({ key_events: [takeover(AW)] }), "E_KEY_SNAPSHOT_CONFLICT"],
      [verify({ witness_checkpoints: [...bundle.witness_checkpoints, withheldHead(AW, w3, T11)] }), "E_KEY_STATE_CONFLICT"],
      [verify({}, history, IN_2031), "E_KEY_STATE_STALE"],
    ];
    for (const [r, error] of runs) {
      assert.equal(r.error, error);
      for (const k of ["agreement_id", "version_id", "lineage", "depends_on"]) assert.deepEqual(r[k], expected[k], `${error}: ${k}`);
    }
  });
});

// ---------------------------------------------------------------------------

/** The takeover rotation of an identity: K9 clause 2 rejects it, over an element or a record. */
function takeover(I: KeyEvent): KeyEvent {
  const nonce = b64urlEncode(sha256(utf8Encode("integration.test: takeover")).slice(0, 16));
  return makeRotation(I, { nonce, key: malloryOp, rot: some("mallory-rot", 2), threshold: 1, signers: [malloryOp, malloryRot] });
}
/** A checkpoint for the identity of `I` whose head no presented key event has. */
function withheldHead(I: KeyEvent, witness: TestKey, issuedAt: string): Envelope {
  return makeCheckpoint(witness, { identity: I.identity, id: "sha256:" + "0d".repeat(32), sequence: 2 }, issuedAt);
}

describe("the first note of a run, for every combination of causes", () => {
  const reserved: Obj = { payload: { type: "warded.key-event.witness" } };
  const algX = <E extends { signatures: { alg: string }[] }>(e: E): Plain =>
    ({ ...e, signatures: e.signatures.map((s) => ({ ...s, alg: "X" })) }) as unknown as Plain;
  const historyOf = (events: Plain[], ...inceptions: KeyEvent[]): KeyHistoryInput => ({
    logs: events.length > 0 ? [bytesOf(keyEventLog(events))] : [],
    snapshots: inceptions.map((I) => bytesOf(makeKeySnapshot([I]))),
  });
  const freshBX = [makeCheckpoint(w1, BX, T11), makeCheckpoint(w2, BX, T11)];

  /**
   * Runs `check` with every subset of the causes in `codes`, which lists
   * them in the order of the steps with the code that each one notes, and
   * with the verdict and `error` that the subset gives.
   */
  function everySubset(codes: { [cause: string]: string }, check: (on: Set<string>, outcome: [string, string | null], label: string) => void): void {
    const causes = Object.keys(codes);
    for (let bits = 0; bits < 1 << causes.length; bits++) {
      const on = new Set(causes.filter((_, i) => ((bits >> i) & 1) === 1));
      const first = causes.find((c) => on.has(c));
      check(on, first === undefined ? ["VALID", null] : ["INDETERMINATE", codes[first]!], [...on].join(" ") || "no cause");
    }
  }
  const iff = <T>(condition: boolean, ...xs: T[]): T[] => (condition ? xs : []);

  test("RFC-0004: A8, K1, K4, CP5, S8, C9b and C9a in the order of the consents, R3; the rest of the result follows each cause", () => {
    // bob-x, whose consent is first, is judged against the bundle's own key
    // events and checkpoints; alice-w against the supplied key snapshot.
    const parties: [KeyEvent | null, string, string, TestKey][] = [
      [BX, BX.identity, "counterparty", bobOp],
      [AW, AW.identity, "resource-owner", aliceOp],
      [null, charlie.did, "observer", charlie],
    ];
    const agreementFor = (rule: string): Obj => makeAgreementOf(parties.map(([, actor, role]) => ({ actor, role })), { consent: { rule } });
    const [unanimous, majority] = [agreementFor("unanimous"), agreementFor("majority")];
    const consentsTo = (ag: Obj): Envelope[] => parties.map(([, actor, role, key]) => makeConsentOf(ag, actor, role, key));
    const [toUnanimous, toMajority] = [consentsTo(unanimous), consentsTo(majority)];
    const strange = makeStatusOf(AW.identity, mallory, T11, []);
    const codes = {
      A8: "E_UNSUPPORTED_CONSENT_RULE",
      K1: "E_UNSUPPORTED_KEY_EVENT", // from a supplied log, before the bundle's K4
      K4: "E_UNSUPPORTED_ALG",
      CP5: "E_UNSUPPORTED_ALG",
      S8: "E_KEY_UNKNOWN",
      C9b: "E_KEY_STATE_CONFLICT",
      C9a: "E_KEY_SNAPSHOT_CONFLICT",
      R3: "E_CONSENT_MISSING",
    };
    everySubset(codes, (on, [verdict, first], label) => {
      const [ag, consents] = on.has("A8") ? [majority, toMajority] : [unanimous, toUnanimous];
      const bundle: Obj = {
        ...makeBundle(ag, consents.slice(0, on.has("R3") ? 2 : 3), [], iff(on.has("S8"), strange)),
        key_events: [BX, ...iff<Plain>(on.has("C9a"), takeover(AW)), ...iff(on.has("K4"), algX(BW))],
        witness_checkpoints: [
          ...freshBX,
          ...iff(on.has("C9b"), withheldHead(BX, w3, T11)),
          ...iff(on.has("CP5"), makeCheckpoint(w3, BX, T11, { alg: "X" })),
        ],
      };
      const r = runEntryPoint("agreement", bytesOf(bundle), USUAL, historyOf(iff(on.has("K1"), reserved), AW));
      // Under a conflict with the key snapshot, S8 judges the stranger's key at KS0.
      const error = first === codes.S8 && on.has("C9a") ? "E_KEY_SNAPSHOT_CONFLICT" : first;
      assert.deepEqual([r.verdict, r.error], [verdict, error], label);
      const missing = [...iff(on.has("C9b"), BX.identity), ...iff(on.has("C9a"), AW.identity), ...iff(on.has("R3"), charlie.did)];
      const ruled = on.has("A8") ? [null, null] : [missing.length > 0 ? "PROPOSED" : "ACCEPTED", missing];
      assert.deepEqual([r.state, r.missing_consents], ruled, label);
      assert.equal(r.version_id, agreementVersionId(ag), label);
      assert.deepEqual(r.identities, byIdentity(on.has("C9a") ? nullReport(AW) : reportOf(AW), reportOf(BX)), label);
      assert.deepEqual(r.key_freshness, [on.has("C9b") ? notFresh(BX, "conflict") : freshAt(BX, T11)], label);
      assert.deepEqual(r.key_snapshots, [snapshotIdOf(AW)], label);
      // Over the counted participants: charlie is a did:key, alice-w has no witnesses.
      const revocation = !on.has("R3") ? "unsupported" : !on.has("C9a") ? "unchecked" : !on.has("C9b") ? "fresh" : "unsupported";
      assert.equal(r.key_revocation, revocation, label);
    });
  });

  test("RFC-0007: Q3, K1, CP5, S8, C10, QA, QT.1, QT.2; the embedded run shares the history, not the checkpoints", () => {
    // alice-x, the owner, and bob-w, her counterparty, are known only from
    // the supplied key snapshots.
    const [server, agent] = [testKey("server-g"), testKey("agent-a")];
    const resource = "wa:12025550101@s.whatsapp.net";
    const ag = makeAgreementOf([{ actor: AX.identity, role: "resource-owner" }, { actor: BW.identity, role: "counterparty" }]);
    const V = agreementVersionId(ag);
    const consents = [makeConsentOf(ag, AX.identity, "resource-owner", aliceOp), makeConsentOf(ag, BW.identity, "counterparty", bobOp)];
    const T8 = "2026-12-10T08:00:00Z";
    const freshAX = [makeCheckpoint(w1, AX, T8), makeCheckpoint(w2, AX, "2026-12-10T08:30:00Z")];
    const leaf = makeDelegationOf(AX.identity, aliceOp, agent, {
      actions: ["msg.send"],
      roles: undefined,
      servers: [server.did],
      resources: [resource],
      agreements: [V],
      counterparties: [BW.identity],
      validity: { not_before: "2026-12-10T09:00:00Z", not_after: "2026-12-10T10:00:00Z" },
      revocation: { check: "status", max_age: 3600 },
    });
    const status = makeStatusOf(AX.identity, aliceOp, "2026-12-10T09:00:00Z", [leaf.id]);
    const strange = makeStatusOf(BW.identity, mallory, "2026-12-10T09:00:00Z", []);
    const codes = {
      Q3: "E_UNSUPPORTED_ALG",
      K1: "E_UNSUPPORTED_KEY_EVENT",
      CP5: "E_UNSUPPORTED_ALG",
      S8: "E_KEY_UNKNOWN",
      C10: "E_KEY_SNAPSHOT_CONFLICT",
      QA: "E_AGREEMENT_UNCONFIRMED",
      "QT.1": "E_REQUEST_EXPIRED",
      "QT.2": "E_KEY_STATE_CONFLICT",
    };
    everySubset(codes, (on, outcome, label) => {
      const payload: Obj = {
        type: "warded.request",
        spec: SPEC,
        issuer: agent.did,
        server: server.did,
        action: "msg.send",
        resource,
        authority: leaf.id,
        agreement: V,
        nonce: "8Q7c2Zr1Hn0J4kVbXy3a9w",
        issued_at: "2026-12-10T09:02:00Z",
        expires_at: on.has("QT.1") ? "2026-12-10T09:02:30Z" : "2026-12-10T09:07:00Z",
      };
      const embedded: Obj = { ...makeBundle(ag, consents), witness_checkpoints: on.has("QA") ? [] : freshAX };
      const bundle: Obj = {
        type: "warded.request-bundle",
        spec: SPEC,
        request: envelope(agent, payload, TAG_REQUEST, on.has("Q3") ? { alg: "X" } : {}),
        delegations: [leaf],
        revocations: [status, ...iff(on.has("S8"), strange)],
        key_events: iff<Plain>(on.has("C10"), takeover(AX)),
        witness_checkpoints: [
          ...freshAX,
          ...iff(on.has("QT.2"), withheldHead(AX, w3, T8)),
          ...iff(on.has("CP5"), makeCheckpoint(w3, AX, T8, { alg: "X" })),
        ],
        agreement: embedded,
      };
      const history = historyOf(iff(on.has("K1"), reserved), AX, BW);
      const r = runEntryPoint("request", bytesOf(bundle), REQUEST_TIME, history);
      assert.deepEqual([r.verdict, r.error], outcome, label);
      const resolved = !on.has("C10");
      assert.equal(r.owner, resolved ? AX.identity : null, label);
      assert.equal(r.authority !== null, resolved && !on.has("QT.2"), label);
      assert.deepEqual(r.key_freshness, iff(resolved, on.has("QT.2") ? notFresh(AX, "conflict") : freshAt(AX, T8)), label);
      assert.deepEqual(r.key_snapshots, [snapshotIdOf(AX), ...iff(on.has("S8"), snapshotIdOf(BW))].sort(), label);
      const alone = runEntryPoint("agreement", bytesOf(embedded), REQUEST_TIME, history);
      assert.equal(alone.error, on.has("K1") ? codes.K1 : on.has("QA") ? "E_KEY_STATE_STALE" : null, label);
      const summary = { verdict: alone.verdict, error: alone.error, version_id: V, window: alone.window, key_snapshots: alone.key_snapshots };
      assert.deepEqual(r.agreement, resolved ? summary : null, label);
    });
  });

  test("RFC-0005: K1, K4, V6, V9, G1, O4; the outer record reads no checkpoint, and a candidate no outer key event", () => {
    const genesis: Obj = {
      type: "warded.negotiation",
      spec: SPEC,
      nonce: "q83vEjRWeJq8vN7wEjRWeA",
      created_at: "2026-12-08T10:00:00Z",
      title: "One plain founder and one witnessed",
      founders: [AW.identity, BX.identity],
      admission: { policy: "member-invite" },
    };
    const negotiationId = hashref(TAG_NEGOTIATION_ID, toJson(genesis));
    const event = (actor: string, signer: TestKey, kind: string, prev: string[], extra: Obj = {}, opts: { alg?: string } = {}): Envelope => {
      const signedAt = "2026-12-08T10:20:00Z";
      const payload = { type: "warded.negotiation-event", spec: SPEC, negotiation_id: negotiationId, actor, kind, prev, signed_at: signedAt, ...extra };
      return envelope(signer, payload, TAG_NEGOTIATION_EVENT, opts);
    };
    const idOf = (e: Envelope): string => hashref(TAG_NEGOTIATION_EVENT_ID, toJson(e.payload));
    const ag = makeAgreementOf([{ actor: AW.identity, role: "resource-owner" }, { actor: BX.identity, role: "counterparty" }]);
    const proposal = { agreement: agreementVersionId(ag) };
    const consents = [makeConsentOf(ag, AW.identity, "resource-owner", aliceOp), makeConsentOf(ag, BX.identity, "counterparty", bobOp)];
    const embedded: Obj = { ...makeBundle(ag, consents), key_events: [BX], witness_checkpoints: freshBX };
    const joins = [event(AW.identity, aliceOp, "join", []), event(BX.identity, bobOp, "join", [])];
    const joined = joins.map(idOf).sort();
    const byBob = (prev: string[], extra: Obj, opts: { alg?: string } = {}): Envelope => event(BX.identity, bobOp, "propose", prev, extra, opts);
    const codes = {
      K1: "E_UNSUPPORTED_KEY_EVENT",
      K4: "E_UNSUPPORTED_ALG",
      V6: "E_UNSUPPORTED_ALG",
      V9: "E_KEY_SNAPSHOT_CONFLICT",
      G1: "E_EVENT_MISSING",
      O4: "E_PROPOSAL_CONTENT_MISSING",
    };
    everySubset(codes, (on, outcome, label) => {
      const bundle: Obj = {
        type: "warded.negotiation-bundle",
        spec: SPEC,
        negotiation: genesis,
        events: [
          ...joins,
          byBob(joined, proposal),
          // Causes in the reverse order of the steps that note them.
          ...iff(on.has("O4"), byBob(joined, { agreement: "sha256:" + "04".repeat(32) })),
          ...iff(on.has("G1"), byBob(["sha256:" + "61".repeat(32)], proposal)),
          ...iff(on.has("V6"), byBob([joined[0]!], proposal, { alg: "X" })),
        ],
        agreements: [embedded],
        key_events: [BX, ...iff<Plain>(on.has("V9"), takeover(AW)), ...iff(on.has("K4"), algX(BW))],
      };
      const history = historyOf(iff(on.has("K1"), reserved), AW);
      const r = runEntryPoint("negotiation", bytesOf(bundle), USUAL, history);
      assert.deepEqual([r.verdict, r.error], outcome, label);
      assert.deepEqual(r.members, on.has("V9") ? [BX.identity] : [AW.identity, BX.identity].sort(), label);
      assert.deepEqual(r.identities, byIdentity(on.has("V9") ? nullReport(AW) : reportOf(AW), reportOf(BX)), label);
      assert.deepEqual(r.key_snapshots, [snapshotIdOf(AW)], label);
      const candidate = r.candidates.find((c: any) => c.version_id === proposal.agreement);
      assert.deepEqual(candidate.result, runEntryPoint("agreement", bytesOf(embedded), USUAL, history), label);
      // Without an established join, alice-w is a participant that no one admitted.
      const status = on.has("K1") ? "PENDING" : on.has("V9") ? "UNATTRIBUTED" : "ACCEPTED";
      assert.deepEqual([candidate.status, candidate.result.error], [status, on.has("K1") ? codes.K1 : null], label);
      assert.equal(r.candidates.length, on.has("O4") ? 2 : 1, label);
    });
  });
});

// ---------------------------------------------------------------------------

/**
 * K8, K8a, KC and K9 word for word (RFC-0002 §6.2, §6.3): every resolved
 * rotation is examined, in the order of `U`, against the whole of `Anc(R)`.
 * Returns the code that fails the run, or the resolved events and the
 * identities in conflict.
 */
function wordForWord(U: readonly Element[], snapshots: readonly KeySnapshot[]): string {
  const elements = new Map(U.map((e) => [e.id, e]));
  /** The smallest set with `roots` and every rotation of `U` whose parent is in it. */
  const closure = (roots: readonly KeyNode[]): Map<string, KeyNode> => {
    const set = new Map(roots.map((n) => [n.id, n]));
    for (let size = -1; size < set.size; ) {
      size = set.size;
      for (const e of U) if (e.kind === "rotation" && set.has(e.prev!)) set.set(e.id, e);
    }
    return set;
  };
  const inceptions = U.filter((e) => e.kind === "inception");
  const records = snapshots.flatMap((S) => S.records);
  const R0 = closure(inceptions);
  const R1 = closure([...inceptions, ...records.filter((r) => !elements.has(r.id))]);

  const conflict = new Set<string>();
  const facts = (n: KeyNode): string => JSON.stringify([n.identity, n.sequence, n.kind, n.prev, n.nonce, n.key, n.next, n.compromised, n.witnesses]);
  for (const S of snapshots) {
    for (const r of S.records) if (elements.has(r.id) && facts(elements.get(r.id)!) !== facts(r)) conflict.add(S.identity);
  }

  const commits = (E: KeyNode, k: string): boolean => E.next !== null && E.next.digests.includes(nextDigest(k, E.nonce));
  const clauses = (R: Element, P: KeyNode, anc: KeyNode[]): string | null => {
    const isOpKey = (k: string): boolean => anc.some((A) => A.key === k);
    // 1.
    if (R.identity !== P.identity || R.sequence !== P.sequence + 1 || P.key === null) return "E_KEL";
    // 2, with the signer rules 1–4 of §5.7.
    const C = R.sigkeys.filter((k) => commits(P, k));
    if (C.length < P.next!.threshold) return "E_KEL_AUTHORITY";
    if (R.key !== null && (!R.sigkeys.includes(R.key) || C.includes(R.key))) return "E_KEL_AUTHORITY";
    if (R.sigkeys.some((k) => !C.includes(k) && k !== R.key)) return "E_KEL_AUTHORITY";
    if (C.some(isOpKey)) return "E_KEL_AUTHORITY";
    // 3.
    if (R.compromised.some((k) => !isOpKey(k))) return "E_KEL";
    const { key } = R;
    if (key !== null && [R, ...anc].some((e) => e.compromised.includes(key))) return "E_KEL";
    if (key !== null && [R, ...anc].some((e) => commits(e, key))) return "E_KEL";
    // 4.
    if ((R.witnesses?.keys ?? []).some((w) => w === key || isOpKey(w) || commits(R, w))) return "E_KEL";
    return null;
  };
  for (const R of U) {
    if (R.kind !== "rotation" || !R1.has(R.id)) continue;
    const P = R1.get(R.prev!)!;
    // The parent of a record node can be an element that is not resolved.
    const anc = new Set<KeyNode>();
    for (let a: KeyNode | undefined = P; a !== undefined && !anc.has(a); a = a.prev === null ? undefined : R1.get(a.prev)) anc.add(a);
    const code = clauses(R, P, [...anc]);
    if (code === null) continue;
    if (R0.has(R.id)) return code;
    conflict.add(R.identity).add(P.identity);
  }
  return JSON.stringify([[...R1.keys()].sort(), [...conflict].sort()]);
}

/** The outcome of `resolveKeyEvents` in the form of `wordForWord`. */
function outcomeOf(r: ReturnType<typeof resolveKeyEvents>): string {
  return r.ok ? JSON.stringify([[...r.resolution.nodes.keys()].sort(), [...r.resolution.conflicts].sort()]) : r.code;
}

describe("K9 and its cost over the supplied key history (RFC-0002 §6.3, §6.4)", () => {
  // Nodes as K1–K7 and CheckKeySnapshot leave them, without signatures. The
  // keys are labels: K9 only compares them and hashes them.
  const committedBy = (id: string, n: number): string[] => Array.from({ length: n }, (_, i) => `rotation key ${i} of ${id}`);

  /** Random key snapshots, sound and false, and elements that extend, cover, contradict and join them. */
  function draw(r: Rng): { elements: Element[]; snapshots: KeySnapshot[] } {
    const free = r.some(Array.from({ length: 24 }, (_, i) => "event " + i), 10);
    const known: (KeyNode & { rotationKeys: string[] })[] = [];
    const opKeys = Array.from({ length: 6 }, (_, i) => "op key " + i);
    const often = (n: number): boolean => r.int(n) > 0;
    const node = (id: string, identity: string, sequence: number, prev: string | null, terminal: boolean): KeyNode => {
      const nonce = "nonce of " + id;
      // Now and then a commitment to an op key, which a later clause rejects.
      const rotationKeys = [...committedBy(id, 1 + r.int(3)), ...(often(8) ? [] : [r.pick(opKeys)])];
      const n: KeyNode = {
        id,
        identity,
        sequence,
        prev,
        kind: sequence === 0 ? "inception" : "rotation",
        nonce,
        key: terminal ? null : r.pick(opKeys),
        next: terminal ? null : { threshold: 1 + r.int(rotationKeys.length), digests: rotationKeys.map((k) => nextDigest(k, nonce)).sort() },
        compromised: sequence > 0 && !often(8) ? [r.pick(opKeys)] : [],
        seals: [],
        witnesses: often(5) ? null : { threshold: 1, keys: [r.pick([...opKeys, "witness"])], maxAge: 60 },
      };
      known.push({ ...n, rotationKeys });
      return n;
    };
    const identityOf = (id: string): string => "identity of " + id;
    const snapshots = Array.from({ length: r.int(4) }, (_, k): KeySnapshot => {
      const ids = free.splice(0, 1 + r.int(4));
      const last = ids.length - 1;
      return { id: "snapshot " + k, identity: identityOf(ids[0]!), records: ids.map((id, i) => node(id, identityOf(ids[0]!), i, i === 0 ? null : ids[i - 1]!, i === last && i > 0 && !often(8))) };
    });
    const records = r.some(snapshots.flatMap((S) => S.records), 4);
    const elements = Array.from({ length: 1 + r.int(8) }, (): Element => {
      const covered = often(3) ? undefined : records.pop();
      const id = covered?.id ?? free.pop()!;
      const parent = r.pick([...known, null]);
      if (covered !== undefined && often(3)) {
        // The event of the record, or one that another record misplaces.
        const of = known.find((n) => n.id === covered.prev);
        const prev = covered.prev !== null && !often(4) ? r.pick(known).id : covered.prev;
        return { ...covered, prev, sigkeys: [...(of?.rotationKeys ?? []), ...(covered.key === null ? [] : [covered.key])] };
      }
      if (parent === null) {
        const e = node(id, identityOf(id), 0, null, false);
        return { ...e, sigkeys: [e.key!] };
      }
      const stray = often(8) ? parent : r.pick(known);
      const e = node(id, stray.identity, stray.sequence + 1, parent.id, !often(10));
      const revealed = parent.rotationKeys.filter(() => often(12));
      return { ...e, sigkeys: [...revealed, ...(e.key === null || revealed.includes(e.key) ? [] : [e.key]), ...(often(20) ? [] : ["stranger"])] };
    });
    return { elements: r.some(elements, 10), snapshots };
  }

  test("random key events over sound and false key snapshots: the outcome of the text, whatever H6 examined", () => {
    const seen = new Map<string, number>();
    let skipped = 0;
    for (let seed = 1; seed <= 10000; seed++) {
      const r = new Rng(seed);
      const { elements, snapshots } = draw(r);
      const want = wordForWord(elements, snapshots);
      assert.equal(outcomeOf(resolveKeyEvents(elements, snapshots, new Set())), want, "seed " + seed);
      const supplied = elements.slice(r.int(elements.length + 1));
      const h6 = resolveKeyEvents(supplied, snapshots, new Set());
      if (h6.ok && h6.resolution.conflicts.size === 0) {
        const examined = new Set(supplied.filter((e) => h6.resolution.nodes.has(e.id)));
        assert.equal(outcomeOf(resolveKeyEvents(elements, snapshots, examined)), want, "seed " + seed);
        skipped += examined.size;
      }
      const kind = want.startsWith("E_") ? want : `${Math.min(2, JSON.parse(want)[1].length)} in conflict`;
      seen.set(kind, (seen.get(kind) ?? 0) + 1);
    }
    for (const kind of ["E_KEL", "E_KEL_AUTHORITY", "0 in conflict", "1 in conflict", "2 in conflict"]) {
      assert.ok((seen.get(kind) ?? 0) > 200, `${kind}: ${seen.get(kind)}`);
    }
    assert.ok(skipped > 1000, "examined " + skipped);
  });

  /** The `nextdigest(k, E)` computed since it was last reset: K9 reads the nonce of E for nothing else. */
  let computed = 0;
  /** A witnessed key event of the largest size: 8 commitments, 8 witnesses and 9 signatures. */
  function largest(id: string, identity: string, sequence: number, prev: string | null): Element {
    const nonce = "nonce of " + id;
    const digests = committedBy(id, 8).map((k) => nextDigest(k, nonce)).sort();
    const witnesses = { threshold: 1, keys: Array.from({ length: 8 }, (_, i) => "witness " + i), maxAge: 60 };
    const kind = sequence === 0 ? "inception" : "rotation";
    const e = { id, identity, sequence, prev, kind, nonce, key: "op", next: { threshold: 8, digests }, compromised: [], seals: [], witnesses } as const;
    const signed = { ...e, sigkeys: prev === null ? ["op"] : [...committedBy(prev, 8), "op"] } as unknown as Element;
    return Object.defineProperty(signed, "nonce", { get: () => (computed++, nonce) });
  }
  /** `n` such events, each the parent of the next one; the first has this `sequence` and `prev`. */
  const chain = (label: string, n: number, identity: string, sequence = 0, prev: string | null = null): Element[] =>
    Array.from({ length: n }, (_, i) => largest(`${label} ${i}`, identity, sequence + i, i === 0 ? prev : `${label} ${i - 1}`));
  const snapshotOf = (records: Element[]): KeySnapshot => ({ id: "snapshot of " + records[0]!.identity, identity: records[0]!.identity, records });
  const costOf = <T>(f: () => T): [T, number] => {
    computed = 0;
    const r = f();
    return [r, computed];
  };
  /** The most that a run computes over `n` elements and key snapshots of `m` records (§6.4). */
  const bound = (n: number, m: number): number => 18 * n + n * m + (n * (n - 1)) / 2;

  test("one chain of 1024 records and 1024 rotations reaches the bounds, of H6 and of a run", () => {
    assert.deepEqual([bound(1024, 1024), bound(768, 1024), bound(256, 1792)], [1590784, 1094784, 496000]);
    const records = chain("record", 1024, "X");
    const supplied = chain("supplied", 768, "X", 1024, "record 1023");
    const own = chain("own", 256, "X", 1792, "supplied 767");
    const [snapshots, U] = [[snapshotOf(records)], [...own, ...supplied]];
    const sound = JSON.stringify([[...records, ...U].map((e) => e.id).sort(), []]);
    const [h6, atH6] = costOf(() => resolveKeyEvents(supplied, snapshots, new Set()));
    assert.deepEqual([h6.ok && h6.resolution.conflicts.size, atH6], [0, 1094784]);
    // The bundle's rotations only, when the run skips what H6 examined.
    const [run, inRun] = costOf(() => resolveKeyEvents(U, snapshots, new Set(supplied)));
    assert.deepEqual([outcomeOf(run) === sound, inRun], [true, 496000]);
    const [whole, all] = costOf(() => resolveKeyEvents(U, snapshots, new Set()));
    assert.deepEqual([outcomeOf(whole) === sound, all], [true, 1590784]);
    // A run without a history: 256 key events of one identity, of which K7
    // costs 9 for the inception.
    const [, ownOnly] = costOf(() => resolveKeyEvents(chain("alone", 256, "Y"), [], new Set()));
    assert.equal(9 + ownOnly, 37239);
  });

  test("false key snapshots whose chains the bundle joins into one do not raise the bound of a run", () => {
    // The bundle holds the event of record 1 of each key snapshot but the
    // first, and its parent is the last event of the key snapshot before:
    // the last record of the last one then descends from all the others.
    const [m, n] = [32, 48];
    const falseOnes = Array.from({ length: 16 }, (_, k) => chain(`X${k}`, m, `X${k}`));
    const joints = falseOnes.slice(1).map((_, k) => largest(`X${k + 1} 1`, `X${k + 1}`, 1, `X${k} ${m - 1}`));
    const end = `X15 ${m - 1}`;
    const tail = chain("tail", n, "X15", m, end);
    // The same, but the rotations name another identity Z, as does the one
    // that they descend from, which comes last and has no parent at H6.
    const bridge = largest("bridge", "X15", m, end);
    const late = [...chain("late", n - 1, "Z", 1, "first"), largest("first", "Z", 0, "bridge")].map((e) => Object.assign(e, { kind: "rotation" }));
    for (const [label, own, supplied, inConflict] of [
      ["joined", joints, tail, 16],
      ["joined, and named late", [...joints, bridge], late, 17],
    ] as const) {
      const snapshots = falseOnes.map(snapshotOf);
      const h6 = resolveKeyEvents(supplied, snapshots, new Set());
      assert.ok(h6.ok && h6.resolution.conflicts.size === 0, label);
      const examined = new Set(supplied.filter((e) => h6.resolution.nodes.has(e.id)));
      const most = bound(own.length + supplied.length, m);
      for (const U of [[...own, ...supplied], [...supplied, ...own].reverse()]) {
        const [want, literal] = costOf(() => wordForWord(U, snapshots));
        const [got, cost] = costOf(() => resolveKeyEvents(U, snapshots, examined));
        assert.equal(outcomeOf(got), want, label);
        assert.equal(JSON.parse(want)[1].length, inConflict, label);
        assert.ok(cost <= most, `${label}: ${cost}, of at most ${most}`);
        // Every rotation examined in full would cost far more.
        assert.ok(literal > 4 * most, `${label}: ${literal}, against ${most}`);
      }
    }
  });
});
