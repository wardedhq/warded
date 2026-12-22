// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

// Unit tests for key snapshots (M6, warded/0.8, ADR-0013): the format and
// `snapshot_id` (RFC-0002 §5.12), CheckKeySnapshot (§8.1) and
// SnapshotKeyEvents (§8.2). Key events are built and signed here with
// node:crypto Ed25519 keys derived as in testvectors/README.md; the first
// tests pin the builders to values published by the snapshots/ vectors. What
// a run does with a key snapshot that a verifier supplies is tested in
// history.test.ts.

import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { MAX_INPUT_BYTES, parse, serialize, sha256, toHex, utf8Encode } from "../src/canonical.ts";
import type { JsonObject, JsonValue } from "../src/canonical.ts";
import { b64urlEncode, didKeyFromPublicKey } from "../src/identity.ts";
import { verifyKeyEvents } from "../src/keylog.ts";
import {
  MAX_RECORDS,
  TAG_KEY_SNAPSHOT_ID,
  checkKeySnapshot,
  checkKeySnapshotResultToJson,
  keySnapshotId,
  snapshotKeyEvents,
  snapshotKeyEventsResultToJson,
} from "../src/snapshot.ts";
import { UsageError } from "../src/usage.ts";
import {
  ascii,
  bytesOf,
  digestsFor,
  hex,
  keyEventLog,
  makeInception,
  makeKeySnapshot,
  makeRotation,
  recordOf,
  signKeyEvent,
  testKey,
  toJson,
  witnessedBy,
} from "./helpers.ts";
import type { KeyEvent, Plain, TestKey } from "./helpers.ts";

type Obj = { [k: string]: Plain };

const aliceOp = [1, 2, 3, 4].map((i) => testKey("alice-op-" + i)) as [TestKey, TestKey, TestKey, TestKey];
const aliceRot = Array.from({ length: 12 }, (_, i) => testKey("alice-rot-" + (i + 1)));
const rot = (...ns: number[]): TestKey[] => ns.map((n) => aliceRot[n - 1]!);
const bobOp = testKey("bob-op-1");
const bobRot = [1, 2, 3].map((i) => testKey("bob-rot-" + i));
const mallory = testKey("mallory");
const witnesses = [1, 2, 3].map((i) => testKey("witness-" + i));
const W123 = witnessedBy(witnesses, 2);

/** A fixed 16-byte nonce per label. */
const nonceOf = (label: string): string => b64urlEncode(sha256(utf8Encode("snapshot.test: " + label)).slice(0, 16));
/** A syntactically valid `hashref` that names nothing. */
const H = (byte: string): string => "sha256:" + byte.repeat(32);
/** A `did:key` that satisfies rules 1–4 and that rule 6 rejects: the small-order point of RFC-0006 §6.5, entry 1. */
const REJECTED = didKeyFromPublicKey(hex("01" + "00".repeat(31)));

// alice-w, as in keys/005-life-cycle: an inception, a soft rotation, a hard
// rotation that declares alice-op-1, a terminal rotation.
const I = makeInception(aliceOp[0], rot(1, 2, 3), 2, "11LY9Uefh8RfC_q8b2fRQg");
const R1 = makeRotation(I, { nonce: "E5KiR0UG90Mgl1AGlJZkRg", key: aliceOp[1], rot: rot(4, 5, 6), signers: [...rot(1, 2), aliceOp[1]] });
const R2 = makeRotation(R1, {
  nonce: "FvZj4VMNDHbXhcBgEpKiAw",
  key: aliceOp[2],
  rot: rot(7, 8, 9),
  compromised: [aliceOp[0].did],
  signers: [...rot(4, 5), aliceOp[2]],
});
const R3 = makeRotation(R2, { nonce: "2siSgnAe537s__IGQDZoKg", signers: rot(7, 8) });
const LIFE = [I, R1, R2, R3];
const ALICE = I.identity;
/** A second rotation 1 of alice-w: a fork. */
const R1b = makeRotation(I, { nonce: nonceOf("fork"), key: aliceOp[3], rot: rot(10, 11, 12), signers: [...rot(2, 3), aliceOp[3]] });

// alice-x, as in snapshots/003-witnessed-chain: a witnessed inception, a
// witnessed rotation, a plain one, a witnessed terminal one.
const X0 = makeInception(aliceOp[0], rot(1, 2, 3), 2, "7TpsFY9uLMAaQRKQjLY-dw", { over: W123 });
const X1 = makeRotation(X0, { nonce: "uOTIm3SQh-qwoGL7o2pmfg", key: aliceOp[1], rot: rot(4, 5, 6), signers: [...rot(1, 2), aliceOp[1]], over: W123 });
const X2 = makeRotation(X1, { nonce: "HHVFDUq6nD9mu-XhZaNKwg", key: aliceOp[2], rot: rot(7, 8, 9), signers: [...rot(4, 5), aliceOp[2]] });
const X3 = makeRotation(X2, { nonce: "Pa9bxsbfIGG8OAsHp1y6GA", signers: rot(7, 8), over: W123 });

// bob-w: an inception alone.
const BI = makeInception(bobOp, bobRot, 2, "q83vEjRWeJCrze8SNFZ4kA");

const reserved: Obj = { payload: { type: "warded.key-event.v9" }, signatures: [] };
/** `e` with an unsupported `alg` on every signature (K4). */
const withAlgX = (e: KeyEvent): Plain => ({ payload: e.payload, signatures: e.signatures.map((s) => ({ ...s, alg: "X" })) });

const logOf = (events: Plain[]): Uint8Array => bytesOf(keyEventLog(events));

/** SnapshotKeyEvents, with the result reduced to its error, or to the bytes. */
function make(events: Plain[], opts: { identity?: string; anchor?: string | null; base?: Plain | null } = {}): Uint8Array | string {
  const base = opts.base === undefined || opts.base === null ? null : bytesOf(opts.base);
  const { result, bytes } = snapshotKeyEvents(logOf(events), opts.identity ?? ALICE, opts.anchor ?? null, base);
  if (bytes === null) {
    assert.deepEqual([result.snapshot_id, result.sequence], [null, null]);
    return result.error!;
  }
  assert.equal(result.error, null);
  assert.deepEqual(checkKeySnapshot(bytes), { verdict: "VALID", error: null, snapshot_id: result.snapshot_id });
  return bytes;
}

// ---------------------------------------------------------------------------
describe("the format and its identifier (RFC-0002 §5.12)", () => {
  test("snapshots/001: the exact bytes and the snapshot_id of a one-record key snapshot", () => {
    const jcs =
      '{"identity":"did:warded:b29cede50112d255aaea4a909a25098819f33996547c6dc714f2449f8cf23dd0",' +
      '"records":[{"event":"sha256:b29cede50112d255aaea4a909a25098819f33996547c6dc714f2449f8cf23dd0",' +
      '"key":"did:key:z6MkjSDm18AH9M8X87e2aiAHiP2DgdKq3GzV8v5mpe242duW",' +
      '"next":{"digests":["sha256:4d86682a964eecdd02d7de1e4eff3525ba4cbff1ce826f59423c8c8846268646",' +
      '"sha256:aecae7e7d0f56a005e771cf53520e97d5d919a21164f2814c8ec27199b29ab43",' +
      '"sha256:ce2c2599b6fbbb712cff652456d668496323bace5eec3626cdda82359d42d591"],"threshold":2},' +
      '"nonce":"11LY9Uefh8RfC_q8b2fRQg"}],"type":"warded.key-snapshot"}';
    const id = "sha256:2446b68e2aadc5c733e20c16e86053b3937801490928c648ecf99246d48a0c6c";
    assert.deepEqual(make([I]), utf8Encode(jcs));
    assert.equal(TAG_KEY_SNAPSHOT_ID, "warded/v1/key-snapshot-id");
    // From scratch: SHA-256 over the tag, a zero byte and the JCS bytes.
    assert.equal("sha256:" + toHex(sha256(utf8Encode("warded/v1/key-snapshot-id\u0000" + jcs))), id);
    assert.equal(keySnapshotId(toJson(makeKeySnapshot([I])) as JsonObject), id);
    assert.deepEqual(checkKeySnapshot(utf8Encode(jcs)), { verdict: "VALID", error: null, snapshot_id: id });
  });

  test("snapshots/002 and /003: the life cycle, and a witnessed chain with a plain rotation in it", () => {
    const life = snapshotKeyEvents(logOf(LIFE), ALICE);
    assert.deepEqual(life.result, { error: null, snapshot_id: "sha256:e5ecc1acf4d190f554e4760e254bdd2cc84c014f04c47c18efe71dc320333787", sequence: 3 });
    assert.deepEqual(life.bytes, bytesOf(makeKeySnapshot(LIFE)));
    const x = snapshotKeyEvents(logOf([X0, X1, X2, X3]), X0.identity);
    assert.deepEqual(x.result, { error: null, snapshot_id: "sha256:32b3bf75ad6fdebdf86addf47b3d50231aeef14468c3f0d455f81950b62e0864", sequence: 3 });
    // A terminal record has neither key nor next; a plain event's has no witnesses.
    const records = (makeKeySnapshot([X0, X1, X2, X3]).records as Obj[]).map((r) => Object.keys(r));
    assert.deepEqual(records, [
      ["event", "nonce", "key", "next", "witnesses"],
      ["event", "nonce", "key", "next", "witnesses"],
      ["event", "nonce", "key", "next"],
      ["event", "nonce", "witnesses"],
    ]);
  });

  test("a record has no sequence, prev, kind, seals or signature: two events that differ in seals have like records", () => {
    const sealing = makeRotation(R1, {
      nonce: "FvZj4VMNDHbXhcBgEpKiAw",
      key: aliceOp[2],
      rot: rot(7, 8, 9),
      compromised: [aliceOp[0].did],
      seals: [H("5e")],
      signers: [...rot(4, 5), aliceOp[2]],
    });
    const parsed = parse(make([I, R1, sealing]) as Uint8Array);
    assert.ok(parsed.ok);
    const records = (parsed.value as JsonObject).get("records") as JsonObject[];
    assert.deepEqual([...records[2]!.keys()].sort(), ["compromised", "event", "key", "next", "nonce"]);
    const { event: sealed, ...rest } = recordOf(sealing);
    const { event: plain, ...same } = recordOf(R2);
    assert.notEqual(sealed, plain);
    assert.deepEqual(rest, same);
  });

  test("snapshot_id is that of the parsed object, whatever the encoding of the file", () => {
    const S = makeKeySnapshot(LIFE);
    const { type, identity, records } = S as { type: string; identity: string; records: Obj[] };
    const reordered = { records: records.map((r) => Object.fromEntries(Object.entries(r).reverse())), identity, type };
    const id = checkKeySnapshot(bytesOf(S)).snapshot_id;
    assert.equal(checkKeySnapshot(utf8Encode(" " + JSON.stringify(reordered, null, 4) + "\n")).snapshot_id, id);
    // An escape sequence is another spelling of the same string.
    assert.equal(checkKeySnapshot(utf8Encode(JSON.stringify(S).replace('"warded.key-snapshot"', '"warded\\u002ekey-snapshot"'))).snapshot_id, id);
    // Another anchor is another key snapshot.
    assert.notEqual(checkKeySnapshot(bytesOf(makeKeySnapshot(LIFE.slice(0, 3)))).snapshot_id, id);
  });

  test("a key snapshot is not a key event and not a log (K1, L1): its type is outside warded.key-event.*", () => {
    const S = makeKeySnapshot([I]);
    assert.deepEqual(verifyKeyEvents(logOf([S])), { verdict: "INVALID", error: "E_SCHEMA", identities: null });
    // Even as the payload of an envelope.
    assert.equal(verifyKeyEvents(logOf([{ payload: S, signatures: I.signatures }])).error, "E_SCHEMA");
    assert.equal(verifyKeyEvents(bytesOf(S)).error, "E_SCHEMA");
    assert.equal(checkKeySnapshot(logOf([I])).error, "E_SCHEMA");
  });
});

// ---------------------------------------------------------------------------
describe("CheckKeySnapshot (RFC-0002 §8.1)", () => {
  const S = makeKeySnapshot(LIFE);
  const records = S.records as Obj[];
  /** The key snapshot of the life cycle with the members of record `i` replaced (undefined removes one). */
  const withRecord = (i: number, over: { [k: string]: Plain | undefined }): Obj => {
    const r: Obj = {};
    for (const [k, v] of Object.entries({ ...records[i]!, ...over })) if (v !== undefined) r[k] = v as Plain;
    return { ...S, records: records.map((x, j) => (j === i ? r : x)) };
  };
  const check = (v: Plain | Uint8Array): ReturnType<typeof checkKeySnapshot> => checkKeySnapshot(v instanceof Uint8Array ? v : bytesOf(v));
  const expect = (v: Plain | Uint8Array, error: string | null, label: string): void => {
    const r = check(v);
    assert.equal(r.error, error, label);
    assert.equal(r.verdict, error === null ? "VALID" : "INVALID", label);
    assert.equal(r.snapshot_id === null, error !== null, label);
  };

  test("the result has exactly three members, in this order", () => {
    assert.match(checkKeySnapshotResultToJson(check(S)), /^\{"verdict":"VALID","error":null,"snapshot_id":"sha256:[0-9a-f]{64}"\}$/);
    assert.equal(checkKeySnapshotResultToJson(check([])), '{"verdict":"INVALID","error":"E_SCHEMA","snapshot_id":null}');
  });

  test("P1: the warded-json-v1 codes, before any schema", () => {
    const text = JSON.stringify(S);
    const big = new Uint8Array(MAX_INPUT_BYTES + 1).fill(0x20);
    big.set(ascii("{}"), 0);
    expect(big, "E_SIZE", "over 1 MiB");
    expect(Uint8Array.from([...ascii('{"type":"'), 0xff, ...ascii('"}')]), "E_UTF8", "invalid UTF-8");
    expect(ascii(text + "x"), "E_JSON", "trailing bytes");
    expect(ascii(""), "E_JSON", "empty");
    expect(ascii('{"type":"\\ud800"}'), "E_STRING", "a lone surrogate");
    expect(ascii('{"type":1.5}'), "E_NUMBER", "a fraction");
    expect(ascii(text.replace('"identity"', '"type":"warded.key-snapshot","identity"')), "E_DUPLICATE_KEY", "a repeated member");
    expect(ascii("[".repeat(33) + "]".repeat(33)), "E_DEPTH", "depth 33");
    expect(ascii("[".repeat(32) + "]".repeat(32)), "E_SCHEMA", "depth 32");
  });

  test("S1: the object has exactly type, identity and records", () => {
    for (const v of [null, 1, "warded.key-snapshot", [], [S], {}] as Plain[]) expect(v, "E_SCHEMA", JSON.stringify(v).slice(0, 40));
    for (const m of ["type", "identity", "records"]) {
      const { [m]: _, ...rest } = S;
      expect(rest, "E_SCHEMA", "without " + m);
      expect({ ...S, [m]: null }, "E_SCHEMA", m + " null");
    }
    for (const m of ["spec", "anchor", "sequence", "signature", "key_events"]) expect({ ...S, [m]: "x" }, "E_SCHEMA", "with " + m);
    for (const type of ["warded.key-event-log", "warded.key-snapshot.v2", "warded.key-event.snapshot", "Warded.key-snapshot", ""]) {
      expect({ ...S, type }, "E_SCHEMA", "type " + type);
    }
    const digits = ALICE.slice("did:warded:".length);
    for (const identity of [aliceOp[0].did, "did:warded:" + digits.toUpperCase(), ALICE.slice(0, -1), ALICE + "0", ALICE + "\n", "sha256:" + digits, 1]) {
      expect({ ...S, identity }, "E_SCHEMA", "identity " + identity);
    }
    for (const list of [{}, "x", [], [null], [[]], ["x"]] as Plain[]) expect({ ...S, records: list }, "E_SCHEMA", "records " + JSON.stringify(list));
  });

  test("S1: 1 to 1024 records", () => {
    const filler = (i: number): Obj => ({ ...records[1]!, event: "sha256:" + i.toString(16).padStart(64, "0") });
    const many = (n: number): Obj => ({ ...S, records: [records[0]!, ...Array.from({ length: n - 1 }, (_, i) => filler(i))] });
    assert.equal(MAX_RECORDS, 1024);
    expect(many(1), null, "1");
    expect(many(1024), null, "1024");
    expect(many(1025), "E_SCHEMA", "1025");
  });

  test("S1: a record is closed; event, nonce, and key with next", () => {
    const foreign: Obj = { sequence: 1, prev: I.id, kind: "rotation", seals: [H("5e")], type: "warded.key-event", identity: ALICE, signatures: [] };
    for (const [m, v] of Object.entries(foreign)) {
      expect(withRecord(1, { [m]: v }), "E_SCHEMA", "with " + m);
    }
    for (const m of ["event", "nonce", "key", "next"]) expect(withRecord(1, { [m]: undefined }), "E_SCHEMA", "without " + m);
    for (const m of ["event", "nonce", "key", "next", "compromised", "witnesses"]) expect(withRecord(1, { [m]: null }), "E_SCHEMA", m + " null");
    for (const event of ["sha256:" + "A".repeat(64), H("0a").slice(0, -1), ALICE, "sha512:" + "0".repeat(64), "", 7]) {
      expect(withRecord(1, { event }), "E_SCHEMA", "event " + event);
    }
    const bytes = (n: number): string => b64urlEncode(new Uint8Array(n).fill(1));
    for (const n of [16, 17, 63, 64]) expect(withRecord(1, { nonce: bytes(n) }), null, n + "-byte nonce");
    for (const n of [0, 15, 65]) expect(withRecord(1, { nonce: bytes(n) }), "E_SCHEMA", n + "-byte nonce");
    for (const nonce of [bytes(16) + "==", "AAAAAAAAAAAAAAAAAAAAAB", "AAAA AAAAAAAAAAAAAAAAAA"]) expect(withRecord(1, { nonce }), "E_SCHEMA", "nonce " + nonce);
    for (const key of [ALICE, aliceOp[1].did.slice(0, -1), "did:key:zQ3shokFTS3brHcDQrn82RUDfCZESWL1ZdCEJwekUDPQiYBme", ""]) {
      expect(withRecord(1, { key }), "E_SCHEMA", "key " + key);
    }
  });

  test("S1: only the last record can be terminal, and records[0] is neither terminal nor hard", () => {
    const terminal = { key: undefined, next: undefined };
    expect(withRecord(2, terminal), "E_SCHEMA", "a terminal record followed by another");
    expect({ ...S, records: records.slice(0, 3) }, null, "a last record with a key");
    expect({ ...S, records: [{ event: I.id, nonce: I.nonce }] }, "E_SCHEMA", "a terminal records[0], although it is the last");
    expect(withRecord(0, { compromised: [aliceOp[1].did] }), "E_SCHEMA", "compromised in records[0]");
    expect(withRecord(3, { compromised: [aliceOp[1].did], witnesses: W123.witnesses! }), null, "a hard, witnessed terminal rotation");
    expect(withRecord(3, { key: aliceOp[3].did }), "E_SCHEMA", "key alone in the last record");
    expect(withRecord(3, { next: records[1]!.next! }), "E_SCHEMA", "next alone in the last record");
  });

  test("S1: next, compromised and witnesses have the rules of §5.4 and §5.10", () => {
    const { threshold, digests } = records[1]!.next as { threshold: number; digests: string[] };
    const eight = Array.from({ length: 8 }, (_, i) => H("0" + i));
    expect(withRecord(1, { next: { threshold: 8, digests: eight } }), null, "eight digests");
    const badNext: Plain[] = [
      { threshold },
      { digests },
      { threshold, digests, note: 1 },
      { threshold, digests: [] },
      { threshold: 1, digests: [...eight, H("09")] },
      { threshold, digests: [...digests].reverse() },
      { threshold, digests: [digests[0]!, digests[0]!, digests[1]!] },
      { threshold: 0, digests },
      { threshold: 4, digests },
      { threshold: "2", digests },
      [threshold, digests],
    ];
    for (const next of badNext) expect(withRecord(1, { next }), "E_SCHEMA", "next " + JSON.stringify(next).slice(0, 60));

    const dids = Array.from({ length: 17 }, (_, i) => testKey("pool-" + i).did).sort();
    expect(withRecord(1, { compromised: dids.slice(0, 16) }), null, "16 declared keys");
    for (const compromised of [[], dids, [dids[1]!, dids[0]!], [dids[0]!, dids[0]!], [ALICE], dids[0]!] as Plain[]) {
      expect(withRecord(1, { compromised }), "E_SCHEMA", "compromised " + JSON.stringify(compromised).slice(0, 60));
    }

    const W = (over: Obj): Obj => ({ ...(W123.witnesses as Obj), ...over });
    for (const w of [W({}), W({ max_age: 60 }), W({ max_age: 31536000 }), W({ keys: dids.slice(0, 8), threshold: 8 })]) {
      expect(withRecord(1, { witnesses: w }), null, "witnesses " + JSON.stringify(w).slice(0, 60));
    }
    const { max_age: _, ...noMaxAge } = W({});
    const bad: Plain[] = [noMaxAge, W({ note: 1 }), W({ keys: [] }), W({ keys: dids.slice(0, 9) }), W({ keys: [dids[1]!, dids[0]!] })];
    bad.push(W({ threshold: 0 }), W({ threshold: 4 }), W({ max_age: 59 }), W({ max_age: 31536001 }), W({ keys: [ALICE], threshold: 1 }), []);
    for (const w of bad) expect(withRecord(1, { witnesses: w }), "E_SCHEMA", "witnesses " + JSON.stringify(w).slice(0, 60));
  });

  test("S2: rules 5–6 for key, compromised and witnesses.keys; S1 reads every record first", () => {
    const three = [REJECTED, ...witnesses.map((w) => w.did)].sort();
    expect(withRecord(1, { key: REJECTED }), "E_KEY", "key");
    expect(withRecord(1, { compromised: [REJECTED] }), "E_KEY", "compromised");
    expect(withRecord(1, { witnesses: { threshold: 1, keys: three, max_age: 60 } }), "E_KEY", "witnesses.keys");
    // S1 on the whole object precedes S2 on the first record.
    const both = withRecord(0, { key: REJECTED });
    expect(both, "E_KEY", "a rejected key in records[0]");
    (both.records as Obj[])[3] = { ...records[3]!, seals: [] };
    expect(both, "E_SCHEMA", "and a schema defect in the last record");
  });

  test("S3 and S4: records[0] is the inception that identity names, and events are distinct; S2 comes first", () => {
    expect({ ...S, identity: BI.identity }, "E_KEY_SNAPSHOT", "another identity");
    expect(withRecord(0, { event: R1.id }), "E_KEY_SNAPSHOT", "records[0] is another event");
    expect({ ...S, records: records.slice(1, 3) }, "E_KEY_SNAPSHOT", "the first record is missing");
    expect(withRecord(3, { event: R1.id }), "E_KEY_SNAPSHOT", "an event twice");
    expect(withRecord(2, { event: I.id }), "E_KEY_SNAPSHOT", "the inception twice");
    expect({ ...withRecord(1, { key: REJECTED }), identity: BI.identity }, "E_KEY", "S2 before S3");
  });

  test("records are claims: a made-up chain passes, since no record is compared with another", () => {
    // An op key that commits to itself, that a later record declares and that
    // a third one takes again; a witness that is the op key; missing events.
    const next = { threshold: 1, digests: digestsFor([mallory], I.nonce) };
    const made: Obj[] = [
      { event: I.id, nonce: I.nonce, key: mallory.did, next },
      { event: H("01"), nonce: I.nonce, key: mallory.did, next, compromised: [mallory.did], witnesses: { threshold: 1, keys: [mallory.did], max_age: 60 } },
      { event: H("02"), nonce: I.nonce, key: mallory.did, next, compromised: [bobOp.did] },
    ];
    expect({ ...S, records: made }, null, "made up");
  });
});

// ---------------------------------------------------------------------------
describe("SnapshotKeyEvents (RFC-0002 §8.2)", () => {
  test("an identity that fails W1 and an anchor that is not a hashref are usage errors", () => {
    const log = logOf(LIFE);
    for (const identity of [aliceOp[0].did, "", "did:warded:", ALICE.toUpperCase(), ALICE + " ", "sha256:" + "0".repeat(64)]) {
      assert.throws(() => snapshotKeyEvents(log, identity), UsageError, JSON.stringify(identity));
    }
    for (const anchor of ["", ALICE, "0".repeat(64), I.id.toUpperCase(), I.id.slice(0, -1)]) {
      assert.throws(() => snapshotKeyEvents(log, ALICE, anchor), UsageError, JSON.stringify(anchor));
    }
    // Before any other input is read.
    assert.throws(() => snapshotKeyEvents(ascii("not JSON"), "x", null, ascii("not JSON")), UsageError);
  });

  test("the result has exactly three members, in this order; a key snapshot only when there is no error", () => {
    const ok = snapshotKeyEvents(logOf(LIFE), ALICE, R1.id);
    assert.match(snapshotKeyEventsResultToJson(ok.result), /^\{"error":null,"snapshot_id":"sha256:[0-9a-f]{64}","sequence":1\}$/);
    const missing = snapshotKeyEvents(logOf([]), ALICE);
    assert.equal(snapshotKeyEventsResultToJson(missing.result), '{"error":"E_KEL_MISSING","snapshot_id":null,"sequence":null}');
    assert.equal(missing.bytes, null);
  });

  test("one record per event up to the anchor, whatever the order of the log and the other identities in it", () => {
    for (let n = 1; n <= LIFE.length; n++) {
      const want = bytesOf(makeKeySnapshot(LIFE.slice(0, n)));
      assert.deepEqual(make(LIFE, { anchor: LIFE[n - 1]!.id }), want, "anchor " + (n - 1));
      assert.deepEqual(make(LIFE.slice(0, n)), want, "tip " + (n - 1));
      assert.deepEqual(make([R3, BI, R1, I, R2], { anchor: LIFE[n - 1]!.id }), want, "another order");
    }
    assert.deepEqual(make([BI, ...LIFE], { identity: BI.identity }), bytesOf(makeKeySnapshot([BI])));
  });

  test("N0: a base that is not a VALID key snapshot of the identity, before the log is read", () => {
    const base = makeKeySnapshot([I, R1]);
    const garbage = ascii("not JSON");
    const run = (log: Uint8Array, b: Uint8Array, identity = ALICE): string | null => snapshotKeyEvents(log, identity, null, b).result.error;
    assert.equal(run(garbage, garbage), "E_KEY_SNAPSHOT");
    assert.equal(run(garbage, logOf([I])), "E_KEY_SNAPSHOT");
    assert.equal(run(garbage, bytesOf({ ...base, spec: "warded/0.8" })), "E_KEY_SNAPSHOT");
    assert.equal(run(garbage, bytesOf(makeKeySnapshot([BI]))), "E_KEY_SNAPSHOT");
    assert.equal(run(garbage, bytesOf(base)), "E_JSON");
    assert.equal(run(logOf([]), bytesOf(base)), null);
  });

  test("N1: the codes of P1, L1 and K1–K9, for any identity of the log; then a K1 mark, then a K4 mark", () => {
    assert.equal(snapshotKeyEvents(ascii("{"), ALICE).result.error, "E_JSON");
    assert.equal(snapshotKeyEvents(bytesOf({ type: "warded.key-event-log" }), ALICE).result.error, "E_SCHEMA");
    assert.equal(make([I, I]), "E_DUPLICATE_KEY_EVENT");
    assert.equal(make([...LIFE, makeInception(bobOp, [bobOp], 1, nonceOf("self"))]), "E_KEL");
    const stolen = makeRotation(BI, { nonce: nonceOf("stolen"), key: mallory, rot: [mallory], threshold: 1, signers: [bobOp, mallory] });
    assert.equal(make([...LIFE, BI, stolen]), "E_KEL_AUTHORITY");
    // Marks: whatever their identity, K1 before K4 in any order, and after every failure.
    assert.equal(make([...LIFE, reserved]), "E_UNSUPPORTED_KEY_EVENT");
    assert.equal(make([...LIFE, withAlgX(BI)]), "E_UNSUPPORTED_ALG");
    assert.equal(make([withAlgX(BI), ...LIFE, reserved]), "E_UNSUPPORTED_KEY_EVENT");
    assert.equal(make([reserved, withAlgX(BI), ...LIFE, BI, stolen]), "E_DUPLICATE_KEY_EVENT");
    assert.equal(make([reserved, ...LIFE, BI, stolen]), "E_KEL_AUTHORITY");
    // A mark precedes every step from N2 on.
    assert.equal(make([reserved]), "E_UNSUPPORTED_KEY_EVENT");
  });

  test("N2 and N3: no event, then a conflict, then a gap, then a fork", () => {
    assert.equal(make([]), "E_KEL_MISSING");
    assert.equal(make([BI]), "E_KEL_MISSING");
    assert.equal(make([R1, R2]), "E_KEL_MISSING"); // dangling: E(X) is empty
    assert.equal(make([I, R2]), "E_KEL_MISSING"); // a gap
    assert.equal(make([I, R1, R1b]), "E_KEL_DUPLICITY");
    assert.equal(make([I, R1, R1b, R3]), "E_KEL_MISSING"); // a gap (R2 is missing) and a fork
    // A conflict with the base: record 1 says another op key than rotation 1.
    const base = makeKeySnapshot([I, R1]);
    const falseBase = { ...base, records: [recordOf(I), { ...recordOf(R1), key: mallory.did }] };
    assert.equal(make([R1], { base: falseBase }), "E_KEY_SNAPSHOT_CONFLICT");
    assert.equal(make([R1, R1b, R3], { base: falseBase }), "E_KEY_SNAPSHOT_CONFLICT"); // with a gap and a fork
    assert.equal(make([R1b, R3], { base }), "E_KEL_MISSING");
    assert.equal(make([R1b], { base }), "E_KEL_DUPLICITY");
    // Unseen, the falsehood stays: the base is a trust input.
    assert.deepEqual(make([], { base: falseBase }), bytesOf(falseBase));
  });

  test("N2 precedes N3: a one-record base that a rotation covers leaves E(identity) empty", () => {
    // The identity named after the event_id of a rotation: no inception can
    // have it. Conflict(identity) holds (KC), and nothing is resolved for it.
    const identity = "did:warded:" + R1.id.slice("sha256:".length);
    const base = { type: "warded.key-snapshot", identity, records: [recordOf(R1)] };
    assert.equal(make([I, R1], { identity, base }), "E_KEL_MISSING");
    const longer = { ...base, records: [recordOf(R1), recordOf(R2)] };
    assert.equal(make([I, R1], { identity, base: longer }), "E_KEY_SNAPSHOT_CONFLICT");
  });

  test("N3: the gaps and forks of other identities do not matter", () => {
    const bobR1 = makeRotation(BI, { nonce: nonceOf("bob 1"), signers: bobRot.slice(0, 2) });
    const bobR1b = makeRotation(BI, { nonce: nonceOf("bob 1b"), signers: bobRot.slice(1, 3) });
    const want = bytesOf(makeKeySnapshot(LIFE));
    assert.deepEqual(make([...LIFE, BI, bobR1, bobR1b]), want);
    assert.deepEqual(make([...LIFE, bobR1]), want);
    assert.equal(make([...LIFE, BI, bobR1, bobR1b], { identity: BI.identity }), "E_KEL_DUPLICITY");
  });

  test("N3: a fork is never summarized, wherever the anchor is", () => {
    const base = makeKeySnapshot([I, R1]);
    for (const anchor of [null, I.id, R1.id, R1b.id]) {
      assert.equal(make([I, R1, R1b], { anchor }), "E_KEL_DUPLICITY", "log, anchor " + anchor);
      assert.equal(make([R1b], { anchor, base }), "E_KEL_DUPLICITY", "base, anchor " + anchor);
    }
  });

  test("N4: the anchor is an event of the identity that the log or the base has", () => {
    const base = makeKeySnapshot([I, R1]);
    assert.equal(make(LIFE, { anchor: H("77") }), "E_KEL_MISSING");
    assert.equal(make([...LIFE, BI], { anchor: BI.id }), "E_KEL_MISSING");
    // Below the end of the base: the records after the anchor are left out.
    assert.deepEqual(make([R2], { anchor: I.id, base }), bytesOf(makeKeySnapshot([I])));
    assert.deepEqual(make([R2, R3], { anchor: R2.id, base }), bytesOf(makeKeySnapshot([I, R1, R2])));
  });

  test("rolling: any cut of the chain into logs gives the whole key snapshot; records and events are compared", () => {
    const whole = bytesOf(makeKeySnapshot(LIFE));
    for (let n = 1; n < LIFE.length; n++) {
      const base = makeKeySnapshot(LIFE.slice(0, n));
      assert.deepEqual(make(LIFE.slice(n), { base }), whole, "adjacent at " + n);
      assert.deepEqual(make(LIFE, { base }), whole, "the whole log over a base of " + n);
      assert.deepEqual(make(LIFE.slice(n - 1), { base }), whole, "overlapping at " + n);
    }
    let bytes = make([I]) as Uint8Array;
    for (const e of LIFE.slice(1)) bytes = snapshotKeyEvents(logOf([e]), ALICE, null, bytes).bytes!;
    assert.deepEqual(bytes, whole);
    // Never shorter: an older log leaves every record of the base.
    assert.deepEqual(make([I, R1], { base: makeKeySnapshot(LIFE) }), whole);
    assert.deepEqual(make([], { base: makeKeySnapshot(LIFE) }), whole);
  });

  test("a forged rotation over a base is a conflict; without the base it is a failure of the log or a gap", () => {
    const forged = makeRotation(R1, { nonce: nonceOf("forged"), key: mallory, rot: [mallory], threshold: 1, signers: [aliceOp[1], mallory] });
    assert.equal(make([forged], { base: makeKeySnapshot([I, R1]) }), "E_KEY_SNAPSHOT_CONFLICT");
    assert.equal(make([I, R1, forged]), "E_KEL_AUTHORITY");
    assert.equal(make([I, R1, forged], { base: makeKeySnapshot([I, R1]) }), "E_KEL_AUTHORITY"); // R0: the log proves it false
    assert.equal(make([I, forged]), "E_KEL_MISSING");
    // A rotation after a terminal record.
    const late = makeRotation(R3, { nonce: nonceOf("late"), key: aliceOp[3], rot: rot(10), threshold: 1, signers: [...rot(10), aliceOp[3]] });
    assert.equal(make([late], { base: makeKeySnapshot(LIFE) }), "E_KEY_SNAPSHOT_CONFLICT");
  });

  /** A base of `n` made-up records after `I`, the last of which commits to `rot(1, 2, 3)` under `nonce`. */
  function longBase(n: number, record: (i: number) => Obj, nonce: string): { base: Obj; tip: KeyEvent } {
    const records: Obj[] = [recordOf(I)];
    for (let i = 1; i <= n; i++) records.push({ event: "sha256:" + i.toString(16).padStart(64, "0"), ...record(i) });
    const last = records[n]!;
    last.nonce = nonce;
    last.next = { threshold: 2, digests: digestsFor(rot(1, 2, 3), nonce) };
    const tip = { id: last.event, identity: ALICE, nonce, sequence: n } as KeyEvent;
    return { base: { type: "warded.key-snapshot", identity: ALICE, records }, tip };
  }

  test("N5: 1024 events at most, counted up to the anchor", () => {
    const plain = (): Obj => ({ nonce: I.nonce, key: aliceOp[0].did, next: I.payload.next! });
    const { base, tip } = longBase(1022, plain, nonceOf("limit"));
    const at1023 = makeRotation(tip, { nonce: nonceOf("1023"), key: aliceOp[1], rot: rot(4, 5, 6), signers: [...rot(1, 2), aliceOp[1]] });
    const at1024 = makeRotation(at1023, { nonce: nonceOf("1024"), key: aliceOp[2], rot: rot(7, 8, 9), signers: [...rot(4, 5), aliceOp[2]] });
    const full = snapshotKeyEvents(logOf([at1023]), ALICE, null, bytesOf(base));
    assert.deepEqual([full.result.error, full.result.sequence], [null, 1023]);
    assert.equal(make([at1023, at1024], { base }), "E_KEY_SNAPSHOT_LIMIT");
    assert.deepEqual(make([at1023, at1024], { base, anchor: at1023.id }), full.bytes);
  });

  test("N5: 1 MiB at most in canonical form, which records as large as the rules allow reach first", () => {
    const pool = Array.from({ length: 24 }, (_, i) => testKey("pool-" + i).did).sort();
    /** The largest record, `cut` bytes shorter: `max_age` takes 8 digits, down to 2. */
    const largest = (cut: number): Obj => ({
      nonce: b64urlEncode(new Uint8Array(64).fill(255)),
      key: aliceOp[0].did,
      next: { threshold: 8, digests: Array.from({ length: 8 }, (_, i) => H("a" + i)) },
      compromised: pool.slice(0, 16),
      witnesses: { threshold: 8, keys: pool.slice(16), max_age: cut === 6 ? 60 : 10 ** (7 - cut) },
    });
    // With a terminal rotation as the anchor, `n` records of that size, cut by
    // `cut` bytes in all, give a key snapshot of `size` bytes.
    const build = (n: number, cut: number): { size: number; base: Obj; end: KeyEvent } => {
      const { base, tip } = longBase(n, (i) => largest(Math.min(6, Math.max(0, cut - 6 * (i - 1)))), nonceOf("large"));
      const end = makeRotation(tip, { nonce: nonceOf("the last record"), signers: rot(1, 2) });
      return { size: bytesOf(base).length + bytesOf(recordOf(end)).length + 1, base, end };
    };
    let n = 441;
    while (build(n, 0).size < MAX_INPUT_BYTES) n++;
    assert.ok(n > 441 && n < 450, "records " + n);
    const over = build(n, 0).size - MAX_INPUT_BYTES;
    const exact = build(n, over);
    assert.equal(exact.size, MAX_INPUT_BYTES);
    const fits = snapshotKeyEvents(logOf([exact.end]), ALICE, null, bytesOf(exact.base));
    assert.deepEqual([fits.result.error, fits.result.sequence, fits.bytes!.length], [null, n + 1, MAX_INPUT_BYTES]);
    assert.equal(checkKeySnapshot(fits.bytes!).snapshot_id, fits.result.snapshot_id);
    const longer = build(n, over - 1);
    assert.equal(longer.size, MAX_INPUT_BYTES + 1);
    const tooLong = snapshotKeyEvents(logOf([longer.end]), ALICE, null, bytesOf(longer.base)).result;
    assert.deepEqual(tooLong, { error: "E_KEY_SNAPSHOT_LIMIT", snapshot_id: null, sequence: null });
    // The base alone still fits, so an earlier anchor does too.
    assert.equal(snapshotKeyEvents(logOf([longer.end]), ALICE, longer.end.payload.prev as string, bytesOf(longer.base)).result.sequence, n);
  });

  test("the log is one of own elements: a copy of an event that the base summarizes is compared, not merged", () => {
    // The same event with other signers: K9 clause 2 fails for the log alone
    // (R0), and is a conflict over the base (anchored).
    const oneSigner = signKeyEvent(R1.payload, [aliceRot[0]!, aliceOp[1]]);
    assert.equal(make([I, oneSigner]), "E_KEL_AUTHORITY");
    assert.equal(make([oneSigner], { base: makeKeySnapshot([I, R1]) }), "E_KEY_SNAPSHOT_CONFLICT");
    // Two of the three rotation keys, another pair: as good as the first copy.
    const otherSigners = signKeyEvent(R1.payload, [...rot(2, 3), aliceOp[1]]);
    assert.deepEqual(make([I, otherSigners]), bytesOf(makeKeySnapshot([I, R1])));
    // An unusable copy covers nothing, and its mark stands.
    assert.equal(make([withAlgX(R1)], { base: makeKeySnapshot([I, R1]) }), "E_UNSUPPORTED_ALG");
  });

  test("snapshotting is deterministic: the parsed result is the object that the records describe", () => {
    const bytes = make([X3, X1, X0, X2], { identity: X0.identity }) as Uint8Array;
    const parsed = parse(bytes);
    assert.ok(parsed.ok);
    assert.deepEqual(parsed.value as JsonValue, toJson(makeKeySnapshot([X0, X1, X2, X3])));
    assert.deepEqual(serialize(parsed.value), bytes);
  });
});
