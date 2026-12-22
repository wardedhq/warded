// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

// Unit tests for rotatable `did:warded` identities (M2b, warded/0.6, run
// under warded/0.8):
// RFC-0002 §2.2, §3, §5–§8 (constructions, K1–K9, derived state, KeyState,
// InChain, reports, VerifyKeyEvents), their wiring into RFC-0003 and
// RFC-0004 (D5, D9, S4, S8, the RevokedSet polarity, C6, C9a, C10, C14a,
// `key_revocation`, `identities`, `key_basis`) and into RFC-0005 (V5, V9,
// unestablished events, note order). Key events are built and signed here
// with node:crypto Ed25519 keys derived as in testvectors/README.md; the
// first tests pin the builders to constants published by the keys/ vectors.

import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { hashref, parse, serialize, sha256, toHex, utf8Encode } from "../src/canonical.ts";
import type { JsonObject, JsonValue } from "../src/canonical.ts";
import { didKeyFromPublicKey, isDidWarded } from "../src/identity.ts";
import { isActor } from "../src/schema.ts";
import {
  TAG_STATEMENT_SEAL,
  identityOf,
  keyEventsResultToJson,
  nextDigest,
  runKeyEvents,
  seal,
  verifyKeyEvents,
} from "../src/keylog.ts";
import type { KeyLog } from "../src/keylog.ts";
import { TAG_DELEGATION } from "../src/authority.ts";
import { SPEC, TAG_CONSENT, resultToJson, verifyBundle } from "../src/verify.ts";
import type { Result } from "../src/verify.ts";
import {
  TAG_NEGOTIATION_EVENT,
  TAG_NEGOTIATION_EVENT_ID,
  TAG_NEGOTIATION_ID,
  negotiationResultToJson,
  verifyNegotiation,
} from "../src/negotiation.ts";
import type { NegotiationResult } from "../src/negotiation.ts";
import {
  agreementVersionId,
  bytesOf,
  envelope,
  hex,
  keyEventLog,
  makeAgreementOf,
  makeBundle,
  makeConsentOf,
  makeDelegationOf,
  makeInception,
  makeRotation,
  makeStatusOf,
  signKeyEvent,
  testKey,
  toJson,
} from "./helpers.ts";
import type { Envelope, KeyEvent, Link, Plain, TestKey } from "./helpers.ts";
import { loadIndex, readBundleVector } from "./vector-runner.ts";

const AT = "2026-12-08T12:00:00Z";
const T9 = "2026-12-08T09:00:00Z";

const aliceOp = [1, 2, 3, 4].map((i) => testKey("alice-op-" + i)) as [TestKey, TestKey, TestKey, TestKey];
const aliceRot = Array.from({ length: 12 }, (_, i) => testKey("alice-rot-" + (i + 1)));
const rot = (...ns: number[]): TestKey[] => ns.map((n) => aliceRot[n - 1]!);
const bobOp = [1, 2].map((i) => testKey("bob-op-" + i)) as [TestKey, TestKey];
const bobRot = Array.from({ length: 6 }, (_, i) => testKey("bob-rot-" + (i + 1)));
const malloryOp = testKey("mallory-op");
const charlie = testKey("charlie");
const agentA = testKey("agent-a");
const agentB = testKey("agent-b");

// alice-w, as in the keys/ vectors: inception (alice-op-1, commitments to
// alice-rot-1..3, threshold 2), soft rotation 1 (alice-op-2), hard rotation
// 2 (alice-op-3, declares alice-op-1), terminal rotation 3.
const I = makeInception(aliceOp[0], rot(1, 2, 3), 2, "11LY9Uefh8RfC_q8b2fRQg");
const R1 = makeRotation(I, {
  nonce: "E5KiR0UG90Mgl1AGlJZkRg",
  key: aliceOp[1],
  rot: rot(4, 5, 6),
  signers: [...rot(1, 2), aliceOp[1]],
});
const R2 = makeRotation(R1, {
  nonce: "FvZj4VMNDHbXhcBgEpKiAw",
  key: aliceOp[2],
  rot: rot(7, 8, 9),
  compromised: [aliceOp[0].did],
  signers: [...rot(4, 5), aliceOp[2]],
});
const R3 = makeRotation(R2, { nonce: "2siSgnAe537s__IGQDZoKg", signers: rot(7, 8) });
const ALICE = I.identity;

// bob-w: an inception alone.
const BI = makeInception(bobOp[0], bobRot.slice(0, 3), 2, "q83vEjRWeJCrze8SNFZ4kA");
const BOB = BI.identity;

// The identity of keys/promotion (RFC-0002 §5.7, no promotion; ADR-0009,
// confirmation 11): an inception (alice-op-1) committing to alice-rot-1 and
// alice-rot-2 with threshold 1; rotation 1 (alice-op-2, signed by
// alice-rot-1, committing to alice-rot-4); rotation 2 naming as its op key
// alice-rot-2, which the inception committed and no rotation revealed.
// PROMO_THIEF is the rotation 1 of keys/promotion-thief-fork: a holder of
// the op key alice-rot-2 meets the inception's threshold alone, names
// mallory-op and declares alice-op-1.
const PROMO_I = makeInception(aliceOp[0], rot(1, 2), 1, "6VRNUZwa1SAo_GWpRN95Fg");
const PROMO_R1 = makeRotation(PROMO_I, {
  nonce: "yZlaBRl-iEmZPYr__uyXlA",
  key: aliceOp[1],
  rot: rot(4),
  threshold: 1,
  signers: [aliceRot[0]!, aliceOp[1]],
});
const PROMO_R2 = makeRotation(PROMO_R1, {
  nonce: "4HgNC5aMMm7CzWPbOFgf7Q",
  key: aliceRot[1]!,
  rot: rot(5),
  threshold: 1,
  signers: [aliceRot[3]!, aliceRot[1]!],
});
const PROMO_THIEF = makeRotation(PROMO_I, {
  nonce: "QC-NbnyWmNS3Y8Ce3c6JCw",
  key: malloryOp,
  rot: [testKey("mallory-rot-1")],
  threshold: 1,
  compromised: [aliceOp[0].did],
  signers: [aliceRot[1]!, malloryOp],
});

/** A rotation 2 of alice-w that declares alice-op-1 and seals `seals`. */
function hardRotation(seals: string[]): KeyEvent {
  return makeRotation(R1, {
    nonce: "FvZj4VMNDHbXhcBgEpKiAw",
    key: aliceOp[2],
    rot: rot(7, 8, 9),
    compromised: [aliceOp[0].did],
    seals,
    signers: [...rot(4, 5), aliceOp[2]],
  });
}

function keyRun(events: Plain[]): KeyLog {
  const r = runKeyEvents(events.map((e) => toJson(e)));
  if (!r.ok) throw new Error("key events fail " + r.code);
  return r.log;
}

function verifyLog(events: Plain[]): ReturnType<typeof verifyKeyEvents> {
  return verifyKeyEvents(bytesOf(keyEventLog(events)));
}

// ---------------------------------------------------------------------------
describe("RFC-0002 constructions (§2.2, §5.5)", () => {
  test("alice-w inception: event_id and identifier published by keys/001", () => {
    const id = "sha256:b29cede50112d255aaea4a909a25098819f33996547c6dc714f2449f8cf23dd0";
    assert.equal(I.id, id);
    assert.equal(ALICE, "did:warded:" + id.slice(7));
    assert.equal(identityOf(id), ALICE);
    assert.equal(ALICE.length, 75);
  });

  test("nextdigest is salted by the event nonce (keys/002, keys/003)", () => {
    const k = aliceRot[0]!.did;
    assert.equal(nextDigest(k, "11LY9Uefh8RfC_q8b2fRQg"), "sha256:4d86682a964eecdd02d7de1e4eff3525ba4cbff1ce826f59423c8c8846268646");
    assert.equal(nextDigest(k, "dIiv9aY_qKOLzc40mF1MaA"), "sha256:5c8e70a9e29558bdfb471b7272ee20ca4db0a568633c4b1f3f9029fecc7139d2");
  });

  test("the life cycle of keys/005 is rebuilt to the same event_ids", () => {
    assert.equal(R1.id, "sha256:4b346012f9c12075e802e8811989b657c549ad128bb29cfa2f8e30a8e48cff3d");
    assert.equal(R2.id, "sha256:85892bca55dc6b1643b686ca73bd78f8af92bbb2c9256c2e9416a2f55a3a1410");
    assert.equal(R3.id, "sha256:a02ea97865aee80152cbfa9456051e776416771dec003bdab091d69f1d754877");
  });

  test("seal(T, P) = H(statement-seal, {tag, payload}) over the canonical form", () => {
    const payload = makeConsentOf(makeAgreementOf([{ actor: ALICE, role: "a" }, { actor: BOB, role: "b" }]), ALICE, "a", aliceOp[0]).payload;
    const c = utf8Encode('{"payload":' + new TextDecoderLite().decode(serialize(toJson(payload))) + ',"tag":"warded/v1/consent"}');
    const tag = utf8Encode(TAG_STATEMENT_SEAL);
    const input = new Uint8Array(tag.length + 1 + c.length);
    input.set(tag, 0);
    input.set(c, tag.length + 1);
    assert.equal(seal(TAG_CONSENT, toJson(payload) as JsonObject), "sha256:" + toHex(sha256(input)));
    // The tag is part of the seal: the same payload under another tag differs.
    assert.notEqual(seal(TAG_DELEGATION, toJson(payload) as JsonObject), seal(TAG_CONSENT, toJson(payload) as JsonObject));
  });

  test("W1 and the either-form actor syntax (§3.2, §3.3)", () => {
    assert.ok(isDidWarded(ALICE));
    assert.ok(!isDidWarded(ALICE.toUpperCase().replace("DID:WARDED:", "did:warded:")));
    assert.ok(!isDidWarded(ALICE.slice(0, 74)));
    assert.ok(!isDidWarded(ALICE + "0"));
    assert.ok(!isDidWarded(ALICE + "\n"));
    assert.ok(!isDidWarded(aliceOp[0].did));
    assert.ok(isActor(ALICE) && isActor(aliceOp[0].did));
    assert.ok(!isActor("did:warded:"));
    // Byte order: every did:key sorts before every did:warded (§4).
    assert.ok(aliceOp[0].did < ALICE && "did:key:z" + "z".repeat(47) < "did:warded:" + "0".repeat(64));
  });
});

// ---------------------------------------------------------------------------
describe("VerifyKeyEvents (RFC-0002 §6, §8)", () => {
  test("life cycle: VALID, one report (terminal, compromised alice-op-1)", () => {
    const r = verifyLog([I, R1, R2, R3]);
    assert.deepEqual(r, {
      verdict: "VALID",
      error: null,
      identities: [
        { identity: ALICE, tip: R3.id, sequence: 3, terminal: true, fork: null, compromised: [aliceOp[0].did] },
      ],
    });
    assert.equal(
      keyEventsResultToJson(r).slice(0, 60),
      '{"verdict":"VALID","error":null,"identities":[{"identity":"d',
    );
  });

  test("K8: resolution does not depend on the order of the elements", () => {
    const base = keyEventsResultToJson(verifyLog([I, R1, R2, R3, BI]));
    for (const order of [[R3, R2, R1, I, BI], [BI, R2, I, R3, R1], [R1, BI, R3, I, R2]]) {
      assert.equal(keyEventsResultToJson(verifyLog(order)), base);
    }
  });

  test("an empty log is VALID with no report", () => {
    assert.deepEqual(verifyLog([]), { verdict: "VALID", error: null, identities: [] });
  });

  test("a gap: INDETERMINATE E_KEL_MISSING; the report stops before it", () => {
    const r = verifyLog([I, R2]);
    assert.equal(r.verdict, "INDETERMINATE");
    assert.equal(r.error, "E_KEL_MISSING");
    assert.deepEqual(r.identities, [{ identity: ALICE, tip: I.id, sequence: 0, terminal: false, fork: null, compromised: [] }]);
    // A rotation without any inception: still E_KEL_MISSING, no report.
    assert.deepEqual(verifyLog([R1]), { verdict: "INDETERMINATE", error: "E_KEL_MISSING", identities: [] });
  });

  test("a fork: INDETERMINATE E_KEL_DUPLICITY, fork at the children's sequence, tip the parent", () => {
    const R1b = makeRotation(I, { nonce: "AAAAAAAAAAAAAAAAAAAAAA", key: aliceOp[3], rot: rot(10, 11, 12), signers: [...rot(2, 3), aliceOp[3]] });
    const r = verifyLog([I, R1, R1b]);
    assert.equal(r.verdict, "INDETERMINATE");
    assert.equal(r.error, "E_KEL_DUPLICITY");
    assert.deepEqual(r.identities, [{ identity: ALICE, tip: I.id, sequence: 0, terminal: false, fork: 1, compromised: [] }]);
    // A gap and a fork: the gap is reported first.
    const r3 = makeRotation(R2, { nonce: "BBBBBBBBBBBBBBBBBBBBBA", key: aliceOp[3], rot: rot(10), threshold: 1, signers: [...rot(7, 8), aliceOp[3]] });
    assert.equal(verifyLog([I, R1, R1b, r3]).error, "E_KEL_MISSING");
  });

  test("K7: an inception signed by another key, or committing to its own op key", () => {
    const twoSigners = makeInception(aliceOp[0], rot(1, 2, 3), 2, "CCCCCCCCCCCCCCCCCCCCCA", { signers: [aliceOp[0], aliceRot[0]!] });
    assert.equal(verifyLog([twoSigners]).error, "E_KEL_AUTHORITY");
    const otherSigner = makeInception(aliceOp[0], rot(1, 2, 3), 2, "CCCCCCCCCCCCCCCCCCCCCA", { signers: [aliceRot[0]!] });
    assert.equal(verifyLog([otherSigner]).error, "E_KEL_AUTHORITY");
    const self = makeInception(aliceOp[0], [aliceOp[0], ...rot(1)], 1, "CCCCCCCCCCCCCCCCCCCCCA");
    assert.equal(verifyLog([self]).error, "E_KEL");
  });

  test("K9 clause 2 rule 4: a former op key never signs a later rotation as a rotation key", () => {
    // Rotation 1 commits to alice-op-1 again as a rotation key; rotation 2
    // reveals it: the threshold is met, but alice-op-1 is the key of the
    // inception, an ancestor (ADR-0009, confirmation 7).
    const r1 = makeRotation(I, {
      nonce: "DDDDDDDDDDDDDDDDDDDDDA",
      key: aliceOp[1],
      rot: [aliceOp[0], ...rot(4, 5)],
      signers: [...rot(1, 2), aliceOp[1]],
    });
    const r2 = makeRotation(r1, { nonce: "EEEEEEEEEEEEEEEEEEEEEA", key: aliceOp[2], rot: rot(7, 8), signers: [aliceOp[0], aliceRot[3]!, aliceOp[2]] });
    assert.equal(verifyLog([I, r1]).verdict, "VALID");
    assert.equal(verifyLog([I, r1, r2]).error, "E_KEL_AUTHORITY");
  });

  test("K9 clause 3, no promotion: keys/promotion and keys/promotion-thief-fork", () => {
    assert.deepEqual([PROMO_I.id, PROMO_R1.id, PROMO_R2.id, PROMO_THIEF.id], [
      "sha256:22087ecc61bef24e3c4ed6404e89c0c2523786ee85e0e1812609867be6d0c463",
      "sha256:64f2c6cfe2e2b879de761eb876be7224231bc09c4d54f99b512c763f110f8d22",
      "sha256:0d5201028a59dfc82f16c7de4264f856a770cd9933a55f105175e7add2a5aa8f",
      "sha256:beda7e596e106f1b925a49adf3bb56fe9a72a4974a5a088b8d7528fa06c57368",
    ]);
    assert.equal(verifyLog([PROMO_I, PROMO_R1]).verdict, "VALID");
    // Clause 2 accepts rotation 2 (rule 2 looks only at the parent's
    // commitments, rule 4 only at the op keys of Anc(R)); clause 3 rejects
    // it: the inception, an ancestor other than the parent, committed it.
    assert.deepEqual(verifyLog([PROMO_I, PROMO_R1, PROMO_R2]), { verdict: "INVALID", error: "E_KEL", identities: null });
    // The thief's rotation passes K9 on its own (alice-rot-2 is the op key
    // of no ancestor of it); the promotion fails whichever is listed first.
    assert.equal(verifyLog([PROMO_I, PROMO_R1, PROMO_THIEF, PROMO_R2]).error, "E_KEL");
    assert.equal(verifyLog([PROMO_I, PROMO_R1, PROMO_R2, PROMO_THIEF]).error, "E_KEL");
    // Without the promotion, alice-rot-2 is only a rotation key of the
    // inception, and the two rotations 1 are a fork made by its holders.
    assert.deepEqual(verifyLog([PROMO_I, PROMO_R1, PROMO_THIEF]), {
      verdict: "INDETERMINATE",
      error: "E_KEL_DUPLICITY",
      identities: [
        { identity: PROMO_I.identity, tip: PROMO_I.id, sequence: 0, terminal: false, fork: 1, compromised: [aliceOp[0].did] },
      ],
    });
  });

  test("K9 clause 3, no promotion: any event of Anc(R), revealed or not; the parent's is rule 2", () => {
    // keys/k9-promotion-non-parent-ancestor and keys/k9-promotion-never-revealed:
    // alice-w's inception and rotation 1, a soft rotation 2 signed by
    // alice-rot-4 and alice-rot-5, then a rotation 3 signed by alice-rot-7,
    // alice-rot-8 and its new op key.
    const r2 = makeRotation(R1, { nonce: "4zq-gQhBzddBlkZUJIp1vw", key: aliceOp[2], rot: rot(7, 8, 9), signers: [...rot(4, 5), aliceOp[2]] });
    const r3 = (key: TestKey, nonce: string): KeyEvent =>
      makeRotation(r2, { nonce, key, rot: rot(10, 11, 12), signers: [...rot(7, 8), key] });
    const revealedByParent = r3(aliceRot[3]!, "T42H7oKx5LLDa1d9X-ReHw"); // rotation 1 committed alice-rot-4, rotation 2 revealed it
    const neverRevealed = r3(aliceRot[2]!, "Y9_LehM9I4wFVEnBhox_Kw"); // the inception committed alice-rot-3
    assert.deepEqual([r2.id, revealedByParent.id, neverRevealed.id], [
      "sha256:4597d7edb92a46ecdb1ebf25f379f315e954f6615d101194fdf41faf1c86033f",
      "sha256:ef2cadcdbe288b3966224199b81e2d29e9fabe6c1d964099160e1309fda6dc03",
      "sha256:774eb86062bf0330ed0e90b658b89e0acb244aaa9d886ca9644e2c5eee4967a0",
    ]);
    assert.equal(verifyLog([I, R1, r2]).verdict, "VALID");
    assert.deepEqual(verifyLog([I, R1, r2, revealedByParent]), { verdict: "INVALID", error: "E_KEL", identities: null });
    assert.deepEqual(verifyLog([I, R1, r2, neverRevealed]), { verdict: "INVALID", error: "E_KEL", identities: null });
    // Committed by the grandparent and never revealed (alice-rot-6).
    assert.equal(verifyLog([I, R1, r2, r3(aliceRot[5]!, "PPPPPPPPPPPPPPPPPPPPPA")]).error, "E_KEL");
    // Committed by the parent: the new op key signs, so it is a revealed
    // rotation key of the parent (clause 2, rule 2).
    assert.equal(verifyLog([I, R1, r2, r3(aliceRot[8]!, "QQQQQQQQQQQQQQQQQQQQQA")]).error, "E_KEL_AUTHORITY");
    // A fresh op key and a kept one are accepted.
    assert.equal(verifyLog([I, R1, r2, r3(aliceOp[3], "RRRRRRRRRRRRRRRRRRRRRA")]).verdict, "VALID");
    assert.equal(verifyLog([I, R1, r2, r3(aliceOp[2], "SSSSSSSSSSSSSSSSSSSSSA")]).verdict, "VALID");
    // K9 follows array order: the promotion listed first fails first.
    assert.equal(verifyLog([revealedByParent, r2, R1, I]).error, "E_KEL");
  });

  test("no promotion covers Anc(R) only: a commitment made on another branch of a fork", () => {
    // The rotation keys of the inception fork alice-w at sequence 1; branch B
    // commits to alice-rot-10 with threshold 1. Branch A names alice-rot-10
    // as an op key (no event of its Anc committed it), and a holder of that
    // key signs a rotation 2 of branch B that declares alice-op-1 (rule 4
    // sees only the op keys of branch B). Every rotation passes K9, and the
    // fork makes the log INDETERMINATE (RFC-0002 §5.7, §10, Op key theft).
    const b1 = makeRotation(I, { nonce: "TTTTTTTTTTTTTTTTTTTTTA", key: aliceOp[3], rot: rot(10, 11), threshold: 1, signers: [...rot(2, 3), aliceOp[3]] });
    const a2 = makeRotation(R1, { nonce: "UUUUUUUUUUUUUUUUUUUUUA", key: aliceRot[9]!, rot: rot(7, 8), signers: [...rot(4, 5), aliceRot[9]!] });
    const b2 = makeRotation(b1, {
      nonce: "VVVVVVVVVVVVVVVVVVVVVA",
      key: malloryOp,
      rot: [testKey("mallory-rot-1")],
      threshold: 1,
      compromised: [aliceOp[0].did],
      signers: [aliceRot[9]!, malloryOp],
    });
    for (const events of [[I, R1, b1, a2, b2], [I, R1, b1, b2, a2]]) {
      assert.deepEqual(verifyLog(events), {
        verdict: "INDETERMINATE",
        error: "E_KEL_DUPLICITY",
        identities: [{ identity: ALICE, tip: I.id, sequence: 0, terminal: false, fork: 1, compromised: [aliceOp[0].did] }],
      });
    }
  });

  test("no promotion skips an ancestor without `next` (a terminal rotation not yet seen by clause 1)", () => {
    // x5 is listed before its parent x4, a rotation of terminal rotation 3:
    // K9 examines x5 first, with R3 in Anc(x5), then x4 fails clause 1.
    const x4 = makeRotation(R3, { nonce: "WWWWWWWWWWWWWWWWWWWWWA", key: aliceOp[3], rot: rot(10, 11), signers: [aliceOp[3]] });
    const x5 = makeRotation(x4, { nonce: "XXXXXXXXXXXXXXXXXXXXXA", key: malloryOp, rot: rot(12), threshold: 1, signers: [...rot(10, 11), malloryOp] });
    assert.equal(verifyLog([I, R1, R2, R3, x5, x4]).error, "E_KEL");
    assert.equal(verifyLog([I, R1, R2, R3, x4, x5]).error, "E_KEL");
  });

  test("K9: the three clauses of one rotation before the next, in array order", () => {
    // Below the threshold (clause 2) and a wrong sequence (clause 1).
    const weak = makeRotation(I, { nonce: "FFFFFFFFFFFFFFFFFFFFFA", key: aliceOp[1], rot: rot(4, 5), signers: [...rot(1), aliceOp[1]] });
    const badSeq = makeRotation(I, {
      nonce: "GGGGGGGGGGGGGGGGGGGGGA",
      key: aliceOp[3],
      rot: rot(4, 5),
      signers: [...rot(2, 3), aliceOp[3]],
      over: { sequence: 2 },
    });
    assert.equal(verifyLog([I, weak, badSeq]).error, "E_KEL_AUTHORITY");
    assert.equal(verifyLog([I, badSeq, weak]).error, "E_KEL");
    // Clause 3: declaring a key that is not an ancestor's op key.
    const notAncestor = makeRotation(I, {
      nonce: "HHHHHHHHHHHHHHHHHHHHHA",
      key: aliceOp[1],
      rot: rot(4, 5),
      compromised: [aliceOp[3].did],
      signers: [...rot(1, 2), aliceOp[1]],
    });
    assert.equal(verifyLog([I, notAncestor]).error, "E_KEL");
    // After a terminal rotation (clause 1).
    const afterTerminal = makeRotation(R3, { nonce: "IIIIIIIIIIIIIIIIIIIIIA", key: aliceOp[3], rot: rot(10), threshold: 1, signers: [...rot(7, 8), aliceOp[3]] });
    assert.equal(verifyLog([I, R1, R2, R3, afterTerminal]).error, "E_KEL");
  });

  test("pending notes: every K1 note before every K4 note, in any array order", () => {
    const reserved = { payload: { type: "warded.key-event.v2", anything: [1] }, signatures: "not checked" };
    const algX = signKeyEvent(BI.payload, [bobOp[0]], { alg: "X" });
    for (const events of [[reserved, algX], [algX, reserved]]) {
      const r = verifyLog(events);
      assert.equal(r.verdict, "INDETERMINATE");
      assert.equal(r.error, "E_UNSUPPORTED_KEY_EVENT");
      assert.deepEqual(r.identities, []);
    }
    // An element of a reserved type has no event_id (K3 skipped); one noted at K4 has one.
    assert.equal(verifyLog([reserved, reserved]).error, "E_UNSUPPORTED_KEY_EVENT");
    assert.equal(verifyLog([algX, algX]).error, "E_DUPLICATE_KEY_EVENT");
    assert.equal(verifyLog([algX, BI]).error, "E_DUPLICATE_KEY_EVENT");
    // A type that is neither the key event type nor reserved is E_SCHEMA.
    const other = { payload: { ...BI.payload, type: "warded.key-event-log" }, signatures: BI.signatures };
    assert.equal(verifyLog([other]).error, "E_SCHEMA");
  });

  test("K5 checks every encoding before K6 verifies any", () => {
    const forged = { payload: R1.payload, signatures: R1.signatures.map((s, i) => (i === 0 ? { ...s, value: R2.signatures[0]!.value } : s)) };
    assert.equal(verifyLog([I, forged]).error, "E_SIGNATURE");
    const badEncoding = { payload: R1.payload, signatures: forged.signatures.map((s, i) => (i === 1 ? { ...s, value: "AAAA" } : s)) };
    assert.equal(verifyLog([I, badEncoding]).error, "E_SIGNATURE_ENCODING");
  });

  test("L1 and the container: closed object, no `spec`, at most 256 events", () => {
    const bad: Plain[] = [
      { type: "warded.key-event-log" },
      { type: "warded.key-event-log", key_events: [], spec: SPEC },
      { type: "warded.key-event-log", key_events: null },
      { type: "warded.bundle", key_events: [] },
      { type: "warded.key-event-log", key_events: new Array(257).fill(BI) },
      [],
    ];
    for (const b of bad) assert.equal(verifyKeyEvents(bytesOf(b)).error, "E_SCHEMA");
    assert.equal(verifyKeyEvents(utf8Encode("{")).error, "E_JSON");
    assert.equal(verifyKeyEvents(utf8Encode("{")).identities, null);
  });
});

// ---------------------------------------------------------------------------
describe("KeyState and InChain (RFC-0002 §7.1, §7.3)", () => {
  const s = "sha256:" + "5e".repeat(32);
  const ks = (log: KeyLog, X: string, k: TestKey, sealValue = s): string => {
    const r = log.keyState(X, k.did, () => sealValue);
    return r.ok ? "ok(" + r.basis + ")" : r.code;
  };

  test("KS1–KS6 on the life cycle", () => {
    const full = keyRun([I, R1, R2]);
    assert.equal(ks(keyRun([]), ALICE, aliceOp[0]), "E_KEL_MISSING"); // KS1
    assert.equal(ks(keyRun([I, R2]), ALICE, aliceOp[0]), "E_KEL_MISSING"); // KS2
    assert.equal(ks(full, ALICE, malloryOp), "E_KEY_UNKNOWN"); // KS3
    assert.equal(ks(full, ALICE, aliceRot[0]!), "E_KEY_UNKNOWN"); // a rotation key is not an op key
    assert.equal(ks(full, ALICE, aliceOp[0]), "E_KEY_COMPROMISED"); // KS5
    assert.equal(ks(full, ALICE, aliceOp[1]), "ok(superseded)"); // KS6
    assert.equal(ks(full, ALICE, aliceOp[2]), "ok(current)");
    // A terminal tip: no current key, every op key superseded (§9.6).
    assert.equal(ks(keyRun([I, R1, R2, R3]), ALICE, aliceOp[2]), "ok(superseded)");
    // A did:key is never judged: as an X it has no key events.
    assert.equal(ks(full, aliceOp[2].did, aliceOp[2]), "E_KEL_MISSING");
  });

  test("KS5: sealed in a rotation of the prefix", () => {
    const sealed = keyRun([I, R1, hardRotation([s])]);
    assert.equal(ks(sealed, ALICE, aliceOp[0]), "ok(sealed)");
    assert.equal(ks(sealed, ALICE, aliceOp[0], "sha256:" + "00".repeat(32)), "E_KEY_COMPROMISED");
  });

  test("forks (KS4, and the overlap table of §7.1)", () => {
    // Fork at sequence 2: branch A declares alice-op-1 and seals s; branch B
    // introduces alice-op-4.
    const A = hardRotation([s]);
    const B = makeRotation(R1, { nonce: "JJJJJJJJJJJJJJJJJJJJJA", key: aliceOp[3], rot: rot(10, 11), signers: [...rot(5, 6), aliceOp[3]] });
    const forked = keyRun([I, R1, A, B]);
    assert.equal(ks(forked, ALICE, malloryOp), "E_KEY_UNKNOWN"); // a fork, and k unknown → KS3
    assert.equal(ks(forked, ALICE, aliceOp[3]), "E_KEL_DUPLICITY"); // introduced after the fork
    assert.equal(ks(forked, ALICE, aliceOp[2]), "E_KEL_DUPLICITY");
    assert.equal(ks(forked, ALICE, aliceOp[1]), "ok(superseded)"); // introduced before, never declared
    // Introduced before, declared on a branch: seals after the fork are ignored.
    assert.equal(ks(forked, ALICE, aliceOp[0]), "E_KEY_COMPROMISED");
    assert.deepEqual(forked.report(ALICE), {
      identity: ALICE,
      tip: R1.id,
      sequence: 1,
      terminal: false,
      fork: 2,
      compromised: [aliceOp[0].did],
    });
    // A gap and a declared key: KS2 first.
    const r3 = makeRotation(A, { nonce: "KKKKKKKKKKKKKKKKKKKKKA", key: aliceOp[3], rot: rot(10), threshold: 1, signers: [...rot(7, 8), aliceOp[3]] });
    assert.equal(ks(keyRun([I, R1, r3]), ALICE, aliceOp[0]), "E_KEL_MISSING");
  });

  test("InChain holds for every op key of a resolved chain, on every branch", () => {
    const log = keyRun([I, R1, R2]);
    assert.ok(log.inChain(ALICE, aliceOp[0].did) && log.inChain(ALICE, aliceOp[2].did));
    assert.ok(!log.inChain(ALICE, malloryOp.did) && !log.inChain(ALICE, aliceRot[0]!.did));
    assert.ok(!log.inChain(BOB, bobOp[0].did));
    assert.ok(keyRun([I, R1, R2, R3]).inChain(ALICE, aliceOp[1].did));
  });

  test("judged actors and distinct key_basis triples, sorted", () => {
    const log = keyRun([I, R1, hardRotation([s]), BI]);
    ks(log, BOB, bobOp[0]);
    ks(log, ALICE, aliceOp[1]);
    ks(log, ALICE, aliceOp[1]);
    ks(log, ALICE, aliceOp[0]);
    ks(log, ALICE, malloryOp);
    const NOBODY = "did:warded:" + "0".repeat(64);
    ks(log, NOBODY, malloryOp);
    assert.deepEqual(log.keyBasis(), [
      { actor: ALICE, key: aliceOp[0].did, basis: "sealed" },
      { actor: ALICE, key: aliceOp[1].did, basis: "superseded" },
    ].sort((a, b) => (a.key < b.key ? -1 : 1)));
    assert.deepEqual(log.judgedReports().map((r) => r.identity), [ALICE, BOB, NOBODY].sort());
    assert.deepEqual(log.report(NOBODY), { identity: NOBODY, tip: null, sequence: null, terminal: null, fork: null, compromised: [] });
  });
});

// ---------------------------------------------------------------------------
// RFC-0004 with did:warded actors.

const agW = makeAgreementOf([
  { actor: ALICE, role: "resource-owner" },
  { actor: BOB, role: "counterparty" },
]);
const AIDW = agreementVersionId(agW);
const cBob = makeConsentOf(agW, BOB, "counterparty", bobOp[0]);
const KEL = [I, R1, R2, BI];

/** A bundle for `agW` (or `agreement`); `keyEvents` null omits the member. */
function wBundle(
  consents: Plain[],
  keyEvents: Plain[] | null = KEL,
  delegations?: Plain[],
  revocations?: Plain[],
  agreement: Plain = agW,
): { [k: string]: Plain } {
  const b = makeBundle(agreement, consents, delegations, revocations);
  if (keyEvents !== null) b.key_events = keyEvents;
  return b;
}

function run(b: Plain, at = AT): Result {
  return verifyBundle(bytesOf(b), at);
}

function expectError(r: Result, verdict: string, error: string | null): void {
  assert.equal(r.verdict, verdict, resultToJson(r));
  assert.equal(r.error, error, resultToJson(r));
}

const report = (X: string, log: Plain[] = KEL): unknown => keyRun(log).report(X);

/** A root delegation alice-w → audience, signed by `signer`. */
function aliceRoot(signer: TestKey, audience: TestKey = agentA, over: { [k: string]: Plain | undefined } = {}): Link {
  return makeDelegationOf(ALICE, signer, audience, { agreements: [AIDW], ...over });
}

describe("RFC-0004 with did:warded participants (C6, C9a, §9.3)", () => {
  test("self-signed consents with current keys: VALID, key_revocation unchecked, reports", () => {
    const r = run(wBundle([makeConsentOf(agW, ALICE, "resource-owner", aliceOp[2]), cBob]));
    assert.deepEqual(JSON.parse(resultToJson(r)), {
      verdict: "VALID",
      error: null,
      agreement_id: AIDW,
      version_id: AIDW,
      lineage: [],
      depends_on: [],
      state: "ACCEPTED",
      missing_consents: [],
      window: "WITHIN_VALIDITY",
      key_revocation: "unchecked",
      identities: [report(ALICE), report(BOB)].sort((a, b) => ((a as { identity: string }).identity < (b as { identity: string }).identity ? -1 : 1)),
      key_basis: [],
      key_freshness: [],
      key_snapshots: [],
      delegation_revocation: "none",
      authority: [],
      dependency_check: "unsupported",
      supersession: "unchecked",
    });
  });

  test("a superseded key counts and is listed in key_basis", () => {
    const r = run(wBundle([makeConsentOf(agW, ALICE, "resource-owner", aliceOp[1]), cBob]));
    expectError(r, "VALID", null);
    assert.deepEqual(r.key_basis, [{ actor: ALICE, key: aliceOp[1].did, basis: "superseded" }]);
  });

  test("a compromised key: E_KEY_COMPROMISED, the consent is not counted; sealed, it counts", () => {
    const c = makeConsentOf(agW, ALICE, "resource-owner", aliceOp[0]);
    const r = run(wBundle([c, cBob]));
    expectError(r, "INDETERMINATE", "E_KEY_COMPROMISED");
    assert.equal(r.state, "PROPOSED");
    assert.deepEqual(r.missing_consents, [ALICE]);
    assert.equal(r.key_revocation, "unchecked"); // relied on: bob-w only
    const sealed = run(wBundle([c, cBob], [I, R1, hardRotation([seal(TAG_CONSENT, toJson(c.payload) as JsonObject)]), BI]));
    expectError(sealed, "VALID", null);
    assert.deepEqual(sealed.key_basis, [{ actor: ALICE, key: aliceOp[0].did, basis: "sealed" }]);
    // A seal of another statement does not help.
    const other = run(wBundle([c, cBob], [I, R1, hardRotation([seal(TAG_DELEGATION, toJson(c.payload) as JsonObject)]), BI]));
    expectError(other, "INDETERMINATE", "E_KEY_COMPROMISED");
  });

  test("unknown key, missing key events, gap", () => {
    expectError(run(wBundle([makeConsentOf(agW, ALICE, "resource-owner", malloryOp), cBob])), "INDETERMINATE", "E_KEY_UNKNOWN");
    const none = run(wBundle([makeConsentOf(agW, ALICE, "resource-owner", aliceOp[0]), cBob], null));
    expectError(none, "INDETERMINATE", "E_KEL_MISSING");
    assert.deepEqual(none.identities, [
      { identity: ALICE, tip: null, sequence: null, terminal: null, fork: null, compromised: [] },
      { identity: BOB, tip: null, sequence: null, terminal: null, fork: null, compromised: [] },
    ].sort((a, b) => (a.identity < b.identity ? -1 : 1)));
    expectError(run(wBundle([makeConsentOf(agW, ALICE, "resource-owner", aliceOp[2]), cBob], [I, R2, BI])), "INDETERMINATE", "E_KEL_MISSING");
  });

  test("no promotion: the thief of a promoted op key cannot repudiate a genuine consent", () => {
    // agreement/kel-promotion and agreement/kel-promotion-thief-fork, with
    // bob-w instead of bob: the consent of the keys/promotion identity is
    // signed by its inception op key alice-op-1.
    const PROMO = PROMO_I.identity;
    const ag = makeAgreementOf([
      { actor: PROMO, role: "resource-owner" },
      { actor: BOB, role: "counterparty" },
    ]);
    const consents = [makeConsentOf(ag, PROMO, "resource-owner", aliceOp[0]), makeConsentOf(ag, BOB, "counterparty", bobOp[0])];
    const bundle = (events: Plain[]): Result => run(wBundle(consents, [...events, BI], undefined, undefined, ag));
    const before = bundle([PROMO_I, PROMO_R1]);
    expectError(before, "VALID", null);
    assert.deepEqual(before.key_basis, [{ actor: PROMO, key: aliceOp[0].did, basis: "superseded" }]);
    for (const events of [[PROMO_I, PROMO_R1, PROMO_R2], [PROMO_I, PROMO_R1, PROMO_THIEF, PROMO_R2]]) {
      const r = bundle(events);
      expectError(r, "INVALID", "E_KEL");
      assert.equal(r.identities, null);
    }
    // Without the promotion, the fork that the holders of the inception's
    // rotation keys made declares alice-op-1, introduced before the fork:
    // E_KEY_COMPROMISED (KS5).
    expectError(bundle([PROMO_I, PROMO_R1, PROMO_THIEF]), "INDETERMINATE", "E_KEY_COMPROMISED");
  });

  test("key_revocation is unsupported with a did:key counted participant or no counted consent", () => {
    const mixed = makeAgreementOf([
      { actor: ALICE, role: "resource-owner" },
      { actor: charlie.did, role: "counterparty" },
    ]);
    const r = run(wBundle([makeConsentOf(mixed, ALICE, "resource-owner", aliceOp[2]), makeConsentOf(mixed, charlie.did, "counterparty", charlie)], KEL, undefined, undefined, mixed));
    expectError(r, "VALID", null);
    assert.equal(r.key_revocation, "unsupported");
    // Only the did:warded consent counted: unchecked.
    const onlyWarded = run(wBundle([makeConsentOf(mixed, ALICE, "resource-owner", aliceOp[2])], KEL, undefined, undefined, mixed));
    expectError(onlyWarded, "INDETERMINATE", "E_CONSENT_MISSING");
    assert.equal(onlyWarded.key_revocation, "unchecked");
    const nothing = run(wBundle([]));
    assert.equal(nothing.key_revocation, "unsupported");
    assert.deepEqual(nothing.identities, []); // KeyState never called
    assert.deepEqual(nothing.key_basis, []);
    assert.deepEqual(nothing.key_freshness, []);
  });

  test("C6: the signing key of a did:warded participant satisfies rules 5–6", () => {
    const bad = didKeyFromPublicKey(hex("ff".repeat(31) + "7f"));
    const c = makeConsentOf(agW, ALICE, "resource-owner", aliceOp[2]);
    const forged = { ...c, signature: { ...c.signature, key: bad } };
    expectError(run(wBundle([forged, cBob])), "INVALID", "E_KEY");
    // A did:warded signature.key is E_SCHEMA (C1).
    expectError(run(wBundle([{ ...c, signature: { ...c.signature, key: ALICE } }, cBob])), "INVALID", "E_SCHEMA");
  });

  test("A1–A4: either form for actors and commitment authors; W1 violations are E_SCHEMA", () => {
    const withCommitment = makeAgreementOf(
      [
        { actor: ALICE, role: "resource-owner" },
        { actor: BOB, role: "counterparty" },
      ],
      { commitments: [{ id: "c1", by: BOB, text: "Bob answers." }] },
    );
    const r = run(wBundle([makeConsentOf(withCommitment, ALICE, "resource-owner", aliceOp[2]), makeConsentOf(withCommitment, BOB, "counterparty", bobOp[0])], KEL, undefined, undefined, withCommitment));
    expectError(r, "VALID", null);
    const upper = makeAgreementOf([
      { actor: ALICE.replace("b29c", "B29C"), role: "resource-owner" },
      { actor: BOB, role: "counterparty" },
    ]);
    expectError(run(wBundle([], KEL, undefined, undefined, upper)), "INVALID", "E_SCHEMA");
    const unknownAuthor = makeAgreementOf(
      [
        { actor: ALICE, role: "resource-owner" },
        { actor: BOB, role: "counterparty" },
      ],
      { commitments: [{ id: "c1", by: identityOf("sha256:" + "11".repeat(32)), text: "x" }] },
    );
    expectError(run(wBundle([], KEL, undefined, undefined, unknownAuthor)), "INVALID", "E_UNKNOWN_PARTICIPANT");
  });

  test("B2: key_events is an array of at most 256 elements", () => {
    expectError(run(wBundle([cBob], new Array(257).fill(BI))), "INVALID", "E_SCHEMA");
    expectError(run({ ...wBundle([cBob]), key_events: null }), "INVALID", "E_SCHEMA");
    expectError(run({ ...wBundle([cBob]), key_events: BI }), "INVALID", "E_SCHEMA");
    // 256 elements are read (the copies then fail K3).
    expectError(run(wBundle([cBob], new Array(256).fill(BI))), "INVALID", "E_DUPLICATE_KEY_EVENT");
  });

  test("step order: A1–A8, then K1–K9, then D1; K notes after A8, before D6", () => {
    const selfCommitting = makeInception(aliceOp[3], [aliceOp[3]], 1, "LLLLLLLLLLLLLLLLLLLLLA");
    // A K7 failure precedes a D1 failure.
    expectError(run(wBundle([cBob], [selfCommitting], [{ junk: 1 }])), "INVALID", "E_KEL");
    // An A4 failure precedes a K failure.
    const a4 = makeAgreementOf(
      [
        { actor: ALICE, role: "resource-owner" },
        { actor: BOB, role: "counterparty" },
      ],
      { commitments: [{ id: "c1", by: charlie.did, text: "x" }] },
    );
    expectError(run(wBundle([], [selfCommitting], undefined, undefined, a4)), "INVALID", "E_UNKNOWN_PARTICIPANT");
    // Notes: A8 first, then K1, then D6.
    const reserved = { payload: { type: "warded.key-event.v9" }, signatures: [] };
    const xLink = aliceRoot(aliceOp[2], agentA, {});
    const xDelegation = { ...xLink, signature: { ...xLink.signature, alg: "X" } };
    const r = run(wBundle([cBob], [...KEL, reserved], [xDelegation]));
    expectError(r, "INDETERMINATE", "E_UNSUPPORTED_KEY_EVENT");
    const majority = { ...agW, consent: { rule: "majority" } };
    expectError(run(wBundle([], [...KEL, reserved], undefined, undefined, majority)), "INDETERMINATE", "E_UNSUPPORTED_CONSENT_RULE");
  });

  test("halted and INVALID runs report null identities, key_basis and key_freshness", () => {
    const v2 = { ...agW, version: 2, base: AIDW };
    const halted = run(wBundle([], KEL, undefined, undefined, v2));
    expectError(halted, "INDETERMINATE", "E_LINEAGE_MISSING");
    assert.equal(halted.identities, null);
    assert.equal(halted.key_basis, null);
    assert.equal(halted.key_freshness, null);
    assert.equal(halted.key_revocation, "unsupported");
    const spec = run({ ...wBundle([cBob]), spec: "warded/0.5" });
    expectError(spec, "INDETERMINATE", "E_UNSUPPORTED_SPEC");
    assert.equal(spec.identities, null);
    const invalid = run(wBundle([cBob, cBob]));
    expectError(invalid, "INVALID", "E_DUPLICATE_CONSENT");
    assert.equal(invalid.identities, null);
    assert.equal(invalid.key_basis, null);
    assert.equal(invalid.key_freshness, null);
  });
});

describe("RFC-0003 with did:warded issuers (D2, D5, D9, S2, S4, S8, C10, C11, C14a)", () => {
  const fresh = (links: Link[], signer: TestKey = aliceOp[2], issuedAt = T9): Envelope =>
    makeStatusOf(ALICE, signer, issuedAt, links.map((l) => l.id));
  const delegated = (link: Link, signer: TestKey = agentA): Envelope =>
    makeConsentOf(agW, ALICE, "resource-owner", signer, { authority: link.id });

  test("a root issued by alice-w with its current key: counted, unchecked", () => {
    const root = aliceRoot(aliceOp[2]);
    const r = run(wBundle([delegated(root), cBob], KEL, [root], [fresh([root])]));
    expectError(r, "VALID", null);
    assert.equal(r.key_revocation, "unchecked"); // delegates are not relied-on actors
    assert.equal(r.delegation_revocation, "fresh");
    assert.deepEqual(r.authority, [{ participant: ALICE, signer: agentA.did, chain: [root.id], status_times: [T9] }]);
    assert.deepEqual(r.key_basis, []);
  });

  test("D9 records the key-state code; C10 notes it only when a chain reaches the delegation", () => {
    const stolen = aliceRoot(aliceOp[0]);
    const unused = run(wBundle([makeConsentOf(agW, ALICE, "resource-owner", aliceOp[2]), cBob], KEL, [stolen], []));
    expectError(unused, "VALID", null);
    assert.ok(unused.identities!.some((x) => x.identity === ALICE));
    const used = run(wBundle([delegated(stolen), cBob], KEL, [stolen], [fresh([stolen])]));
    expectError(used, "INDETERMINATE", "E_KEY_COMPROMISED");
    assert.deepEqual(used.missing_consents, [ALICE]);
    const stranger = aliceRoot(malloryOp);
    expectError(run(wBundle([delegated(stranger), cBob], KEL, [stranger], [fresh([stranger])])), "INDETERMINATE", "E_KEY_UNKNOWN");
    // Sealed: the delegation counts (the status giving freshness is signed by the current key).
    const sealedKel = [I, R1, hardRotation([seal(TAG_DELEGATION, toJson(stolen.payload) as JsonObject)]), BI];
    const sealed = run(wBundle([delegated(stolen), cBob], sealedKel, [stolen], [fresh([stolen])]));
    expectError(sealed, "VALID", null);
    assert.deepEqual(sealed.key_basis, [{ actor: ALICE, key: aliceOp[0].did, basis: "sealed" }]);
  });

  test("D5/S4 for a did:warded issuer: rules 5–6 on signature.key; did:key issuers unchanged", () => {
    const bad = didKeyFromPublicKey(hex("ff".repeat(31) + "7f"));
    const root = aliceRoot(aliceOp[2]);
    expectError(run(wBundle([cBob], KEL, [{ ...root, signature: { ...root.signature, key: bad } }])), "INVALID", "E_KEY");
    const st = fresh([root]);
    expectError(run(wBundle([cBob], KEL, [root], [{ ...st, signature: { ...st.signature, key: bad } }])), "INVALID", "E_KEY");
    const keyRoot = makeDelegationOf(charlie.did, agentA, agentB, { agreements: [AIDW] });
    expectError(run(wBundle([cBob], KEL, [keyRoot])), "INVALID", "E_SIGNER_MISMATCH");
  });

  test("D1: did:warded audience and signature.key are E_SCHEMA; did:warded counterparties are accepted", () => {
    const root = aliceRoot(aliceOp[2]);
    const wardedAudience = { ...root, payload: { ...root.payload, audience: BOB } };
    expectError(run(wBundle([cBob], KEL, [wardedAudience])), "INVALID", "E_SCHEMA");
    expectError(run(wBundle([cBob], KEL, [{ ...root, signature: { ...root.signature, key: ALICE } }])), "INVALID", "E_SCHEMA");
    const cp = makeDelegationOf(ALICE, aliceOp[2], agentA, { counterparties: [BOB] });
    expectError(run(wBundle([delegated(cp), cBob], KEL, [cp], [fresh([cp])])), "VALID", null);
    // A did:key counterparty never matches a did:warded participant (C13).
    const keyCp = makeDelegationOf(ALICE, aliceOp[2], agentA, { counterparties: [bobOp[0].did] });
    expectError(run(wBundle([delegated(keyCp), cBob], KEL, [keyCp], [fresh([keyCp])])), "INVALID", "E_SCOPE");
  });

  test("C11: a did:warded issuer below the root is E_AUTHORITY_CHAIN", () => {
    const root = aliceRoot(aliceOp[2], agentA, { delegate: 1 });
    const child = makeDelegationOf(ALICE, aliceOp[2], agentB, { agreements: [AIDW], parent: root.id });
    const r = run(wBundle([delegated(child, agentB), cBob], KEL, [root, child], [fresh([root, child])]));
    expectError(r, "INVALID", "E_AUTHORITY_CHAIN");
  });

  test("C14a: a link audience that is an op key of a did:warded participant is noted E_PARTY_KEY", () => {
    const toBobKey = aliceRoot(aliceOp[2], bobOp[0]);
    const r = run(wBundle([delegated(toBobKey, bobOp[0]), cBob], KEL, [toBobKey], [fresh([toBobKey])]));
    expectError(r, "INDETERMINATE", "E_PARTY_KEY");
    assert.deepEqual(r.missing_consents, [ALICE]);
    // Alice's own op key, current or former, as her delegate: also E_PARTY_KEY.
    const toOwnKey = aliceRoot(aliceOp[2], aliceOp[1]);
    expectError(run(wBundle([delegated(toOwnKey, aliceOp[1]), cBob], KEL, [toOwnKey], [fresh([toOwnKey])])), "INDETERMINATE", "E_PARTY_KEY");
    // C14 runs first: a revoked link is E_REVOKED.
    const revoking = makeStatusOf(ALICE, aliceOp[2], T9, [], [toBobKey.id]);
    expectError(run(wBundle([delegated(toBobKey, bobOp[0]), cBob], KEL, [toBobKey], [revoking])), "INVALID", "E_REVOKED");
  });

  test("S8 polarity: a status by a key that is not ok revokes only the delegations that key signed", () => {
    const current = aliceRoot(aliceOp[2]);
    const byOld = aliceRoot(aliceOp[0], agentA, { nonce: "AAECAwQFBgcICQoLDA0ODw" });
    // byOld counts only because it is sealed; the status by alice-op-1 is not.
    const sealedKel = [I, R1, hardRotation([seal(TAG_DELEGATION, toJson(byOld.payload) as JsonObject)]), BI];
    const oldStatus = (revoked: Link[]): Envelope => makeStatusOf(ALICE, aliceOp[0], T9, [], revoked.map((l) => l.id));
    // It revokes the delegation signed by alice-op-1, without a note.
    expectError(run(wBundle([delegated(byOld), cBob], sealedKel, [byOld], [fresh([byOld]), oldStatus([byOld])])), "INVALID", "E_REVOKED");
    // It does not revoke a delegation signed by another key, and adds no note.
    const r = run(wBundle([delegated(current), cBob], sealedKel, [current], [fresh([current]), oldStatus([current])]));
    expectError(r, "VALID", null);
    // A usable status (current key) revokes in full.
    expectError(run(wBundle([delegated(current), cBob], KEL, [current], [fresh([current]), makeStatusOf(ALICE, aliceOp[2], T9, [], [current.id])])), "INVALID", "E_REVOKED");
    // A stranger's key: noted, and its revocation is not applied.
    const strangerStatus = makeStatusOf(ALICE, malloryOp, T9, [], [current.id]);
    const s = run(wBundle([delegated(current), cBob], KEL, [current], [fresh([current]), strangerStatus]));
    expectError(s, "INDETERMINATE", "E_KEY_UNKNOWN");
    assert.equal(s.state, "ACCEPTED");
    assert.equal(s.window, null);
  });

  test("S8: a status that is not ok gives no freshness (E_REVOCATION_STALE), even with its key in the chain", () => {
    const current = aliceRoot(aliceOp[2]);
    const r = run(wBundle([delegated(current), cBob], KEL, [current], [fresh([current], aliceOp[0])]));
    expectError(r, "INDETERMINATE", "E_REVOCATION_STALE");
    // A superseded key that was never declared still gives freshness.
    expectError(run(wBundle([delegated(current), cBob], KEL, [current], [fresh([current], aliceOp[1])])), "VALID", null);
  });

  test("statuses unusable at S5 are not judged (no report for their issuer)", () => {
    const st = makeStatusOf(ALICE, aliceOp[2], T9, [], [], { alg: "X" });
    const r = run(wBundle([cBob], KEL, [], [st]));
    expectError(r, "INDETERMINATE", "E_UNSUPPORTED_ALG");
    assert.deepEqual(r.identities!.map((x) => x.identity), [BOB]);
  });
});

// ---------------------------------------------------------------------------
// RFC-0005 with did:warded actors.

type Obj = { [k: string]: Plain };
type Ev = Envelope & { readonly id: string };

const genesis: Obj = {
  type: "warded.negotiation",
  spec: SPEC,
  nonce: "q83vEjRWeJq8vN7wEjRWeA",
  created_at: "2026-12-08T10:10:00Z",
  title: "Rotatable founders",
  founders: [ALICE, BOB],
  admission: { policy: "member-invite" },
};
const NID = hashref(TAG_NEGOTIATION_ID, toJson(genesis));

function ev(actor: string, signer: TestKey, kind: string, prev: Ev[], extra: Obj = {}, opts: { alg?: string; at?: string } = {}): Ev {
  const payload: Obj = {
    type: "warded.negotiation-event",
    spec: SPEC,
    negotiation_id: NID,
    actor,
    kind,
    prev: prev.map((p) => p.id).sort(),
    signed_at: opts.at ?? "2026-12-08T10:20:00Z",
    ...extra,
  };
  const e = envelope(signer, payload, TAG_NEGOTIATION_EVENT, { alg: opts.alg }) as Ev;
  Object.defineProperty(e, "id", { value: hashref(TAG_NEGOTIATION_EVENT_ID, toJson(payload)), enumerable: false });
  return e;
}

/** A negotiation bundle; `keyEvents` null omits the member. */
function nbundle(events: Plain[], keyEvents: Plain[] | null = KEL, agreements?: Plain[], g: Plain = genesis): Obj {
  const b: Obj = { type: "warded.negotiation-bundle", spec: SPEC, negotiation: g, events };
  if (agreements !== undefined) b.agreements = agreements;
  if (keyEvents !== null) b.key_events = keyEvents;
  return b;
}

function nrun(b: Plain): NegotiationResult {
  return verifyNegotiation(bytesOf(b), AT);
}

describe("RFC-0005 with did:warded actors (V5, V9, G2, §11.3)", () => {
  const jA = ev(ALICE, aliceOp[2], "join", []);
  const jB = ev(BOB, bobOp[0], "join", []);
  const draft = makeBundle(agW, []);
  const p = ev(BOB, bobOp[0], "propose", [jA, jB], { agreement: AIDW });

  test("did:warded founders: VALID, key_revocation unchecked, outer reports", () => {
    const r = nrun(nbundle([jA, jB, p], KEL, [draft]));
    assert.equal(r.verdict, "VALID", String(r.error));
    assert.deepEqual(r.members, [ALICE, BOB].sort());
    assert.equal(r.key_revocation, "unchecked");
    assert.deepEqual(r.identities!.map((x) => x.identity), [ALICE, BOB].sort());
    assert.deepEqual(r.key_basis, []);
    // The embedded bundle has no key events of its own: the outer ones never
    // apply to it (§7.1, ADR-0009 confirmation 9).
    const result = r.candidates![0]!.result as { verdict: string; error: string; identities: unknown[] };
    assert.equal(result.verdict, "INDETERMINATE");
    assert.equal(result.error, "E_CONSENT_MISSING");
    assert.deepEqual(result.identities, []);
    const json = JSON.parse(negotiationResultToJson(r));
    assert.deepEqual(Object.keys(json).slice(10, 14), ["key_revocation", "identities", "key_basis", "key_snapshots"]);
  });

  test("an embedded candidate judges its own key events only", () => {
    const consents = [makeConsentOf(agW, ALICE, "resource-owner", aliceOp[2]), cBob];
    const without = nrun(nbundle([jA, jB, p], KEL, [makeBundle(agW, consents)]));
    assert.equal((without.candidates![0]!.result as { error: string }).error, "E_KEL_MISSING");
    assert.equal(without.candidates![0]!.status, "PENDING");
    const withOwn = nrun(nbundle([jA, jB, p], KEL, [{ ...makeBundle(agW, consents), key_events: KEL }]));
    assert.equal((withOwn.candidates![0]!.result as { verdict: string }).verdict, "VALID");
    assert.equal(withOwn.candidates![0]!.status, "ACCEPTED");
    assert.equal(withOwn.state, "RESOLVED");
  });

  test("a superseded key establishes the event and is listed in key_basis", () => {
    const old = ev(ALICE, aliceOp[1], "join", []);
    const r = nrun(nbundle([old, jB]));
    assert.equal(r.verdict, "VALID");
    assert.deepEqual(r.key_basis, [{ actor: ALICE, key: aliceOp[1].did, basis: "superseded" }]);
  });

  test("V9: an unestablished event is neither admitted nor inert; its descendants are judged on their own", () => {
    const stolenJoin = ev(ALICE, aliceOp[0], "join", []);
    const pB = ev(BOB, bobOp[0], "propose", [stolenJoin, jB], { agreement: AIDW });
    const r = nrun(nbundle([stolenJoin, jB, pB], KEL, [draft]));
    assert.equal(r.verdict, "INDETERMINATE");
    assert.equal(r.error, "E_KEY_COMPROMISED");
    assert.deepEqual(r.members, [BOB]);
    assert.deepEqual(r.inert, []);
    assert.deepEqual(r.heads, [pB.id]);
    assert.deepEqual(r.candidates!.map((c) => c.version_id), [AIDW]);
    assert.equal(r.key_revocation, "unchecked"); // bob-w's events are established
    // A propose by the unestablished actor's own later event is inert: not a member.
    const pA = ev(ALICE, aliceOp[2], "propose", [stolenJoin, jB], { agreement: AIDW });
    const r2 = nrun(nbundle([stolenJoin, jB, pA], KEL, [draft]));
    assert.deepEqual(r2.inert, [{ event: pA.id, code: "E_NOT_MEMBER" }]);
    assert.deepEqual(r2.candidates, []);
    // O3 accepts an element named only by the propose of an unestablished
    // event (well-formed); not a candidate, it is ignored.
    const pStolen = ev(ALICE, aliceOp[0], "propose", [jA, jB], { agreement: AIDW });
    const r3 = nrun(nbundle([jA, jB, pStolen], KEL, [draft]));
    assert.equal(r3.error, "E_KEY_COMPROMISED");
    assert.deepEqual(r3.ignored_agreements, [AIDW]);
  });

  test("V9 runs in event_id order: the first note does not depend on the array order", () => {
    const unknown = ev(ALICE, malloryOp, "join", []);
    const compromised = ev(ALICE, aliceOp[0], "join", [], {}, { at: "2026-12-08T10:21:00Z" });
    const first = unknown.id < compromised.id ? "E_KEY_UNKNOWN" : "E_KEY_COMPROMISED";
    for (const events of [[unknown, compromised, jB], [jB, compromised, unknown]]) {
      const r = nrun(nbundle(events));
      assert.equal(r.error, first);
    }
  });

  test("note order: K1, K4, V6, V9, G1", () => {
    const reserved = { payload: { type: "warded.key-event.x" }, signatures: [] };
    const algKey = signKeyEvent(makeInception(malloryOp, [testKey("mallory-rot-1")], 1, "MMMMMMMMMMMMMMMMMMMMMA").payload, [malloryOp], { alg: "X" });
    const algEvent = ev(BOB, bobOp[0], "join", [], {}, { alg: "X" });
    const unknown = ev(ALICE, malloryOp, "join", []);
    const orphan = ev(BOB, bobOp[0], "propose", [], { agreement: AIDW, prev: ["sha256:" + "77".repeat(32)] });
    const all = [algEvent, unknown, orphan];
    assert.equal(nrun(nbundle(all, [...KEL, algKey, reserved])).error, "E_UNSUPPORTED_KEY_EVENT");
    assert.equal(nrun(nbundle(all, [...KEL, algKey])).error, "E_UNSUPPORTED_ALG");
    assert.equal(nrun(nbundle([unknown, orphan, algEvent])).error, "E_UNSUPPORTED_ALG");
    assert.equal(nrun(nbundle([orphan, unknown])).error, "E_KEY_UNKNOWN");
    assert.equal(nrun(nbundle([orphan])).error, "E_EVENT_MISSING");
  });

  test("V1, V3, V5 and N1, N3 for did:warded actors, founders and invitees", () => {
    const bad = didKeyFromPublicKey(hex("ff".repeat(31) + "7f"));
    const forged = { ...jA, signature: { ...jA.signature, key: bad } };
    assert.equal(nrun(nbundle([forged])).error, "E_KEY");
    // A did:key actor still needs its own key: E_SIGNER_MISMATCH.
    const keyActor = ev(charlie.did, agentA, "join", []);
    assert.equal(nrun(nbundle([keyActor])).error, "E_SIGNER_MISMATCH");
    // A did:warded invitee is accepted; its join is judged at V9.
    const inv = ev(ALICE, aliceOp[2], "invite", [jA, jB, p], { invitee: identityOf("sha256:" + "33".repeat(32)), proposal: p.id });
    const r = nrun(nbundle([jA, jB, p, inv], KEL, [draft]));
    assert.equal(r.verdict, "VALID", String(r.error));
    // W1 violations are E_SCHEMA, for founders and actors alike.
    assert.equal(nrun(nbundle([], KEL, undefined, { ...genesis, founders: [ALICE.toUpperCase()] })).error, "E_SCHEMA");
    const upperActor = ev(ALICE.slice(0, 74), aliceOp[2], "join", []);
    assert.equal(nrun(nbundle([upperActor])).error, "E_SCHEMA");
  });

  test("B2 and halts: key_events bounds; null reports on INVALID and halted runs", () => {
    assert.equal(nrun(nbundle([jA], new Array(257).fill(BI))).error, "E_SCHEMA");
    assert.equal(nrun({ ...nbundle([jA]), key_events: null }).error, "E_SCHEMA");
    const halted = nrun(nbundle([jA], KEL, undefined, { ...genesis, admission: { policy: "unanimous-invite" } }));
    assert.equal(halted.error, "E_UNSUPPORTED_ADMISSION_POLICY");
    assert.equal(halted.identities, null);
    assert.equal(halted.key_basis, null);
    // N5 halts before K1–K9: a defective key event is not reached.
    const selfCommitting = makeInception(aliceOp[3], [aliceOp[3]], 1, "NNNNNNNNNNNNNNNNNNNNNA");
    assert.equal(nrun(nbundle([jA], [selfCommitting], undefined, { ...genesis, admission: { policy: "x" } })).error, "E_UNSUPPORTED_ADMISSION_POLICY");
    // K1–K9 run before V1.
    assert.equal(nrun(nbundle([{ junk: 1 }], [selfCommitting])).error, "E_KEL");
  });

  test("key_revocation: unsupported with an established did:key event or no established event", () => {
    const g = { ...genesis, founders: [ALICE, charlie.did] };
    const nid = hashref(TAG_NEGOTIATION_ID, toJson(g));
    const join = (actor: string, signer: TestKey): Ev => {
      const payload: Obj = { type: "warded.negotiation-event", spec: SPEC, negotiation_id: nid, actor, kind: "join", prev: [], signed_at: "2026-12-08T10:20:00Z" };
      const e = envelope(signer, payload, TAG_NEGOTIATION_EVENT) as Ev;
      Object.defineProperty(e, "id", { value: hashref(TAG_NEGOTIATION_EVENT_ID, toJson(payload)), enumerable: false });
      return e;
    };
    assert.equal(nrun(nbundle([join(ALICE, aliceOp[2]), join(charlie.did, charlie)], KEL, undefined, g)).key_revocation, "unsupported");
    assert.equal(nrun(nbundle([join(ALICE, aliceOp[2])], KEL, undefined, g)).key_revocation, "unchecked");
    assert.equal(nrun(nbundle([])).key_revocation, "unsupported");
    assert.equal(nrun(nbundle([ev(ALICE, malloryOp, "join", [])])).key_revocation, "unsupported");
  });
});

// ---------------------------------------------------------------------------
// Order invariance over the shared vectors: the order of `key_events` (and,
// in an RFC-0004 bundle, of `witness_checkpoints`, `delegations` and
// `revocations`) affects only which error or note is reported first
// (RFC-0002 §6, §8; RFC-0004 §7). Each bundle is verified with the supplied
// key history of its vector. witness.test.ts permutes the checkpoints alone.

const vectorRoot = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "..", "testvectors");
const vectorIndex = loadIndex(vectorRoot);

/** Deterministic Fisher–Yates shuffle (xorshift32). */
function shuffle<T>(xs: T[], seed: number): T[] {
  const out = xs.slice();
  let s = seed >>> 0 || 1;
  for (let i = out.length - 1; i > 0; i--) {
    s ^= s << 13;
    s >>>= 0;
    s ^= s >>> 17;
    s ^= s << 5;
    s >>>= 0;
    const j = s % (i + 1);
    [out[i], out[j]] = [out[j]!, out[i]!];
  }
  return out;
}

/** `m` with each listed array member shuffled; null if none has two elements. */
function permuted(m: JsonObject, members: string[], seed: number): Uint8Array | null {
  const out: JsonObject = new Map(m);
  let any = false;
  members.forEach((name, i) => {
    const v = m.get(name);
    if (Array.isArray(v) && v.length >= 2) {
      out.set(name, shuffle(v as JsonValue[], seed * 7919 + i * 104729));
      any = true;
    }
  });
  return any ? serialize(out) : null;
}

describe("order invariance over the shared vectors", () => {
  test("keys/: permuting key_events changes nothing but an INVALID result's error", () => {
    let checked = 0;
    for (const id of vectorIndex.keys) {
      const input = readFileSync(join(vectorRoot, id, "key-event-log.json"));
      const parsed = parse(input);
      if (!parsed.ok || !(parsed.value instanceof Map)) continue;
      const base = verifyKeyEvents(input);
      for (let seed = 1; seed <= 5; seed++) {
        const out = permuted(parsed.value, ["key_events"], seed);
        if (out === null) continue;
        const r = verifyKeyEvents(out);
        if (base.verdict === "INVALID") {
          assert.equal(r.verdict, "INVALID", `${id} seed ${seed}`);
          assert.equal(r.identities, null, id);
        } else {
          assert.equal(keyEventsResultToJson(r), keyEventsResultToJson(base), `${id} seed ${seed}`);
        }
        checked++;
      }
    }
    assert.ok(checked > 300, "checked " + checked);
  });

  test("agreement/: permuting key_events, witness_checkpoints, delegations and revocations changes only error", () => {
    let checked = 0;
    for (const id of vectorIndex.agreement) {
      const { input, at, history, usageError } = readBundleVector(vectorRoot, "agreement", id);
      const parsed = parse(input);
      if (usageError || !parsed.ok || !(parsed.value instanceof Map)) continue;
      if (!parsed.value.has("key_events") && history === undefined) continue;
      const base = verifyBundle(input, at, history);
      for (let seed = 1; seed <= 5; seed++) {
        const out = permuted(parsed.value, ["key_events", "delegations", "revocations", "witness_checkpoints"], seed);
        if (out === null) continue;
        const r = verifyBundle(out, at, history);
        assert.equal(r.verdict, base.verdict, `${id} seed ${seed}`);
        assert.equal(resultToJson({ ...r, error: null }), resultToJson({ ...base, error: null }), `${id} seed ${seed}`);
        checked++;
      }
    }
    assert.ok(checked > 100, "checked " + checked);
  });
});

/** Decodes ASCII test data (the es2023 lib has no TextDecoder). */
class TextDecoderLite {
  decode(b: Uint8Array): string {
    let s = "";
    for (const c of b) s += String.fromCharCode(c);
    return s;
  }
}
