// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

// Unit tests for agreement continuity (M6, warded/0.8, ADR-0011): the
// continuity set and its ranks (RFC-0004 §4.1), the two modes of step A1,
// the order rule of A7.2, carry-forwards (§10.2), statements labelled with
// the previous value (B1, C1, D1, S1; RFC-0007 QB1, Q1), RFC-0005
// `Structure` in continuity mode (§9.8.1) for candidates, subjects,
// resolutions (§10.4.2) and `amends_origin` (§12.4), and RFC-0007 QA over
// a carry-forward (§3, §8.7, §13). Everything is built and signed here
// with node:crypto Ed25519 keys; the frozen fixtures of
// testvectors/continuity/ are checked by vector-runner.ts.

import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { hashref } from "../src/canonical.ts";
import { didKeyFromPublicKey } from "../src/identity.ts";
import { TAG_NEGOTIATION_EVENT, TAG_NEGOTIATION_EVENT_ID, TAG_NEGOTIATION_ID, verifyNegotiation } from "../src/negotiation.ts";
import type { NegotiationResult } from "../src/negotiation.ts";
import { TAG_REQUEST, TAG_REQUEST_ARGS, verifyRequest, requestResultToJson } from "../src/request.ts";
import type { RequestResult } from "../src/request.ts";
import { TAG_REVOCATION_STATUS } from "../src/authority.ts";
import { CONTINUITY, SPEC, TAG_CONSENT, checkAgreement, continuityRank, resultToJson, verifyBundle } from "../src/verify.ts";
import type { Result } from "../src/verify.ts";
import {
  agreementVersionId,
  bytesOf,
  envelope,
  hex,
  makeAgreement,
  makeAgreementOf,
  makeBundle,
  makeConsent,
  makeDelegation,
  makeDelegationOf,
  makeStatus,
  testKey,
  toJson,
} from "./helpers.ts";
import type { Envelope, Link, Plain, TestKey } from "./helpers.ts";

const AT = "2026-12-08T12:00:00Z";
/** The previous value, the floor of the continuity set (RFC-0004 §4.1). */
const PREV = "warded/0.7";
const alice = testKey("alice");
const bob = testKey("bob");
const charlie = testKey("charlie");
const agentA = testKey("agent-a");
const KEYS = [alice, bob, charlie, agentA];
const SMALL_ORDER = didKeyFromPublicKey(hex("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"));

type Obj = { [k: string]: Plain };
type Part = { key: TestKey; role: string };

const sorted = (xs: string[]): string[] => [...xs].sort();
/** A syntactically valid `hashref` that names nothing. */
const H = (byte: string): string => "sha256:" + byte.repeat(32);

const AB: Part[] = [
  { key: alice, role: "resource-owner" },
  { key: bob, role: "counterparty" },
];
const AC: Part[] = [
  { key: alice, role: "resource-owner" },
  { key: charlie, role: "counterparty" },
];
const ABC: Part[] = [...AB, { key: charlie, role: "newcomer" }];

function keyOf(did: Plain | undefined): TestKey {
  const k = KEYS.find((x) => x.did === did);
  if (k === undefined) throw new Error("unknown test key " + String(did));
  return k;
}

/** `a` with `spec` replaced: its bytes, hence its `version_id`, change. */
function relabel(a: Obj, spec: Plain): Obj {
  return { ...a, spec };
}

/**
 * The next version of `prev` (`version` + 1, `base` = vid(prev)), labelled
 * `SPEC` unless `extra` says otherwise.
 */
function amend(prev: Obj, parts: Part[], extra: Obj = {}): Obj {
  const n = (prev.version as number) + 1;
  return makeAgreement(parts, { version: n, base: agreementVersionId(prev), title: `Calendar coordination v${n}`, ...extra });
}

/** Self-signed `SPEC` consents of every participant of `a`, carrying `agreementId`. */
function consentsOf(a: Obj, agreementId: string): Envelope[] {
  return (a.participants as Obj[]).map((p) => makeConsent(a, keyOf(p.actor), p.role as string, { agreementId }));
}

function bundle(a: Obj, lineage: Plain[] | undefined, consents: Plain[], delegations?: Plain[], revocations?: Plain[]): Obj {
  const b = makeBundle(a, consents, delegations, revocations);
  if (lineage !== undefined) b.lineage = lineage;
  return b;
}

function run(b: Plain, at = AT): Result {
  return verifyBundle(bytesOf(b), at);
}

function expectError(r: Result, verdict: string, error: string | null, msg = ""): void {
  assert.equal(r.verdict, verdict, `${msg} ${resultToJson(r)}`);
  assert.equal(r.error, error, `${msg} ${resultToJson(r)}`);
}

// F1-like: a `warded/0.7` version 1 between alice and bob, as released
// software could have stored it.
const f1 = makeAgreement(AB, { spec: PREV });
const F1 = agreementVersionId(f1);
// Its carry-forward CF: a `warded/0.8` version 2 over [f1], with a fresh
// nonce and `created_at` (RFC-0004 §10.2).
const cf = amend(f1, AB, { nonce: "CFCFCFCFCFCFCFCFCFCFCA", created_at: "2026-12-08T11:30:00Z" });
const CF = agreementVersionId(cf);
const cfBundle = bundle(cf, [f1], consentsOf(cf, F1));
// The original `warded/0.7` bundle of f1: every statement in it carries the
// previous value, so a `warded/0.8` verifier halts at B1.
const f1Original: Obj = {
  type: "warded.bundle",
  spec: PREV,
  agreement: f1,
  consents: (f1.participants as Obj[]).map((p) => {
    const c = makeConsent(f1, keyOf(p.actor), p.role as string);
    return envelope(keyOf(p.actor), { ...c.payload, spec: PREV }, TAG_CONSENT);
  }),
};

// ---------------------------------------------------------------------------
describe("continuity set and ranks (RFC-0004 §4.1)", () => {
  test("CONTINUITY is [warded/0.7, warded/0.8], ending with the version's own value", () => {
    assert.equal(SPEC, "warded/0.8");
    assert.deepEqual([...CONTINUITY], ["warded/0.7", "warded/0.8"]);
    assert.equal(CONTINUITY[CONTINUITY.length - 1], SPEC);
    assert.equal(continuityRank("warded/0.7"), 0);
    assert.equal(continuityRank("warded/0.8"), 1);
  });

  test("membership is exact string equality: near misses and non-strings are not members", () => {
    const near: Plain[] = ["warded/0.70", "warded/0.07", "Warded/0.7", "warded/0.7 ", " warded/0.7", "warded/0.6", "warded/0.9", "", "warded/0.8\u0000"];
    for (const s of near) assert.equal(continuityRank(toJson(s)), -1, JSON.stringify(s));
    for (const v of [7, 0.7, null, true, ["warded/0.7"], { spec: "warded/0.7" }] as Plain[]) assert.equal(continuityRank(toJson(v)), -1, JSON.stringify(v));
    assert.equal(continuityRank(undefined), -1);
  });
});

// ---------------------------------------------------------------------------
describe("the two modes of A1 (RFC-0004 §4.1)", () => {
  test("a warded/0.7 agreement passes A1–A5 in continuity mode only; current mode is the default", () => {
    const c = checkAgreement(toJson(f1), "continuity");
    assert.ok(c.ok);
    assert.equal(c.spec, PREV);
    assert.equal(c.rank, 0);
    assert.deepEqual(c.participants.map((p) => p.actor), [alice.did, bob.did]);
    assert.deepEqual(checkAgreement(toJson(f1), "current"), { ok: false, code: "E_SCHEMA" });
    assert.deepEqual(checkAgreement(toJson(f1)), { ok: false, code: "E_SCHEMA" });
  });

  test("a warded/0.8 agreement passes both modes with rank 1 (continuity mode is a superset)", () => {
    for (const mode of ["current", "continuity"] as const) {
      const c = checkAgreement(toJson(cf), mode);
      assert.ok(c.ok, mode);
      assert.equal(c.rank, 1);
    }
  });

  test("labels outside the set fail A1 in both modes", () => {
    for (const s of ["warded/0.70", "Warded/0.7", "warded/0.7 ", "warded/0.6", "warded/0.9", "", 7, null] as Plain[]) {
      for (const mode of ["current", "continuity"] as const) {
        assert.deepEqual(checkAgreement(toJson(relabel(f1, s)), mode), { ok: false, code: "E_SCHEMA" }, `${JSON.stringify(s)} ${mode}`);
      }
    }
  });

  test("every other rule of A1, and A2–A5, are unchanged in continuity mode (the current schema whatever the label)", () => {
    const cases: [string, Obj, string][] = [
      ["unknown member", { ...f1, note: "x" }, "E_SCHEMA"],
      ["version 2 without base", { ...f1, version: 2 }, "E_SCHEMA"],
      ["version 1 with base", { ...f1, base: H("11") }, "E_SCHEMA"],
      ["resolves outcome outside the list", { ...f1, resolves: { versions: [H("11"), H("22")], outcome: "merge" } }, "E_SCHEMA"],
      ["duplicate participant", makeAgreement([AB[0]!, { key: alice, role: "counterparty" }], { spec: PREV }), "E_DUPLICATE_PARTICIPANT"],
      ["small-order key", makeAgreementOf([{ actor: alice.did, role: "resource-owner" }, { actor: SMALL_ORDER, role: "counterparty" }], { spec: PREV }), "E_KEY"],
      ["commitment by a non-participant", { ...f1, commitments: [{ id: "c1", by: charlie.did, text: "Charlie." }] }, "E_UNKNOWN_PARTICIPANT"],
      ["validity out of order", { ...f1, validity: { not_before: "2027-01-01T00:00:00Z", not_after: "2026-01-01T00:00:00Z" } }, "E_VALIDITY"],
    ];
    for (const [name, a, code] of cases) {
      assert.deepEqual(checkAgreement(toJson(a), "continuity"), { ok: false, code }, name);
    }
  });
});

// ---------------------------------------------------------------------------
describe("carry-forwards and the order rule of A7.2 (RFC-0004 §4.1, A7, §10.2)", () => {
  test("CF over a warded/0.7 version 1 → VALID, agreement_id of the warded/0.7 version", () => {
    const r = run(cfBundle);
    expectError(r, "VALID", null);
    assert.equal(r.agreement_id, F1);
    assert.equal(r.version_id, CF);
    assert.deepEqual(r.lineage, [F1]);
    assert.equal(r.state, "ACCEPTED");
  });

  test("a version 3 over two warded/0.7 versions, and over a warded/0.7 then a warded/0.8 version → VALID", () => {
    const f2 = amend(f1, AB, { spec: PREV });
    const F2 = agreementVersionId(f2);
    const v3 = amend(f2, AB);
    let r = run(bundle(v3, [f1, f2], consentsOf(v3, F1)));
    expectError(r, "VALID", null, "0.7, 0.7");
    assert.equal(r.agreement_id, F1);
    assert.deepEqual(r.lineage, [F1, F2]);
    const v3b = amend(cf, AB);
    r = run(bundle(v3b, [f1, cf], consentsOf(v3b, F1)));
    expectError(r, "VALID", null, "0.7, 0.8");
    assert.deepEqual(r.lineage, [F1, CF]);
  });

  test("ranks that decrease along the lineage → E_LINEAGE", () => {
    const h1 = makeAgreement(AB);
    const H1 = agreementVersionId(h1);
    const k2 = amend(h1, AB, { spec: PREV });
    const v3 = amend(k2, AB);
    expectError(run(bundle(v3, [h1, k2], consentsOf(v3, H1))), "INVALID", "E_LINEAGE");
  });

  test("each element is checked completely, A1–A5 before its rank, and before the next element", () => {
    const h1 = makeAgreement(AB);
    const H1 = agreementVersionId(h1);
    // L[1] fails A1 and lowers the rank: A1–A5 come first → E_SCHEMA.
    const bad2 = { ...amend(h1, AB, { spec: PREV }), note: "x" };
    const v3 = amend(bad2, AB);
    expectError(run(bundle(v3, [h1, bad2], consentsOf(v3, H1))), "INVALID", "E_SCHEMA");
    // L[1] lowers the rank, L[2] fails A1: L[1] is checked first → E_LINEAGE.
    const k2 = amend(h1, AB, { spec: PREV });
    const bad3 = { ...amend(k2, AB), note: "x" };
    const v4 = amend(bad3, AB);
    expectError(run(bundle(v4, [h1, k2, bad3], consentsOf(v4, H1))), "INVALID", "E_LINEAGE");
  });

  test("a lineage element labelled outside the set → E_SCHEMA (A7.2 before the hash links of A7.3)", () => {
    for (const s of ["warded/0.70", "Warded/0.7", "warded/0.6", "warded/0.9", "", 7] as Plain[]) {
      expectError(run(bundle(cf, [relabel(f1, s)], consentsOf(cf, F1))), "INVALID", "E_SCHEMA", JSON.stringify(s));
    }
  });

  test("an element relabelled warded/0.8 passes A7.2 but no longer links (A7.3) → E_LINEAGE", () => {
    expectError(run(bundle(cf, [relabel(f1, SPEC)], consentsOf(cf, F1))), "INVALID", "E_LINEAGE");
  });

  test("an earlier-labelled element's depends_on, resolves, origin and consent rule have no other effect", () => {
    const old = makeAgreement(AB, {
      spec: PREV,
      origin: [H("aa")],
      depends_on: [{ agreement: H("11"), version: H("12") }],
      resolves: { versions: [H("21"), H("22")], outcome: "exception", instruments: [H("23")] },
      consent: { rule: "majority" },
    });
    const OLD = agreementVersionId(old);
    const next = amend(old, AB);
    const r = run(bundle(next, [old], consentsOf(next, OLD)));
    expectError(r, "VALID", null);
    assert.equal(r.agreement_id, OLD);
    assert.deepEqual(r.depends_on, []);
  });

  test("the carry-forward's own depends_on is checked against the identifiers kept (A7.5)", () => {
    for (const dep of [{ agreement: F1 }, { agreement: H("11"), version: F1 }] as Obj[]) {
      const selfDep = amend(f1, AB, { nonce: "CFCFCFCFCFCFCFCFCFCFCA", depends_on: [dep] });
      expectError(run(bundle(selfDep, [f1], consentsOf(selfDep, F1))), "INVALID", "E_DEPENDENCY", JSON.stringify(dep));
    }
  });

  test("the agreement of a bundle is checked in current mode: a warded/0.7 agreement → E_SCHEMA", () => {
    expectError(run(makeBundle(f1, consentsOf(f1, F1))), "INVALID", "E_SCHEMA", "version 1");
    const old2 = amend(f1, AB, { spec: PREV });
    expectError(run(bundle(old2, [f1], consentsOf(old2, F1))), "INVALID", "E_SCHEMA", "version 2");
  });

  test("the original warded/0.7 bundle halts at B1 (E_UNSUPPORTED_SPEC)", () => {
    const r = run(f1Original);
    expectError(r, "INDETERMINATE", "E_UNSUPPORTED_SPEC");
    assert.equal(r.agreement_id, null);
    assert.equal(r.version_id, null);
  });

  test("statements are not carried forward: warded/0.7 consents, delegations and statuses → E_SCHEMA", () => {
    const oldConsents = (cf.participants as Obj[]).map((p) => {
      const c = makeConsent(cf, keyOf(p.actor), p.role as string, { agreementId: F1 });
      return envelope(keyOf(p.actor), { ...c.payload, spec: PREV }, TAG_CONSENT);
    });
    expectError(run(bundle(cf, [f1], oldConsents)), "INVALID", "E_SCHEMA", "consents");
    const d = makeDelegation(alice, agentA, { spec: PREV, agreements: [CF] });
    expectError(run(bundle(cf, [f1], consentsOf(cf, F1), [d])), "INVALID", "E_SCHEMA", "delegation");
    const s = envelope(alice, { ...makeStatus(alice, "2026-12-08T11:00:00Z", []).payload, spec: PREV }, TAG_REVOCATION_STATUS);
    expectError(run(bundle(cf, [f1], consentsOf(cf, F1), [], [s])), "INVALID", "E_SCHEMA", "status");
  });

  test("a delegated consent to a carry-forward needs a root agreements caveat naming it (RFC-0003 §7.3)", () => {
    const delegated = (over: { [k: string]: Plain | undefined }): Result => {
      const root = makeDelegation(alice, agentA, over);
      const st = makeStatus(alice, "2026-12-08T11:00:00Z", [root.id]);
      const consents = [
        makeConsent(cf, alice, "resource-owner", { signer: agentA, authority: root.id, agreementId: F1 }),
        makeConsent(cf, bob, "counterparty", { agreementId: F1 }),
      ];
      return run(bundle(cf, [f1], consents, [root], [st]));
    };
    expectError(delegated({ counterparties: [bob.did] }), "INVALID", "E_SCOPE", "counterparties only");
    expectError(delegated({ agreements: [F1] }), "INVALID", "E_SCOPE", "the warded/0.7 version");
    expectError(delegated({ agreements: [CF] }), "VALID", null, "the carry-forward");
  });
});

// ---------------------------------------------------------------------------
// RFC-0005: earlier-labelled candidates and subjects.

type Ev = Envelope & { readonly id: string };

function makeGenesis(over: Obj = {}): Obj {
  return {
    type: "warded.negotiation",
    spec: SPEC,
    nonce: "q83vEjRWeJq8vN7wEjRWeA",
    created_at: "2026-12-08T10:10:00Z",
    title: "Calendar continuity",
    founders: [alice.did, bob.did, charlie.did],
    admission: { policy: "member-invite" },
    ...over,
  };
}

function ev(g: Obj, key: TestKey, kind: string, prev: Ev[], extra: Obj = {}): Ev {
  const payload: Obj = {
    type: "warded.negotiation-event",
    spec: SPEC,
    negotiation_id: hashref(TAG_NEGOTIATION_ID, toJson(g)),
    actor: key.did,
    kind,
    prev: sorted(prev.map((p) => p.id)),
    signed_at: "2026-12-08T10:20:00Z",
    ...extra,
  };
  const e = envelope(key, payload, TAG_NEGOTIATION_EVENT) as Ev;
  Object.defineProperty(e, "id", { value: hashref(TAG_NEGOTIATION_EVENT_ID, toJson(payload)), enumerable: false });
  return e;
}

function nrun(g: Obj, events: Plain[], agreements: Plain[], at = AT): NegotiationResult {
  return verifyNegotiation(bytesOf({ type: "warded.negotiation-bundle", spec: SPEC, negotiation: g, events, agreements }), at);
}

describe("RFC-0005 Structure in continuity mode (§9.8.1, §10.1, §10.4, §12.4)", () => {
  const g0 = makeGenesis();
  const joins = (g: Obj): Ev[] => [ev(g, alice, "join", []), ev(g, bob, "join", []), ev(g, charlie, "join", [])];
  const [jA, jB, jC] = joins(g0) as [Ev, Ev, Ev];
  const propose = (V: string, by: TestKey = bob): Ev => ev(g0, by, "propose", [jA, jB, jC], { agreement: V });

  test("a warded/0.7 candidate in its own bundle: structure reported, inner run halted at B1, never ACCEPTED", () => {
    const p = propose(F1);
    let r = nrun(g0, [jA, jB, jC, p], [f1Original]);
    assert.equal(r.verdict, "VALID", r.error ?? "");
    const c = r.candidates![0]!;
    assert.equal(c.version, 1);
    assert.equal(c.agreement_id, F1);
    assert.deepEqual(c.participants, [alice.did, bob.did]);
    assert.equal((c.result as { verdict: string }).verdict, "INDETERMINATE");
    assert.equal((c.result as { error: string }).error, "E_UNSUPPORTED_SPEC");
    assert.equal(c.status, "PENDING");
    // A recorded rejection is never hidden.
    const rej = ev(g0, alice, "reject", [p], { proposal: p.id });
    r = nrun(g0, [jA, jB, jC, p, rej], [f1Original]);
    assert.equal(r.candidates![0]!.status, "REJECTED");
    assert.deepEqual(r.candidates![0]!.rejected_by, [alice.did]);
  });

  test("the same agreement in a warded/0.8 bundle: inner run fails A1, the structure is unchanged", () => {
    const r = nrun(g0, [jA, jB, jC, propose(F1)], [makeBundle(f1, consentsOf(f1, F1))]);
    const c = r.candidates![0]!;
    assert.equal((c.result as { error: string }).error, "E_SCHEMA");
    assert.equal(c.agreement_id, F1);
    assert.deepEqual(c.participants, [alice.did, bob.did]);
    assert.notEqual(c.status, "ACCEPTED");
    assert.notEqual(c.status, "UNATTRIBUTED");
  });

  test("a carry-forward candidate is ACCEPTED and amends an origin agreement made under warded/0.7", () => {
    const g = makeGenesis({ origin: [F1] });
    const [a, b, c] = joins(g) as [Ev, Ev, Ev];
    const p = ev(g, bob, "propose", [a, b, c], { agreement: CF });
    const r = nrun(g, [a, b, c, p], [cfBundle]);
    const cand = r.candidates![0]!;
    assert.equal(cand.status, "ACCEPTED");
    assert.equal(cand.version, 2);
    assert.equal(cand.agreement_id, F1);
    assert.equal(cand.amends_origin, true);
  });

  test("the order rule applies in Structure: a warded/0.7 agreement over a warded/0.8 element has no agreement_id", () => {
    const h1 = makeAgreement(AB);
    const down = amend(h1, AB, { spec: PREV });
    const DOWN = agreementVersionId(down);
    const r = nrun(g0, [jA, jB, jC, propose(DOWN)], [bundle(down, [h1], [])]);
    const c = r.candidates![0]!;
    assert.equal(c.version, 2);
    assert.deepEqual(c.participants, [alice.did, bob.did]);
    assert.equal(c.agreement_id, null);
    assert.equal(c.amends_origin, false);
  });

  test("a value below the continuity set gives no structure", () => {
    const old = relabel(f1, "warded/0.6");
    const OLD = agreementVersionId(old);
    const r = nrun(g0, [jA, jB, jC, propose(OLD)], [makeBundle(old, [])]);
    const c = r.candidates![0]!;
    assert.equal(c.participants, null);
    assert.equal(c.version, null);
    assert.equal(c.agreement_id, null);
  });

  // A conflict over two warded/0.7 versions.
  const y1 = makeAgreement(AC, { spec: PREV, title: "Shared calendar" });
  const Y1 = agreementVersionId(y1);
  const K = sorted([F1, Y1]);
  const decl = ev(g0, alice, "declare-conflict", [jA, jB, jC], { versions: K, reason: "double booking" });
  const subjects = [makeBundle(f1, []), makeBundle(y1, [])];

  test("a conflict over warded/0.7 subjects has an affected set and is RESOLVED by a warded/0.8 resolution", () => {
    const res = makeAgreement(ABC, { title: "Resolution", resolves: { versions: K, outcome: "exception" } });
    const RES = agreementVersionId(res);
    const r = nrun(g0, [jA, jB, jC, decl, propose(RES)], [...subjects, makeBundle(res, consentsOf(res, RES))]);
    assert.equal(r.verdict, "VALID", r.error ?? "");
    const k = r.conflicts![0]!;
    assert.deepEqual(
      k.subjects.map((s) => s.agreement_id),
      K,
    );
    assert.deepEqual(k.affected, sorted([alice.did, bob.did, charlie.did]));
    assert.deepEqual(k.resolutions, [{ version_id: RES, outcome: "exception", missing_affected: [], missing_instruments: [], effective: true }]);
    assert.equal(k.status, "RESOLVED");
  });

  test("a warded/0.7 candidate is never a resolution: its resolves is not read", () => {
    const res = makeAgreement(ABC, { spec: PREV, title: "Resolution", resolves: { versions: K, outcome: "exception" } });
    const RES = agreementVersionId(res);
    const r = nrun(g0, [jA, jB, jC, decl, propose(RES)], [...subjects, makeBundle(res, [])]);
    const cand = r.candidates![0]!;
    assert.deepEqual(cand.participants, [alice.did, bob.did, charlie.did]);
    assert.equal(cand.agreement_id, RES);
    assert.deepEqual(r.conflicts![0]!.resolutions, []);
    assert.equal(r.conflicts![0]!.status, "UNRESOLVED");
  });

  test("an amendment instrument may be a carry-forward of a subject; later_versions lists it", () => {
    const res = makeAgreement(ABC, { title: "Resolution", resolves: { versions: K, outcome: "amendment", instruments: [CF] } });
    const RES = agreementVersionId(res);
    const events = [jA, jB, jC, decl, propose(RES), propose(CF, alice)];
    const r = nrun(g0, events, [...subjects, makeBundle(res, consentsOf(res, RES)), cfBundle]);
    const k = r.conflicts![0]!;
    const byId = new Map(k.subjects.map((s) => [s.version_id, s]));
    assert.deepEqual(byId.get(F1)!.later_versions, [CF]);
    assert.deepEqual(byId.get(Y1)!.later_versions, []);
    assert.deepEqual(k.resolutions[0]!.missing_instruments, []);
    assert.equal(k.status, "RESOLVED");
  });

  test("an earlier-labelled agreement's depends_on has no effect on its structure (RFC-0004 §4.1)", () => {
    // RFC-0004 §4.1: from an agreement object whose spec is not warded/0.8 a
    // verifier reads only type, spec, version, base and participants[].actor;
    // its other members are checked by A1–A5 and have no other effect. So
    // the self-dependency check of A7.5, which reads depends_on, does not
    // null the agreement_id of a warded/0.7 agreement read by Structure.
    // A7.5 and RFC-0005 §9.8.1 and §10.1 state it (ADR-0011, clarification
    // 1; negotiation vectors 260 and 261).
    const self2 = amend(f1, AB, { spec: PREV, depends_on: [{ agreement: F1 }] });
    const SELF2 = agreementVersionId(self2);
    let r = nrun(g0, [jA, jB, jC, propose(SELF2)], [bundle(self2, [f1], [])]);
    assert.equal(r.candidates![0]!.agreement_id, F1);
    // The same object labelled warded/0.8 is self-dependent: agreement_id null.
    const cur2 = amend(f1, AB, { depends_on: [{ agreement: F1 }] });
    const CUR2 = agreementVersionId(cur2);
    r = nrun(g0, [jA, jB, jC, propose(CUR2)], [bundle(cur2, [f1], [])]);
    assert.equal(r.candidates![0]!.agreement_id, null);
    assert.equal(r.candidates![0]!.version, 2);
  });
});

// ---------------------------------------------------------------------------
// RFC-0007: a request bound to a carry-forward (§3, §8.7 step 5, §13).

describe("RFC-0007 QA across protocol versions (§3, §8.7, §13)", () => {
  const RAT = "2026-12-10T09:03:00Z";
  const serverG = testKey("server-g");
  const R1 = "wa:12025550101@s.whatsapp.net";
  const ARGS: Obj = { salt: "c2FsdHNhbHRzYWx0c2FsdA", text: "hello" };
  const leafFor = (V: string): Link =>
    makeDelegationOf(alice.did, alice, agentA, {
      actions: ["msg.send"],
      roles: undefined,
      servers: [serverG.did],
      resources: [R1],
      agreements: [V],
      counterparties: [bob.did],
      validity: { not_before: "2026-12-10T09:00:00Z", not_after: "2026-12-10T10:00:00Z" },
      revocation: { check: "status", max_age: 3600 },
    });
  const runBound = (V: string, embedded: Plain, reqSpec = SPEC): RequestResult => {
    const leaf = leafFor(V);
    const st = makeStatus(alice, "2026-12-10T09:00:00Z", [leaf.id]);
    const payload: Obj = {
      type: "warded.request",
      spec: reqSpec,
      issuer: agentA.did,
      server: serverG.did,
      action: "msg.send",
      resource: R1,
      args: hashref(TAG_REQUEST_ARGS, toJson(ARGS)),
      authority: leaf.id,
      agreement: V,
      nonce: "8Q7c2Zr1Hn0J4kVbXy3a9w",
      issued_at: "2026-12-10T09:02:00Z",
      expires_at: "2026-12-10T09:07:00Z",
    };
    const rb = {
      type: "warded.request-bundle",
      spec: SPEC,
      request: envelope(agentA, payload, TAG_REQUEST),
      args: ARGS,
      delegations: [leaf],
      revocations: [st],
      agreement: embedded,
    };
    return verifyRequest(bytesOf(rb), RAT);
  };

  test("bound to the carry-forward, with its bundle (a warded/0.7 lineage element) → VALID", () => {
    const r = runBound(CF, cfBundle);
    assert.equal(r.verdict, "VALID", requestResultToJson(r));
    assert.deepEqual(r.agreement, { verdict: "VALID", error: null, version_id: CF, window: "WITHIN_VALIDITY", key_snapshots: [] });
  });

  test("bound to the warded/0.7 version with its own bundle → INDETERMINATE E_AGREEMENT_UNCONFIRMED", () => {
    const r = runBound(F1, f1Original);
    assert.equal(r.verdict, "INDETERMINATE", requestResultToJson(r));
    assert.equal(r.error, "E_AGREEMENT_UNCONFIRMED");
    assert.deepEqual(r.agreement, { verdict: "INDETERMINATE", error: "E_UNSUPPORTED_SPEC", version_id: null, window: null, key_snapshots: null });
  });

  test("bound to the warded/0.7 version, embedding the carry-forward → INVALID E_AGREEMENT (an exact version)", () => {
    const r = runBound(F1, cfBundle);
    assert.equal(r.verdict, "INVALID", requestResultToJson(r));
    assert.equal(r.error, "E_AGREEMENT");
  });

  test("a request labelled warded/0.7 → E_SCHEMA (requests are re-issued)", () => {
    const r = runBound(CF, cfBundle, PREV);
    assert.equal(r.verdict, "INVALID", requestResultToJson(r));
    assert.equal(r.error, "E_SCHEMA");
  });
});
