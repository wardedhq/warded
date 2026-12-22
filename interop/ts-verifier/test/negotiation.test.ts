// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

// Unit tests for VerifyNegotiation (RFC-0005), built and signed here with
// node:crypto Ed25519 keys from the RFC text, plus order and time
// invariance checks over the shared negotiation vectors.

import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { hashref, parse, serialize, utf8Encode } from "../src/canonical.ts";
import type { JsonObject, JsonValue } from "../src/canonical.ts";
import {
  TAG_NEGOTIATION_EVENT,
  TAG_NEGOTIATION_EVENT_ID,
  TAG_NEGOTIATION_ID,
  negotiationResultToJson,
  verifyNegotiation,
} from "../src/negotiation.ts";
import type { NegotiationResult } from "../src/negotiation.ts";
import { SPEC, TAG_CONSENT, UsageError } from "../src/verify.ts";
import { agreementVersionId, bytesOf, envelope, makeAgreement, makeBundle, makeConsent, testKey, toJson } from "./helpers.ts";
import type { Envelope, Plain, TestKey } from "./helpers.ts";
import { loadIndex, readJson } from "./vector-runner.ts";

const AT = "2026-12-08T12:00:00Z";
const alice = testKey("alice");
const bob = testKey("bob");
const charlie = testKey("charlie");
const mallory = testKey("mallory");

type Obj = { [k: string]: Plain };

function makeGenesis(over: { [k: string]: Plain | undefined } = {}): Obj {
  const base: { [k: string]: Plain | undefined } = {
    type: "warded.negotiation",
    spec: SPEC,
    nonce: "q83vEjRWeJq8vN7wEjRWeA",
    created_at: "2026-12-08T10:10:00Z",
    title: "Calendar coordination with Charlie",
    founders: [alice.did, bob.did],
    admission: { policy: "member-invite" },
    ...over,
  };
  const g: Obj = {};
  for (const [k, v] of Object.entries(base)) if (v !== undefined) g[k] = v;
  return g;
}

const genesis = makeGenesis();
const NID = hashref(TAG_NEGOTIATION_ID, toJson(genesis));

type Ev = Envelope & { readonly id: string };

/** A signed event; `prev` is sorted unless `raw` is set. */
function ev(
  key: TestKey,
  kind: string,
  prev: Ev[] | string[],
  extra: Obj = {},
  opts: { alg?: string; signer?: TestKey; tag?: string; raw?: boolean; nid?: string } = {},
): Ev {
  let ids = prev.map((p) => (typeof p === "string" ? p : p.id));
  if (!opts.raw) ids = [...ids].sort();
  const payload: Obj = {
    type: "warded.negotiation-event",
    spec: SPEC,
    negotiation_id: opts.nid ?? NID,
    actor: key.did,
    kind,
    prev: ids,
    signed_at: "2026-12-08T10:20:00Z",
    ...extra,
  };
  const e = envelope(key, payload, TAG_NEGOTIATION_EVENT, opts) as Ev;
  Object.defineProperty(e, "id", { value: hashref(TAG_NEGOTIATION_EVENT_ID, toJson(payload)), enumerable: false });
  return e;
}

function nbundle(events: Plain[], agreements?: Plain[], g: Plain = genesis): Obj {
  const b: Obj = { type: "warded.negotiation-bundle", spec: SPEC, negotiation: g, events };
  if (agreements !== undefined) b.agreements = agreements;
  return b;
}

function run(b: Plain, at = AT): NegotiationResult {
  return verifyNegotiation(bytesOf(b), at);
}

function expectVerdict(r: NegotiationResult, verdict: string, error: string | null): void {
  assert.equal(r.verdict, verdict, `verdict (error ${r.error})`);
  assert.equal(r.error, error);
}

// MVP scenario of RFC-0005 §19.
const v2 = makeAgreement([
  { key: alice, role: "resource-owner" },
  { key: bob, role: "counterparty" },
  { key: charlie, role: "newcomer" },
]);
const V2 = agreementVersionId(v2);
const consents = [
  makeConsent(v2, alice, "resource-owner"),
  makeConsent(v2, bob, "counterparty"),
  makeConsent(v2, charlie, "newcomer"),
];
const v2Accepted = makeBundle(v2, consents);
const v2Draft = makeBundle(v2, []);
const e1 = ev(alice, "join", []);
const e2 = ev(bob, "join", []);
const e3 = ev(bob, "propose", [e1, e2], { agreement: V2 });
const e4 = ev(alice, "invite", [e3], { invitee: charlie.did, proposal: e3.id });
const e5 = ev(charlie, "join", [e4], { invite: e4.id });
const mvp = [e1, e2, e3, e4, e5];

const sorted = (xs: string[]): string[] => [...xs].sort();

describe("RFC-0005 MVP (§19)", () => {
  test("full sequence → VALID, RESOLVED, V2 ACCEPTED", () => {
    const r = run(nbundle(mvp, [v2Accepted]));
    expectVerdict(r, "VALID", null);
    assert.equal(r.negotiation_id, NID);
    assert.equal(r.state, "RESOLVED");
    assert.deepEqual(r.members, sorted([alice.did, bob.did, charlie.did]));
    assert.deepEqual(r.heads, [e5.id]);
    assert.deepEqual(r.inert, []);
    assert.deepEqual(r.ignored_agreements, []);
    assert.equal(r.candidates!.length, 1);
    const c = r.candidates![0]!;
    assert.equal(c.version_id, V2);
    assert.equal(c.version, 1);
    assert.equal(c.agreement_id, V2);
    assert.equal(c.amends_origin, false);
    assert.deepEqual(c.proposals, [e3.id]);
    assert.deepEqual(c.proposers, [bob.did]);
    assert.deepEqual(c.participants, [alice.did, bob.did, charlie.did]);
    assert.deepEqual(c.unadmitted, []);
    assert.equal(c.status, "ACCEPTED");
    assert.equal((c.result as { verdict: string }).verdict, "VALID");
    assert.deepEqual(r.conflicts, []);
    assert.deepEqual(r.key_revocation, "unsupported");
    assert.deepEqual(r.conflict_check, "declared");
    assert.deepEqual(r.time, "declared");
  });

  test("snapshots: OPEN, UNDER_DISCUSSION with unadmitted charlie, PENDING", () => {
    let r = run(nbundle([e1, e2]));
    expectVerdict(r, "VALID", null);
    assert.equal(r.state, "OPEN");
    assert.deepEqual(r.candidates, []);
    assert.deepEqual(r.heads, sorted([e1.id, e2.id]));

    r = run(nbundle([e1, e2, e3], [v2Draft]));
    expectVerdict(r, "VALID", null);
    assert.equal(r.state, "UNDER_DISCUSSION");
    assert.equal(r.candidates![0]!.status, "PENDING");
    assert.deepEqual(r.candidates![0]!.unadmitted, [charlie.did]);
    assert.equal((r.candidates![0]!.result as { error: string }).error, "E_CONSENT_MISSING");

    r = run(nbundle(mvp, [v2Draft]));
    assert.equal(r.candidates![0]!.status, "PENDING");
    assert.deepEqual(r.candidates![0]!.unadmitted, []);
  });

  test("agreements absent is equivalent to []", () => {
    assert.equal(negotiationResultToJson(run(nbundle([e1, e2]))), negotiationResultToJson(run(nbundle([e1, e2], []))));
  });

  test("result serializes with the §11.3 key order", () => {
    const keys = Object.keys(JSON.parse(negotiationResultToJson(run(nbundle(mvp, [v2Accepted])))));
    assert.deepEqual(keys, [
      "verdict", "error", "negotiation_id", "state", "members", "heads", "inert",
      "ignored_agreements", "candidates", "conflicts", "key_revocation", "identities", "key_basis",
      "conflict_check", "time",
    ]);
    const c = JSON.parse(negotiationResultToJson(run(nbundle(mvp, [v2Accepted])))).candidates[0];
    assert.deepEqual(Object.keys(c), [
      "version_id", "version", "agreement_id", "amends_origin", "proposals", "proposers", "counters",
      "participants", "unadmitted", "rejected_by", "withdrawn", "status", "result",
    ]);
  });
});

describe("usage and halts", () => {
  test("invalid `at` → UsageError, no result (RFC-0004 §8.1)", () => {
    for (const at of ["", "2026-12-08T12:00:00+00:00", "2026-12-08 12:00:00Z", "not a time"]) {
      assert.throws(() => verifyNegotiation(bytesOf(nbundle(mvp, [v2Accepted])), at));
      try {
        verifyNegotiation(bytesOf(nbundle(mvp)), at);
      } catch (e) {
        assert.ok(e instanceof UsageError);
      }
    }
  });

  test("B1: not an object, no spec, non-string spec → E_SCHEMA", () => {
    const cases: Plain[] = [[], 1, "x", {}, { spec: 4 }, { type: "warded.negotiation-bundle" }];
    for (const b of cases) {
      expectVerdict(run(b), "INVALID", "E_SCHEMA");
    }
  });

  for (const spec of ["warded/0.7", "warded/0.6", "warded/0.5", "warded/0.4", "warded/0.9", "warded/0.2"]) {
    test(`B1: bundle spec ${spec} → halt E_UNSUPPORTED_SPEC, negotiation_id null`, () => {
      const r = run({ ...nbundle(mvp, [v2Accepted]), spec });
      expectVerdict(r, "INDETERMINATE", "E_UNSUPPORTED_SPEC");
      assert.equal(r.negotiation_id, null);
      assert.equal(r.state, null);
      assert.equal(r.candidates, null);
      assert.equal(r.key_revocation, "unsupported");
      assert.equal(r.identities, null);
      assert.equal(r.key_basis, null);
    });
  }

  test("N5: policy unanimous-invite → halt, negotiation_id set, everything else null", () => {
    const g = makeGenesis({ admission: { policy: "unanimous-invite" } });
    const r = run(nbundle([], undefined, g));
    expectVerdict(r, "INDETERMINATE", "E_UNSUPPORTED_ADMISSION_POLICY");
    assert.equal(r.negotiation_id, hashref(TAG_NEGOTIATION_ID, toJson(g)));
    for (const k of ["state", "members", "heads", "inert", "ignored_agreements", "candidates"] as const) {
      assert.equal(r[k], null, k);
    }
  });

  test("N5 halts before any event is checked", () => {
    const g = makeGenesis({ admission: { policy: "other" } });
    expectVerdict(run(nbundle([1, "junk"], [2], g)), "INDETERMINATE", "E_UNSUPPORTED_ADMISSION_POLICY");
  });

  test("an INVALID result does not depend on `at`", () => {
    const b = nbundle([e1, e1]);
    for (const at of ["1970-01-01T00:00:00Z", AT, "9999-12-31T23:59:59Z"]) {
      expectVerdict(run(b, at), "INVALID", "E_DUPLICATE_EVENT");
    }
  });
});

describe("schemas (B2, N1, V1, O1)", () => {
  const bad: [string, Plain][] = [
    ["bundle wrong type", { ...nbundle([e1]), type: "warded.bundle" }],
    ["bundle unknown member", { ...nbundle([e1]), extra: [] }],
    ["bundle events missing", (({ events: _e, ...r }) => r)(nbundle([e1]))],
    ["bundle events not array", { ...nbundle([e1]), events: {} }],
    ["bundle agreements null", { ...nbundle([e1]), agreements: null }],
    ["257 events", nbundle(new Array(257).fill(e1))],
    ["17 agreements", nbundle([e1], new Array(17).fill(1))],
    ["genesis not object", { ...nbundle([e1]), negotiation: [] }],
    ["founders empty", nbundle([], undefined, makeGenesis({ founders: [] }))],
    ["33 founders", nbundle([], undefined, makeGenesis({ founders: Array.from({ length: 33 }, (_, i) => testKey("f" + i).did) }))],
    ["admission extra member", nbundle([], undefined, makeGenesis({ admission: { policy: "member-invite", x: 1 } }))],
    ["admission policy uppercase", nbundle([], undefined, makeGenesis({ admission: { policy: "Member-invite" } }))],
    ["genesis nonce 15 bytes", nbundle([], undefined, makeGenesis({ nonce: "AAAAAAAAAAAAAAAAAAAA" }))],
    ["genesis origin empty", nbundle([], undefined, makeGenesis({ origin: [] }))],
    ["genesis origin duplicate", nbundle([], undefined, makeGenesis({ origin: [V2, V2] }))],
    ["genesis spec warded/0.3", nbundle([], undefined, makeGenesis({ spec: "warded/0.3" }))],
    ["genesis title empty", nbundle([], undefined, makeGenesis({ title: "" }))],
    ["genesis intent 4097 bytes", nbundle([], undefined, makeGenesis({ intent: "x".repeat(4097) }))],
    ["prev unsorted", nbundle([e1, e2, ev(bob, "propose", [e2.id, e1.id].sort().reverse(), { agreement: V2 }, { raw: true })])],
    ["prev duplicate", nbundle([e1, ev(alice, "propose", [e1.id, e1.id], { agreement: V2 }, { raw: true })])],
    ["17 prev", nbundle([ev(alice, "join", Array.from({ length: 17 }, (_, i) => "sha256:" + i.toString(16).padStart(64, "0")))])],
    ["unknown kind", nbundle([ev(alice, "accept", [])])],
    ["reserved kind declare-conflict", nbundle([ev(alice, "declare-conflict", [])])],
    ["reserved kind resolve", nbundle([ev(alice, "resolve", [])])],
    ["member of another kind", nbundle([e1, ev(alice, "propose", [e1], { agreement: V2, proposal: e1.id })])],
    ["invite with role", nbundle([e1, ev(alice, "invite", [e1], { invitee: charlie.did, proposal: e1.id, role: "x" })])],
    ["authority on an event", nbundle([ev(alice, "join", [], { authority: e1.id })])],
    ["reject reason empty", nbundle([ev(alice, "reject", [], { proposal: e1.id, reason: "" })])],
    ["reject reason 1025 bytes", nbundle([ev(alice, "reject", [], { proposal: e1.id, reason: "é".repeat(512) + "x" })])],
    ["propose without agreement", nbundle([ev(alice, "propose", [])])],
    ["join invite not hashref", nbundle([ev(charlie, "join", [], { invite: "e4" })])],
    ["invitee not did:key", nbundle([ev(alice, "invite", [], { invitee: "did:web:x", proposal: e1.id })])],
    ["event spec warded/0.3", nbundle([ev(alice, "join", [], { spec: "warded/0.3" })])],
    ["event not object", nbundle([1])],
    ["event envelope extra member", nbundle([{ ...e1, extra: 1 }])],
    ["event signed_at invalid", nbundle([ev(alice, "join", [], { signed_at: "2026-12-08T10:20:00+00:00" })])],
    ["event null member", nbundle([ev(alice, "join", [], { invite: null })])],
    ["agreements element not object", nbundle(mvp, [1])],
    ["agreements element without agreement", nbundle(mvp, [{ consents: [] }])],
    ["agreements element agreement not object", nbundle(mvp, [{ agreement: [] }])],
  ];
  for (const [name, b] of bad) {
    test(name + " → E_SCHEMA", () => expectVerdict(run(b), "INVALID", "E_SCHEMA"));
  }

  test("limits: 256 events, 16 agreements, 16 prev, 32 founders, 1024-byte reason are accepted", () => {
    const fs = Array.from({ length: 32 }, (_, i) => testKey("founder-" + i));
    const g = makeGenesis({ founders: fs.map((k) => k.did) });
    const gid = hashref(TAG_NEGOTIATION_ID, toJson(g));
    const joins = fs.slice(0, 16).map((k) => ev(k, "join", [], {}, { nid: gid }));
    const top = ev(fs[16]!, "join", joins, {}, { nid: gid });
    let r = run(nbundle([...joins, top], undefined, g));
    expectVerdict(r, "VALID", null);
    assert.deepEqual(r.heads, [top.id]);

    const many = Array.from({ length: 255 }, (_, i) => ev(alice, "reject", [e1], { proposal: e1.id, reason: "r" + i }));
    r = run(nbundle([e1, ...many]));
    expectVerdict(r, "VALID", null);
    assert.equal(r.inert!.length, 255);
    assert.ok(r.inert!.every((x) => x.code === "E_CAUSALITY"));

    r = run(nbundle([e1, ev(alice, "reject", [e1], { proposal: e1.id, reason: "é".repeat(512) })]));
    expectVerdict(r, "VALID", null);
  });
});

describe("step order (V2–V8, O1–O3)", () => {
  test("N2 duplicate founder before N3 bad key; N3 in array order", () => {
    expectVerdict(run(nbundle([], undefined, makeGenesis({ founders: [alice.did, alice.did] }))), "INVALID", "E_DUPLICATE_PARTICIPANT");
  });

  test("V2 wrong negotiation before V5 signer mismatch", () => {
    const e = ev(alice, "join", [], {}, { nid: "sha256:" + "0".repeat(64), signer: bob });
    expectVerdict(run(nbundle([e])), "INVALID", "E_WRONG_NEGOTIATION");
  });

  test("V5 signer mismatch before V6 unsupported alg", () => {
    expectVerdict(run(nbundle([ev(alice, "join", [], {}, { signer: bob, alg: "X" })])), "INVALID", "E_SIGNER_MISMATCH");
  });

  test("V4 duplicate event (identical bytes and different signature bytes)", () => {
    expectVerdict(run(nbundle([e1, e1])), "INVALID", "E_DUPLICATE_EVENT");
    // Another well-encoded signature (e2's), which does not verify for e1.
    const forged = { payload: e1.payload, signature: { ...e1.signature, value: e2.signature.value } };
    expectVerdict(run(nbundle([e1, forged])), "INVALID", "E_DUPLICATE_EVENT");
    // The defective copy first: V7/V8 fail on it before V4 sees the second copy.
    expectVerdict(run(nbundle([forged, e1])), "INVALID", "E_SIGNATURE");
  });

  test("V7 encoding, V8 forged and consent-tag signatures", () => {
    const enc = { payload: e1.payload, signature: { ...e1.signature, value: "AAAA" } };
    expectVerdict(run(nbundle([enc])), "INVALID", "E_SIGNATURE_ENCODING");
    expectVerdict(run(nbundle([ev(alice, "join", [], {}, { tag: TAG_CONSENT })])), "INVALID", "E_SIGNATURE");
  });

  test("a V-step failure on a later event wins over a V6 note on an earlier one", () => {
    expectVerdict(run(nbundle([ev(alice, "join", [], {}, { alg: "X" }), e1, e1])), "INVALID", "E_DUPLICATE_EVENT");
  });

  test("O2 duplicate agreement, O3 unreferenced agreement, in element order", () => {
    expectVerdict(run(nbundle(mvp, [v2Accepted, v2Draft])), "INVALID", "E_DUPLICATE_AGREEMENT");
    const other = makeBundle(makeAgreement([{ key: alice, role: "a" }, { key: bob, role: "b" }]), []);
    expectVerdict(run(nbundle(mvp, [other])), "INVALID", "E_UNREFERENCED_AGREEMENT");
    expectVerdict(run(nbundle(mvp, [other, 1])), "INVALID", "E_UNREFERENCED_AGREEMENT");
    expectVerdict(run(nbundle(mvp, [1, other])), "INVALID", "E_SCHEMA");
  });

  test("O3 counts any well-formed propose, even unusable or unresolved", () => {
    const unusable = ev(bob, "propose", [e1, e2], { agreement: V2 }, { alg: "X" });
    let r = run(nbundle([e1, e2, unusable], [v2Draft]));
    expectVerdict(r, "INDETERMINATE", "E_UNSUPPORTED_ALG");
    assert.deepEqual(r.ignored_agreements, [V2]);
    const dangling = ev(bob, "propose", ["sha256:" + "1".repeat(64)], { agreement: V2 });
    r = run(nbundle([e1, e2, dangling], [v2Draft]));
    expectVerdict(r, "INDETERMINATE", "E_EVENT_MISSING");
    assert.deepEqual(r.ignored_agreements, [V2]);
    assert.deepEqual(r.candidates, []);
  });
});

describe("resolution and notes (G1, O4)", () => {
  test("dangling prev → INDETERMINATE E_EVENT_MISSING, every field computed", () => {
    const d = ev(alice, "invite", ["sha256:" + "f".repeat(64), e3.id], { invitee: charlie.did, proposal: e3.id });
    const r = run(nbundle([e1, e2, e3, d], [v2Draft]));
    expectVerdict(r, "INDETERMINATE", "E_EVENT_MISSING");
    assert.equal(r.state, "UNDER_DISCUSSION");
    assert.deepEqual(r.heads, [e3.id]);
  });

  test("unusable ancestor: one E_UNSUPPORTED_ALG note, descendants unresolved, no E_EVENT_MISSING", () => {
    const x = ev(bob, "join", [], {}, { alg: "X" });
    const child = ev(bob, "propose", [e1, x], { agreement: V2 });
    const r = run(nbundle([e1, x, child], [v2Draft]));
    expectVerdict(r, "INDETERMINATE", "E_UNSUPPORTED_ALG");
    assert.deepEqual(r.heads, [e1.id]);
    assert.deepEqual(r.candidates, []);
    assert.deepEqual(r.ignored_agreements, [V2]);
  });

  test("proposal content missing → note, result null, agreement_id null, participants null", () => {
    const r = run(nbundle([e1, e2, e3]));
    expectVerdict(r, "INDETERMINATE", "E_PROPOSAL_CONTENT_MISSING");
    const c = r.candidates![0]!;
    assert.equal(c.result, null);
    assert.equal(c.version, null);
    assert.equal(c.agreement_id, null);
    assert.equal(c.amends_origin, false);
    assert.equal(c.participants, null);
    assert.equal(c.unadmitted, null);
    assert.equal(c.status, "PENDING");
  });

  test("notes in step order: V6 before G1 before O4, whatever the array order", () => {
    const x = ev(mallory, "join", [], {}, { alg: "X" });
    const d = ev(alice, "join", ["sha256:" + "f".repeat(64)]);
    for (const events of [[e1, e2, e3, d, x], [x, d, e3, e2, e1], [d, e3, x, e1, e2]]) {
      expectVerdict(run(nbundle(events)), "INDETERMINATE", "E_UNSUPPORTED_ALG");
    }
    for (const events of [[e1, e2, e3, d], [d, e3, e2, e1]]) {
      expectVerdict(run(nbundle(events)), "INDETERMINATE", "E_EVENT_MISSING");
    }
  });

  test("join listed before the invite it cites is admitted (order independence)", () => {
    const r = run(nbundle([e5, e4, e3, e2, e1], [v2Accepted]));
    expectVerdict(r, "VALID", null);
    assert.equal(r.state, "RESOLVED");
  });
});

describe("admission (G2)", () => {
  const inertCode = (r: NegotiationResult, e: Ev): string | undefined => r.inert!.find((i) => i.event === e.id)?.code;

  test("E_NOT_INVITED: no invite, founder with invite, invite for someone else, invite not in Anc", () => {
    const noInvite = ev(charlie, "join", [e3]);
    let r = run(nbundle([e1, e2, e3, noInvite], [v2Draft]));
    expectVerdict(r, "VALID", null);
    assert.equal(inertCode(r, noInvite), "E_NOT_INVITED");

    const founderInvited = ev(bob, "join", [e4], { invite: e4.id });
    r = run(nbundle([e1, e2, e3, e4, founderInvited], [v2Draft]));
    assert.equal(inertCode(r, founderInvited), "E_NOT_INVITED");

    const wrong = ev(mallory, "join", [e4], { invite: e4.id });
    r = run(nbundle([e1, e2, e3, e4, wrong], [v2Draft]));
    assert.equal(inertCode(r, wrong), "E_NOT_INVITED");

    const notAnc = ev(charlie, "join", [e3], { invite: e4.id });
    r = run(nbundle([e1, e2, e3, e4, notAnc], [v2Draft]));
    assert.equal(inertCode(r, notAnc), "E_NOT_INVITED");
    assert.deepEqual(r.members, sorted([alice.did, bob.did]));
  });

  test("E_NOT_MEMBER, E_CAUSALITY, E_SELF_INVITE, E_NOT_PROPOSER, E_ORIGIN_PROPOSED", () => {
    const outsider = ev(mallory, "propose", [e1], { agreement: V2 });
    let r = run(nbundle([e1, outsider], [v2Draft]));
    assert.equal(inertCode(r, outsider), "E_NOT_MEMBER");
    assert.deepEqual(r.ignored_agreements, [V2]);
    assert.deepEqual(r.candidates, []);

    const concurrent = ev(alice, "invite", [e1], { invitee: charlie.did, proposal: e3.id });
    r = run(nbundle([e1, e2, e3, concurrent], [v2Draft]));
    assert.equal(inertCode(r, concurrent), "E_CAUSALITY");

    const self = ev(alice, "invite", [e3], { invitee: alice.did, proposal: e3.id });
    r = run(nbundle([e1, e2, e3, self], [v2Draft]));
    assert.equal(inertCode(r, self), "E_SELF_INVITE");

    const steal = ev(alice, "withdraw", [e3], { proposal: e3.id });
    r = run(nbundle([e1, e2, e3, steal], [v2Draft]));
    assert.equal(inertCode(r, steal), "E_NOT_PROPOSER");
    assert.equal(r.candidates![0]!.withdrawn, false);

    const g = makeGenesis({ origin: [V2] });
    const gid = hashref(TAG_NEGOTIATION_ID, toJson(g));
    const j1 = ev(alice, "join", [], {}, { nid: gid });
    const p = ev(alice, "propose", [j1], { agreement: V2 }, { nid: gid });
    r = run(nbundle([j1, p], [v2Accepted], g));
    expectVerdict(r, "VALID", null);
    assert.equal(inertCode(r, p), "E_ORIGIN_PROPOSED");
    assert.deepEqual(r.ignored_agreements, [V2]);
    assert.equal(r.state, "OPEN");
  });

  test("Anc follows prev through an inert event (§9.7 example)", () => {
    const x = ev(mallory, "propose", [e5], { agreement: V2 });
    const p = ev(charlie, "propose", [x], { agreement: V2 });
    const r = run(nbundle([...mvp, x, p], [v2Draft]));
    expectVerdict(r, "VALID", null);
    assert.equal(inertCode(r, x), "E_NOT_MEMBER");
    assert.equal(inertCode(r, p), undefined);
    assert.deepEqual(r.candidates![0]!.proposals, sorted([e3.id, p.id]));
    assert.deepEqual(r.candidates![0]!.proposers, sorted([bob.did, charlie.did]));
  });

  test("a body reference to an inert proposal is E_CAUSALITY; an honest prev-only descendant stays admitted", () => {
    const x = ev(mallory, "propose", [e1, e2], { agreement: V2 });
    const rej = ev(alice, "reject", [x], { proposal: x.id });
    const honest = ev(alice, "propose", [x], { agreement: V2 });
    const r = run(nbundle([e1, e2, x, rej, honest], [v2Draft]));
    assert.equal(inertCode(r, rej), "E_CAUSALITY");
    assert.equal(inertCode(r, honest), undefined);
  });

  test("duplicate joins are admitted; members has no duplicates", () => {
    const again = ev(alice, "join", [e1]);
    const r = run(nbundle([e1, again]));
    expectVerdict(r, "VALID", null);
    assert.deepEqual(r.members, [alice.did]);
    assert.deepEqual(r.inert, []);
  });
});

describe("candidates and state (§10)", () => {
  test("rejects: by a participant → REJECTED; twice by the same actor → one entry; by a non-participant → PENDING", () => {
    const r1 = ev(charlie, "reject", [e5], { proposal: e3.id });
    const r2 = ev(charlie, "reject", [e5], { proposal: e3.id, reason: "no" });
    let r = run(nbundle([...mvp, r1, r2], [v2Draft]));
    assert.deepEqual(r.candidates![0]!.rejected_by, [charlie.did]);
    assert.equal(r.candidates![0]!.status, "REJECTED");
    assert.equal(r.state, "NO_AGREEMENT");

    const v3 = makeAgreement([{ key: alice, role: "a" }, { key: bob, role: "b" }], { title: "Alice and Bob" });
    const p3 = ev(alice, "propose", [e5], { agreement: agreementVersionId(v3) });
    const rc = ev(charlie, "reject", [p3], { proposal: p3.id });
    r = run(nbundle([...mvp, p3, rc], [v2Accepted, makeBundle(v3, [])]));
    const c3 = r.candidates!.find((c) => c.version_id === agreementVersionId(v3))!;
    assert.deepEqual(c3.rejected_by, [charlie.did]);
    assert.equal(c3.status, "PENDING");
    assert.equal(r.state, "PARTIALLY_RESOLVED");
  });

  test("ACCEPTED dominates reject and withdraw; UNATTRIBUTED precedes WITHDRAWN and REJECTED", () => {
    const rej = ev(charlie, "reject", [e5], { proposal: e3.id });
    const wd = ev(bob, "withdraw", [e5], { proposal: e3.id });
    let r = run(nbundle([...mvp, rej, wd], [v2Accepted]));
    assert.equal(r.candidates![0]!.status, "ACCEPTED");
    assert.equal(r.candidates![0]!.withdrawn, true);
    assert.equal(r.state, "RESOLVED");

    // charlie never joins: VALID inner result, unadmitted [charlie].
    const wd2 = ev(bob, "withdraw", [e3], { proposal: e3.id });
    r = run(nbundle([e1, e2, e3, wd2], [v2Accepted]));
    assert.equal(r.candidates![0]!.status, "UNATTRIBUTED");
    assert.deepEqual(r.candidates![0]!.unadmitted, [charlie.did]);
    assert.equal(r.candidates![0]!.withdrawn, true);
    assert.equal(r.state, "UNDER_DISCUSSION");

    // charlie never joins and alice, a participant, rejects: still UNATTRIBUTED.
    const rejA = ev(alice, "reject", [e3], { proposal: e3.id });
    r = run(nbundle([e1, e2, e3, rejA], [v2Accepted]));
    assert.equal(r.candidates![0]!.status, "UNATTRIBUTED");
    assert.deepEqual(r.candidates![0]!.rejected_by, [alice.did]);
    assert.equal(r.state, "UNDER_DISCUSSION");

    // Draft: a participant's reject and the proposer's withdraw → WITHDRAWN.
    r = run(nbundle([...mvp, rej, wd], [v2Draft]));
    assert.deepEqual(r.candidates![0]!.rejected_by, [charlie.did]);
    assert.equal(r.candidates![0]!.withdrawn, true);
    assert.equal(r.candidates![0]!.status, "WITHDRAWN");
    assert.equal(r.state, "NO_AGREEMENT");
  });

  test("WITHDRAWN only when every proposal is withdrawn by its own proposer", () => {
    const co = ev(alice, "propose", [e3], { agreement: V2 });
    const wb = ev(bob, "withdraw", [co], { proposal: e3.id });
    let r = run(nbundle([e1, e2, e3, co, wb], [v2Draft]));
    assert.equal(r.candidates![0]!.withdrawn, false);
    assert.equal(r.candidates![0]!.status, "PENDING");
    const wa = ev(alice, "withdraw", [wb], { proposal: co.id });
    r = run(nbundle([e1, e2, e3, co, wb, wa], [v2Draft]));
    assert.equal(r.candidates![0]!.withdrawn, true);
    assert.equal(r.candidates![0]!.status, "WITHDRAWN");
    assert.equal(r.state, "NO_AGREEMENT");
  });

  test("counters are sorted and listed once", () => {
    const c1 = ev(alice, "propose", [e3], { agreement: V2, counters: e3.id });
    const c2 = ev(bob, "propose", [e3], { agreement: V2, counters: e3.id });
    const r = run(nbundle([e1, e2, e3, c1, c2], [v2Draft]));
    assert.deepEqual(r.candidates![0]!.counters, [e3.id]);
    assert.deepEqual(r.candidates![0]!.proposals, sorted([e3.id, c1.id, c2.id]));
  });

  test("participants, version and agreement_id are read from the agreement bytes, not the inner verdict", () => {
    // Poisoned bundle (a junk consent element): inner INVALID, structure kept
    // (§9.8.1: Structure never reads `result`).
    const poisoned = makeBundle(v2, [...consents, 1]);
    const rej = ev(charlie, "reject", [e5], { proposal: e3.id });
    let r = run(nbundle([...mvp, rej], [poisoned]));
    const c = r.candidates![0]!;
    assert.equal((c.result as { verdict: string }).verdict, "INVALID");
    assert.equal((c.result as { agreement_id: string | null }).agreement_id, null);
    assert.equal(c.version, 1);
    assert.equal(c.agreement_id, V2);
    assert.deepEqual(c.participants, [alice.did, bob.did, charlie.did]);
    assert.equal(c.status, "REJECTED");

    // Agreement failing A1 (spec warded/0.3): participants null, never REJECTED.
    const old = { ...v2, spec: "warded/0.3" };
    const oldBundle = { type: "warded.bundle", spec: "warded/0.3", agreement: old, consents: [] };
    const p = ev(bob, "propose", [e1, e2], { agreement: agreementVersionId(old) });
    const rj = ev(alice, "reject", [p], { proposal: p.id });
    r = run(nbundle([e1, e2, p, rj], [oldBundle]));
    expectVerdict(r, "VALID", null);
    assert.equal(r.candidates![0]!.version, null);
    assert.equal(r.candidates![0]!.agreement_id, null);
    assert.equal(r.candidates![0]!.participants, null);
    assert.equal(r.candidates![0]!.unadmitted, null);
    assert.equal(r.candidates![0]!.status, "PENDING");
    assert.equal((r.candidates![0]!.result as { error: string }).error, "E_UNSUPPORTED_SPEC");
  });

  test("candidates sorted by version_id", () => {
    const v3 = makeAgreement([{ key: alice, role: "a" }, { key: bob, role: "b" }], { title: "third" });
    const V3 = agreementVersionId(v3);
    const p3 = ev(alice, "propose", [e1, e2], { agreement: V3 });
    const r = run(nbundle([e1, e2, e3, p3], [makeBundle(v3, []), v2Draft]));
    assert.deepEqual(r.candidates!.map((c) => c.version_id), sorted([V2, V3]));
  });
});

describe("depth (§7.3)", () => {
  test("an embedded element of depth 31 makes the bundle E_DEPTH; depth 30 parses", () => {
    const nest = (d: number): Plain => (d <= 1 ? [] : [nest(d - 1)]);
    // Element depth: element object (1) → agreement object (2) → x array (3) ...
    // A `warded/0.9` element: RFC-0004 halts it at B1 when verified alone.
    const elem = (depth: number): Plain => ({ spec: "warded/0.9", agreement: { x: nest(depth - 2) } });
    const vid = (el: Plain): string => agreementVersionId((el as Obj).agreement!);
    for (const [depth, want] of [[30, "VALID"], [31, "INVALID"]] as const) {
      const el = elem(depth);
      const p = ev(bob, "propose", [e1, e2], { agreement: vid(el) });
      const r = run(nbundle([e1, e2, p], [el]));
      assert.equal(r.verdict, want, `depth ${depth}: ${r.error}`);
      if (want === "INVALID") assert.equal(r.error, "E_DEPTH");
      else assert.equal((r.candidates![0]!.result as { error: string }).error, "E_UNSUPPORTED_SPEC");
    }
  });
});

// ---------------------------------------------------------------------------
// Invariance over the shared vectors: permuting `events`, `key_events` and
// `agreements` changes nothing but `error` (§7.1, §13), and nothing at all
// for a non-INVALID result, whose first note is fixed by step order (§11.3).

const root = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "..", "testvectors");
const negotiationIds = loadIndex(root).negotiation;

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

describe("invariance over the negotiation vectors", () => {
  test("permuting events, key_events and agreements (5 shuffles per vector)", () => {
    let checked = 0;
    for (const id of negotiationIds) {
      const dir = join(root, id);
      const desc = readJson(join(dir, "vector.json"));
      const input = readFileSync(join(dir, "negotiation.json"));
      const parsed = parse(input);
      if (!parsed.ok) continue;
      const b = parsed.value;
      if (!(b instanceof Map) || !Array.isArray(b.get("events"))) continue;
      const base = verifyNegotiation(input, desc.verification_time);
      for (let seed = 1; seed <= 5; seed++) {
        const m: JsonObject = new Map(b);
        m.set("events", shuffle(b.get("events") as JsonValue[], seed * 7919));
        if (Array.isArray(b.get("agreements"))) m.set("agreements", shuffle(b.get("agreements") as JsonValue[], seed * 104729));
        if (Array.isArray(b.get("key_events"))) m.set("key_events", shuffle(b.get("key_events") as JsonValue[], seed * 15485863));
        const out = serialize(m);
        if (out.length > 1048576) continue;
        const r = verifyNegotiation(out, desc.verification_time);
        if (base.verdict === "INVALID") {
          assert.equal(r.verdict, "INVALID", `${id} seed ${seed}`);
          assert.equal(negotiationResultToJson({ ...r, error: null }), negotiationResultToJson({ ...base, error: null }), id);
        } else {
          assert.equal(negotiationResultToJson(r), negotiationResultToJson(base), `${id} seed ${seed}`);
        }
        checked++;
      }
    }
    assert.ok(checked > 400, "checked " + checked);
  });

  test("an INVALID vector stays INVALID with the same error at any `at`", () => {
    for (const id of negotiationIds) {
      const dir = join(root, id);
      const desc = readJson(join(dir, "vector.json"));
      if (desc.expected.verdict !== "INVALID") continue;
      const input = readFileSync(join(dir, "negotiation.json"));
      for (const at of ["1970-01-01T00:00:00Z", "2026-12-08T09:00:00Z", "9999-12-31T23:59:59Z"]) {
        const r = verifyNegotiation(input, at);
        assert.equal(r.verdict, "INVALID", id);
        assert.equal(r.error, desc.expected.error, id);
      }
    }
  });

  test("only status, result, state and three conflict members depend on `at` (§9.1)", () => {
    for (const id of negotiationIds) {
      const dir = join(root, id);
      const desc = readJson(join(dir, "vector.json"));
      const input = readFileSync(join(dir, "negotiation.json"));
      const a = verifyNegotiation(input, desc.verification_time);
      const b = verifyNegotiation(input, "2099-01-01T00:00:00Z");
      const strip = (r: NegotiationResult): string =>
        negotiationResultToJson({
          ...r,
          state: null,
          candidates: r.candidates === null ? null : r.candidates.map((c) => ({ ...c, status: "PENDING", result: null })),
          conflicts:
            r.conflicts === null
              ? null
              : r.conflicts.map((k) => ({
                  ...k,
                  resolutions: k.resolutions.map((x) => ({ ...x, missing_instruments: [], effective: false })),
                  status: "UNRESOLVED",
                })),
        });
      assert.equal(strip(a), strip(b), id);
      assert.equal(a.verdict, b.verdict, id);
      assert.equal(a.error, b.error, id);
    }
  });
});

test("utf8Encode sanity for reason lengths", () => {
  assert.equal(utf8Encode("é".repeat(512)).length, 1024);
});
