// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

// Unit tests for amendments, dependencies and resolutions (M4, under
// warded/0.8):
// RFC-0004 §4, §5, §7, A1, A7, §9.3 and §10.2–§10.4; the version-scoped
// `agreements` caveat of RFC-0003 §7.3 (C13); and `declare-conflict`,
// `Structure`, amendment candidates and conflicts of RFC-0005 §6.2, §9.7,
// §9.8, §10.1, §10.4 and §12.4. Bundles are built and signed here with
// node:crypto Ed25519 keys; they do not depend on testvectors/.

import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { hashref, utf8Encode } from "../src/canonical.ts";
import { didKeyFromPublicKey } from "../src/identity.ts";
import {
  TAG_NEGOTIATION_EVENT,
  TAG_NEGOTIATION_EVENT_ID,
  TAG_NEGOTIATION_ID,
  negotiationResultToJson,
  verifyNegotiation,
} from "../src/negotiation.ts";
import type { NegotiationResult } from "../src/negotiation.ts";
import { OUTCOMES, SPEC, resultToJson, resultToPlain, verifyBundle } from "../src/verify.ts";
import type { Result } from "../src/verify.ts";
import {
  agreementVersionId,
  bytesOf,
  envelope,
  hex,
  makeAgreement,
  makeBundle,
  makeChain,
  makeConsent,
  makeDelegation,
  makeStatus,
  testKey,
  toJson,
} from "./helpers.ts";
import type { Envelope, Link, Plain, TestKey } from "./helpers.ts";

const AT = "2026-12-08T12:00:00Z";
const T9 = "2026-12-08T09:00:00Z";
const alice = testKey("alice");
const bob = testKey("bob");
const charlie = testKey("charlie");
const agentA = testKey("agent-a");
const agentB = testKey("agent-b");
const mallory = testKey("mallory");
const KEYS = [alice, bob, charlie, agentA, agentB, mallory];
const SMALL_ORDER = didKeyFromPublicKey(hex("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"));

type Obj = { [k: string]: Plain };
type Part = { key: TestKey; role: string };

const sorted = (xs: string[]): string[] => [...xs].sort();
/** A syntactically valid `hashref` that names nothing. */
const H = (byte: string): string => "sha256:" + byte.repeat(32);

function keyOf(did: Plain | undefined): TestKey {
  const k = KEYS.find((x) => x.did === did);
  if (k === undefined) throw new Error("unknown test key " + String(did));
  return k;
}

function without(o: Obj, key: string): Obj {
  const out: Obj = {};
  for (const [k, v] of Object.entries(o)) if (k !== key) out[k] = v;
  return out;
}

const AB: Part[] = [
  { key: alice, role: "resource-owner" },
  { key: bob, role: "counterparty" },
];
const ABC: Part[] = [...AB, { key: charlie, role: "newcomer" }];

/** The next version of `prev`: `version` + 1 and `base = vid(prev)` (RFC-0004 §4). */
function amend(prev: Obj, parts: Part[], extra: Obj = {}): Obj {
  const n = (prev.version as number) + 1;
  return makeAgreement(parts, { version: n, base: agreementVersionId(prev), title: `Calendar coordination v${n}`, ...extra });
}

/** Self-signed consents of every participant of `a`, carrying `agreementId` (RFC-0004 §6.1). */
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

const v1 = makeAgreement(AB);
const V1 = agreementVersionId(v1);
const v2 = amend(v1, ABC);
const V2 = agreementVersionId(v2);
const v3 = amend(v2, ABC, { commitments: [{ id: "c1", by: charlie.did, text: "Charlie keeps the calendar." }] });
const V3 = agreementVersionId(v3);

// ---------------------------------------------------------------------------
describe("RFC-0004 amendments (A7, §5, §10.2)", () => {
  test("version 2 with its lineage, consented by every participant → VALID, agreement_id of version 1", () => {
    const r = run(bundle(v2, [v1], consentsOf(v2, V1)));
    assert.deepEqual(resultToPlain(r), {
      verdict: "VALID",
      error: null,
      agreement_id: V1,
      version_id: V2,
      lineage: [V1],
      depends_on: [],
      state: "ACCEPTED",
      missing_consents: [],
      window: "WITHIN_VALIDITY",
      key_revocation: "unsupported",
      identities: [],
      key_basis: [],
      key_freshness: [],
      key_snapshots: [],
      delegation_revocation: "none",
      authority: [],
      dependency_check: "unsupported",
      supersession: "unchecked",
    });
  });

  test("version 3: lineage holds versions 1 and 2 in ascending order", () => {
    const r = run(bundle(v3, [v1, v2], consentsOf(v3, V1)));
    expectError(r, "VALID", null);
    assert.equal(r.agreement_id, V1);
    assert.equal(r.version_id, V3);
    assert.deepEqual(r.lineage, [V1, V2]);
  });

  test("a version 1 reports lineage [] and agreement_id = version_id; lineage [] equals absent", () => {
    const a = run(bundle(v1, undefined, consentsOf(v1, V1)));
    const b = run(bundle(v1, [], consentsOf(v1, V1)));
    expectError(a, "VALID", null);
    assert.deepEqual(a.lineage, []);
    assert.equal(a.agreement_id, V1);
    assert.equal(resultToJson(a), resultToJson(b));
  });

  test("version n needs only its own consents; no consent of an earlier version is shown (§10.2)", () => {
    const r = run(bundle(v2, [v1], []));
    expectError(r, "INDETERMINATE", "E_CONSENT_MISSING");
    assert.equal(r.agreement_id, V1);
    assert.deepEqual(r.lineage, [V1]);
    assert.equal(r.state, "PROPOSED");
    assert.deepEqual(r.missing_consents, [alice.did, bob.did, charlie.did]);
  });

  test("C2: a consent to version 2 carries version 1's id as agreement_id", () => {
    // agreement_id = the version_id of version 2 itself.
    const own = [makeConsent(v2, alice, "resource-owner"), ...consentsOf(v2, V1).slice(1)];
    expectError(run(bundle(v2, [v1], own)), "INVALID", "E_WRONG_AGREEMENT");
    // A consent to version 1 never counts for version 2.
    const old = [makeConsent(v1, alice, "resource-owner"), ...consentsOf(v2, V1).slice(1)];
    expectError(run(bundle(v2, [v1], old)), "INVALID", "E_WRONG_AGREEMENT");
  });

  test("A7.1: elements beyond n − 1 fail E_LINEAGE", () => {
    expectError(run(bundle(v1, [v1], consentsOf(v1, V1))), "INVALID", "E_LINEAGE");
    expectError(run(bundle(v2, [v1, v1], consentsOf(v2, V1))), "INVALID", "E_LINEAGE");
    expectError(run(bundle(v2, [v1, "junk"], consentsOf(v2, V1))), "INVALID", "E_LINEAGE");
  });

  test("A7.1: missing elements halt E_LINEAGE_MISSING with version_id set and the other fields null", () => {
    const expected = {
      verdict: "INDETERMINATE",
      error: "E_LINEAGE_MISSING",
      agreement_id: null,
      version_id: V3,
      lineage: null,
      depends_on: null,
      state: null,
      missing_consents: null,
      window: null,
      key_revocation: "unsupported",
      identities: null,
      key_basis: null,
      key_freshness: null,
      key_snapshots: null,
      delegation_revocation: null,
      authority: null,
      dependency_check: "unsupported",
      supersession: "unchecked",
    };
    assert.deepEqual(resultToPlain(run(bundle(v3, [v1], consentsOf(v3, V1)))), expected);
    assert.deepEqual(resultToPlain(run(bundle(v3, undefined, consentsOf(v3, V1)))), expected);
    // The halt comes before delegations, statuses and consents are read.
    assert.deepEqual(resultToPlain(run(bundle(v3, [v1], [1], [2], [3]))), expected);
  });

  test("A1–A5 of the agreement run before A7", () => {
    expectError(run(bundle({ ...v3, depends_on: [] }, [v1], [])), "INVALID", "E_SCHEMA");
    expectError(run(bundle({ ...v3, validity: { not_before: AT, not_after: T9 } }, [v1], [])), "INVALID", "E_VALIDITY");
  });

  test("A7.2: each element passes A1–A5 as an agreement of its own, with the same codes", () => {
    const cases: [string, Plain, string][] = [
      ["not an object", "junk", "E_SCHEMA"],
      ["unknown member", { ...v1, extra: 1 }, "E_SCHEMA"],
      ["wrong spec", { ...v1, spec: "warded/0.4" }, "E_SCHEMA"],
      ["duplicate participant", { ...v1, participants: [...(v1.participants as Plain[]), (v1.participants as Plain[])[0]!] }, "E_DUPLICATE_PARTICIPANT"],
      ["unusable key", { ...v1, participants: [{ actor: SMALL_ORDER, role: "resource-owner" }, (v1.participants as Plain[])[1]!] }, "E_KEY"],
      ["commitment by a stranger", { ...v1, commitments: [{ id: "c1", by: mallory.did, text: "x" }] }, "E_UNKNOWN_PARTICIPANT"],
      ["inverted validity", { ...v1, validity: { not_before: AT, not_after: T9 } }, "E_VALIDITY"],
    ];
    for (const [name, el, code] of cases) {
      expectError(run(bundle(v2, [el], consentsOf(v2, V1))), "INVALID", code, name);
    }
  });

  test("A7.2: then the element's version must be k + 1 (E_LINEAGE)", () => {
    // Reversed lineage: lineage[0] is a version 2.
    expectError(run(bundle(v3, [v2, v1], consentsOf(v3, V1))), "INVALID", "E_LINEAGE");
    expectError(run(bundle(v3, [v1, v1], consentsOf(v3, V1))), "INVALID", "E_LINEAGE");
  });

  test("A7.2: lineage[k] is checked completely before lineage[k + 1]", () => {
    // lineage[0] has the wrong version, lineage[1] fails A1: E_LINEAGE.
    expectError(run(bundle(v3, [v2, { ...v1, extra: 1 }], [])), "INVALID", "E_LINEAGE");
    // lineage[0] fails A1, lineage[1] has the wrong version: E_SCHEMA.
    expectError(run(bundle(v3, [{ ...v1, extra: 1 }, v1], [])), "INVALID", "E_SCHEMA");
  });

  test("A8 does not apply to lineage elements", () => {
    const v1m = makeAgreement(AB, { consent: { rule: "majority" } });
    const v2m = amend(v1m, ABC);
    expectError(run(bundle(v2m, [v1m], consentsOf(v2m, agreementVersionId(v1m)))), "VALID", null);
    // The same rule on the agreement itself is noted (A8).
    expectError(run(bundle(v1m, undefined, consentsOf(v1m, agreementVersionId(v1m)))), "INDETERMINATE", "E_UNSUPPORTED_CONSENT_RULE");
  });

  test("A7.3: every base names the previous version (E_LINEAGE)", () => {
    const other1 = makeAgreement(AB, { title: "Another agreement" });
    const other2 = amend(other1, ABC);
    // A version 2 of another agreement, presented with v1 as lineage.
    expectError(run(bundle(other2, [v1], consentsOf(other2, V1))), "INVALID", "E_LINEAGE");
    // lineage[1] does not link to lineage[0].
    const other3 = amend(other2, ABC);
    expectError(run(bundle(other3, [v1, other2], consentsOf(other3, V1))), "INVALID", "E_LINEAGE");
    // With its own lineage it is VALID, under its own agreement_id.
    const r = run(bundle(other3, [other1, other2], consentsOf(other3, agreementVersionId(other1))));
    expectError(r, "VALID", null);
    assert.equal(r.agreement_id, agreementVersionId(other1));
  });

  test("A7.4: participants may be added and roles changed, never removed", () => {
    const dropped = amend(v1, [{ key: alice, role: "resource-owner" }, { key: charlie, role: "newcomer" }]);
    expectError(run(bundle(dropped, [v1], consentsOf(dropped, V1))), "INVALID", "E_PARTICIPANT_DROPPED");
    // Removal in an intermediate version, even if re-added later.
    const v3d = amend(dropped, ABC);
    expectError(run(bundle(v3d, [v1, dropped], consentsOf(v3d, V1))), "INVALID", "E_PARTICIPANT_DROPPED");
    // New roles and a new order are allowed.
    const swapped = amend(v1, [{ key: bob, role: "owner" }, { key: alice, role: "guest" }]);
    expectError(run(bundle(swapped, [v1], consentsOf(swapped, V1))), "VALID", null);
  });

  test("A7.3 runs before A7.4", () => {
    const both = makeAgreement([{ key: alice, role: "resource-owner" }, { key: charlie, role: "x" }], { version: 2, base: H("ab") });
    expectError(run(bundle(both, [v1], [])), "INVALID", "E_LINEAGE");
  });

  test("A7.5: a dependency on the agreement itself or one of its lineage versions fails E_DEPENDENCY", () => {
    const onSelf = amend(v1, ABC, { depends_on: [{ agreement: V1 }] });
    expectError(run(bundle(onSelf, [v1], consentsOf(onSelf, V1))), "INVALID", "E_DEPENDENCY");
    const onV1 = amend(v1, ABC, { depends_on: [{ agreement: H("ab"), version: V1 }] });
    expectError(run(bundle(onV1, [v1], consentsOf(onV1, V1))), "INVALID", "E_DEPENDENCY");
    const onV2 = amend(v2, ABC, { depends_on: [{ agreement: H("ab"), version: V2 }] });
    expectError(run(bundle(onV2, [v1, v2], consentsOf(onV2, V1))), "INVALID", "E_DEPENDENCY");
    // A7.4 runs before A7.5.
    const droppedSelf = amend(v1, [{ key: alice, role: "resource-owner" }, { key: charlie, role: "x" }], { depends_on: [{ agreement: V1 }] });
    expectError(run(bundle(droppedSelf, [v1], [])), "INVALID", "E_PARTICIPANT_DROPPED");
  });

  test("self-dependency is checked for the agreement verified only, not for lineage elements", () => {
    const v2s = amend(v1, ABC, { depends_on: [{ agreement: V1 }] });
    const v3s = amend(v2s, ABC);
    expectError(run(bundle(v3s, [v1, v2s], consentsOf(v3s, V1))), "VALID", null);
    expectError(run(bundle(v2s, [v1], consentsOf(v2s, V1))), "INVALID", "E_DEPENDENCY");
  });

  test("forks: two versions on one base are both VALID; supersession is unchecked", () => {
    const forkA = amend(v1, ABC, { title: "Fork A" });
    const forkB = amend(v1, AB, { title: "Fork B" });
    for (const f of [forkA, forkB]) {
      const r = run(bundle(f, [v1], consentsOf(f, V1)));
      expectError(r, "VALID", null);
      assert.equal(r.agreement_id, V1);
      assert.equal(r.supersession, "unchecked");
    }
  });

  test("the longest lineage: version 32 with 31 elements → VALID", () => {
    const chain: Obj[] = [v1];
    while (chain.length < 32) chain.push(amend(chain[chain.length - 1]!, AB));
    const last = chain[31]!;
    const r = run(bundle(last, chain.slice(0, 31), consentsOf(last, V1)));
    expectError(r, "VALID", null);
    assert.equal(r.lineage!.length, 31);
    assert.deepEqual(r.lineage, chain.slice(0, 31).map(agreementVersionId));
  });

  test("B2: lineage null → E_SCHEMA", () => {
    expectError(run({ ...makeBundle(v1, []), lineage: null }), "INVALID", "E_SCHEMA");
  });
});

// ---------------------------------------------------------------------------
describe("RFC-0004 depends_on and resolves (A1, §9.3, §10.3, §10.4)", () => {
  const deps: Obj[] = [{ agreement: H("11") }, { agreement: H("22"), version: H("33") }];

  test("depends_on is echoed exactly as in the bytes and never evaluated", () => {
    const a = makeAgreement(AB, { depends_on: deps });
    const A = agreementVersionId(a);
    const r = run(bundle(a, undefined, consentsOf(a, A)));
    expectError(r, "VALID", null);
    assert.deepEqual(JSON.parse(resultToJson(r)).depends_on, deps);
    assert.equal(r.dependency_check, "unsupported");
    // Also on a non-halted INDETERMINATE result.
    const p = run(bundle(a, undefined, []));
    expectError(p, "INDETERMINATE", "E_CONSENT_MISSING");
    assert.deepEqual(JSON.parse(resultToJson(p)).depends_on, deps);
    // And INVALID → null.
    assert.equal(run(bundle(a, undefined, [1])).depends_on, null);
  });

  test("an amendment declares its own depends_on (never inherited)", () => {
    const d1 = makeAgreement(AB, { depends_on: deps });
    const d2 = amend(d1, AB);
    const r = run(bundle(d2, [d1], consentsOf(d2, agreementVersionId(d1))));
    expectError(r, "VALID", null);
    assert.deepEqual(r.depends_on, []);
  });

  test("16 dependencies and every resolution outcome are accepted", () => {
    const many = Array.from({ length: 16 }, (_, i) => ({ agreement: H((i + 16).toString(16)) }));
    const a = makeAgreement(AB, { depends_on: many });
    expectError(run(bundle(a, undefined, consentsOf(a, agreementVersionId(a)))), "VALID", null);
    for (const outcome of OUTCOMES) {
      const r = makeAgreement(AB, { resolves: { versions: [H("11"), H("22")], outcome, instruments: [H("33"), H("44")] } });
      expectError(run(bundle(r, undefined, consentsOf(r, agreementVersionId(r)))), "VALID", null, outcome);
    }
  });

  test("A1 schema of version, base, depends_on and resolves → E_SCHEMA", () => {
    const res = (over: Obj): Obj => ({ ...v1, resolves: { versions: [H("11"), H("22")], outcome: "exception", ...over } });
    const bad: [string, Obj][] = [
      ["version 0", { ...v1, version: 0 }],
      ["version a string", { ...v1, version: "1" }],
      ["version missing", without(v1, "version")],
      ["base on a version 1", { ...v1, base: V1 }],
      ["version 2 without base", without(v2, "base")],
      ["base not a hashref", { ...v2, base: "sha256:AB" }],
      ["depends_on empty", { ...v1, depends_on: [] }],
      ["depends_on 17 entries", { ...v1, depends_on: Array.from({ length: 17 }, (_, i) => ({ agreement: H((i + 16).toString(16)) })) }],
      ["depends_on descending", { ...v1, depends_on: [{ agreement: H("22") }, { agreement: H("11") }] }],
      ["depends_on two entries for one agreement", { ...v1, depends_on: [{ agreement: H("11") }, { agreement: H("11"), version: H("22") }] }],
      ["depends_on unknown member", { ...v1, depends_on: [{ agreement: H("11"), note: "x" }] }],
      ["depends_on entry without agreement", { ...v1, depends_on: [{ version: H("11") }] }],
      ["depends_on version not a hashref", { ...v1, depends_on: [{ agreement: H("11"), version: "x" }] }],
      ["depends_on element not an object", { ...v1, depends_on: [H("11")] }],
      ["depends_on not an array", { ...v1, depends_on: { agreement: H("11") } }],
      ["resolves not an object", { ...v1, resolves: [H("11"), H("22")] }],
      ["resolves one version", res({ versions: [H("11")] })],
      ["resolves 17 versions", res({ versions: Array.from({ length: 17 }, (_, i) => H((i + 16).toString(16))) })],
      ["resolves versions descending", res({ versions: [H("22"), H("11")] })],
      ["resolves versions repeated", res({ versions: [H("11"), H("11")] })],
      ["resolves unknown outcome", res({ outcome: "merger" })],
      ["resolves outcome missing", { ...v1, resolves: { versions: [H("11"), H("22")] } }],
      ["resolves instruments empty", res({ instruments: [] })],
      ["resolves instruments descending", res({ instruments: [H("44"), H("33")] })],
      ["resolves unknown member", res({ note: "x" })],
    ];
    for (const [name, a] of bad) expectError(run(bundle(a, undefined, [])), "INVALID", "E_SCHEMA", name);
  });
});

// ---------------------------------------------------------------------------
describe("RFC-0003 §7.3: delegated consent to an amendment or a resolution (C13)", () => {
  /** Alice consents through `links` (leaf signer `signer`); the others sign themselves. */
  function delegated(a: Obj, aid: string, lineage: Plain[] | undefined, links: Link[], signer: TestKey = agentA): Result {
    const leaf = links[links.length - 1]!;
    const consents = consentsOf(a, aid);
    consents[0] = makeConsent(a, alice, "resource-owner", { signer, authority: leaf.id, agreementId: aid });
    const byIssuer = new Map<string, string[]>();
    for (const l of links) {
      const did = l.payload.issuer as string;
      byIssuer.set(did, [...(byIssuer.get(did) ?? []), l.id]);
    }
    const statuses = [...byIssuer].map(([did, ids]) => makeStatus(keyOf(did), T9, ids));
    return run(bundle(a, lineage, consents, links, statuses));
  }

  test("a root restricted by counterparties only cannot authorize consent to version 2", () => {
    expectError(delegated(v2, V1, [v1], [makeDelegation(alice, agentA)]), "INVALID", "E_SCOPE");
  });

  test("a root listing version 1 does not cover version 2 (the caveat matches version_id)", () => {
    expectError(delegated(v2, V1, [v1], [makeDelegation(alice, agentA, { agreements: [V1] })]), "INVALID", "E_SCOPE");
  });

  test("a root listing the exact version_id of version 2 → counted", () => {
    const root = makeDelegation(alice, agentA, { agreements: [V2] });
    const r = delegated(v2, V1, [v1], [root]);
    expectError(r, "VALID", null);
    assert.equal(r.delegation_revocation, "fresh");
    assert.deepEqual(r.authority, [{ participant: alice.did, signer: agentA.did, chain: [root.id], status_times: [T9] }]);
    // With counterparties as well.
    const both = makeDelegation(alice, agentA, { agreements: [V1, V2], counterparties: [bob.did, charlie.did] });
    expectError(delegated(v2, V1, [v1], [both]), "VALID", null);
  });

  test("the root itself must carry agreements: a child cannot add it", () => {
    const links = makeChain([
      { issuer: alice, audience: agentA, over: { delegate: 1 } },
      { issuer: agentA, audience: agentB, over: { agreements: [V2] } },
    ]);
    expectError(delegated(v2, V1, [v1], links, agentB), "INVALID", "E_SCOPE");
    const scoped = makeChain([
      { issuer: alice, audience: agentA, over: { delegate: 1, agreements: [V2] } },
      { issuer: agentA, audience: agentB },
    ]);
    expectError(delegated(v2, V1, [v1], scoped, agentB), "VALID", null);
  });

  test("a version 1 with resolves needs the root caveat too", () => {
    const rv = makeAgreement(AB, { resolves: { versions: [H("11"), H("22")], outcome: "exception" } });
    const RV = agreementVersionId(rv);
    expectError(delegated(rv, RV, undefined, [makeDelegation(alice, agentA)]), "INVALID", "E_SCOPE");
    expectError(delegated(rv, RV, undefined, [makeDelegation(alice, agentA, { agreements: [RV] })]), "VALID", null);
  });

  test("depends_on alone does not require the root caveat", () => {
    const dv = makeAgreement(AB, { depends_on: [{ agreement: H("11") }] });
    expectError(delegated(dv, agreementVersionId(dv), undefined, [makeDelegation(alice, agentA)]), "VALID", null);
  });
});

// ---------------------------------------------------------------------------
// RFC-0005: negotiations with amendments and declared conflicts.

type Ev = Envelope & { readonly id: string };

function makeGenesis(over: Obj = {}): Obj {
  return {
    type: "warded.negotiation",
    spec: SPEC,
    nonce: "q83vEjRWeJq8vN7wEjRWeA",
    created_at: "2026-12-08T10:10:00Z",
    title: "Calendar conflicts",
    founders: [alice.did, bob.did, charlie.did],
    admission: { policy: "member-invite" },
    ...over,
  };
}

function ev(g: Obj, key: TestKey, kind: string, prev: Ev[], extra: Obj = {}, alg?: string): Ev {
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
  const e = envelope(key, payload, TAG_NEGOTIATION_EVENT, alg === undefined ? {} : { alg }) as Ev;
  Object.defineProperty(e, "id", { value: hashref(TAG_NEGOTIATION_EVENT_ID, toJson(payload)), enumerable: false });
  return e;
}

function nrun(g: Obj, events: Plain[], agreements: Plain[], at = AT): NegotiationResult {
  return verifyNegotiation(bytesOf({ type: "warded.negotiation-bundle", spec: SPEC, negotiation: g, events, agreements }), at);
}

/** The result as plain JSON, as conformance compares it. */
function plain(r: NegotiationResult): { [k: string]: unknown } {
  return JSON.parse(negotiationResultToJson(r));
}

const g0 = makeGenesis();
const joins = (g: Obj): Ev[] => [ev(g, alice, "join", []), ev(g, bob, "join", []), ev(g, charlie, "join", [])];
const [jA, jB, jC] = joins(g0) as [Ev, Ev, Ev];

// Two agreements in conflict: X = v1 (alice, bob) and Y (alice, charlie).
const y1 = makeAgreement([{ key: alice, role: "resource-owner" }, { key: charlie, role: "counterparty" }], { title: "Shared calendar" });
const Y1 = agreementVersionId(y1);
const K = sorted([V1, Y1]);
// Subjects carry no consents: they are never run through RFC-0004 (O5).
const subjectX = makeBundle(v1, []);
const subjectY = makeBundle(y1, []);
const decl = ev(g0, alice, "declare-conflict", [jA, jB, jC], { versions: K, reason: "double booking" });

function resolution(parts: Part[], resolves: Obj, extra: Obj = {}): { a: Obj; id: string; b: Obj } {
  const a = makeAgreement(parts, { title: "Resolution", resolves, ...extra });
  const id = agreementVersionId(a);
  return { a, id, b: makeBundle(a, consentsOf(a, id)) };
}

const res = resolution(ABC, { versions: K, outcome: "exception" });
const pRes = ev(g0, bob, "propose", [decl], { agreement: res.id });

describe("RFC-0005 declared conflicts (§10.4)", () => {
  test("declared, resolved by an agreement every affected actor consented to → RESOLVED", () => {
    const r = nrun(g0, [jA, jB, jC, decl, pRes], [subjectX, subjectY, res.b]);
    assert.equal(r.verdict, "VALID", r.error ?? "");
    assert.equal(r.state, "RESOLVED");
    assert.deepEqual(r.ignored_agreements, []);
    assert.equal(r.conflict_check, "declared");
    assert.deepEqual(plain(r).conflicts, [
      {
        versions: K,
        subjects: K.map((S) => ({ version_id: S, agreement_id: S, later_versions: [] })),
        declarations: [decl.id],
        declared_by: [alice.did],
        affected: sorted([alice.did, bob.did, charlie.did]),
        resolutions: [{ version_id: res.id, outcome: "exception", missing_affected: [], missing_instruments: [], effective: true }],
        status: "RESOLVED",
      },
    ]);
  });

  test("a declaration alone changes neither the verdict nor the state", () => {
    const r = nrun(g0, [jA, jB, jC, decl], [subjectX, subjectY]);
    assert.equal(r.verdict, "VALID");
    assert.equal(r.state, "OPEN");
    assert.deepEqual(r.candidates, []);
    assert.equal(r.conflicts!.length, 1);
    assert.equal(r.conflicts![0]!.status, "UNRESOLVED");
    assert.deepEqual(r.conflicts![0]!.resolutions, []);
  });

  test("subjects are read for their structure only: a poisoned subject bundle adds no note", () => {
    const r = nrun(g0, [jA, jB, jC, decl], [makeBundle(v1, [1]), { agreement: y1 }]);
    assert.equal(r.verdict, "VALID");
    assert.deepEqual(r.conflicts![0]!.subjects.map((s) => s.agreement_id), K);
    assert.deepEqual(r.conflicts![0]!.affected, sorted([alice.did, bob.did, charlie.did]));
  });

  test("a resolution that leaves out an affected actor is never effective", () => {
    const partial = resolution(AB, { versions: K, outcome: "exception" });
    const p = ev(g0, bob, "propose", [decl], { agreement: partial.id });
    const r = nrun(g0, [jA, jB, jC, decl, p], [subjectX, subjectY, partial.b]);
    assert.equal(r.candidates![0]!.status, "ACCEPTED");
    const k = r.conflicts![0]!;
    assert.deepEqual(k.resolutions, [
      { version_id: partial.id, outcome: "exception", missing_affected: [charlie.did], missing_instruments: [], effective: false },
    ]);
    assert.equal(k.status, "UNRESOLVED");
  });

  test("effective needs InForce(R): VALID and within its window at `at`", () => {
    // A missing consent: inner INDETERMINATE, the outer verdict stays VALID.
    const unsigned = { ...res.b, consents: (res.b.consents as Plain[]).slice(0, 2) };
    let r = nrun(g0, [jA, jB, jC, decl, pRes], [subjectX, subjectY, unsigned]);
    assert.equal(r.verdict, "VALID");
    assert.equal(r.conflicts![0]!.resolutions[0]!.effective, false);
    assert.equal(r.conflicts![0]!.status, "UNRESOLVED");
    // A resolution that expires at 11:00.
    const exp = resolution(ABC, { versions: K, outcome: "exception" }, { validity: { not_after: "2026-12-08T11:00:00Z" } });
    const p = ev(g0, bob, "propose", [decl], { agreement: exp.id });
    r = nrun(g0, [jA, jB, jC, decl, p], [subjectX, subjectY, exp.b]);
    assert.equal(r.conflicts![0]!.status, "UNRESOLVED");
    r = nrun(g0, [jA, jB, jC, decl, p], [subjectX, subjectY, exp.b], "2026-12-08T10:30:00Z");
    assert.equal(r.conflicts![0]!.status, "RESOLVED");
  });

  test("a resolution of another key is not listed", () => {
    const other = resolution(ABC, { versions: sorted([V1, H("ab")]), outcome: "exception" });
    const p = ev(g0, bob, "propose", [decl], { agreement: other.id });
    const r = nrun(g0, [jA, jB, jC, decl, p], [subjectX, subjectY, other.b]);
    assert.deepEqual(r.conflicts![0]!.resolutions, []);
  });

  test("a missing subject: agreement_id null, affected null, never RESOLVED, no note", () => {
    const r = nrun(g0, [jA, jB, jC, decl, pRes], [subjectX, res.b]);
    assert.equal(r.verdict, "VALID");
    const k = r.conflicts![0]!;
    assert.deepEqual(
      k.subjects.map((s) => s.agreement_id),
      K.map((S) => (S === V1 ? V1 : null)),
    );
    assert.equal(k.affected, null);
    assert.equal(k.resolutions[0]!.missing_affected, null);
    assert.equal(k.resolutions[0]!.effective, false);
    assert.equal(k.status, "UNRESOLVED");
  });

  test("a subject that passes A1–A5 but not A7: agreement_id null, affected still computed (§10.4.2)", () => {
    // v2 without its lineage: Structure(v2).participants set, agreement_id null.
    const key = sorted([V2, Y1]);
    const d = ev(g0, alice, "declare-conflict", [jA, jB, jC], { versions: key });
    const r = nrun(g0, [jA, jB, jC, d], [makeBundle(v2, []), subjectY]);
    const k = r.conflicts![0]!;
    assert.deepEqual(
      k.subjects.map((s) => s.agreement_id),
      key.map((S) => (S === Y1 ? Y1 : null)),
    );
    assert.deepEqual(k.affected, sorted([alice.did, bob.did, charlie.did]));
  });

  test("a declaration by a non-member is inert; its versions are ignored, not subjects", () => {
    const d = ev(g0, mallory, "declare-conflict", [jA], { versions: K });
    const r = nrun(g0, [jA, jB, jC, d], [subjectX, subjectY]);
    assert.equal(r.verdict, "VALID");
    assert.deepEqual(r.inert, [{ event: d.id, code: "E_NOT_MEMBER" }]);
    assert.deepEqual(r.conflicts, []);
    assert.deepEqual(r.ignored_agreements, K);
  });

  test("O3: an element named only by an unusable declaration is referenced, then ignored", () => {
    const d = ev(g0, alice, "declare-conflict", [jA], { versions: K }, "X");
    const r = nrun(g0, [jA, jB, jC, d], [subjectX, subjectY]);
    assert.equal(r.verdict, "INDETERMINATE");
    assert.equal(r.error, "E_UNSUPPORTED_ALG");
    assert.deepEqual(r.conflicts, []);
    assert.deepEqual(r.ignored_agreements, K);
    // Unreferenced by any well-formed event: INVALID.
    const r2 = nrun(g0, [jA, jB, jC], [subjectX]);
    assert.equal(r2.error, "E_UNREFERENCED_AGREEMENT");
  });

  test("equal keys merge; keys are sorted element-wise, a proper prefix first", () => {
    const d2 = ev(g0, bob, "declare-conflict", [jB], { versions: K, reason: "other words" });
    const k12 = [H("11"), H("22")];
    const k123 = [H("11"), H("22"), H("33")];
    const k13 = [H("11"), H("33")];
    const k23 = [H("22"), H("33")];
    const ds = [k23, k123, k13, k12].map((versions) => ev(g0, charlie, "declare-conflict", [jC], { versions }));
    const r = nrun(g0, [jA, jB, jC, decl, d2, ...ds], [subjectX, subjectY]);
    assert.equal(r.verdict, "VALID");
    const keys = r.conflicts!.map((k) => k.versions);
    assert.equal(keys.length, 5);
    const synthetic = new Set([k12, k123, k13, k23].map((k) => k.join()));
    assert.deepEqual(
      keys.filter((k) => synthetic.has(k.join())),
      [k12, k123, k13, k23],
    );
    // The whole list is in element-wise order (§4): compare first elements,
    // then the next ones, a proper prefix first.
    const elementWise = (a: string[], b: string[]): number => {
      for (let i = 0; i < Math.min(a.length, b.length); i++) if (a[i] !== b[i]) return a[i]! < b[i]! ? -1 : 1;
      return a.length - b.length;
    };
    for (let i = 1; i < keys.length; i++) assert.ok(elementWise(keys[i - 1]!, keys[i]!) < 0, `keys ${i - 1}, ${i}`);
    const merged = r.conflicts!.find((k) => k.versions.join() === K.join())!;
    assert.deepEqual(merged.declarations, sorted([decl.id, d2.id]));
    assert.deepEqual(merged.declared_by, sorted([alice.did, bob.did]));
    for (const k of r.conflicts!) {
      if (k === merged) continue;
      assert.equal(k.affected, null);
      assert.equal(k.status, "UNRESOLVED");
      assert.deepEqual(k.declared_by, [charlie.did]);
    }
  });

  test("declare-conflict schema (V1) → E_SCHEMA; reason up to 1024 bytes", () => {
    const bad: [string, Obj][] = [
      ["one version", { versions: [H("11")] }],
      ["17 versions", { versions: Array.from({ length: 17 }, (_, i) => H((i + 16).toString(16))) }],
      ["descending", { versions: [H("22"), H("11")] }],
      ["repeated", { versions: [H("11"), H("11")] }],
      ["not a hashref", { versions: [H("11"), "x"] }],
      ["versions missing", {}],
      ["empty reason", { versions: [H("11"), H("22")], reason: "" }],
      ["reason of 1025 bytes", { versions: [H("11"), H("22")], reason: "é".repeat(512) + "x" }],
      ["unknown member", { versions: [H("11"), H("22")], proposal: H("33") }],
    ];
    for (const [name, extra] of bad) {
      const r = nrun(g0, [jA, ev(g0, alice, "declare-conflict", [jA], extra)], []);
      assert.equal(r.error, "E_SCHEMA", name);
    }
    assert.equal(utf8Encode("é".repeat(512)).length, 1024);
    const ok = nrun(g0, [jA, ev(g0, alice, "declare-conflict", [jA], { versions: [H("11"), H("22")], reason: "é".repeat(512) })], []);
    assert.equal(ok.verdict, "VALID");
    // The reserved kind `resolve` (§6.5).
    assert.equal(nrun(g0, [jA, ev(g0, alice, "resolve", [jA], { versions: [H("11"), H("22")] })], []).error, "E_SCHEMA");
  });
});

// ---------------------------------------------------------------------------
describe("RFC-0005 amendment candidates and instruments (§10.1, §10.4.3, §12.4)", () => {
  // v1b: version 2 of v1 among alice and bob, consented.
  const v1b = amend(v1, AB);
  const V1B = agreementVersionId(v1b);
  const v1bBundle = bundle(v1b, [v1], consentsOf(v1b, V1));

  test("an amendment candidate reports version, agreement_id and amends_origin from Structure", () => {
    const g = makeGenesis({ origin: [V1] });
    const [a, b, c] = joins(g) as [Ev, Ev, Ev];
    const p = ev(g, alice, "propose", [a, b, c], { agreement: V1B });
    const pOrigin = ev(g, alice, "propose", [a, b, c], { agreement: V1 });
    const r = nrun(g, [a, b, c, p, pOrigin], [v1bBundle, makeBundle(v1, [])]);
    assert.equal(r.verdict, "VALID", r.error ?? "");
    assert.deepEqual(r.inert, [{ event: pOrigin.id, code: "E_ORIGIN_PROPOSED" }]);
    assert.deepEqual(r.ignored_agreements, [V1]);
    const cand = r.candidates![0]!;
    assert.equal(cand.version_id, V1B);
    assert.equal(cand.version, 2);
    assert.equal(cand.agreement_id, V1);
    assert.equal(cand.amends_origin, true);
    assert.equal(cand.status, "ACCEPTED");
    assert.deepEqual((cand.result as { lineage: string[] }).lineage, [V1]);
  });

  test("origin listing a later version: that version is inert, its successors are flagged", () => {
    const v1c = amend(v1b, AB);
    const V1C = agreementVersionId(v1c);
    const g = makeGenesis({ origin: [V1B] });
    const [a, b, c] = joins(g) as [Ev, Ev, Ev];
    const pB = ev(g, alice, "propose", [a, b, c], { agreement: V1B });
    const pC = ev(g, alice, "propose", [a, b, c], { agreement: V1C });
    const p1 = ev(g, bob, "propose", [a, b, c], { agreement: V1 });
    const r = nrun(g, [a, b, c, pB, pC, p1], [v1bBundle, bundle(v1c, [v1, v1b], consentsOf(v1c, V1)), makeBundle(v1, consentsOf(v1, V1))]);
    assert.deepEqual(r.inert, [{ event: pB.id, code: "E_ORIGIN_PROPOSED" }]);
    const byId = new Map(r.candidates!.map((x) => [x.version_id, x]));
    assert.equal(byId.get(V1C)!.amends_origin, true);
    // Limit (§12.4 item 4): an earlier version is not flagged.
    assert.equal(byId.get(V1)!.amends_origin, false);
  });

  test("agreement_id null when A7 does not pass on the element; participants still read", () => {
    const g = makeGenesis({ origin: [V1] });
    const [a, b, c] = joins(g) as [Ev, Ev, Ev];
    const self = amend(v1, AB, { depends_on: [{ agreement: V1 }] });
    const cases: [string, Obj, Obj, string][] = [
      ["lineage missing", v1b, makeBundle(v1b, consentsOf(v1b, V1)), "E_LINEAGE_MISSING"],
      ["lineage not an array", v1b, { ...makeBundle(v1b, consentsOf(v1b, V1)), lineage: {} }, "E_SCHEMA"],
      ["self-dependent", self, bundle(self, [v1], consentsOf(self, V1)), "E_DEPENDENCY"],
    ];
    for (const [name, agr, el, code] of cases) {
      const p = ev(g, alice, "propose", [a, b, c], { agreement: agreementVersionId(agr) });
      const r = nrun(g, [a, b, c, p], [el]);
      assert.equal(r.verdict, "VALID", name);
      const cand = r.candidates![0]!;
      assert.equal(cand.version, 2, name);
      assert.equal(cand.agreement_id, null, name);
      assert.equal(cand.amends_origin, false, name);
      assert.deepEqual(cand.participants, [alice.did, bob.did], name);
      assert.equal((cand.result as { error: string }).error, code, name);
    }
  });

  test("a poisoned amendment bundle cannot hide which agreement it amends", () => {
    const g = makeGenesis({ origin: [V1] });
    const [a, b, c] = joins(g) as [Ev, Ev, Ev];
    const p = ev(g, alice, "propose", [a, b, c], { agreement: V1B });
    const r = nrun(g, [a, b, c, p], [{ ...v1bBundle, consents: [...(v1bBundle.consents as Plain[]), 1] }]);
    const cand = r.candidates![0]!;
    assert.equal((cand.result as { verdict: string }).verdict, "INVALID");
    assert.equal(cand.agreement_id, V1);
    assert.equal(cand.amends_origin, true);
  });

  test("later_versions lists candidates and subjects whose lineage contains the subject", () => {
    const pB = ev(g0, alice, "propose", [decl], { agreement: V1B });
    const r = nrun(g0, [jA, jB, jC, decl, pB], [subjectX, subjectY, v1bBundle]);
    const k = r.conflicts![0]!;
    assert.deepEqual(
      k.subjects.map((s) => s.later_versions),
      K.map((S) => (S === V1 ? [V1B] : [])),
    );
    // A later version that is only a subject of another declaration counts too.
    const d2 = ev(g0, bob, "declare-conflict", [jB], { versions: sorted([V1B, H("ab")]) });
    const r2 = nrun(g0, [jA, jB, jC, decl, d2], [subjectX, subjectY, v1bBundle]);
    const k2 = r2.conflicts!.find((x) => x.versions.join() === K.join())!;
    assert.deepEqual(
      k2.subjects.map((s) => s.later_versions),
      K.map((S) => (S === V1 ? [V1B] : [])),
    );
    // An ignored element does not.
    const r3 = nrun(g0, [jA, jB, jC, decl, ev(g0, mallory, "propose", [jA], { agreement: V1B })], [subjectX, subjectY, v1bBundle]);
    assert.deepEqual(r3.ignored_agreements, [V1B]);
    assert.deepEqual(r3.conflicts![0]!.subjects.map((s) => s.later_versions), [[], []]);
  });

  test("instruments must be in force; an amendment's must be later versions of a subject", () => {
    const pB = ev(g0, alice, "propose", [decl], { agreement: V1B });
    const u = makeAgreement(AB, { title: "Unrelated replacement" });
    const U = agreementVersionId(u);
    const pU = ev(g0, alice, "propose", [decl], { agreement: U });
    const uBundle = makeBundle(u, consentsOf(u, U));

    const check = (outcome: string, instrument: string, extraEvents: Ev[], extraAgreements: Plain[], want: string[]): void => {
      const rs = resolution(ABC, { versions: K, outcome, instruments: [instrument] });
      const p = ev(g0, bob, "propose", [decl], { agreement: rs.id });
      const r = nrun(g0, [jA, jB, jC, decl, p, ...extraEvents], [subjectX, subjectY, rs.b, ...extraAgreements]);
      assert.equal(r.verdict, "VALID", `${outcome} ${r.error}`);
      const x = r.conflicts![0]!.resolutions[0]!;
      assert.deepEqual(x.missing_instruments, want, outcome);
      assert.equal(x.effective, want.length === 0, outcome);
      assert.equal(r.conflicts![0]!.status, want.length === 0 ? "RESOLVED" : "UNRESOLVED", outcome);
    };

    // A later version of a subject, VALID here: fine for "amendment".
    check("amendment", V1B, [pB], [v1bBundle], []);
    // Not VALID (a consent missing): not in force.
    check("amendment", V1B, [pB], [{ ...v1bBundle, consents: (v1bBundle.consents as Plain[]).slice(1) }], [V1B]);
    // Absent from the bundle, or present only as an ignored element: not in force.
    check("amendment", V1B, [], [], [V1B]);
    check("amendment", V1B, [ev(g0, mallory, "propose", [jA], { agreement: V1B })], [v1bBundle], [V1B]);
    // VALID but not a later version of a subject: missing for "amendment" only.
    check("amendment", U, [pU], [uBundle], [U]);
    check("replacement", U, [pU], [uBundle], []);
  });
});
