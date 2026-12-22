// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

// Unit tests for delegated consent and revocation (RFC-0003; RFC-0004 §8.5–§8.7,
// §9.3; RFC-0006 §4.2). Bundles are built and signed here with node:crypto
// Ed25519 keys; they do not depend on testvectors/.

import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { b64urlEncode, didKeyFromPublicKey, secs } from "../src/identity.ts";
import { resultToJson, verifyBundle } from "../src/verify.ts";
import type { Result } from "../src/verify.ts";
import {
  agreementVersionId,
  bytesOf,
  delegationId,
  hex,
  makeAgreement,
  makeBundle,
  makeChain,
  makeConsent,
  makeDelegation,
  makeStatus,
  testKey,
} from "./helpers.ts";
import type { Envelope, Link, Plain, TestKey } from "./helpers.ts";

const AT = "2026-12-08T12:00:00Z";
const T9 = "2026-12-08T09:00:00Z";
const alice = testKey("alice");
const bob = testKey("bob");
const agentA = testKey("agent-a");
const agentB = testKey("agent-b");
const charlie = testKey("charlie");
const mallory = testKey("mallory");
const KEYS = [alice, bob, agentA, agentB, charlie, mallory];

const ag = makeAgreement([
  { key: alice, role: "resource-owner" },
  { key: bob, role: "counterparty" },
]);
const AID = agreementVersionId(ag);
const OTHER_ID = "sha256:" + "ab".repeat(32);
const SMALL_ORDER = didKeyFromPublicKey(hex("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"));

function keyOf(did: Plain | undefined): TestKey {
  const k = KEYS.find((x) => x.did === did);
  if (k === undefined) throw new Error("unknown test key " + String(did));
  return k;
}

/** One status per issuer listing every `check=status` link it issued as active. */
function freshFor(links: Link[], issuedAt = T9): Envelope[] {
  const byIssuer = new Map<string, string[]>();
  for (const l of links) {
    if ((l.payload.revocation as { check: string }).check !== "status") continue;
    const did = l.payload.issuer as string;
    if (!byIssuer.has(did)) byIssuer.set(did, []);
    byIssuer.get(did)!.push(l.id);
  }
  return [...byIssuer].map(([did, ids]) => makeStatus(keyOf(did), issuedAt, ids));
}

interface Scenario {
  links: Link[];
  statuses?: Plain[];
  signer?: TestKey;
  agreement?: Plain;
  at?: string;
  delegations?: Plain[];
  authority?: string;
}

/** Alice consents through `links` (signed by `signer`), Bob signs himself. */
function bundleVia(s: Scenario): Plain {
  const a = s.agreement ?? ag;
  const leaf = s.links[s.links.length - 1]!;
  const cA = makeConsent(a, alice, "resource-owner", { signer: s.signer ?? agentA, authority: s.authority ?? leaf.id });
  const cB = makeConsent(a, bob, "counterparty");
  return makeBundle(a, [cA, cB], s.delegations ?? s.links, s.statuses ?? freshFor(s.links));
}

function via(s: Scenario): Result {
  return verifyBundle(bytesOf(bundleVia(s)), s.at ?? AT);
}

function run(bundle: Plain, at = AT): Result {
  return verifyBundle(bytesOf(bundle), at);
}

function expectError(r: Result, verdict: string, error: string | null): void {
  assert.equal(r.verdict, verdict, resultToJson(r));
  assert.equal(r.error, error, resultToJson(r));
}

const root1 = makeDelegation(alice, agentA);
const window24h = { not_before: "2026-12-08T00:00:00Z", not_after: "2026-12-09T00:00:00Z" };
const NONE = { check: "none" };

/** Two-link chain alice → agent-a → agent-b, signer agent-b. */
function twoLinks(rootOver: { [k: string]: Plain | undefined }, childOver: { [k: string]: Plain | undefined }): Link[] {
  return makeChain([
    { issuer: alice, audience: agentA, over: { delegate: 1, ...rootOver } },
    { issuer: agentA, audience: agentB, over: childOver },
  ]);
}

// ---------------------------------------------------------------------------
describe("RFC-0006 §4.2 secs()", () => {
  test("examples", () => {
    assert.equal(secs("0001-01-01T00:00:00Z"), 0);
    assert.equal(secs("0001-01-01T00:01:00Z"), 60);
    assert.equal(secs("1970-01-01T00:00:00Z"), 62135596800);
    assert.equal(secs("9999-12-31T23:59:59Z"), 315537897599);
    assert.equal(secs("2000-03-01T00:00:00Z") - secs("2000-02-28T00:00:00Z"), 172800);
    assert.equal(secs("2100-03-01T00:00:00Z") - secs("2100-02-28T00:00:00Z"), 86400);
    assert.equal(secs("2028-03-01T00:00:00Z") - secs("2028-02-28T00:00:00Z"), 172800);
    assert.equal(secs("0100-03-01T00:00:00Z") - secs("0100-02-28T00:00:00Z"), 86400);
    assert.equal(secs("0400-03-01T00:00:00Z") - secs("0400-02-28T00:00:00Z"), 172800);
  });
  test("strictly increasing with string order across a sample", () => {
    const ts = [
      "0001-01-01T00:00:00Z",
      "0001-12-31T23:59:59Z",
      "0004-02-29T00:00:00Z",
      "0099-12-31T23:59:59Z",
      "0100-01-01T00:00:00Z",
      "1969-12-31T23:59:59Z",
      "2026-12-08T12:00:00Z",
      "9999-12-31T23:59:59Z",
    ];
    for (let i = 1; i < ts.length; i++) assert.ok(secs(ts[i - 1]!) < secs(ts[i]!));
  });
  test("rejects invalid timestamps", () => {
    assert.throws(() => secs("2026-02-29T00:00:00Z"));
  });
  test("no platform date library in verifier sources", () => {
    const here = dirname(fileURLToPath(import.meta.url));
    for (const f of ["identity.ts", "authority.ts", "verify.ts", "schema.ts", "keylog.ts", "negotiation.ts"]) {
      const b = readFileSync(join(here, "..", "src", f));
      let s = "";
      for (const c of b) s += String.fromCharCode(c);
      assert.ok(!/\bDate\b/.test(s), f + " uses Date");
    }
  });
});

// ---------------------------------------------------------------------------
describe("valid delegated consents and result fields", () => {
  test("one-link chain, check=status, fresh: exact result", () => {
    const r = via({ links: [root1] });
    assert.deepEqual(JSON.parse(resultToJson(r)), {
      verdict: "VALID",
      error: null,
      agreement_id: AID,
      version_id: AID,
      lineage: [],
      depends_on: [],
      state: "ACCEPTED",
      missing_consents: [],
      window: "WITHIN_VALIDITY",
      key_revocation: "unsupported",
      identities: [],
      key_basis: [],
      key_freshness: [],
      key_snapshots: [],
      delegation_revocation: "fresh",
      authority: [{ participant: alice.did, signer: agentA.did, chain: [root1.id], status_times: [T9] }],
      dependency_check: "unsupported",
      supersession: "unchecked",
    });
  });

  test("delegation_id is hashref(warded/v1/delegation-id, payload)", () => {
    assert.equal(root1.id, delegationId(root1.payload));
    assert.match(root1.id, /^sha256:[0-9a-f]{64}$/);
    // The id depends on the payload only, not the signature.
    const reSigned = { ...root1, signature: { ...root1.signature, alg: "X" } };
    assert.equal(delegationId(reSigned.payload), root1.id);
  });

  test("one-link chain, check=none: unchecked, status_times [null]", () => {
    const l = makeDelegation(alice, agentA, { validity: window24h, revocation: NONE });
    const r = via({ links: [l] });
    expectError(r, "VALID", null);
    assert.equal(r.delegation_revocation, "unchecked");
    assert.deepEqual(r.authority, [{ participant: alice.did, signer: agentA.did, chain: [l.id], status_times: [null] }]);
  });

  test("two-link chain, status root and none leaf: unchecked", () => {
    const links = twoLinks({}, { validity: window24h, revocation: NONE });
    const r = via({ links, signer: agentB });
    expectError(r, "VALID", null);
    assert.equal(r.delegation_revocation, "unchecked");
    assert.deepEqual(r.authority![0]!.chain, [links[0]!.id, links[1]!.id]);
    assert.deepEqual(r.authority![0]!.status_times, [T9, null]);
  });

  test("two-link chain, both check=status: fresh, both status times", () => {
    const links = twoLinks({}, {});
    const statuses = [makeStatus(alice, "2026-12-08T08:00:00Z", [links[0]!.id]), makeStatus(agentA, T9, [links[1]!.id])];
    const r = via({ links, signer: agentB, statuses });
    expectError(r, "VALID", null);
    assert.equal(r.delegation_revocation, "fresh");
    assert.deepEqual(r.authority![0]!.status_times, ["2026-12-08T08:00:00Z", T9]);
  });

  test("valid attenuation of every caveat passes", () => {
    const links = makeChain([
      {
        issuer: alice,
        audience: agentA,
        over: {
          actions: ["agreement.consent", "agreement.read"],
          roles: ["resource-owner", "observer"],
          agreements: [AID, OTHER_ID],
          counterparties: [bob.did, charlie.did],
          delegate: 3,
          validity: { not_before: "2026-12-01T00:00:00Z", not_after: "2027-01-01T00:00:00Z" },
        },
      },
      {
        issuer: agentA,
        audience: agentB,
        over: {
          roles: ["resource-owner"],
          agreements: [AID],
          counterparties: [bob.did],
          commitments: "none",
          delegate: 1,
          validity: { not_before: "2026-12-02T00:00:00Z", not_after: "2026-12-31T00:00:00Z" },
        },
      },
    ]);
    expectError(via({ links, signer: agentB }), "VALID", null);
  });

  test("authority ordered by participants, not consent order (dual agency)", () => {
    const la = makeDelegation(alice, agentA);
    const lb = makeDelegation(bob, agentA, { roles: ["counterparty"] });
    const cA = makeConsent(ag, alice, "resource-owner", { signer: agentA, authority: la.id });
    const cB = makeConsent(ag, bob, "counterparty", { signer: agentA, authority: lb.id });
    const statuses = [makeStatus(bob, T9, [lb.id]), makeStatus(alice, "2026-12-08T10:00:00Z", [la.id])];
    for (const consents of [[cB, cA], [cA, cB]]) {
      for (const delegations of [[lb, la], [la, lb]]) {
        const r = run(makeBundle(ag, consents, delegations, statuses));
        expectError(r, "VALID", null);
        assert.deepEqual(r.authority, [
          { participant: alice.did, signer: agentA.did, chain: [la.id], status_times: ["2026-12-08T10:00:00Z"] },
          { participant: bob.did, signer: agentA.did, chain: [lb.id], status_times: [T9] },
        ]);
      }
    }
  });

  test("delegation_revocation none: unused delegation and status, self-signed only", () => {
    const cA = makeConsent(ag, alice, "resource-owner");
    const cB = makeConsent(ag, bob, "counterparty");
    const r = run(makeBundle(ag, [cA, cB], [root1], freshFor([root1])));
    expectError(r, "VALID", null);
    assert.equal(r.delegation_revocation, "none");
    assert.deepEqual(r.authority, []);
  });

  test("delegations/revocations absent and [] give identical results", () => {
    const cA = makeConsent(ag, alice, "resource-owner");
    const cB = makeConsent(ag, bob, "counterparty");
    const absent = run(makeBundle(ag, [cA, cB]));
    const empty = run(makeBundle(ag, [cA, cB], [], []));
    assert.notDeepEqual(bytesOf(makeBundle(ag, [cA, cB])), bytesOf(makeBundle(ag, [cA, cB], [], [])));
    assert.deepEqual(absent, empty);
    expectError(absent, "VALID", null);
    assert.equal(absent.delegation_revocation, "none");
    assert.deepEqual(absent.authority, []);
  });

  test("several fresh statuses: greatest issued_at; others ignored", () => {
    const statuses = [
      makeStatus(alice, "2026-12-08T08:00:00Z", [root1.id]),
      makeStatus(alice, "2026-12-08T10:00:00Z", [root1.id]),
      makeStatus(alice, T9, [root1.id]),
      makeStatus(alice, "2026-12-08T13:00:00Z", [root1.id]), // later than at
      makeStatus(bob, "2026-12-08T11:00:00Z", [root1.id]), // other issuer
      makeStatus(alice, "2026-12-08T11:30:00Z", [], []), // does not list it
    ];
    const r = via({ links: [root1], statuses });
    expectError(r, "VALID", null);
    assert.deepEqual(r.authority![0]!.status_times, ["2026-12-08T10:00:00Z"]);
  });

  test("8-link chain is accepted", () => {
    const links = longChain(8);
    const r = via({ links, signer: agentB });
    expectError(r, "VALID", null);
    assert.deepEqual(r.authority![0]!.chain, links.map((l) => l.id));
    assert.deepEqual(r.authority![0]!.status_times, new Array(8).fill(null));
  });
});

/** n links alice → A → B → A …, check=none, delegate 7, 6, …, floored at 0. */
function longChain(n: number): Link[] {
  const specs = [];
  for (let i = 0; i < n; i++) {
    specs.push({
      issuer: i === 0 ? alice : i % 2 === 1 ? agentA : agentB,
      audience: i % 2 === 0 ? agentA : agentB,
      over: { delegate: Math.max(7 - i, 0), validity: window24h, revocation: NONE },
    });
  }
  return makeChain(specs);
}

// ---------------------------------------------------------------------------
describe("C10 resolution and C11 shape", () => {
  test("9 links all present → E_AUTHORITY_CHAIN", () => {
    const links = longChain(9);
    assert.equal(links[8]!.payload.audience, agentA.did);
    expectError(via({ links, signer: agentA }), "INVALID", "E_AUTHORITY_CHAIN");
  });
  test("9 links with the root missing → E_AUTHORITY_CHAIN, not E_AUTHORITY_MISSING", () => {
    const links = longChain(9);
    expectError(via({ links, signer: agentA, delegations: links.slice(1) }), "INVALID", "E_AUTHORITY_CHAIN");
  });
  test("9 links whose last 8 alone would be rooted at the participant → E_AUTHORITY_CHAIN", () => {
    // root: agent-b → alice; then alice → A → B → … (8 links). Truncating to
    // the last 8 would pass C11; C10 must fail on the 8th link's parent.
    const specs = [{ issuer: agentB, audience: alice, over: { delegate: 7, validity: window24h, revocation: NONE } }];
    for (let i = 1; i < 9; i++) {
      specs.push({
        issuer: i === 1 ? alice : i % 2 === 0 ? agentA : agentB,
        audience: i % 2 === 1 ? agentA : agentB,
        over: { delegate: Math.max(7 - i, 0), validity: window24h, revocation: NONE },
      });
    }
    const links = makeChain(specs);
    assert.equal(links[8]!.payload.audience, agentB.did);
    expectError(via({ links, signer: agentB }), "INVALID", "E_AUTHORITY_CHAIN");
    expectError(via({ links, signer: agentB, delegations: links.slice(1) }), "INVALID", "E_AUTHORITY_CHAIN");
  });
  test("8 links with the root missing → E_AUTHORITY_MISSING", () => {
    const links = longChain(8);
    const r = via({ links, signer: agentB, delegations: links.slice(1) });
    expectError(r, "INDETERMINATE", "E_AUTHORITY_MISSING");
  });
  test("missing leaf → INDETERMINATE E_AUTHORITY_MISSING, consent not counted", () => {
    const r = via({ links: [root1], delegations: [] });
    expectError(r, "INDETERMINATE", "E_AUTHORITY_MISSING");
    assert.equal(r.state, "PROPOSED");
    assert.deepEqual(r.missing_consents, [alice.did]);
    assert.equal(r.window, null);
    assert.equal(r.delegation_revocation, "none");
    assert.deepEqual(r.authority, []);
    assert.equal(r.agreement_id, AID);
  });
  test("unusable link (alg X) → uncounted, first note is E_UNSUPPORTED_ALG from D6", () => {
    const l = makeDelegation(alice, agentA, {}, { alg: "X" });
    const r = via({ links: [l] });
    expectError(r, "INDETERMINATE", "E_UNSUPPORTED_ALG");
    assert.equal(r.state, "PROPOSED");
    assert.deepEqual(r.missing_consents, [alice.did]);
    assert.equal(r.delegation_revocation, "none");
    assert.deepEqual(r.authority, []);
  });
  test("unusable intermediate link → uncounted", () => {
    const links = twoLinks({}, {});
    const badRoot = { ...links[0]!, signature: { ...links[0]!.signature, alg: "X" } };
    const r = via({ links, signer: agentB, delegations: [badRoot, links[1]!] });
    expectError(r, "INDETERMINATE", "E_UNSUPPORTED_ALG");
    assert.deepEqual(r.missing_consents, [alice.did]);
  });
  test("root issuer is not the participant → E_AUTHORITY_CHAIN", () => {
    const l = makeDelegation(charlie, agentA);
    expectError(via({ links: [l] }), "INVALID", "E_AUTHORITY_CHAIN");
  });
  test("link issuer is not its parent's audience → E_AUTHORITY_CHAIN", () => {
    const root = makeDelegation(alice, agentA, { delegate: 1 });
    const child = makeDelegation(charlie, agentB, { parent: root.id });
    expectError(via({ links: [root, child], signer: agentB }), "INVALID", "E_AUTHORITY_CHAIN");
  });
  test("leaf audience is not the signer → E_AUTHORITY_CHAIN", () => {
    expectError(via({ links: [root1], signer: agentB }), "INVALID", "E_AUTHORITY_CHAIN");
  });
  test("same actor several times in a chain is allowed (A → B → A)", () => {
    const links = makeChain([
      { issuer: alice, audience: agentA, over: { delegate: 2 } },
      { issuer: agentA, audience: agentB, over: { delegate: 1 } },
      { issuer: agentB, audience: agentA, over: { delegate: 0 } },
    ]);
    const r = via({ links, signer: agentA });
    expectError(r, "VALID", null);
    assert.equal(r.authority![0]!.chain.length, 3);
  });
});

// ---------------------------------------------------------------------------
describe("C12 attenuation → E_AMPLIFICATION", () => {
  const cases: [string, { [k: string]: Plain | undefined }, { [k: string]: Plain | undefined }][] = [
    ["child action not in parent", {}, { actions: ["agreement.consent", "agreement.read"] }],
    ["child role not in parent", {}, { roles: ["resource-owner", "observer"] }],
    ["child without agreements under a parent with it", { agreements: [AID] }, { agreements: undefined }],
    ["child agreements not a subset", { agreements: [AID] }, { agreements: [AID, OTHER_ID] }],
    ["child without counterparties under a parent with it", { counterparties: [bob.did] }, { counterparties: undefined }],
    ["child counterparties not a subset", { counterparties: [bob.did] }, { counterparties: [bob.did, charlie.did] }],
    ["child without commitments none under a parent with it", { commitments: "none" }, {}],
    ["parent delegate 0 with a child", { delegate: 0 }, { delegate: 0 }],
    ["child delegate not smaller", { delegate: 1 }, { delegate: 1 }],
    [
      "child not_before earlier",
      {},
      { validity: { not_before: "2026-11-30T23:59:59Z", not_after: "2027-01-01T00:00:00Z" } },
    ],
    [
      "child not_after later",
      {},
      { validity: { not_before: "2026-12-01T00:00:00Z", not_after: "2027-01-01T00:00:01Z" } },
    ],
  ];
  for (const [name, rootOver, childOver] of cases) {
    test(name, () => {
      const links = twoLinks(rootOver, childOver);
      expectError(via({ links, signer: agentB }), "INVALID", "E_AMPLIFICATION");
    });
  }
  test("equal caveats and windows are allowed (subset, inclusive bounds)", () => {
    const over = { agreements: [AID], counterparties: [bob.did], commitments: "none" };
    expectError(via({ links: twoLinks(over, over), signer: agentB }), "VALID", null);
  });
});

// ---------------------------------------------------------------------------
describe("C13 leaf scope → E_SCOPE", () => {
  test("agreement.consent missing from leaf actions", () => {
    expectError(via({ links: [makeDelegation(alice, agentA, { actions: ["agreement"] })] }), "INVALID", "E_SCOPE");
  });
  test("consent role not in leaf roles", () => {
    expectError(via({ links: [makeDelegation(alice, agentA, { roles: ["counterparty"] })] }), "INVALID", "E_SCOPE");
  });
  test("version_id (= agreement_id for a version 1) not in leaf agreements; present → VALID", () => {
    expectError(via({ links: [makeDelegation(alice, agentA, { agreements: [OTHER_ID] })] }), "INVALID", "E_SCOPE");
    expectError(via({ links: [makeDelegation(alice, agentA, { agreements: [OTHER_ID, AID] })] }), "VALID", null);
  });
  test("counterparties violation; listed → VALID", () => {
    expectError(via({ links: [makeDelegation(alice, agentA, { counterparties: [charlie.did] })] }), "INVALID", "E_SCOPE");
    expectError(via({ links: [makeDelegation(alice, agentA, { counterparties: [bob.did] })] }), "VALID", null);
  });
  test("commitments none violated by a commitment by the principal; by another → VALID", () => {
    const l = makeDelegation(alice, agentA, { commitments: "none" });
    const byAlice = makeAgreement(
      [
        { key: alice, role: "resource-owner" },
        { key: bob, role: "counterparty" },
      ],
      { commitments: [{ id: "c1", by: alice.did, text: "Alice pays." }] },
    );
    const byBob = { ...byAlice, commitments: [{ id: "c1", by: bob.did, text: "Bob pays." }] };
    expectError(via({ links: [l], agreement: byAlice }), "INVALID", "E_SCOPE");
    expectError(via({ links: [l], agreement: byBob }), "VALID", null);
  });
  test("self-dealing: leaf audience is a participant", () => {
    const three = makeAgreement([
      { key: alice, role: "resource-owner" },
      { key: bob, role: "counterparty" },
      { key: agentA, role: "agent" },
    ]);
    expectError(via({ links: [root1], agreement: three }), "INVALID", "E_SCOPE");
  });
  test("intermediate audience is a participant", () => {
    const three = makeAgreement([
      { key: alice, role: "resource-owner" },
      { key: bob, role: "counterparty" },
      { key: agentA, role: "agent" },
    ]);
    expectError(via({ links: twoLinks({}, {}), signer: agentB, agreement: three }), "INVALID", "E_SCOPE");
  });
  test("delegated consent signed by another participant fails at C11 shape or C13", () => {
    // bob signs for alice with a chain alice → bob: bob is a participant.
    const l = makeDelegation(alice, bob);
    expectError(via({ links: [l], signer: bob }), "INVALID", "E_SCOPE");
  });
});

// ---------------------------------------------------------------------------
describe("C14 revocation (union) → E_REVOKED", () => {
  const revoking = makeStatus(alice, "2026-12-08T10:00:00Z", [], [root1.id]);
  const older = makeStatus(alice, T9, [root1.id]);
  test("root revoked by its issuer, in either status order", () => {
    expectError(via({ links: [root1], statuses: [older, revoking] }), "INVALID", "E_REVOKED");
    expectError(via({ links: [root1], statuses: [revoking, older] }), "INVALID", "E_REVOKED");
  });
  test("revocation applies whatever issued_at and at", () => {
    const future = makeStatus(alice, "2030-01-01T00:00:00Z", [], [root1.id]);
    expectError(via({ links: [root1], statuses: [older, future] }), "INVALID", "E_REVOKED");
    expectError(via({ links: [root1], statuses: [older, future], at: "2026-12-01T00:00:00Z" }), "INVALID", "E_REVOKED");
  });
  test("intermediate link revoked by its own issuer", () => {
    const links = makeChain([
      { issuer: alice, audience: agentA, over: { delegate: 2 } },
      { issuer: agentA, audience: agentB, over: { delegate: 1 } },
      { issuer: agentB, audience: agentA, over: { delegate: 0 } },
    ]);
    const statuses = [...freshFor(links), makeStatus(agentA, "2026-12-08T10:00:00Z", [], [links[1]!.id])];
    expectError(via({ links, signer: agentA, statuses }), "INVALID", "E_REVOKED");
  });
  test("revoked by another issuer has no effect", () => {
    const statuses = [older, makeStatus(bob, "2026-12-08T10:00:00Z", [], [root1.id])];
    expectError(via({ links: [root1], statuses }), "VALID", null);
    const statuses2 = [older, makeStatus(agentA, "2026-12-08T10:00:00Z", [], [root1.id])];
    expectError(via({ links: [root1], statuses: statuses2 }), "VALID", null);
  });
  test("revoked check=none links (root, and leaf under a status root)", () => {
    const l = makeDelegation(alice, agentA, { validity: window24h, revocation: NONE });
    expectError(via({ links: [l], statuses: [makeStatus(alice, T9, [], [l.id])] }), "INVALID", "E_REVOKED");
    const links = twoLinks({}, { validity: window24h, revocation: NONE });
    const statuses = [...freshFor(links), makeStatus(agentA, T9, [], [links[1]!.id])];
    expectError(via({ links, signer: agentB, statuses }), "INVALID", "E_REVOKED");
  });
  test("revoked and expired → E_REVOKED", () => {
    expectError(via({ links: [root1], statuses: [older, revoking], at: "2027-02-01T00:00:00Z" }), "INVALID", "E_REVOKED");
  });
  test("revoked and stale → E_REVOKED", () => {
    expectError(via({ links: [root1], statuses: [revoking] }), "INVALID", "E_REVOKED");
  });
  test("INVALID does not depend on at", () => {
    const b = bundleVia({ links: [root1], statuses: [older, revoking] });
    assert.deepEqual(run(b, AT), run(b, "9999-12-31T23:59:59Z"));
    assert.deepEqual(run(b, AT), run(b, "0001-01-01T00:00:00Z"));
  });
  test("unusable status revoking the link is ignored → INDETERMINATE, consent counted", () => {
    const xRevoking = makeStatus(alice, "2026-12-08T10:00:00Z", [], [root1.id], { alg: "X" });
    const r = via({ links: [root1], statuses: [older, xRevoking] });
    assert.deepEqual(JSON.parse(resultToJson(r)), {
      verdict: "INDETERMINATE",
      error: "E_UNSUPPORTED_ALG",
      agreement_id: AID,
      version_id: AID,
      lineage: [],
      depends_on: [],
      state: "ACCEPTED",
      missing_consents: [],
      window: null,
      key_revocation: "unsupported",
      identities: [],
      key_basis: [],
      key_freshness: [],
      key_snapshots: [],
      delegation_revocation: "fresh",
      authority: [{ participant: alice.did, signer: agentA.did, chain: [root1.id], status_times: [T9] }],
      dependency_check: "unsupported",
      supersession: "unchecked",
    });
    // Same object for an unused status with alg X.
    const unused = makeStatus(charlie, T9, [], [], { alg: "X" });
    assert.deepEqual(via({ links: [root1], statuses: [older, unused] }), r);
  });
});

// ---------------------------------------------------------------------------
describe("C15 validity window and freshness", () => {
  const win = { not_before: "2026-12-08T12:00:00Z", not_after: "2026-12-09T12:00:00Z" };
  const lw = makeDelegation(alice, agentA, { validity: win });
  const sw = [makeStatus(alice, "2026-12-08T12:00:00Z", [lw.id])];
  test("at == leaf.not_before → VALID; one second earlier → E_AUTHORITY_NOT_YET_VALID", () => {
    expectError(via({ links: [lw], statuses: sw, at: "2026-12-08T12:00:00Z" }), "VALID", null);
    const r = via({ links: [lw], statuses: sw, at: "2026-12-08T11:59:59Z" });
    expectError(r, "INDETERMINATE", "E_AUTHORITY_NOT_YET_VALID");
    assert.deepEqual(r.missing_consents, [alice.did]);
    assert.deepEqual(r.authority, []);
  });
  test("at == leaf.not_after → E_AUTHORITY_EXPIRED (precedes staleness)", () => {
    expectError(via({ links: [lw], statuses: sw, at: "2026-12-09T12:00:00Z" }), "INDETERMINATE", "E_AUTHORITY_EXPIRED");
    expectError(via({ links: [lw], statuses: sw, at: "2026-12-09T11:59:59Z" }), "VALID", null);
  });
  test("only the leaf window is checked (it lies inside its ancestors')", () => {
    const links = twoLinks({}, { validity: { not_before: "2026-12-05T00:00:00Z", not_after: "2026-12-10T00:00:00Z" } });
    expectError(via({ links, signer: agentB, at: "2026-12-04T23:59:59Z", statuses: freshFor(links, "2026-12-04T12:00:00Z") }), "INDETERMINATE", "E_AUTHORITY_NOT_YET_VALID");
  });

  const fresh = (issuedAt: string, maxAge = 86400, at = AT, validity?: Plain): Result => {
    const l = makeDelegation(alice, agentA, {
      revocation: { check: "status", max_age: maxAge },
      ...(validity !== undefined ? { validity } : {}),
    });
    return via({ links: [l], statuses: [makeStatus(alice, issuedAt, [l.id])], at });
  };
  test("issued_at == at - max_age → fresh; one second earlier → stale", () => {
    const r = fresh("2026-12-07T12:00:00Z");
    expectError(r, "VALID", null);
    assert.deepEqual(r.authority![0]!.status_times, ["2026-12-07T12:00:00Z"]);
    const s = fresh("2026-12-07T11:59:59Z");
    expectError(s, "INDETERMINATE", "E_REVOCATION_STALE");
    assert.deepEqual(s.missing_consents, [alice.did]);
    assert.equal(s.delegation_revocation, "none");
  });
  test("issued_at == at → fresh; at + 1s → stale", () => {
    expectError(fresh(AT), "VALID", null);
    expectError(fresh("2026-12-08T12:00:01Z"), "INDETERMINATE", "E_REVOCATION_STALE");
  });
  test("max_age 60 and 31536000 at their exact boundaries", () => {
    expectError(fresh("2026-12-08T11:59:00Z", 60), "VALID", null);
    expectError(fresh("2026-12-08T11:58:59Z", 60), "INDETERMINATE", "E_REVOCATION_STALE");
    expectError(fresh("2025-12-08T12:00:00Z", 31536000), "VALID", null);
    expectError(fresh("2025-12-08T11:59:59Z", 31536000), "INDETERMINATE", "E_REVOCATION_STALE");
  });
  test("year 0001: secs(at) - max_age negative → fresh", () => {
    const v = { not_before: "0001-01-01T00:00:00Z", not_after: "0001-01-02T00:00:00Z" };
    expectError(fresh("0001-01-01T00:00:00Z", 60, "0001-01-01T00:00:30Z", v), "VALID", null);
    expectError(fresh("0001-01-01T00:00:00Z", 31536000, "0001-01-01T00:00:00Z", v), "VALID", null);
  });
  test("year 9999", () => {
    const v = { not_before: "9999-12-30T00:00:00Z", not_after: "9999-12-31T23:59:59Z" };
    expectError(fresh("9999-12-31T11:00:00Z", 86400, "9999-12-31T12:00:00Z", v), "VALID", null);
    expectError(fresh("9999-12-30T11:59:59Z", 86400, "9999-12-31T12:00:00Z", v), "INDETERMINATE", "E_REVOCATION_STALE");
  });
  test("R1 attack: a later status omits the revoked id → stale", () => {
    const old = makeStatus(alice, "2026-12-06T00:00:00Z", [root1.id]);
    const later = makeStatus(alice, "2026-12-08T11:00:00Z", [], []);
    expectError(via({ links: [root1], statuses: [old, later] }), "INDETERMINATE", "E_REVOCATION_STALE");
  });
  test("issuer match for active: delegate or third party → stale", () => {
    expectError(via({ links: [root1], statuses: [makeStatus(agentA, AT, [root1.id])] }), "INDETERMINATE", "E_REVOCATION_STALE");
    expectError(via({ links: [root1], statuses: [makeStatus(charlie, AT, [root1.id])] }), "INDETERMINATE", "E_REVOCATION_STALE");
  });
  test("issuer match for a non-root link", () => {
    const links = twoLinks({}, {});
    const statuses = [makeStatus(alice, T9, [links[0]!.id, links[1]!.id])];
    expectError(via({ links, signer: agentB, statuses }), "INDETERMINATE", "E_REVOCATION_STALE");
  });
  test("every link must be fresh, not only the leaf", () => {
    // (a) stale status root, check=none leaf
    let links = twoLinks({}, { validity: window24h, revocation: NONE });
    expectError(
      via({ links, signer: agentB, statuses: [makeStatus(alice, "2026-12-06T00:00:00Z", [links[0]!.id])] }),
      "INDETERMINATE",
      "E_REVOCATION_STALE",
    );
    // (b) stale root, fresh status leaf
    links = twoLinks({}, {});
    expectError(
      via({
        links,
        signer: agentB,
        statuses: [makeStatus(alice, "2026-12-06T00:00:00Z", [links[0]!.id]), makeStatus(agentA, T9, [links[1]!.id])],
      }),
      "INDETERMINATE",
      "E_REVOCATION_STALE",
    );
    // (c) 3 links, intermediate stale
    links = makeChain([
      { issuer: alice, audience: agentA, over: { delegate: 2 } },
      { issuer: agentA, audience: agentB, over: { delegate: 1 } },
      { issuer: agentB, audience: agentA, over: { delegate: 0 } },
    ]);
    expectError(
      via({
        links,
        signer: agentA,
        statuses: [
          makeStatus(alice, T9, [links[0]!.id]),
          makeStatus(agentA, "2026-12-06T00:00:00Z", [links[1]!.id]),
          makeStatus(agentB, T9, [links[2]!.id]),
        ],
      }),
      "INDETERMINATE",
      "E_REVOCATION_STALE",
    );
  });
  test("a stale delegated consent and a later INVALID consent → INVALID", () => {
    const stale = makeConsent(ag, alice, "resource-owner", { signer: agentA, authority: root1.id });
    const badB = { ...makeConsent(ag, bob, "counterparty"), signature: { ...stale.signature, key: bob.did } };
    expectError(run(makeBundle(ag, [stale, badB], [root1], [])), "INVALID", "E_SIGNATURE");
  });
});

// ---------------------------------------------------------------------------
describe("D3 validity and the check=none 24-hour cap", () => {
  const none = (nb: string, na: string, at: string): Result =>
    via({ links: [makeDelegation(alice, agentA, { validity: { not_before: nb, not_after: na }, revocation: NONE })], at });
  test("exactly 86400 s → VALID; 86401 s → E_VALIDITY", () => {
    expectError(none("2026-12-08T00:00:00Z", "2026-12-09T00:00:00Z", AT), "VALID", null);
    expectError(none("2026-12-08T00:00:00Z", "2026-12-09T00:00:01Z", AT), "INVALID", "E_VALIDITY");
  });
  test("spanning 2028-02-29 (leap day)", () => {
    expectError(none("2028-02-28T12:00:00Z", "2028-02-29T12:00:00Z", "2028-02-29T00:00:00Z"), "VALID", null);
    expectError(none("2028-02-28T12:00:00Z", "2028-02-29T12:00:01Z", "2028-02-29T00:00:00Z"), "INVALID", "E_VALIDITY");
    expectError(none("2028-02-28T12:00:00Z", "2028-03-01T00:00:00Z", "2028-02-29T00:00:00Z"), "INVALID", "E_VALIDITY");
  });
  test("spanning 2100-02-28/03-01 (2100 is not a leap year)", () => {
    expectError(none("2100-02-28T12:00:00Z", "2100-03-01T12:00:00Z", "2100-03-01T00:00:00Z"), "VALID", null);
    expectError(none("2100-02-28T12:00:00Z", "2100-03-01T12:00:01Z", "2100-03-01T00:00:00Z"), "INVALID", "E_VALIDITY");
  });
  test("not_before == not_after → E_VALIDITY; reversed → E_VALIDITY", () => {
    const eq = { not_before: "2026-12-08T00:00:00Z", not_after: "2026-12-08T00:00:00Z" };
    expectError(via({ links: [makeDelegation(alice, agentA, { validity: eq })] }), "INVALID", "E_VALIDITY");
    const rev = { not_before: "2026-12-09T00:00:00Z", not_after: "2026-12-08T00:00:00Z" };
    expectError(via({ links: [makeDelegation(alice, agentA, { validity: rev })] }), "INVALID", "E_VALIDITY");
  });
  test("long check=status window is fine", () => {
    const v = { not_before: "2026-01-01T00:00:00Z", not_after: "2036-01-01T00:00:00Z" };
    expectError(via({ links: [makeDelegation(alice, agentA, { validity: v })] }), "VALID", null);
  });
});

// ---------------------------------------------------------------------------
describe("ordering conflicts (deterministic first code)", () => {
  test("missing link plus a bad consent signature → E_SIGNATURE", () => {
    const cA = makeConsent(ag, alice, "resource-owner", { signer: agentA, authority: root1.id });
    const bad = { ...cA, signature: { ...cA.signature, value: makeConsent(ag, bob, "counterparty").signature.value } };
    expectError(run(makeBundle(ag, [bad, makeConsent(ag, bob, "counterparty")], [], [])), "INVALID", "E_SIGNATURE");
  });
  test("amplifying leaf whose grandparent is missing → E_AUTHORITY_MISSING", () => {
    const links = makeChain([
      { issuer: alice, audience: agentA, over: { delegate: 2 } },
      { issuer: agentA, audience: agentB, over: { delegate: 1 } },
      { issuer: agentB, audience: agentA, over: { delegate: 1 } }, // amplifies
    ]);
    expectError(via({ links, signer: agentA }), "INVALID", "E_AMPLIFICATION");
    expectError(via({ links, signer: agentA, delegations: links.slice(1) }), "INDETERMINATE", "E_AUTHORITY_MISSING");
  });
  test("two consents failing differently: first in array order wins", () => {
    const la = makeDelegation(alice, agentA, { actions: ["agreement"] }); // E_SCOPE
    const lb = makeChain([
      { issuer: bob, audience: agentA, over: { roles: ["counterparty"], delegate: 1 } },
      { issuer: agentA, audience: agentB, over: { roles: ["counterparty"], delegate: 1 } }, // E_AMPLIFICATION
    ]);
    const cA = makeConsent(ag, alice, "resource-owner", { signer: agentA, authority: la.id });
    const cB = makeConsent(ag, bob, "counterparty", { signer: agentB, authority: lb[1]!.id });
    const ds = [la, ...lb];
    const ss = freshFor(ds);
    expectError(run(makeBundle(ag, [cA, cB], ds, ss)), "INVALID", "E_SCOPE");
    expectError(run(makeBundle(ag, [cB, cA], ds, ss)), "INVALID", "E_AMPLIFICATION");
  });
  test("shape before attenuation before scope before revocation", () => {
    // Every group violated at once: the first group's code wins.
    const root = makeDelegation(alice, agentA, { delegate: 0, actions: ["agreement"] });
    const child = makeDelegation(agentA, agentB, { parent: root.id, actions: ["agreement.consent"] });
    const revoke = makeStatus(alice, T9, [], [root.id]);
    // leaf audience agent-b, signer agent-a → shape fails first
    expectError(via({ links: [root, child], signer: agentA, statuses: [revoke] }), "INVALID", "E_AUTHORITY_CHAIN");
    expectError(via({ links: [root, child], signer: agentB, statuses: [revoke] }), "INVALID", "E_AMPLIFICATION");
    expectError(via({ links: [root], signer: agentA, statuses: [revoke] }), "INVALID", "E_SCOPE");
  });
  test("a delegation INVALID after an unusable one → INVALID", () => {
    const x = makeDelegation(alice, agentA, { nonce: "AAAAAAAAAAAAAAAAAAAAAA" }, { alg: "X" });
    const bad = { ...root1, signature: { ...root1.signature, value: x.signature.value } };
    expectError(via({ links: [root1], delegations: [x, bad] }), "INVALID", "E_SIGNATURE");
  });
  test("delegations are checked before statuses, statuses before consents", () => {
    const badDelegation = makeDelegation(alice, agentA, {}, { tag: "warded/v1/consent" }); // E_SIGNATURE
    const badStatus = makeStatus(alice, T9, [], [], { signer: mallory }); // E_SIGNER_MISMATCH
    const badConsent = { x: 1 }; // E_SCHEMA
    expectError(run(makeBundle(ag, [badConsent], [badDelegation], [badStatus])), "INVALID", "E_SIGNATURE");
    expectError(run(makeBundle(ag, [badConsent], [root1], [badStatus])), "INVALID", "E_SIGNER_MISMATCH");
    expectError(run(makeBundle(ag, [badConsent], [root1], freshFor([root1]))), "INVALID", "E_SCHEMA");
    // A D6 note does not stop the algorithm.
    const xDelegation = makeDelegation(alice, agentA, {}, { alg: "X" });
    expectError(run(makeBundle(ag, [], [xDelegation], [badStatus])), "INVALID", "E_SIGNER_MISMATCH");
  });
  test("delegated consent with alg X → note at C7, chain not evaluated", () => {
    const cA = makeConsent(ag, alice, "resource-owner", { signer: agentA, authority: root1.id, alg: "X" });
    const r = run(makeBundle(ag, [cA, makeConsent(ag, bob, "counterparty")], [], []));
    expectError(r, "INDETERMINATE", "E_UNSUPPORTED_ALG");
    assert.deepEqual(r.missing_consents, [alice.did]);
  });
});

// ---------------------------------------------------------------------------
describe("object-level error codes (D, S, C6, B2)", () => {
  test("E_DUPLICATE_DELEGATION, even when the copy has another alg", () => {
    expectError(via({ links: [root1], delegations: [root1, root1] }), "INVALID", "E_DUPLICATE_DELEGATION");
    const copy = { ...root1, signature: { ...root1.signature, alg: "X" } };
    expectError(via({ links: [root1], delegations: [root1, copy] }), "INVALID", "E_DUPLICATE_DELEGATION");
  });
  test("E_DUPLICATE_REVOCATION, even when the copy has another alg", () => {
    const s = makeStatus(alice, T9, [root1.id]);
    expectError(via({ links: [root1], statuses: [s, s] }), "INVALID", "E_DUPLICATE_REVOCATION");
    const copy = { ...s, signature: { ...s.signature, alg: "X" } };
    expectError(via({ links: [root1], statuses: [s, copy] }), "INVALID", "E_DUPLICATE_REVOCATION");
  });
  test("E_KEY: delegation issuer, delegation audience, status issuer (D2, S2)", () => {
    const badIssuer = { ...root1, payload: { ...root1.payload, issuer: SMALL_ORDER }, signature: { ...root1.signature, key: SMALL_ORDER } };
    expectError(via({ links: [root1], delegations: [badIssuer] }), "INVALID", "E_KEY");
    const badAudience = { ...root1, payload: { ...root1.payload, audience: SMALL_ORDER } };
    expectError(via({ links: [root1], delegations: [badAudience] }), "INVALID", "E_KEY");
    const s = makeStatus(alice, T9, [root1.id]);
    const badStatus = { ...s, payload: { ...s.payload, issuer: SMALL_ORDER }, signature: { ...s.signature, key: SMALL_ORDER } };
    expectError(via({ links: [root1], statuses: [badStatus] }), "INVALID", "E_KEY");
  });
  test("E_KEY at C6: delegated consent signed under a small-order key", () => {
    const cA = makeConsent(ag, alice, "resource-owner", { signer: agentA, authority: root1.id });
    const bad = { ...cA, signature: { ...cA.signature, key: SMALL_ORDER } };
    // No delegation in the bundle: C6 comes before any chain resolution.
    expectError(run(makeBundle(ag, [bad], [], [])), "INVALID", "E_KEY");
  });
  test("E_SIGNER_MISMATCH: delegation (D5), status (S4), authority with signer == participant (C6)", () => {
    expectError(via({ links: [root1], delegations: [makeDelegation(alice, agentA, {}, { signer: mallory })] }), "INVALID", "E_SIGNER_MISMATCH");
    expectError(via({ links: [root1], statuses: [makeStatus(alice, T9, [root1.id], [], { signer: mallory })] }), "INVALID", "E_SIGNER_MISMATCH");
    const self = makeConsent(ag, alice, "resource-owner", { authority: root1.id });
    expectError(run(makeBundle(ag, [self], [root1], freshFor([root1]))), "INVALID", "E_SIGNER_MISMATCH");
    // A self-signed consent (no authority) signed by an agent is still E_SIGNER_MISMATCH.
    const noAuth = makeConsent(ag, alice, "resource-owner", { signer: agentA });
    expectError(run(makeBundle(ag, [noAuth], [root1], freshFor([root1]))), "INVALID", "E_SIGNER_MISMATCH");
  });
  test("E_SIGNATURE_ENCODING (D7, S6) and E_SIGNATURE (D8, S7)", () => {
    const s = makeStatus(alice, T9, [root1.id]);
    expectError(via({ links: [root1], delegations: [{ ...root1, signature: { ...root1.signature, value: "A" } }] }), "INVALID", "E_SIGNATURE_ENCODING");
    expectError(via({ links: [root1], statuses: [{ ...s, signature: { ...s.signature, value: "A".repeat(85) } }] }), "INVALID", "E_SIGNATURE_ENCODING");
    const wrongTag = makeDelegation(alice, agentA, {}, { tag: "warded/v1/consent" });
    expectError(via({ links: [root1], delegations: [wrongTag] }), "INVALID", "E_SIGNATURE");
    const idTag = makeDelegation(alice, agentA, {}, { tag: "warded/v1/delegation-id" });
    expectError(via({ links: [root1], delegations: [idTag] }), "INVALID", "E_SIGNATURE");
    expectError(via({ links: [root1], statuses: [makeStatus(alice, T9, [root1.id], [], { tag: "warded/v1/delegation" })] }), "INVALID", "E_SIGNATURE");
    const modified = { ...s, payload: { ...s.payload, issued_at: "2026-12-08T09:00:01Z" } };
    expectError(via({ links: [root1], statuses: [modified] }), "INVALID", "E_SIGNATURE");
  });
  test("E_UNSUPPORTED_ALG on an unused delegation", () => {
    const x = makeDelegation(alice, agentB, {}, { alg: "X" });
    const r = via({ links: [root1], delegations: [root1, x] });
    expectError(r, "INDETERMINATE", "E_UNSUPPORTED_ALG");
    assert.equal(r.state, "ACCEPTED");
    assert.equal(r.window, null);
    assert.equal(r.delegation_revocation, "fresh");
    assert.equal(r.authority!.length, 1);
  });
  test("unsupported consent rule: delegated consent still evaluated", () => {
    const maj = { ...ag, consent: { rule: "majority" } };
    const r = via({ links: [makeDelegation(alice, agentA)], agreement: maj });
    // The delegation does not depend on the agreement (no `agreements` caveat).
    expectError(r, "INDETERMINATE", "E_UNSUPPORTED_CONSENT_RULE");
    assert.equal(r.state, null);
    assert.equal(r.delegation_revocation, "fresh");
    assert.equal(r.authority!.length, 1);
  });
});

// ---------------------------------------------------------------------------
describe("E_SCHEMA for delegations, statuses, bundle members and authority", () => {
  const d = (over: { [k: string]: Plain | undefined }): Plain => makeDelegation(alice, agentA, over);
  const status = makeStatus(alice, T9, [root1.id]);
  const st = (payload: { [k: string]: Plain }): Plain => ({ ...status, payload: { ...status.payload, ...payload } });
  const hr = (i: number): string => "sha256:" + i.toString(16).padStart(64, "0");
  const ids = (n: number, from = 0): string[] => Array.from({ length: n }, (_, i) => hr(from + i));

  const delegationCases: [string, Plain][] = [
    ["issued_at", d({ issued_at: T9 })],
    ["unknown member", d({ extra: 1 })],
    ["without not_before", d({ validity: { not_after: "2027-01-01T00:00:00Z" } })],
    ["validity extra member", d({ validity: { ...window24h, x: "2026-12-08T00:00:00Z" } })],
    ["validity bad timestamp", d({ validity: { not_before: "2026-02-29T00:00:00Z", not_after: "2027-01-01T00:00:00Z" } })],
    ["none with max_age", d({ revocation: { check: "none", max_age: 60 } })],
    ["status without max_age", d({ revocation: { check: "status" } })],
    ["check crl", d({ revocation: { check: "crl", max_age: 60 } })],
    ["max_age 59", d({ revocation: { check: "status", max_age: 59 } })],
    ["max_age 31536001", d({ revocation: { check: "status", max_age: 31536001 } })],
    ["max_age string", d({ revocation: { check: "status", max_age: "60" } })],
    ["delegate 8", d({ delegate: 8 })],
    ["delegate -1", d({ delegate: -1 })],
    ["commitments all", d({ commitments: "all" })],
    ["empty actions", d({ actions: [] })],
    ["empty roles", d({ roles: [] })],
    ["no roles", d({ roles: undefined })],
    ["empty agreements", d({ agreements: [] })],
    ["empty counterparties", d({ counterparties: [] })],
    ["action agreement.*", d({ actions: ["agreement.*"] })],
    ["action uppercase", d({ actions: ["Agreement.consent"] })],
    ["action trailing newline", d({ actions: ["agreement.consent\n"] })],
    ["action with 5 segments", d({ actions: ["a.b.c.d.e"] })],
    ["duplicate actions", d({ actions: ["agreement.consent", "agreement.consent"] })],
    ["17 roles", d({ roles: Array.from({ length: 17 }, (_, i) => "r" + i) })],
    ["role with trailing newline", d({ roles: ["resource-owner\n"] })],
    ["agreements not hashref", d({ agreements: ["sha256:" + "A".repeat(64)] })],
    ["duplicate agreements", d({ agreements: [AID, AID] })],
    ["counterparties not a did:key", d({ counterparties: [bob.did.slice(0, 55)] })],
    ["issuer == audience", makeDelegation(alice, alice)],
    ["spec warded/0.1", d({ spec: "warded/0.1" })],
    ["spec warded/0.2", d({ spec: "warded/0.2" })],
    ["spec warded/0.3", d({ spec: "warded/0.3" })],
    ["spec warded/0.4", d({ spec: "warded/0.4" })],
    ["spec warded/0.5", d({ spec: "warded/0.5" })],
    ["spec warded/0.6", d({ spec: "warded/0.6" })],
    // The previous value: statements are re-issued, never carried forward
    // (RFC-0004 §4.1, ADR-0011).
    ["spec warded/0.7", d({ spec: "warded/0.7" })],
    ["spec warded/0.9", d({ spec: "warded/0.9" })],
    ["wrong type", d({ type: "warded.delegation-status" })],
    ["nonce 15 bytes", d({ nonce: b64urlEncode(new Uint8Array(15)) })],
    ["nonce 65 bytes", d({ nonce: b64urlEncode(new Uint8Array(65)) })],
    ["parent not hashref", d({ parent: "sha256:xyz" })],
    ["non-object element", 1],
    ["envelope extra member", { ...root1, extra: 1 }],
    ["signature alg with newline", { ...root1, signature: { ...root1.signature, alg: "Ed25519\n" } }],
  ];
  for (const [name, del] of delegationCases) {
    test("delegation: " + name, () => {
      expectError(via({ links: [root1], delegations: [del] }), "INVALID", "E_SCHEMA");
    });
  }

  const statusCases: [string, Plain][] = [
    ["unknown member", st({ extra: 1 })],
    ["non-hashref id", st({ active: ["sha256:00"] })],
    ["same id in active and revoked", st({ active: [root1.id], revoked: [root1.id] })],
    ["257 active", st({ active: ids(257) })],
    ["257 revoked", st({ active: [], revoked: ids(257) })],
    ["duplicate active id", st({ active: [root1.id, root1.id] })],
    ["spec warded/0.1", st({ spec: "warded/0.1" })],
    ["spec warded/0.2", st({ spec: "warded/0.2" })],
    ["spec warded/0.3", st({ spec: "warded/0.3" })],
    ["spec warded/0.4", st({ spec: "warded/0.4" })],
    ["spec warded/0.5", st({ spec: "warded/0.5" })],
    ["spec warded/0.6", st({ spec: "warded/0.6" })],
    ["spec warded/0.7", st({ spec: "warded/0.7" })],
    ["spec warded/0.9", st({ spec: "warded/0.9" })],
    ["invalid issued_at", st({ issued_at: "2026-12-08T09:00:00+00:00" })],
    ["missing revoked", { ...status, payload: (({ revoked: _r, ...rest }) => rest)(status.payload) }],
    ["non-object element", "x"],
  ];
  for (const [name, s] of statusCases) {
    test("status: " + name, () => {
      expectError(via({ links: [root1], statuses: [s] }), "INVALID", "E_SCHEMA");
    });
  }

  test("status with 256 active and 256 revoked ids → VALID", () => {
    const active = [root1.id, ...ids(255, 1)];
    const revoked = ids(256, 1000);
    expectError(via({ links: [root1], statuses: [makeStatus(alice, T9, active, revoked)] }), "VALID", null);
  });

  test("bundle delegations/revocations: 33 elements, not an array, null", () => {
    const base = bundleVia({ links: [root1] }) as { [k: string]: Plain };
    for (const member of ["delegations", "revocations"]) {
      const elem = (base[member] as Plain[])[0]!;
      expectError(run({ ...base, [member]: new Array(33).fill(elem) }), "INVALID", "E_SCHEMA");
      expectError(run({ ...base, [member]: elem }), "INVALID", "E_SCHEMA");
      expectError(run({ ...base, [member]: null }), "INVALID", "E_SCHEMA");
    }
    expectError(run({ ...base, statuses: [] }), "INVALID", "E_SCHEMA");
  });

  test("consent authority not a hashref", () => {
    const cA = makeConsent(ag, alice, "resource-owner", { signer: agentA, authority: root1.id.toUpperCase() });
    expectError(run(makeBundle(ag, [cA], [root1], [])), "INVALID", "E_SCHEMA");
  });
});

// ---------------------------------------------------------------------------
describe("spec value", () => {
  // RFC-0004 §14.1: a warded/0.8 verifier halts on every other spec,
  // the previous value included (the continuity set covers agreement
  // objects read in continuity mode, never a bundle).
  for (const spec of ["warded/0.7", "warded/0.6", "warded/0.5", "warded/0.4", "warded/0.3", "warded/0.2", "warded/0.1", "warded/0.9"]) {
    test(spec + " bundle → halt E_UNSUPPORTED_SPEC with null authority fields", () => {
      const b = { ...(bundleVia({ links: [root1] }) as { [k: string]: Plain }), spec };
      assert.deepEqual(JSON.parse(resultToJson(run(b))), {
        verdict: "INDETERMINATE",
        error: "E_UNSUPPORTED_SPEC",
        agreement_id: null,
        version_id: null,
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
      });
    });
  }
  for (const spec of ["warded/0.2", "warded/0.3"]) {
    test(spec + " bundle with an open root still halts at B1, before D1", () => {
      const open = makeDelegation(alice, agentA, { counterparties: undefined });
      const b = { ...(bundleVia({ links: [open] }) as { [k: string]: Plain }), spec };
      expectError(run(b), "INDETERMINATE", "E_UNSUPPORTED_SPEC");
    });
  }
});

// ---------------------------------------------------------------------------
// Since warded/0.3 (unchanged in warded/0.8): a consent root (no `parent`) carries
// `agreements` or `counterparties`, or both (RFC-0003 §4.1, RFC-0004 §8.5
// D1); otherwise E_SCHEMA at D1.
describe("D1 root caveat (warded/0.3 and later)", () => {
  const openRoot = makeDelegation(alice, agentA, { counterparties: undefined });

  test("helper: an open root has neither caveat and no parent", () => {
    for (const k of ["agreements", "counterparties", "parent"]) assert.ok(!(k in openRoot.payload), k);
  });
  test("root with neither agreements nor counterparties → E_SCHEMA", () => {
    expectError(via({ links: [openRoot] }), "INVALID", "E_SCHEMA");
  });
  test("open root unused by any consent → E_SCHEMA (self-signed consents only)", () => {
    const cA = makeConsent(ag, alice, "resource-owner");
    const cB = makeConsent(ag, bob, "counterparty");
    expectError(run(makeBundle(ag, [cA, cB], [openRoot], [])), "INVALID", "E_SCHEMA");
  });
  test("open root unused, next to a valid used chain → E_SCHEMA, in either array order", () => {
    const other = makeDelegation(alice, agentB, { counterparties: undefined });
    expectError(via({ links: [root1], delegations: [root1, other] }), "INVALID", "E_SCHEMA");
    expectError(via({ links: [root1], delegations: [other, root1] }), "INVALID", "E_SCHEMA");
  });
  test("open root with check=none → E_SCHEMA", () => {
    const l = makeDelegation(alice, agentA, { counterparties: undefined, validity: window24h, revocation: NONE });
    expectError(via({ links: [l] }), "INVALID", "E_SCHEMA");
  });
  test("root with agreements only → VALID", () => {
    const l = makeDelegation(alice, agentA, { agreements: [AID] });
    assert.ok(!("counterparties" in l.payload));
    expectError(via({ links: [l] }), "VALID", null);
  });
  test("root with counterparties only → VALID", () => {
    const l = makeDelegation(alice, agentA, { counterparties: [bob.did] });
    assert.ok(!("agreements" in l.payload));
    expectError(via({ links: [l] }), "VALID", null);
  });
  test("root with both → VALID", () => {
    expectError(via({ links: [makeDelegation(alice, agentA, { agreements: [AID], counterparties: [bob.did] })] }), "VALID", null);
  });
  test("non-root without caveats under a restricted parent → E_AMPLIFICATION, not E_SCHEMA", () => {
    for (const rootOver of [{ agreements: [AID] }, { counterparties: [bob.did] }, { agreements: [AID], counterparties: [bob.did] }]) {
      const root = makeDelegation(alice, agentA, { delegate: 1, ...rootOver });
      const child = makeDelegation(agentA, agentB, { parent: root.id });
      for (const k of ["agreements", "counterparties"]) assert.ok(!(k in child.payload), k);
      expectError(via({ links: [root, child], signer: agentB }), "INVALID", "E_AMPLIFICATION");
    }
  });
  test("non-root without caveats is not checked by the root rule: missing parent → E_AUTHORITY_MISSING", () => {
    const root = makeDelegation(alice, agentA, { delegate: 1 });
    const child = makeDelegation(agentA, agentB, { parent: root.id });
    const r = via({ links: [root, child], signer: agentB, delegations: [child] });
    expectError(r, "INDETERMINATE", "E_AUTHORITY_MISSING");
  });
  test("D1 precedes D2 (E_KEY) and D6 (E_UNSUPPORTED_ALG)", () => {
    const badIssuer = {
      ...openRoot,
      payload: { ...openRoot.payload, issuer: SMALL_ORDER },
      signature: { ...openRoot.signature, key: SMALL_ORDER },
    };
    expectError(via({ links: [root1], delegations: [badIssuer] }), "INVALID", "E_SCHEMA");
    const algX = makeDelegation(alice, agentA, { counterparties: undefined }, { alg: "X" });
    expectError(via({ links: [algX] }), "INVALID", "E_SCHEMA");
  });
  test("an unusable delegation (D6) before an open root → INVALID E_SCHEMA", () => {
    const x = makeDelegation(alice, agentB, {}, { alg: "X" });
    expectError(via({ links: [root1], delegations: [x, root1, openRoot] }), "INVALID", "E_SCHEMA");
  });
});
