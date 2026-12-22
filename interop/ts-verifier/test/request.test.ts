// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

// Unit tests for resource delegations and requests (M5, run under
// warded/0.8): the kinds of delegation and their D1 rules (RFC-0003 §4.1,
// §7.8), the clauses of C12 and C13 on kinds (RFC-0003 §10.2), and VerifyRequest
// (RFC-0007): identifiers and tags (§6), steps P1, QB1–QB2, Q1–Q5, C10,
// C11, C12, QS, C14, QA and QT (§8) with their codes (§10), the order of
// notes, and the result object (§9.2). Requests, delegations, statuses and
// agreement bundles are built and signed here with node:crypto Ed25519
// keys; they do not depend on testvectors/.

import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { hashref, sha256, utf8Encode } from "../src/canonical.ts";
import { b64urlEncode, isValidKey, parseDidKey } from "../src/identity.ts";
import { SPEC } from "../src/schema.ts";
import {
  ISSUED_AT_ALLOWANCE,
  MAX_REQUEST_LIFETIME,
  TAG_REQUEST,
  TAG_REQUEST_ARGS,
  TAG_REQUEST_ID,
  requestResultToJson,
  verifyRequest,
} from "../src/request.ts";
import type { RequestResult } from "../src/request.ts";
import { TAG_DELEGATION } from "../src/authority.ts";
import { UsageError, resultToJson, verifyBundle } from "../src/verify.ts";
import {
  agreementVersionId,
  bytesOf,
  envelope,
  makeAgreement,
  makeBundle,
  makeConsent,
  makeDelegation,
  makeDelegationOf,
  makeInception,
  makeStatus,
  makeStatusOf,
  testKey,
  toJson,
} from "./helpers.ts";
import type { Envelope, Link, Plain, TestKey } from "./helpers.ts";

type Obj = { [k: string]: Plain };

const alice = testKey("alice");
const bob = testKey("bob");
const charlie = testKey("charlie");
const mallory = testKey("mallory");
const agentA = testKey("agent-a");
const agentB = testKey("agent-b");
const serverG = testKey("server-g");
const serverH = testKey("server-h");

const R1 = "wa:12025550101@s.whatsapp.net";
const R2 = "wa:184467440737095@lid";
const R3 = "wa:12025550103@s.whatsapp.net";
const T0 = "2026-12-10T09:00:00Z";
const T1 = "2026-12-10T10:00:00Z";
const ISSUED = "2026-12-10T09:02:00Z";
const EXPIRES = "2026-12-10T09:07:00Z";
const AT = "2026-12-10T09:03:00Z";
const NONCE = "8Q7c2Zr1Hn0J4kVbXy3a9w";
const ARGS: Obj = { salt: "c2FsdHNhbHRzYWx0c2FsdA", text: "hello" };
const ARGS_DIGEST = hashref(TAG_REQUEST_ARGS, toJson(ARGS));
const WINDOW = { not_before: T0, not_after: T1 };
const STATUS_CHECK = { check: "status", max_age: 3600 };

/**
 * A resource delegation `issuer → audience` (RFC-0003 §4.1): the baseline
 * root grants `msg.read` and `msg.send` on R1 and R2 at server-g for one
 * hour, `check=status` with `max_age` 3600. `over` replaces members (a value
 * of `undefined` removes it).
 */
function rd(issuer: TestKey, audience: TestKey, over: { [k: string]: Plain | undefined } = {}, opts: { alg?: string } = {}): Link {
  return makeDelegationOf(
    issuer.did,
    issuer,
    audience,
    {
      actions: ["msg.read", "msg.send"],
      roles: undefined,
      servers: [serverG.did],
      resources: [R1, R2],
      validity: WINDOW,
      revocation: STATUS_CHECK,
      ...over,
    },
    opts,
  );
}

const root = rd(alice, agentA);
const rootStatus = makeStatus(alice, T0, [root.id]);

/** A request payload: agent-a asks server-g to send to R1 under `root`. */
function requestPayload(over: { [k: string]: Plain | undefined } = {}): Obj {
  const base: { [k: string]: Plain | undefined } = {
    type: "warded.request",
    spec: SPEC,
    issuer: agentA.did,
    server: serverG.did,
    action: "msg.send",
    resource: R1,
    args: ARGS_DIGEST,
    authority: root.id,
    nonce: NONCE,
    issued_at: ISSUED,
    expires_at: EXPIRES,
    ...over,
  };
  const p: Obj = {};
  for (const [k, v] of Object.entries(base)) if (v !== undefined) p[k] = v;
  return p;
}

function request(over: { [k: string]: Plain | undefined } = {}, opts: { alg?: string; signer?: TestKey; tag?: string } = {}): Envelope {
  return envelope(opts.signer ?? agentA, requestPayload(over), TAG_REQUEST, opts);
}

/** A request bundle (RFC-0007 §5.1); `over` replaces members. */
function rbundle(over: { [k: string]: Plain | undefined } = {}): Obj {
  const base: { [k: string]: Plain | undefined } = {
    type: "warded.request-bundle",
    spec: SPEC,
    request: request(),
    args: ARGS,
    delegations: [root],
    revocations: [rootStatus],
    ...over,
  };
  const b: Obj = {};
  for (const [k, v] of Object.entries(base)) if (v !== undefined) b[k] = v;
  return b;
}

function run(b: Plain, at = AT): RequestResult {
  return verifyRequest(bytesOf(b), at);
}

function plain(r: RequestResult): Record<string, unknown> {
  return JSON.parse(requestResultToJson(r));
}

function expectVerdict(r: RequestResult, verdict: string, error: string | null): void {
  assert.equal(r.verdict, verdict, requestResultToJson(r));
  assert.equal(r.error, error, requestResultToJson(r));
}

const NULL_RESULT = {
  request_id: null,
  owner: null,
  agent: null,
  server: null,
  action: null,
  resource: null,
  resources: null,
  args: null,
  authority: null,
  delegation_revocation: null,
  key_revocation: "unsupported",
  identities: null,
  key_basis: null,
  key_freshness: null,
  key_snapshots: null,
  agreement: null,
};

/** The baseline VALID result (RFC-0007 §9.2), with `over` applied. */
function validResult(over: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    verdict: "VALID",
    error: null,
    request_id: hashref(TAG_REQUEST_ID, toJson(requestPayload())),
    owner: alice.did,
    agent: agentA.did,
    server: serverG.did,
    action: "msg.send",
    resource: R1,
    resources: [R1, R2],
    args: "verified",
    authority: { chain: [root.id], status_times: [T0] },
    delegation_revocation: "fresh",
    key_revocation: "unsupported",
    identities: [],
    key_basis: [],
    key_freshness: [],
    key_snapshots: [],
    agreement: null,
    ...over,
  };
}

// ---------------------------------------------------------------------------
describe("identifiers, tags and constants (RFC-0007 §6, §8.1)", () => {
  test("tags and the two time constants of warded/0.8", () => {
    assert.equal(TAG_REQUEST_ID, "warded/v1/request-id");
    assert.equal(TAG_REQUEST_ARGS, "warded/v1/request-args");
    assert.equal(TAG_REQUEST, "warded/v1/request");
    assert.equal(MAX_REQUEST_LIFETIME, 300);
    assert.equal(ISSUED_AT_ALLOWANCE, 60);
  });

  test("request_id is the tagged hash of the payload, signature excluded", () => {
    const r = run(rbundle());
    assert.equal(r.request_id, hashref("warded/v1/request-id", toJson(requestPayload())));
    // Two envelopes with the same payload are the same request.
    const resigned = request({}, { signer: agentA });
    assert.equal(run(rbundle({ request: resigned })).request_id, r.request_id);
  });

  test("the args digest is the tagged hash of the arguments object", () => {
    assert.equal(ARGS_DIGEST, hashref("warded/v1/request-args", toJson(ARGS)));
    assert.notEqual(ARGS_DIGEST, hashref("warded/v1/request-id", toJson(ARGS)));
  });

  test("the arguments object is not a protocol object: nulls, empty members, repeated elements", () => {
    const args: Obj = { a: null, b: {}, c: [1, 1, null], "": "x", nested: { deep: [[[]]] } };
    const r = run(rbundle({ args, request: request({ args: hashref(TAG_REQUEST_ARGS, toJson(args)) }) }));
    assert.deepEqual(plain(r), validResult({ request_id: r.request_id, args: "verified" }));
  });

  test("a verification time that is not a timestamp is a usage error, not a result", () => {
    for (const at of ["", "2026-12-10T09:03:00+00:00", "2026-12-10T09:03:00.5Z", "2026-02-30T00:00:00Z"]) {
      let thrown: unknown = null;
      try {
        run(rbundle(), at);
      } catch (e) {
        thrown = e;
      }
      assert.ok(thrown instanceof UsageError, JSON.stringify(at));
    }
  });
});

// ---------------------------------------------------------------------------
describe("baseline (RFC-0007 §9.2)", () => {
  test("a one-link resource chain: VALID with every field set", () => {
    assert.deepEqual(plain(run(rbundle())), validResult());
  });

  test("result keys in the order of §9.2", () => {
    assert.deepEqual(Object.keys(plain(run(rbundle()))), [
      "verdict",
      "error",
      "request_id",
      "owner",
      "agent",
      "server",
      "action",
      "resource",
      "resources",
      "args",
      "authority",
      "delegation_revocation",
      "key_revocation",
      "identities",
      "key_basis",
      "key_freshness",
      "key_snapshots",
      "agreement",
    ]);
  });

  test("no resource (a set operation): resource null, resources the leaf's", () => {
    const r = run(rbundle({ request: request({ resource: undefined, action: "msg.read" }) }));
    expectVerdict(r, "VALID", null);
    assert.equal(r.resource, null);
    assert.deepEqual(r.resources, [R1, R2]);
  });

  test("args undisclosed and none", () => {
    expectVerdict(run(rbundle({ args: undefined })), "VALID", null);
    assert.equal(run(rbundle({ args: undefined })).args, "undisclosed");
    const none = run(rbundle({ args: undefined, request: request({ args: undefined }) }));
    expectVerdict(none, "VALID", null);
    assert.equal(none.args, "none");
  });

  test("check=none link: delegation_revocation unchecked, status_times [null]", () => {
    const l = rd(alice, agentA, { revocation: { check: "none" } });
    const r = run(rbundle({ request: request({ authority: l.id }), delegations: [l], revocations: undefined }));
    expectVerdict(r, "VALID", null);
    assert.deepEqual(r.authority, { chain: [l.id], status_times: [null] });
    assert.equal(r.delegation_revocation, "unchecked");
  });

  test("a two-link chain alice → agent-b → agent-a", () => {
    const top = rd(alice, agentB, { delegate: 1 });
    const leaf = rd(agentB, agentA, { parent: top.id, resources: [R1] });
    const st = makeStatus(alice, T0, [top.id]);
    const st2 = makeStatus(agentB, T0, [leaf.id]);
    const b = rbundle({ request: request({ authority: leaf.id }), delegations: [leaf, top], revocations: [st2, st] });
    const r = run(b);
    expectVerdict(r, "VALID", null);
    assert.equal(r.owner, alice.did);
    assert.deepEqual(r.resources, [R1]);
    assert.deepEqual(r.authority, { chain: [top.id, leaf.id], status_times: [T0, T0] });
  });

  test("a server named as a did:warded is accepted by syntax", () => {
    const sw = "did:warded:" + "ab".repeat(32);
    const l = rd(alice, agentA, { servers: [sw] });
    const r = run(rbundle({ request: request({ authority: l.id, server: sw }), delegations: [l], revocations: [makeStatus(alice, T0, [l.id])] }));
    expectVerdict(r, "VALID", null);
    assert.equal(r.server, sw);
  });

  test("resources compare as exact strings (no case folding, no prefix)", () => {
    // A value of 256 characters after the scheme's colon, with a further colon.
    const long = "wa:" + "a".repeat(254) + ":b";
    assert.equal(long.length - "wa:".length, 256);
    const l = rd(alice, agentA, { resources: [R1, long] });
    const st = makeStatus(alice, T0, [l.id]);
    const ok = run(rbundle({ request: request({ authority: l.id, resource: long }), delegations: [l], revocations: [st] }));
    expectVerdict(ok, "VALID", null);
    for (const res of [R1.toUpperCase().replace("WA:", "wa:"), R1 + "x", R1.slice(0, -1)]) {
      expectVerdict(run(rbundle({ request: request({ authority: l.id, resource: res }), delegations: [l], revocations: [st] })), "INVALID", "E_SCOPE");
    }
  });
});

// ---------------------------------------------------------------------------
describe("D1 kinds of delegation (RFC-0003 §4.1, RFC-0004 §8.5)", () => {
  const inRequest = (l: Link): RequestResult =>
    run(rbundle({ delegations: [root, l] }));
  const inAgreement = (l: Link): string | null => {
    const ag = makeAgreement([
      { key: alice, role: "resource-owner" },
      { key: bob, role: "counterparty" },
    ]);
    return verifyBundle(bytesOf(makeBundle(ag, [makeConsent(ag, alice, "resource-owner"), makeConsent(ag, bob, "counterparty")], [l], [])), AT).error;
  };
  const schemaCases: [string, Link][] = [
    ["servers without resources", rd(alice, agentB, { resources: undefined })],
    ["resources without servers", rd(alice, agentB, { servers: undefined })],
    ["resource delegation with roles", rd(alice, agentB, { roles: ["resource-owner"] })],
    ["resource delegation with commitments", rd(alice, agentB, { commitments: "none" })],
    ["action agreement", rd(alice, agentB, { actions: ["agreement"] })],
    ["action agreement.consent", rd(alice, agentB, { actions: ["msg.send", "agreement.consent"] })],
    ["action agreement.x.y", rd(alice, agentB, { actions: ["agreement.x.y"] })],
    ["agreements without counterparties", rd(alice, agentB, { agreements: ["sha256:" + "1".repeat(64)] })],
    ["counterparties without agreements", rd(alice, agentB, { counterparties: [bob.did] })],
    ["two counterparties", rd(alice, agentB, { agreements: ["sha256:" + "1".repeat(64)], counterparties: [bob.did, charlie.did] })],
    ["consent delegation without roles", makeDelegation(alice, agentB, { roles: undefined })],
    ["servers empty", rd(alice, agentB, { servers: [] })],
    ["resources empty", rd(alice, agentB, { resources: [] })],
    ["9 servers", rd(alice, agentB, { servers: Array.from({ length: 9 }, (_, i) => testKey("srv-" + i).did) })],
    ["65 resources", rd(alice, agentB, { resources: Array.from({ length: 65 }, (_, i) => "r:" + i) })],
    ["duplicate server", rd(alice, agentB, { servers: [serverG.did, serverG.did] })],
    ["duplicate resource", rd(alice, agentB, { resources: [R1, R1] })],
    ["resource scheme upper case", rd(alice, agentB, { resources: ["Wa:x"] })],
    ["resource scheme of 17 characters", rd(alice, agentB, { resources: ["a".repeat(17) + ":x"] })],
    ["resource scheme starting with a digit", rd(alice, agentB, { resources: ["1a:x"] })],
    ["resource empty value", rd(alice, agentB, { resources: ["wa:"] })],
    ["resource with a space", rd(alice, agentB, { resources: ["wa:a b"] })],
    ["resource value of 257 characters", rd(alice, agentB, { resources: ["wa:" + "a".repeat(257)] })],
    ["resource non-ASCII", rd(alice, agentB, { resources: ["wa:é"] })],
    ["resource with a line feed", rd(alice, agentB, { resources: ["wa:a\n"] })],
    ["resource without a colon", rd(alice, agentB, { resources: ["wa"] })],
    ["server not an actor", rd(alice, agentB, { servers: ["did:warded:abc"] })],
    ["server a truncated did:key", rd(alice, agentB, { servers: [serverG.did.slice(0, -1)] })],
    ["resource not a string", rd(alice, agentB, { resources: [1] })],
  ];
  for (const [name, l] of schemaCases) {
    test(name + " → E_SCHEMA in a request bundle and in an agreement bundle", () => {
      expectVerdict(inRequest(l), "INVALID", "E_SCHEMA");
      assert.equal(inAgreement(l), "E_SCHEMA");
    });
  }

  const okCases: [string, Link][] = [
    ["8 servers, 64 resources", rd(alice, agentB, { servers: Array.from({ length: 8 }, (_, i) => testKey("srv-" + i).did), resources: Array.from({ length: 64 }, (_, i) => "r:" + i) })],
    ["a resource root without agreements or counterparties", rd(alice, agentB)],
    ["a bound resource root (one counterparty)", rd(alice, agentB, { agreements: ["sha256:" + "1".repeat(64)], counterparties: [bob.did] })],
    ["a did:warded server", rd(alice, agentB, { servers: ["did:warded:" + "0".repeat(64)] })],
    ["a small-order did:key server (syntax only)", rd(alice, agentB, { servers: ["did:key:z6MkeXATEjyXENzBXBxgC5EHk2JE5aqd7qMGGtDpLUH1e2Sj"] })],
    ["actions agreementx and agreement-x.y (other namespaces)", rd(alice, agentB, { actions: ["agreementx", "agreement-x.y"] })],
    ["a resource value of 256 characters with colons", rd(alice, agentB, { resources: ["a-1:" + ":".repeat(256)] })],
    ["a resource delegation with check=none and a 24-hour window", rd(alice, agentB, { revocation: { check: "none" }, validity: { not_before: T0, not_after: "2026-12-11T09:00:00Z" } })],
  ];
  for (const [name, l] of okCases) {
    test(name + ": unused, it changes nothing", () => {
      expectVerdict(inRequest(l), "VALID", null);
      assert.equal(inAgreement(l), null);
    });
  }

  test("an unused resource delegation with check=none over 24 hours → E_VALIDITY (D3)", () => {
    const l = rd(alice, agentB, { revocation: { check: "none" }, validity: { not_before: T0, not_after: "2026-12-11T09:00:01Z" } });
    expectVerdict(inRequest(l), "INVALID", "E_VALIDITY");
    assert.equal(inAgreement(l), "E_VALIDITY");
  });

  test("a resource delegation whose server key is invalid is still accepted (syntax only, no D2)", () => {
    // The small-order did:key fails rules 5–6 (it would be E_KEY as an audience).
    const small = "did:key:z6MkeXATEjyXENzBXBxgC5EHk2JE5aqd7qMGGtDpLUH1e2Sj";
    assert.equal(isValidKey(parseDidKey(small)!), false);
    expectVerdict(inRequest(rd(alice, agentB, { servers: [small] })), "VALID", null);
  });
});

// ---------------------------------------------------------------------------
describe("C12 and C13 across kinds (RFC-0003 §7.8, §10.2)", () => {
  test("a consent delegation used for a consent under a resource root → E_AMPLIFICATION", () => {
    const ag = makeAgreement([
      { key: alice, role: "resource-owner" },
      { key: bob, role: "counterparty" },
    ]);
    const top = rd(alice, agentB, { delegate: 1, actions: ["msg.send"] });
    const leaf = makeDelegation(agentB, agentA, { parent: top.id, counterparties: [bob.did] });
    const cA = makeConsent(ag, alice, "resource-owner", { signer: agentA, authority: leaf.id });
    const b = makeBundle(ag, [cA, makeConsent(ag, bob, "counterparty")], [top, leaf], [makeStatus(alice, AT, [top.id]), makeStatus(agentB, AT, [leaf.id])]);
    assert.equal(verifyBundle(bytesOf(b), AT).error, "E_AMPLIFICATION");
  });

  test("a resource leaf used for a consent → E_SCOPE (C13, first clause)", () => {
    const ag = makeAgreement([
      { key: alice, role: "resource-owner" },
      { key: bob, role: "counterparty" },
    ]);
    const leaf = rd(alice, agentA);
    const cA = makeConsent(ag, alice, "resource-owner", { signer: agentA, authority: leaf.id });
    const b = makeBundle(ag, [cA, makeConsent(ag, bob, "counterparty")], [leaf], [makeStatus(alice, AT, [leaf.id])]);
    assert.equal(verifyBundle(bytesOf(b), AT).error, "E_SCOPE");
  });

  const chain = (topOver: { [k: string]: Plain | undefined }, leafOver: { [k: string]: Plain | undefined }, req: { [k: string]: Plain | undefined } = {}) => {
    const top = rd(alice, agentB, { delegate: 1, ...topOver });
    const leaf = rd(agentB, agentA, { parent: top.id, ...leafOver });
    return run(
      rbundle({
        request: request({ authority: leaf.id, ...req }),
        delegations: [top, leaf],
        revocations: [makeStatus(alice, T0, [top.id]), makeStatus(agentB, T0, [leaf.id])],
      }),
    );
  };

  test("a resource leaf under a consent root → E_AMPLIFICATION", () => {
    const top = makeDelegation(alice, agentB, { delegate: 1, actions: ["msg.send", "agreement.consent"] });
    const leaf = rd(agentB, agentA, { parent: top.id, actions: ["msg.send"], validity: { not_before: "2026-12-01T00:00:00Z", not_after: "2026-12-10T10:00:00Z" } });
    const r = run(rbundle({ request: request({ authority: leaf.id }), delegations: [top, leaf], revocations: [makeStatus(alice, T0, [top.id]), makeStatus(agentB, T0, [leaf.id])] }));
    expectVerdict(r, "INVALID", "E_AMPLIFICATION");
  });

  test("attenuation of servers, resources and actions", () => {
    expectVerdict(chain({}, {}), "VALID", null);
    expectVerdict(chain({}, { servers: [serverG.did, serverH.did] }), "INVALID", "E_AMPLIFICATION");
    expectVerdict(chain({}, { resources: [R1, R3] }), "INVALID", "E_AMPLIFICATION");
    expectVerdict(chain({}, { actions: ["msg.send", "msg.delete"] }), "INVALID", "E_AMPLIFICATION");
    expectVerdict(chain({ delegate: 0 }, {}), "INVALID", "E_AMPLIFICATION");
    expectVerdict(chain({}, { validity: { not_before: "2026-12-10T08:59:59Z", not_after: T1 } }), "INVALID", "E_AMPLIFICATION");
    expectVerdict(chain({}, { resources: [R2] }, { resource: R2 }), "VALID", null);
  });

  test("a bound root binds every child (agreements and counterparties attenuate)", () => {
    const V = "sha256:" + "2".repeat(64);
    const bound = { agreements: [V], counterparties: [bob.did] };
    expectVerdict(chain(bound, {}), "INVALID", "E_AMPLIFICATION");
    expectVerdict(chain(bound, { agreements: [V], counterparties: [charlie.did] }), "INVALID", "E_AMPLIFICATION");
    // A child may bind what its parent leaves unbound.
    const r = chain({}, bound, { agreement: V });
    expectVerdict(r, "INDETERMINATE", "E_AGREEMENT_UNCONFIRMED");
  });
});

// ---------------------------------------------------------------------------
describe("QB1–QB2: bundle (RFC-0007 §8.3)", () => {
  test("not an object, no spec, non-string spec → E_SCHEMA", () => {
    for (const b of [[], 1, "x", null, {}, { spec: 7 }, { type: "warded.request-bundle" }] as Plain[]) {
      assert.deepEqual(plain(run(b)), { verdict: "INVALID", error: "E_SCHEMA", ...NULL_RESULT });
    }
  });

  for (const spec of ["warded/0.7", "warded/0.6", "warded/0.9", "warded/0.70", "Warded/0.7"]) {
    test(`spec ${spec} → halt E_UNSUPPORTED_SPEC, every field null`, () => {
      assert.deepEqual(plain(run({ ...rbundle(), spec })), { verdict: "INDETERMINATE", error: "E_UNSUPPORTED_SPEC", ...NULL_RESULT });
      // Nothing else is inspected.
      assert.deepEqual(plain(run({ spec, anything: [1, { x: null }] })), { verdict: "INDETERMINATE", error: "E_UNSUPPORTED_SPEC", ...NULL_RESULT });
    });
  }

  const cases: [string, Plain][] = [
    ["wrong type", rbundle({ type: "warded.bundle" })],
    ["unknown member", { ...rbundle(), extra: 1 }],
    ["missing request", rbundle({ request: undefined })],
    ["missing delegations", rbundle({ delegations: undefined })],
    ["missing type", rbundle({ type: undefined })],
    ["request not an object", rbundle({ request: [request()] })],
    ["args an array", rbundle({ args: [] })],
    ["args null", rbundle({ args: null })],
    ["delegations not an array", rbundle({ delegations: root })],
    ["9 delegations", rbundle({ delegations: new Array(9).fill(root) })],
    ["33 revocations", rbundle({ revocations: new Array(33).fill(rootStatus) })],
    ["revocations null", rbundle({ revocations: null })],
    ["revocations an object", rbundle({ revocations: { "0": rootStatus } })],
    ["257 key_events", rbundle({ key_events: new Array(257).fill({}) })],
    ["key_events an object", rbundle({ key_events: {} })],
    ["key_events null", rbundle({ key_events: null })],
    ["agreement an array", rbundle({ agreement: [] })],
    ["a consents member", { ...rbundle(), consents: [] }],
  ];
  for (const [name, b] of cases) {
    test(name + " → E_SCHEMA", () => {
      expectVerdict(run(b), "INVALID", "E_SCHEMA");
    });
  }

  test("empty delegations → INDETERMINATE E_AUTHORITY_MISSING (not a schema error)", () => {
    expectVerdict(run(rbundle({ delegations: [] })), "INDETERMINATE", "E_AUTHORITY_MISSING");
  });

  test("32 revocations and empty key_events are accepted", () => {
    const statuses = Array.from({ length: 32 }, (_, i) => makeStatus(alice, "2026-12-10T08:" + String(i + 10).padStart(2, "0") + ":00Z", [root.id]));
    expectVerdict(run(rbundle({ revocations: statuses, key_events: [] })), "VALID", null);
  });
});

// ---------------------------------------------------------------------------
describe("Q1–Q4: request schema, signer and signature (RFC-0007 §8.4)", () => {
  const schemaCases: [string, { [k: string]: Plain | undefined }][] = [
    ["wrong type", { type: "warded.delegation" }],
    ["spec warded/0.9 inside a warded/0.8 bundle (not a halt)", { spec: "warded/0.9" }],
    // Continuity covers agreement objects only: a request is re-issued.
    ["spec warded/0.7", { spec: "warded/0.7" }],
    ["spec warded/0.6", { spec: "warded/0.6" }],
    ["unknown member", { signed_at: ISSUED }],
    ["issuer a did:warded", { issuer: "did:warded:" + "0".repeat(64) }],
    ["issuer truncated", { issuer: agentA.did.slice(0, -1) }],
    ["server not an actor", { server: "did:warded:abc" }],
    ["server missing", { server: undefined }],
    ["action agreement", { action: "agreement" }],
    ["action agreement.consent", { action: "agreement.consent" }],
    ["action agreement.read", { action: "agreement.read" }],
    ["action with five segments", { action: "a.b.c.d.e" }],
    ["action upper case", { action: "Msg.send" }],
    ["action missing", { action: undefined }],
    ["resource upper-case scheme", { resource: "WA:x" }],
    ["resource without a value", { resource: "wa:" }],
    ["resource with a space", { resource: "wa:a b" }],
    ["args not a hashref", { args: "sha256:" + "A".repeat(64) }],
    ["authority missing", { authority: undefined }],
    ["authority not a hashref", { authority: root.id.slice(0, -1) }],
    ["agreement not a hashref", { agreement: "x" }],
    ["nonce of 15 bytes", { nonce: b64urlEncode(new Uint8Array(15)) }],
    ["nonce of 65 bytes", { nonce: b64urlEncode(new Uint8Array(65)) }],
    ["nonce not b64url", { nonce: "8Q7c2Zr1Hn0J4kVbXy3a9w==" }],
    ["issued_at not a timestamp", { issued_at: "2026-12-10T09:02:00.000Z" }],
    ["expires_at missing", { expires_at: undefined }],
    ["lifetime 0", { expires_at: ISSUED }],
    ["lifetime -1", { expires_at: "2026-12-10T09:01:59Z" }],
    ["lifetime 301", { expires_at: "2026-12-10T09:07:01Z" }],
    ["resource a number", { resource: 1 }],
  ];
  for (const [name, over] of schemaCases) {
    test(name + " → E_SCHEMA", () => {
      expectVerdict(run(rbundle({ request: request(over) })), "INVALID", "E_SCHEMA");
    });
  }

  test("lifetimes of 1 and 300 seconds are VALID", () => {
    const one = run(rbundle({ request: request({ issued_at: AT, expires_at: "2026-12-10T09:03:01Z" }) }));
    expectVerdict(one, "VALID", null);
    expectVerdict(run(rbundle({ request: request({ expires_at: EXPIRES }) })), "VALID", null);
  });

  test("envelope: extra member, signature key a did:warded, alg and value patterns → E_SCHEMA", () => {
    const q = request();
    const cases: Plain[] = [
      { ...q, extra: 1 },
      { payload: q.payload },
      { ...q, signature: { ...q.signature, key: "did:warded:" + "0".repeat(64) } },
      { ...q, signature: { ...q.signature, alg: "Ed25519\n" } },
      { ...q, signature: { ...q.signature, alg: "" } },
      { ...q, signature: { ...q.signature, value: q.signature.value + "=" } },
      { ...q, signature: { ...q.signature, extra: 1 } },
      { ...q, payload: [] },
    ];
    for (const c of cases) expectVerdict(run(rbundle({ request: c })), "INVALID", "E_SCHEMA");
  });

  test("Q2: an issuer key that fails rules 5–6 → E_KEY", () => {
    const small = "did:key:z6MkeXATEjyXENzBXBxgC5EHk2JE5aqd7qMGGtDpLUH1e2Sj";
    const q = request({ issuer: small });
    expectVerdict(run(rbundle({ request: { ...q, signature: { ...q.signature, key: small } } })), "INVALID", "E_KEY");
  });

  test("Q2: signed by another key → E_SIGNER_MISMATCH", () => {
    expectVerdict(run(rbundle({ request: request({}, { signer: agentB }) })), "INVALID", "E_SIGNER_MISMATCH");
  });

  test("Q3: alg X → note E_UNSUPPORTED_ALG, Q4 skipped, every other step run", () => {
    const q = request({}, { alg: "X" });
    const r = run(rbundle({ request: { ...q, signature: { ...q.signature, value: "AAAA" } } }));
    assert.deepEqual(plain(r), validResult({ verdict: "INDETERMINATE", error: "E_UNSUPPORTED_ALG" }));
  });

  test("Q4: encoding and signature failures", () => {
    const q = request();
    expectVerdict(run(rbundle({ request: { ...q, signature: { ...q.signature, value: "AAAA" } } })), "INVALID", "E_SIGNATURE_ENCODING");
    expectVerdict(run(rbundle({ request: request({}, { tag: TAG_DELEGATION }) })), "INVALID", "E_SIGNATURE");
    const other = request({ nonce: "AAAAAAAAAAAAAAAAAAAAAA" });
    expectVerdict(run(rbundle({ request: { ...q, signature: other.signature } })), "INVALID", "E_SIGNATURE");
  });
});

// ---------------------------------------------------------------------------
describe("Q5: disclosures (RFC-0007 §8.4)", () => {
  test("bundle args without request args → E_SCHEMA", () => {
    expectVerdict(run(rbundle({ request: request({ args: undefined }) })), "INVALID", "E_SCHEMA");
  });
  test("bundle agreement without request agreement → E_SCHEMA", () => {
    expectVerdict(run(rbundle({ agreement: {} })), "INVALID", "E_SCHEMA");
  });
  test("a digest mismatch → E_REQUEST_ARGS", () => {
    expectVerdict(run(rbundle({ args: { ...ARGS, text: "hello!" } })), "INVALID", "E_REQUEST_ARGS");
  });
  test("step 1 before step 2: an undisclosed digest with an unnamed agreement → E_SCHEMA", () => {
    expectVerdict(run(rbundle({ args: { other: 1 }, agreement: {} })), "INVALID", "E_SCHEMA");
  });
  test("Q4 before Q5", () => {
    expectVerdict(run(rbundle({ args: { other: 1 }, request: request({}, { tag: TAG_DELEGATION }) })), "INVALID", "E_SIGNATURE");
  });
  test("Q5 before the delegations (D1)", () => {
    expectVerdict(run(rbundle({ args: { other: 1 }, delegations: [{}] })), "INVALID", "E_REQUEST_ARGS");
  });
});

// ---------------------------------------------------------------------------
describe("C10–C14: chain and scope (RFC-0007 §8.6)", () => {
  test("a missing leaf → INDETERMINATE E_AUTHORITY_MISSING; owner, resources, authority null", () => {
    const r = run(rbundle({ request: request({ authority: "sha256:" + "3".repeat(64) }) }));
    assert.deepEqual(plain(r), {
      ...validResult({ verdict: "INDETERMINATE", error: "E_AUTHORITY_MISSING" }),
      request_id: r.request_id,
      owner: null,
      resources: null,
      authority: null,
      delegation_revocation: null,
    });
  });

  test("a missing parent → E_AUTHORITY_MISSING", () => {
    const leaf = rd(agentB, agentA, { parent: "sha256:" + "4".repeat(64) });
    expectVerdict(run(rbundle({ request: request({ authority: leaf.id }), delegations: [leaf] })), "INDETERMINATE", "E_AUTHORITY_MISSING");
  });

  test("a link unusable at D6 → INDETERMINATE E_UNSUPPORTED_ALG once, chain unresolved", () => {
    const leaf = rd(alice, agentA, {}, { alg: "X" });
    const r = run(rbundle({ request: request({ authority: leaf.id }), delegations: [leaf], revocations: [makeStatus(alice, T0, [leaf.id])] }));
    expectVerdict(r, "INDETERMINATE", "E_UNSUPPORTED_ALG");
    assert.equal(r.owner, null);
    assert.equal(r.resources, null);
  });

  test("8 links resolve; an 8th link that has a parent → E_AUTHORITY_CHAIN", () => {
    const keys = [alice, ...Array.from({ length: 7 }, (_, i) => testKey("hop-" + i)), agentA];
    const links: Link[] = [];
    for (let i = 0; i < 8; i++) {
      const prev = links[i - 1];
      const issuer = keys[i]!;
      links.push(
        makeDelegationOf(issuer.did, issuer, keys[i + 1]!, {
          actions: ["msg.send"],
          roles: undefined,
          servers: [serverG.did],
          resources: [R1],
          validity: WINDOW,
          revocation: { check: "none" },
          delegate: 7 - i,
          ...(prev === undefined ? {} : { parent: prev.id }),
        }),
      );
    }
    const leaf = links[7]!;
    const ok = run(rbundle({ request: request({ authority: leaf.id }), delegations: links, revocations: undefined }));
    expectVerdict(ok, "VALID", null);
    assert.equal(ok.authority!.chain.length, 8);
    // A chain whose root has a parent: the 8th link from the leaf has one.
    const orphan = makeDelegationOf(alice.did, alice, keys[1]!, {
      actions: ["msg.send"],
      roles: undefined,
      servers: [serverG.did],
      resources: [R1],
      validity: WINDOW,
      revocation: { check: "none" },
      delegate: 7,
      parent: "sha256:" + "5".repeat(64),
    });
    const relinked: Link[] = [orphan];
    for (let i = 1; i < 8; i++) {
      const issuer = keys[i]!;
      relinked.push(
        makeDelegationOf(issuer.did, issuer, keys[i + 1]!, {
          actions: ["msg.send"],
          roles: undefined,
          servers: [serverG.did],
          resources: [R1],
          validity: WINDOW,
          revocation: { check: "none" },
          delegate: 7 - i,
          parent: relinked[i - 1]!.id,
        }),
      );
    }
    const r = run(rbundle({ request: request({ authority: relinked[7]!.id }), delegations: relinked, revocations: undefined }));
    expectVerdict(r, "INVALID", "E_AUTHORITY_CHAIN");
  });

  test("C11: a request by another agent, a link not issued by its parent's audience → E_AUTHORITY_CHAIN", () => {
    expectVerdict(run(rbundle({ request: request({ issuer: agentB.did }, { signer: agentB }) })), "INVALID", "E_AUTHORITY_CHAIN");
    const top = rd(alice, agentB, { delegate: 1 });
    const leaf = rd(mallory, agentA, { parent: top.id });
    const r = run(rbundle({ request: request({ authority: leaf.id }), delegations: [top, leaf], revocations: [makeStatus(alice, T0, [top.id]), makeStatus(mallory, T0, [leaf.id])] }));
    expectVerdict(r, "INVALID", "E_AUTHORITY_CHAIN");
  });

  test("C11 has no participant clause: any root issuer is reported as owner", () => {
    const l = rd(mallory, agentA);
    const r = run(rbundle({ request: request({ authority: l.id }), delegations: [l], revocations: [makeStatus(mallory, T0, [l.id])] }));
    expectVerdict(r, "VALID", null);
    assert.equal(r.owner, mallory.did);
  });

  test("QS: a consent leaf, another server, action or resource, a missing or extra agreement → E_SCOPE", () => {
    const consentLeaf = makeDelegation(alice, agentA, { actions: ["msg.send"], validity: WINDOW });
    expectVerdict(
      run(rbundle({ request: request({ authority: consentLeaf.id }), delegations: [consentLeaf], revocations: [makeStatus(alice, T0, [consentLeaf.id])] })),
      "INVALID",
      "E_SCOPE",
    );
    expectVerdict(run(rbundle({ request: request({ server: serverH.did }) })), "INVALID", "E_SCOPE");
    expectVerdict(run(rbundle({ request: request({ action: "msg.delete" }) })), "INVALID", "E_SCOPE");
    expectVerdict(run(rbundle({ request: request({ resource: R3 }) })), "INVALID", "E_SCOPE");
    const V = "sha256:" + "6".repeat(64);
    expectVerdict(run(rbundle({ request: request({ agreement: V }) })), "INVALID", "E_SCOPE");
    const bound = rd(alice, agentA, { agreements: [V], counterparties: [bob.did] });
    const st = makeStatus(alice, T0, [bound.id]);
    expectVerdict(run(rbundle({ request: request({ authority: bound.id }), delegations: [bound], revocations: [st] })), "INVALID", "E_SCOPE");
    expectVerdict(
      run(rbundle({ request: request({ authority: bound.id, agreement: "sha256:" + "7".repeat(64) }), delegations: [bound], revocations: [st] })),
      "INVALID",
      "E_SCOPE",
    );
  });

  test("C14: a link revoked by its issuer → E_REVOKED; by another actor → no effect", () => {
    expectVerdict(run(rbundle({ revocations: [rootStatus, makeStatus(alice, "2026-12-10T09:01:00Z", [], [root.id])] })), "INVALID", "E_REVOKED");
    expectVerdict(run(rbundle({ revocations: [rootStatus, makeStatus(bob, "2026-12-10T09:01:00Z", [], [root.id])] })), "VALID", null);
    // Revocation does not depend on `at`: a status issued after `at` revokes.
    expectVerdict(run(rbundle({ revocations: [rootStatus, makeStatus(alice, "2026-12-10T09:59:00Z", [], [root.id])] })), "INVALID", "E_REVOKED");
  });

  test("order: C12 before QS, QS before C14", () => {
    const top = rd(alice, agentB, { delegate: 1 });
    const leaf = rd(agentB, agentA, { parent: top.id, resources: [R1, R3] });
    const sts = [makeStatus(alice, T0, [top.id]), makeStatus(agentB, T0, [leaf.id])];
    expectVerdict(run(rbundle({ request: request({ authority: leaf.id, server: serverH.did }), delegations: [top, leaf], revocations: sts })), "INVALID", "E_AMPLIFICATION");
    expectVerdict(
      run(rbundle({ request: request({ resource: R3 }), revocations: [rootStatus, makeStatus(alice, "2026-12-10T09:01:00Z", [], [root.id])] })),
      "INVALID",
      "E_SCOPE",
    );
  });
});

// ---------------------------------------------------------------------------
describe("QA: agreement binding (RFC-0007 §8.7)", () => {
  const ag = makeAgreement([
    { key: alice, role: "resource-owner" },
    { key: bob, role: "counterparty" },
  ]);
  const V = agreementVersionId(ag);
  const embedded = makeBundle(ag, [makeConsent(ag, alice, "resource-owner"), makeConsent(ag, bob, "counterparty")]);
  const leaf = rd(alice, agentA, { agreements: [V], counterparties: [bob.did] });
  const st = makeStatus(alice, T0, [leaf.id]);
  const bound = (over: { [k: string]: Plain | undefined } = {}, req: { [k: string]: Plain | undefined } = {}, at = AT): RequestResult =>
    run(rbundle({ request: request({ authority: leaf.id, agreement: V, ...req }), delegations: [leaf], revocations: [st], agreement: embedded, ...over }), at);

  test("a VALID embedded bundle within its validity → VALID with the summary", () => {
    const r = bound();
    expectVerdict(r, "VALID", null);
    assert.deepEqual(r.agreement, { verdict: "VALID", error: null, version_id: V, window: "WITHIN_VALIDITY", key_snapshots: [] });
  });

  test("the summary equals the standalone RFC-0004 result of the embedded bundle", () => {
    const alone = JSON.parse(resultToJson(verifyBundle(bytesOf(embedded), AT)));
    const r = bound();
    const { verdict, error, version_id, window, key_snapshots } = alone;
    assert.deepEqual(r.agreement, { verdict, error, version_id, window, key_snapshots });
  });

  test("1: no embedded bundle → E_AGREEMENT_UNCONFIRMED, summary of five nulls", () => {
    const r = bound({ agreement: undefined });
    expectVerdict(r, "INDETERMINATE", "E_AGREEMENT_UNCONFIRMED");
    assert.deepEqual(r.agreement, { verdict: null, error: null, version_id: null, window: null, key_snapshots: null });
    assert.notEqual(r.authority, null);
  });

  test("3: an INVALID embedded bundle → E_AGREEMENT", () => {
    const bad = makeBundle(ag, [makeConsent(ag, alice, "resource-owner"), makeConsent(ag, alice, "resource-owner")]);
    expectVerdict(bound({ agreement: bad }), "INVALID", "E_AGREEMENT");
    expectVerdict(bound({ agreement: { spec: SPEC } }), "INVALID", "E_AGREEMENT");
  });

  test("4: an embedded bundle of another spec → E_AGREEMENT_UNCONFIRMED with the halted summary", () => {
    const r = bound({ agreement: { ...embedded, spec: "warded/0.9" } });
    expectVerdict(r, "INDETERMINATE", "E_AGREEMENT_UNCONFIRMED");
    assert.deepEqual(r.agreement, { verdict: "INDETERMINATE", error: "E_UNSUPPORTED_SPEC", version_id: null, window: null, key_snapshots: null });
  });

  test("5: another version, the owner or the counterparty not a participant → E_AGREEMENT", () => {
    const other = makeAgreement([
      { key: alice, role: "resource-owner" },
      { key: bob, role: "counterparty" },
    ], { title: "Other" });
    const otherBundle = makeBundle(other, [makeConsent(other, alice, "resource-owner"), makeConsent(other, bob, "counterparty")]);
    expectVerdict(bound({ agreement: otherBundle }), "INVALID", "E_AGREEMENT");

    const noOwner = makeAgreement([
      { key: charlie, role: "resource-owner" },
      { key: bob, role: "counterparty" },
    ]);
    const W = agreementVersionId(noOwner);
    const leafW = rd(alice, agentA, { agreements: [W], counterparties: [bob.did] });
    const rW = run(
      rbundle({
        request: request({ authority: leafW.id, agreement: W }),
        delegations: [leafW],
        revocations: [makeStatus(alice, T0, [leafW.id])],
        agreement: makeBundle(noOwner, [makeConsent(noOwner, charlie, "resource-owner"), makeConsent(noOwner, bob, "counterparty")]),
      }),
    );
    expectVerdict(rW, "INVALID", "E_AGREEMENT");

    const leafC = rd(alice, agentA, { agreements: [V], counterparties: [charlie.did] });
    const rC = run(rbundle({ request: request({ authority: leafC.id, agreement: V }), delegations: [leafC], revocations: [makeStatus(alice, T0, [leafC.id])], agreement: embedded }));
    expectVerdict(rC, "INVALID", "E_AGREEMENT");
  });

  test("6: INDETERMINATE embedded run, or outside its validity → E_AGREEMENT_UNCONFIRMED", () => {
    const partial = makeBundle(ag, [makeConsent(ag, alice, "resource-owner")]);
    const r = bound({ agreement: partial });
    expectVerdict(r, "INDETERMINATE", "E_AGREEMENT_UNCONFIRMED");
    assert.deepEqual(r.agreement, { verdict: "INDETERMINATE", error: "E_CONSENT_MISSING", version_id: V, window: null, key_snapshots: [] });

    for (const [validity, window] of [
      [{ not_before: "2026-12-10T09:30:00Z", not_after: "2026-12-11T00:00:00Z" }, "BEFORE_VALIDITY"],
      [{ not_before: "2026-12-01T00:00:00Z", not_after: "2026-12-10T09:03:00Z" }, "AFTER_VALIDITY"],
    ] as const) {
      const agT = makeAgreement([
        { key: alice, role: "resource-owner" },
        { key: bob, role: "counterparty" },
      ], { validity });
      const VT = agreementVersionId(agT);
      const leafT = rd(alice, agentA, { agreements: [VT], counterparties: [bob.did] });
      const rT = run(
        rbundle({
          request: request({ authority: leafT.id, agreement: VT }),
          delegations: [leafT],
          revocations: [makeStatus(alice, T0, [leafT.id])],
          agreement: makeBundle(agT, [makeConsent(agT, alice, "resource-owner"), makeConsent(agT, bob, "counterparty")]),
        }),
      );
      expectVerdict(rT, "INDETERMINATE", "E_AGREEMENT_UNCONFIRMED");
      assert.deepEqual(rT.agreement, { verdict: "VALID", error: null, version_id: VT, window, key_snapshots: [] });
    }
  });

  test("the version and participants (5) are decided before the time conditions (6)", () => {
    const agT = makeAgreement([
      { key: charlie, role: "resource-owner" },
      { key: bob, role: "counterparty" },
    ], { validity: { not_before: "2026-12-10T09:30:00Z", not_after: "2026-12-11T00:00:00Z" } });
    const VT = agreementVersionId(agT);
    const leafT = rd(alice, agentA, { agreements: [VT], counterparties: [bob.did] });
    const rT = run(
      rbundle({
        request: request({ authority: leafT.id, agreement: VT }),
        delegations: [leafT],
        revocations: [makeStatus(alice, T0, [leafT.id])],
        agreement: makeBundle(agT, [makeConsent(agT, charlie, "resource-owner"), makeConsent(agT, bob, "counterparty")]),
      }),
    );
    expectVerdict(rT, "INVALID", "E_AGREEMENT");
  });

  test("5 runs on INDETERMINATE runs and on runs halted after B1 (A7.1); only a B1 halt ends QA at 4", () => {
    // Another version, without bob's consent: INDETERMINATE alone.
    const other = makeAgreement([
      { key: alice, role: "resource-owner" },
      { key: bob, role: "counterparty" },
    ], { title: "Other" });
    expectVerdict(bound({ agreement: makeBundle(other, [makeConsent(other, alice, "resource-owner")]) }), "INVALID", "E_AGREEMENT");

    // An agreement between alice and charlie without charlie's consent,
    // bound with counterparty bob, who is not a participant.
    const ac = makeAgreement([
      { key: alice, role: "resource-owner" },
      { key: charlie, role: "counterparty" },
    ]);
    const AC = agreementVersionId(ac);
    const leafAC = rd(alice, agentA, { agreements: [AC], counterparties: [bob.did] });
    const rAC = run(
      rbundle({
        request: request({ authority: leafAC.id, agreement: AC }),
        delegations: [leafAC],
        revocations: [makeStatus(alice, T0, [leafAC.id])],
        agreement: makeBundle(ac, [makeConsent(ac, alice, "resource-owner")]),
      }),
    );
    expectVerdict(rAC, "INVALID", "E_AGREEMENT");

    // A version 2 of V embedded without its lineage: the embedded run halts
    // at RFC-0004 A7.1 with version_id V2 set, so steps 5 and 6 run.
    const v2 = makeAgreement([
      { key: alice, role: "resource-owner" },
      { key: bob, role: "counterparty" },
    ], { version: 2, base: V, title: "Calendar coordination v2" });
    const V2 = agreementVersionId(v2);
    const noLineage = makeBundle(v2, [
      makeConsent(v2, alice, "resource-owner", { agreementId: V }),
      makeConsent(v2, bob, "counterparty", { agreementId: V }),
    ]);
    const leaf2 = rd(alice, agentA, { agreements: [V2], counterparties: [bob.did] });
    const r2 = run(
      rbundle({
        request: request({ authority: leaf2.id, agreement: V2 }),
        delegations: [leaf2],
        revocations: [makeStatus(alice, T0, [leaf2.id])],
        agreement: noLineage,
      }),
    );
    expectVerdict(r2, "INDETERMINATE", "E_AGREEMENT_UNCONFIRMED");
    assert.deepEqual(r2.agreement, { verdict: "INDETERMINATE", error: "E_LINEAGE_MISSING", version_id: V2, window: null, key_snapshots: null });
    assert.notEqual(r2.authority, null);
    // The same embedded bundle under a request and leaf that name V.
    expectVerdict(bound({ agreement: noLineage }), "INVALID", "E_AGREEMENT");
  });

  test("the request bundle's revocations take no part in the embedded run", () => {
    // A consent delegation of bob, revoked in the request bundle only: the
    // embedded run does not see the revocation.
    const bobLeaf = makeDelegation(bob, charlie, { agreements: [V], roles: ["counterparty"] });
    const agentConsent = makeConsent(ag, bob, "counterparty", { signer: charlie, authority: bobLeaf.id });
    const emb = makeBundle(ag, [makeConsent(ag, alice, "resource-owner"), agentConsent], [bobLeaf], [makeStatus(bob, "2026-12-10T08:00:00Z", [bobLeaf.id])]);
    const r = bound({ agreement: emb, revocations: [st, makeStatus(bob, "2026-12-10T08:30:00Z", [], [bobLeaf.id])] });
    expectVerdict(r, "VALID", null);
  });

  test("QA after C14: a revoked leaf with no embedded bundle → E_REVOKED", () => {
    expectVerdict(bound({ agreement: undefined, revocations: [st, makeStatus(alice, "2026-12-10T09:01:00Z", [], [leaf.id])] }), "INVALID", "E_REVOKED");
  });

  test("QA notes before QT notes", () => {
    const r = bound({ agreement: undefined }, {}, "2026-12-10T09:07:00Z");
    assert.equal(r.error, "E_AGREEMENT_UNCONFIRMED");
  });
});

// ---------------------------------------------------------------------------
describe("QT: time (RFC-0007 §8.8)", () => {
  test("request lifetime: issued_at − 60 ≤ at < expires_at", () => {
    expectVerdict(run(rbundle(), "2026-12-10T09:01:00Z"), "VALID", null);
    expectVerdict(run(rbundle(), "2026-12-10T09:00:59Z"), "INDETERMINATE", "E_REQUEST_NOT_YET_VALID");
    expectVerdict(run(rbundle(), "2026-12-10T09:06:59Z"), "VALID", null);
    expectVerdict(run(rbundle(), "2026-12-10T09:07:00Z"), "INDETERMINATE", "E_REQUEST_EXPIRED");
  });

  test("a request not yet valid is not also expired (one code per part)", () => {
    const r = run(rbundle({ request: request({ issued_at: "2026-12-10T09:30:00Z", expires_at: "2026-12-10T09:31:00Z" }) }));
    expectVerdict(r, "INDETERMINATE", "E_REQUEST_NOT_YET_VALID");
  });

  test("both parts run: an expired request with a counted chain keeps authority", () => {
    const r = run(rbundle(), "2026-12-10T09:30:00Z");
    expectVerdict(r, "INDETERMINATE", "E_REQUEST_EXPIRED");
    assert.deepEqual(r.authority, { chain: [root.id], status_times: [T0] });
    assert.equal(r.delegation_revocation, "fresh");
  });

  test("the leaf window and freshness (C15)", () => {
    const late = rd(alice, agentA, { validity: { not_before: "2026-12-10T09:05:00Z", not_after: T1 } });
    const r = run(rbundle({ request: request({ authority: late.id }), delegations: [late], revocations: [makeStatus(alice, T0, [late.id])] }));
    expectVerdict(r, "INDETERMINATE", "E_AUTHORITY_NOT_YET_VALID");
    assert.equal(r.authority, null);
    assert.equal(r.delegation_revocation, null);
    assert.equal(r.owner, alice.did);

    const ended = rd(alice, agentA, { validity: { not_before: T0, not_after: "2026-12-10T09:03:00Z" } });
    expectVerdict(
      run(rbundle({ request: request({ authority: ended.id }), delegations: [ended], revocations: [makeStatus(alice, T0, [ended.id])] })),
      "INDETERMINATE",
      "E_AUTHORITY_EXPIRED",
    );

    expectVerdict(run(rbundle({ revocations: [] })), "INDETERMINATE", "E_REVOCATION_STALE");
    const tight = rd(alice, agentA, { revocation: { check: "status", max_age: 60 } });
    const fresh = makeStatus(alice, "2026-12-10T09:02:00Z", [tight.id]);
    expectVerdict(run(rbundle({ request: request({ authority: tight.id }), delegations: [tight], revocations: [fresh] })), "VALID", null);
    const stale = makeStatus(alice, "2026-12-10T09:01:59Z", [tight.id]);
    expectVerdict(run(rbundle({ request: request({ authority: tight.id }), delegations: [tight], revocations: [stale] })), "INDETERMINATE", "E_REVOCATION_STALE");
  });

  test("QT1 before QT2: an expired request with a stale chain → E_REQUEST_EXPIRED", () => {
    const r = run(rbundle({ revocations: [] }), "2026-12-10T09:07:00Z");
    expectVerdict(r, "INDETERMINATE", "E_REQUEST_EXPIRED");
  });

  test("INVALID never depends on at", () => {
    for (const at of ["2026-12-09T00:00:00Z", AT, "2027-06-01T00:00:00Z"]) {
      expectVerdict(run(rbundle({ request: request({ resource: R3 }) }), at), "INVALID", "E_SCOPE");
    }
  });
});

// ---------------------------------------------------------------------------
describe("notes and result population", () => {
  test("Q3 note before the C10 note", () => {
    const r = run(rbundle({ request: request({ authority: "sha256:" + "8".repeat(64) }, { alg: "X" }) }));
    expectVerdict(r, "INDETERMINATE", "E_UNSUPPORTED_ALG");
  });

  test("a status with an unsupported alg is noted (S5) and the chain is still counted", () => {
    const r = run(rbundle({ revocations: [rootStatus, makeStatus(alice, T0, [], [], { alg: "X", extra: {} })] }));
    expectVerdict(r, "INDETERMINATE", "E_UNSUPPORTED_ALG");
    assert.deepEqual(r.authority, { chain: [root.id], status_times: [T0] });
  });

  test("INVALID results null every field except key_revocation", () => {
    assert.deepEqual(plain(run(rbundle({ request: request({ resource: R3 }) }))), { verdict: "INVALID", error: "E_SCOPE", ...NULL_RESULT });
  });

  test("P1 failures are INVALID with the parser's code", () => {
    assert.equal(verifyRequest(utf8Encode("{"), AT).error, "E_JSON");
    assert.equal(verifyRequest(utf8Encode('{"spec":"warded/0.8","spec":"warded/0.8"}'), AT).error, "E_DUPLICATE_KEY");
    assert.equal(verifyRequest(Uint8Array.from([0x7b, 0xff, 0x7d]), AT).error, "E_UTF8");
  });

  test("a did:warded owner: key_revocation unchecked when counted, identities reported", () => {
    const op = testKey("alice-op-1");
    const rot = [1, 2, 3].map((i) => testKey("alice-rot-" + i));
    const I = makeInception(op, rot, 2, "11LY9Uefh8RfC_q8b2fRQg");
    const owner = I.identity;
    const l = makeDelegationOf(owner, op, agentA, {
      actions: ["msg.read", "msg.send"],
      roles: undefined,
      servers: [serverG.did],
      resources: [R1, R2],
      validity: WINDOW,
      revocation: STATUS_CHECK,
    });
    const s = makeStatusOf(owner, op, T0, [l.id]);
    const b = rbundle({ request: request({ authority: l.id }), delegations: [l], revocations: [s], key_events: [I] });
    const r = run(b);
    expectVerdict(r, "VALID", null);
    assert.equal(r.owner, owner);
    assert.equal(r.key_revocation, "unchecked");
    assert.equal(r.identities!.length, 1);
    assert.equal(r.identities![0]!.identity, owner);
    assert.deepEqual(r.key_basis, []);
    assert.deepEqual(r.key_freshness, []); // the owner designates no witness
    // Not counted (the leaf expired): key_revocation unsupported.
    const late = run(b, "2026-12-10T10:00:00Z");
    expectVerdict(late, "INDETERMINATE", "E_REQUEST_EXPIRED");
    assert.equal(late.authority, null);
    assert.equal(late.key_revocation, "unsupported");
    assert.equal(late.owner, owner);
    // Without the key events, the link is unusable at D9: C10 notes the
    // recorded code and the chain is unresolved.
    const missing = run(rbundle({ request: request({ authority: l.id }), delegations: [l], revocations: [s] }));
    expectVerdict(missing, "INDETERMINATE", "E_KEL_MISSING");
    assert.equal(missing.owner, null);
    assert.equal(missing.key_revocation, "unsupported");
  });

  test("the result does not depend on the order of delegations and revocations", () => {
    const top = rd(alice, agentB, { delegate: 1 });
    const leaf = rd(agentB, agentA, { parent: top.id });
    const sts = [makeStatus(alice, T0, [top.id]), makeStatus(agentB, T0, [leaf.id])];
    const a = plain(run(rbundle({ request: request({ authority: leaf.id }), delegations: [top, leaf], revocations: sts })));
    const b = plain(run(rbundle({ request: request({ authority: leaf.id }), delegations: [leaf, top], revocations: [...sts].reverse() })));
    assert.deepEqual(a, b);
  });

  test("a request bundle given whole is never read as an agreement bundle, nor the reverse", () => {
    assert.equal(verifyBundle(bytesOf(rbundle()), AT).error, "E_SCHEMA");
    const ag = makeAgreement([{ key: alice, role: "resource-owner" }]);
    expectVerdict(run(makeBundle(ag, [])), "INVALID", "E_SCHEMA");
  });

  test("sha256 sanity: identical inputs give identical results", () => {
    const b = bytesOf(rbundle());
    assert.deepEqual(sha256(utf8Encode(requestResultToJson(verifyRequest(b, AT)))), sha256(utf8Encode(requestResultToJson(verifyRequest(b, AT)))));
  });
});
