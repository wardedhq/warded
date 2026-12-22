// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

// Test-only helpers: deterministic Ed25519 test identities and bundle
// construction. Not used by the verifier itself.

import { createPrivateKey, createPublicKey, sign } from "node:crypto";
import type { KeyObject } from "node:crypto";
import { hashref, serialize, sha256, taggedInput, utf8Encode } from "../src/canonical.ts";
import type { JsonValue } from "../src/canonical.ts";
import { b64urlDecode, b64urlEncode, didKeyFromPublicKey } from "../src/identity.ts";
import { SPEC, TAG_AGREEMENT_VERSION, TAG_CONSENT } from "../src/verify.ts";
import {
  TAG_DELEGATION,
  TAG_DELEGATION_ID,
  TAG_REVOCATION_STATUS,
  TAG_REVOCATION_STATUS_ID,
} from "../src/authority.ts";
import { TAG_KEY_EVENT, identityOf, keyEventId, nextDigest } from "../src/keylog.ts";
import { TAG_WITNESS_CHECKPOINT } from "../src/witness.ts";

export interface TestKey {
  name: string;
  did: string;
  publicKey: Uint8Array;
  privateKey: KeyObject;
}

const PKCS8_ED25519_PREFIX = Uint8Array.from([
  0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
]);

/** seed = SHA-256("warded test vector key: " || name), as in testvectors/README.md. */
export function testKey(name: string): TestKey {
  const seed = sha256(utf8Encode("warded test vector key: " + name));
  const der = new Uint8Array(PKCS8_ED25519_PREFIX.length + 32);
  der.set(PKCS8_ED25519_PREFIX, 0);
  der.set(seed, PKCS8_ED25519_PREFIX.length);
  const privateKey = createPrivateKey({ key: der, format: "der", type: "pkcs8" });
  const jwk = createPublicKey(privateKey).export({ format: "jwk" });
  const publicKey = b64urlDecode(jwk.x!)!;
  return { name, did: didKeyFromPublicKey(publicKey), publicKey, privateKey };
}

export type Plain = null | boolean | number | string | Plain[] | { [k: string]: Plain };

/** Converts a plain JS value into the parser's representation (Maps). */
export function toJson(v: Plain): JsonValue {
  if (v === null || typeof v !== "object") return v;
  if (Array.isArray(v)) return v.map(toJson);
  const m = new Map<string, JsonValue>();
  for (const k of Object.keys(v)) m.set(k, toJson(v[k]!));
  return m;
}

export function bytesOf(v: Plain): Uint8Array {
  return serialize(toJson(v));
}

export function agreementVersionId(agreement: Plain): string {
  return hashref(TAG_AGREEMENT_VERSION, toJson(agreement));
}

export function signConsent(key: TestKey, payload: Plain, tag: string = TAG_CONSENT): string {
  return b64urlEncode(sign(null, taggedInput(tag, toJson(payload)), key.privateKey));
}

export function makeAgreement(parts: { key: TestKey; role: string }[], extra: { [k: string]: Plain } = {}): {
  [k: string]: Plain;
} {
  return {
    type: "warded.agreement",
    spec: SPEC,
    version: 1,
    nonce: "3q2-7wAAAAAAAAAAAAAAAA",
    created_at: "2026-12-08T10:00:00Z",
    title: "Calendar coordination",
    participants: parts.map((p) => ({ actor: p.key.did, role: p.role })),
    commitments: [],
    consent: { rule: "unanimous" },
    ...extra,
  };
}

/**
 * A consent to `agreement`. `version_id` is the agreement's own; its
 * `agreement_id` defaults to the same value, which is right for a version 1
 * only: a consent to a version n >= 2 must pass `agreementId`, the
 * `version_id` of version 1 (RFC-0004 §5, §6.1).
 */
export function makeConsent(
  agreement: Plain,
  key: TestKey,
  role: string,
  opts: { alg?: string; signer?: TestKey; tag?: string; authority?: string; agreementId?: string } = {},
): Envelope {
  const id = agreementVersionId(agreement);
  const payload: { [k: string]: Plain } = {
    type: "warded.consent",
    spec: SPEC,
    agreement_id: opts.agreementId ?? id,
    version_id: id,
    participant: key.did,
    role,
    decision: "accept",
    signed_at: "2026-12-08T10:05:00Z",
  };
  if (opts.authority !== undefined) payload.authority = opts.authority;
  const signer = opts.signer ?? key;
  return {
    payload,
    signature: {
      alg: opts.alg ?? "Ed25519",
      key: signer.did,
      value: signConsent(signer, payload, opts.tag),
    },
  };
}

export function makeBundle(
  agreement: Plain,
  consents: Plain[],
  delegations?: Plain[],
  revocations?: Plain[],
): { [k: string]: Plain } {
  const b: { [k: string]: Plain } = { type: "warded.bundle", spec: SPEC, agreement, consents };
  if (delegations !== undefined) b.delegations = delegations;
  if (revocations !== undefined) b.revocations = revocations;
  return b;
}

// Type aliases (not interfaces) so that envelopes are assignable to Plain.
export type Envelope = {
  payload: { [k: string]: Plain };
  signature: { alg: string; key: string; value: string };
};

/** Signs `payload` under `tag` and wraps it in an envelope. */
export function envelope(
  key: TestKey,
  payload: { [k: string]: Plain },
  tag: string,
  opts: { alg?: string; signer?: TestKey; tag?: string } = {},
): Envelope {
  const signer = opts.signer ?? key;
  return {
    payload,
    signature: {
      alg: opts.alg ?? "Ed25519",
      key: signer.did,
      value: b64urlEncode(sign(null, taggedInput(opts.tag ?? tag, toJson(payload)), signer.privateKey)),
    },
  };
}

export function delegationId(payload: Plain): string {
  return hashref(TAG_DELEGATION_ID, toJson(payload));
}

export function statusId(payload: Plain): string {
  return hashref(TAG_REVOCATION_STATUS_ID, toJson(payload));
}

/** A delegation envelope with its (non-serialized) delegation_id. */
export type Link = Envelope & { readonly id: string };

export const DEFAULT_NONCE = "q83vEjRWeJCrze8SNFZ4kA";

/**
 * Named test keys that may appear as participants in the unit tests. A root
 * built by `makeDelegation` without caveats lists all of them in
 * `counterparties` (see below).
 */
export const TEST_KEY_NAMES = ["alice", "bob", "agent-a", "agent-b", "charlie", "mallory"];

/**
 * `counterparties` given by default to a root: every named test key. Under
 * `warded/0.3` and later a root must carry `agreements` or `counterparties`
 * (RFC-0003 §4.1, RFC-0004 §8.5 D1); this default satisfies that rule while
 * restricting nothing in the unit tests, so each test keeps the intent it had
 * with an unrestricted root.
 */
export const DEFAULT_ROOT_COUNTERPARTIES: string[] = TEST_KEY_NAMES.map((n) => testKey(n).did);

/**
 * A delegation from `issuer` to `audience`. Defaults: one action
 * `agreement.consent`, `roles` given, `delegate` 0, window
 * 2026-12-01..2027-01-01, `check=status` with `max_age` 86400. A root (no
 * `parent` key in `over`) whose `over` names neither `agreements` nor
 * `counterparties` gets `counterparties: DEFAULT_ROOT_COUNTERPARTIES`.
 * `over` replaces members (a value of `undefined` removes the member, so
 * `{ counterparties: undefined }` builds a root with neither caveat).
 */
export function makeDelegation(
  issuer: TestKey,
  audience: TestKey,
  over: { [k: string]: Plain | undefined } = {},
  opts: { alg?: string; signer?: TestKey; tag?: string } = {},
): Link {
  const base: { [k: string]: Plain | undefined } = {
    type: "warded.delegation",
    spec: SPEC,
    issuer: issuer.did,
    audience: audience.did,
    nonce: DEFAULT_NONCE,
    actions: ["agreement.consent"],
    roles: ["resource-owner"],
    delegate: 0,
    validity: { not_before: "2026-12-01T00:00:00Z", not_after: "2027-01-01T00:00:00Z" },
    revocation: { check: "status", max_age: 86400 },
    ...(!("parent" in over) && !("agreements" in over) && !("counterparties" in over)
      ? { counterparties: DEFAULT_ROOT_COUNTERPARTIES }
      : {}),
    ...over,
  };
  const payload: { [k: string]: Plain } = {};
  for (const [k, v] of Object.entries(base)) if (v !== undefined) payload[k] = v;
  // `id` is non-enumerable so that the envelope serializes without it.
  const link = envelope(issuer, payload, TAG_DELEGATION, opts) as Link;
  Object.defineProperty(link, "id", { value: delegationId(payload), enumerable: false });
  return link;
}

/**
 * A chain root→leaf. `links[i]` gives issuer, audience and overrides;
 * `parent` is filled in from the previous link. A non-root link inherits
 * the previous link's `agreements` and `counterparties` unless its `over`
 * names that member (`undefined` removes it), so that a chain from a
 * restricted root attenuates correctly by default (RFC-0003 §7.3, §7.4).
 */
export function makeChain(links: { issuer: TestKey; audience: TestKey; over?: { [k: string]: Plain | undefined } }[]): Link[] {
  const out: Link[] = [];
  for (const l of links) {
    const prev = out.length > 0 ? out[out.length - 1]! : undefined;
    const inherited: { [k: string]: Plain } = {};
    if (prev !== undefined) {
      inherited.parent = prev.id;
      for (const k of ["agreements", "counterparties"]) {
        if (prev.payload[k] !== undefined) inherited[k] = prev.payload[k]!;
      }
    }
    out.push(makeDelegation(l.issuer, l.audience, { ...inherited, ...(l.over ?? {}) }));
  }
  return out;
}

export function makeStatus(
  issuer: TestKey,
  issuedAt: string,
  active: string[],
  revoked: string[] = [],
  opts: { alg?: string; signer?: TestKey; tag?: string; extra?: { [k: string]: Plain } } = {},
): Envelope {
  const payload: { [k: string]: Plain } = {
    type: "warded.revocation-status",
    spec: SPEC,
    issuer: issuer.did,
    issued_at: issuedAt,
    active,
    revoked,
    ...(opts.extra ?? {}),
  };
  return envelope(issuer, payload, TAG_REVOCATION_STATUS, opts);
}

export function hex(s: string): Uint8Array {
  const out = new Uint8Array(s.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(s.slice(2 * i, 2 * i + 2), 16);
  return out;
}

export function ascii(s: string): Uint8Array {
  return utf8Encode(s);
}

// ---------------------------------------------------------------------------
// `did:warded` identities (RFC-0002 §5): key events built and signed here.

export type KeyEventEnvelope = {
  payload: { [k: string]: Plain };
  signatures: { alg: string; key: string; value: string }[];
};

/** A key event with its (non-serialized) `event_id`, identity and payload facts. */
export type KeyEvent = KeyEventEnvelope & {
  readonly id: string;
  readonly identity: string;
  readonly nonce: string;
  readonly sequence: number;
};

/**
 * Signs a key event payload with every key of `signers` over
 * `M("warded/v1/key-event", payload)`; signatures sorted by `key`.
 */
export function signKeyEvent(
  payload: { [k: string]: Plain },
  signers: TestKey[],
  opts: { alg?: string; tag?: string } = {},
): KeyEventEnvelope {
  const signatures = signers.map((k) => ({
    alg: opts.alg ?? "Ed25519",
    key: k.did,
    value: b64urlEncode(sign(null, taggedInput(opts.tag ?? TAG_KEY_EVENT, toJson(payload)), k.privateKey)),
  }));
  signatures.sort((a, b) => (a.key < b.key ? -1 : a.key > b.key ? 1 : 0));
  return { payload, signatures };
}

function asKeyEvent(env: KeyEventEnvelope, identity: string | null): KeyEvent {
  const id = keyEventId(toJson(env.payload) as Map<string, JsonValue>);
  const ev = env as KeyEvent;
  Object.defineProperty(ev, "id", { value: id, enumerable: false });
  Object.defineProperty(ev, "identity", { value: identity ?? identityOf(id), enumerable: false });
  Object.defineProperty(ev, "nonce", { value: env.payload.nonce, enumerable: false });
  Object.defineProperty(ev, "sequence", { value: env.payload.sequence, enumerable: false });
  return ev;
}

/** The commitments of `E` (nonce `nonce`) to `keys`: sorted `nextdigest` values. */
export function digestsFor(keys: TestKey[], nonce: string): string[] {
  return keys.map((k) => nextDigest(k.did, nonce)).sort();
}

/** An inception: op key `op`, commitments to `rot` with `threshold`. */
export function makeInception(
  op: TestKey,
  rot: TestKey[],
  threshold: number,
  nonce: string,
  opts: { signers?: TestKey[]; over?: { [k: string]: Plain | undefined } } = {},
): KeyEvent {
  const base: { [k: string]: Plain | undefined } = {
    type: "warded.key-event",
    kind: "inception",
    sequence: 0,
    nonce,
    key: op.did,
    next: { threshold, digests: digestsFor(rot, nonce) },
    ...(opts.over ?? {}),
  };
  const payload: { [k: string]: Plain } = {};
  for (const [k, v] of Object.entries(base)) if (v !== undefined) payload[k] = v;
  return asKeyEvent(signKeyEvent(payload, opts.signers ?? [op]), null);
}

/**
 * A rotation of `parent`: `key` (absent for a terminal rotation), fresh
 * commitments to `rot` with `threshold`, optional `compromised` keys and
 * `seals`, signed by `signers` (the revealed rotation keys and the new op
 * key, unless given otherwise).
 */
export function makeRotation(
  parent: KeyEvent,
  opts: {
    nonce: string;
    key?: TestKey;
    rot?: TestKey[];
    threshold?: number;
    compromised?: string[];
    seals?: string[];
    signers: TestKey[];
    over?: { [k: string]: Plain | undefined };
  },
): KeyEvent {
  const base: { [k: string]: Plain | undefined } = {
    type: "warded.key-event",
    kind: "rotation",
    identity: parent.identity,
    sequence: parent.sequence + 1,
    prev: parent.id,
    nonce: opts.nonce,
  };
  if (opts.key !== undefined) {
    base.key = opts.key.did;
    base.next = { threshold: opts.threshold ?? 2, digests: digestsFor(opts.rot ?? [], opts.nonce) };
  }
  if (opts.compromised !== undefined) base.compromised = [...opts.compromised].sort();
  if (opts.seals !== undefined) base.seals = [...opts.seals].sort();
  Object.assign(base, opts.over ?? {});
  const payload: { [k: string]: Plain } = {};
  for (const [k, v] of Object.entries(base)) if (v !== undefined) payload[k] = v;
  return asKeyEvent(signKeyEvent(payload, opts.signers), parent.identity);
}

/**
 * The `over` of `makeInception` and `makeRotation` that makes the event a
 * witnessed one (RFC-0002 §5.10): the witnessed type, and `witnesses` with
 * the `did:key` of `keys` sorted.
 */
export function witnessedBy(keys: TestKey[], threshold: number, maxAge = 86400): { [k: string]: Plain } {
  return {
    type: "warded.key-event.witnessed",
    witnesses: { threshold, keys: keys.map((k) => k.did).sort(), max_age: maxAge },
  };
}

/** The head that a checkpoint names; a `KeyEvent` is one. */
export interface Head {
  readonly identity: string;
  readonly id: string;
  readonly sequence: number;
}

/**
 * A witness checkpoint of `head` by `witness` (RFC-0002 §5.11). `over`
 * replaces payload members before signing (a value of `undefined` removes
 * the member); `signer` signs in place of `witness` and is then the
 * `signature.key`.
 */
export function makeCheckpoint(
  witness: TestKey,
  head: Head,
  issuedAt: string,
  opts: { alg?: string; signer?: TestKey; tag?: string; over?: { [k: string]: Plain | undefined } } = {},
): Envelope {
  const base: { [k: string]: Plain | undefined } = {
    type: "warded.witness-checkpoint",
    identity: head.identity,
    sequence: head.sequence,
    head: head.id,
    witness: witness.did,
    issued_at: issuedAt,
    ...(opts.over ?? {}),
  };
  const payload: { [k: string]: Plain } = {};
  for (const [k, v] of Object.entries(base)) if (v !== undefined) payload[k] = v;
  return envelope(witness, payload, TAG_WITNESS_CHECKPOINT, opts);
}

/** A key event log object (RFC-0002 §8). */
export function keyEventLog(events: Plain[]): { [k: string]: Plain } {
  return { type: "warded.key-event-log", key_events: events };
}

/**
 * The record of a key event (RFC-0002 §5.12): its `event_id`, and the members
 * of its payload that a record keeps.
 */
export function recordOf(e: KeyEvent): { [k: string]: Plain } {
  const r: { [k: string]: Plain } = { event: e.id };
  for (const m of ["nonce", "key", "next", "compromised", "witnesses"]) {
    if (e.payload[m] !== undefined) r[m] = e.payload[m]!;
  }
  return r;
}

/**
 * The key snapshot object (RFC-0002 §5.12) of a chain given from its
 * inception to the anchor; `over` replaces members.
 */
export function makeKeySnapshot(chain: KeyEvent[], over: { [k: string]: Plain } = {}): { [k: string]: Plain } {
  return { type: "warded.key-snapshot", identity: chain[0]!.identity, records: chain.map(recordOf), ...over };
}

/** An agreement whose participants are given as actor identifiers (either form). */
export function makeAgreementOf(parts: { actor: string; role: string }[], extra: { [k: string]: Plain } = {}): {
  [k: string]: Plain;
} {
  return {
    type: "warded.agreement",
    spec: SPEC,
    version: 1,
    nonce: "3q2-7wAAAAAAAAAAAAAAAA",
    created_at: "2026-12-08T10:00:00Z",
    title: "Calendar coordination",
    participants: parts.map((p) => ({ actor: p.actor, role: p.role })),
    commitments: [],
    consent: { rule: "unanimous" },
    ...extra,
  };
}

/** A consent to a version 1 `agreement` for `participant` (either form), signed by `signer`. */
export function makeConsentOf(
  agreement: Plain,
  participant: string,
  role: string,
  signer: TestKey,
  opts: { alg?: string; authority?: string } = {},
): Envelope {
  const id = agreementVersionId(agreement);
  const payload: { [k: string]: Plain } = {
    type: "warded.consent",
    spec: SPEC,
    agreement_id: id,
    version_id: id,
    participant,
    role,
    decision: "accept",
    signed_at: "2026-12-08T10:05:00Z",
  };
  if (opts.authority !== undefined) payload.authority = opts.authority;
  return envelope(signer, payload, TAG_CONSENT, { alg: opts.alg });
}

/** A delegation from `issuer` (either form), signed by `signer`, to `audience`. */
export function makeDelegationOf(
  issuer: string,
  signer: TestKey,
  audience: TestKey,
  over: { [k: string]: Plain | undefined } = {},
  opts: { alg?: string } = {},
): Link {
  const base: { [k: string]: Plain | undefined } = {
    type: "warded.delegation",
    spec: SPEC,
    issuer,
    audience: audience.did,
    nonce: DEFAULT_NONCE,
    actions: ["agreement.consent"],
    roles: ["resource-owner"],
    delegate: 0,
    validity: { not_before: "2026-12-01T00:00:00Z", not_after: "2027-01-01T00:00:00Z" },
    revocation: { check: "status", max_age: 86400 },
    ...over,
  };
  const payload: { [k: string]: Plain } = {};
  for (const [k, v] of Object.entries(base)) if (v !== undefined) payload[k] = v;
  const link = envelope(signer, payload, TAG_DELEGATION, { alg: opts.alg }) as Link;
  Object.defineProperty(link, "id", { value: delegationId(payload), enumerable: false });
  return link;
}

/** A revocation status from `issuer` (either form), signed by `signer`. */
export function makeStatusOf(
  issuer: string,
  signer: TestKey,
  issuedAt: string,
  active: string[],
  revoked: string[] = [],
  opts: { alg?: string } = {},
): Envelope {
  const payload: { [k: string]: Plain } = {
    type: "warded.revocation-status",
    spec: SPEC,
    issuer,
    issued_at: issuedAt,
    active,
    revoked,
  };
  return envelope(signer, payload, TAG_REVOCATION_STATUS, { alg: opts.alg });
}

// ---------------------------------------------------------------------------
// Random inputs

/** A deterministic generator (xorshift32): each seed always draws the same input. */
export class Rng {
  private s: number;
  constructor(seed: number) {
    this.s = (seed * 2654435761) >>> 0 || 1;
    for (let i = 0; i < 8; i++) this.int(2);
  }
  int(n: number): number {
    this.s ^= this.s << 13;
    this.s >>>= 0;
    this.s ^= this.s >>> 17;
    this.s ^= this.s << 5;
    this.s >>>= 0;
    return this.s % n;
  }
  pick<T>(xs: readonly T[]): T {
    return xs[this.int(xs.length)]!;
  }
  /** A subset, in a random order. */
  some<T>(xs: readonly T[], per10: number): T[] {
    const out = xs.filter(() => this.int(10) < per10);
    for (let i = out.length - 1; i > 0; i--) {
      const j = this.int(i + 1);
      [out[i], out[j]] = [out[j]!, out[i]!];
    }
    return out;
  }
}
