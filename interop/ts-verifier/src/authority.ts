// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

// Delegations, revocation statuses and the VerifyChain sub-procedure
// (RFC-0003, `warded/0.8`): object schemas (RFC-0004 steps D1, S1), with
// the two kinds of delegation (consent and resource, RFC-0003 §4.1, §7.8),
// revocation and freshness semantics (RFC-0003 §8–§9, with the polarity of
// RFC-0002 §7.4 for statuses unusable at S8), and steps C10–C15 with C14a
// (RFC-0003 §10), the key-state freshness of the root's issuer (C15.2)
// included. Steps C10, C12, C14 and C15 are exported on their own for
// RFC-0007 (VerifyRequest, request.ts), which runs them unchanged.

import type { JsonObject, JsonValue } from "./canonical.ts";
import { isWardedActor, secs } from "./identity.ts";
import {
  SPEC,
  envelopeOk,
  hasExactMembers,
  isAction,
  isActor,
  isAgreementNamespace,
  isHashrefValue,
  isIdentifier,
  isIntegerIn,
  isNonce,
  isObject,
  isResource,
  isRole,
  isTimestampValue,
  isUniqueStringArray,
} from "./schema.ts";
import type { KeyFreshness } from "./witness.ts";

export const TAG_DELEGATION_ID = "warded/v1/delegation-id";
export const TAG_REVOCATION_STATUS_ID = "warded/v1/revocation-status-id";
export const TAG_DELEGATION = "warded/v1/delegation";
export const TAG_REVOCATION_STATUS = "warded/v1/revocation-status";

export const MAX_CHAIN = 8;
export const CHECK_NONE_MAX_WINDOW = 86400;
const ACTION_CONSENT = "agreement.consent";

// ---------------------------------------------------------------------------
// Objects

/**
 * A delegation payload as read after D1 (RFC-0003 §4.1). A **resource
 * delegation** has `servers` and `resources` (both non-null) and no
 * `roles`; a **consent delegation** has `roles` and neither of the other
 * two (the kind rule, checked at D1). An absent optional member is `null`.
 */
export interface DelegationPayload {
  issuer: string;
  audience: string;
  actions: string[];
  roles: string[] | null;
  servers: string[] | null;
  resources: string[] | null;
  agreements: string[] | null;
  counterparties: string[] | null;
  commitmentsNone: boolean;
  delegate: number;
  parent: string | null;
  notBefore: string;
  notAfter: string;
  check: "status" | "none";
  maxAge: number | null;
}

/**
 * A delegation after D1–D9 (RFC-0004 §8.5): its id, its usable flag, its
 * `signature.key`, and, for a delegation unusable at D9, the key-state code
 * recorded there (noted by C10 when a chain reaches it).
 */
export interface Delegation extends DelegationPayload {
  id: string;
  usable: boolean;
  signatureKey: string;
  keyStateCode: string | null;
}

/**
 * A revocation status after S1–S8 (RFC-0004 §8.6). `ownKeyOnly` is set for
 * a status unusable at S8 whose key is in its issuer's presented chain: its
 * `revoked` list then counts for the delegations its own key signed only.
 */
export interface RevocationStatus {
  id: string;
  usable: boolean;
  issuer: string;
  issuedAt: string;
  active: Set<string>;
  revoked: Set<string>;
  signatureKey: string;
  ownKeyOnly: boolean;
}

// ---------------------------------------------------------------------------
// D1: RFC-0003 §4.2 envelope and §4.1 payload, with the kind rule.

export function delegationSchemaOk(e: JsonValue): e is JsonObject {
  if (!envelopeOk(e)) return false;
  const p = e.get("payload") as JsonObject;
  if (
    !hasExactMembers(
      p,
      ["type", "spec", "issuer", "audience", "nonce", "actions", "delegate", "validity", "revocation"],
      ["roles", "servers", "resources", "agreements", "counterparties", "commitments", "parent"],
    )
  )
    return false;
  if (p.get("type") !== "warded.delegation") return false;
  if (p.get("spec") !== SPEC) return false;
  // `issuer`: either form; `audience`: a `did:key` only (RFC-0002 §3.3).
  const issuer = p.get("issuer");
  const audience = p.get("audience");
  if (!isActor(issuer) || !isIdentifier(audience)) return false;
  if (issuer === audience) return false;
  if (!isNonce(p.get("nonce"), 16, 64)) return false;
  const actions = p.get("actions");
  if (!isUniqueStringArray(actions, 1, 16, isAction)) return false;
  if (p.has("roles") && !isUniqueStringArray(p.get("roles"), 1, 16, isRole)) return false;
  // `servers`: syntax rules only, either form (RFC-0003 §4.1, RFC-0002 §3.3).
  if (p.has("servers") && !isUniqueStringArray(p.get("servers"), 1, 8, isActor)) return false;
  if (p.has("resources") && !isUniqueStringArray(p.get("resources"), 1, 64, isResource)) return false;
  if (p.has("agreements") && !isUniqueStringArray(p.get("agreements"), 1, 16, isHashrefValue)) return false;
  // `counterparties`: syntax rules only, either form.
  const counterparties = p.get("counterparties");
  if (p.has("counterparties") && !isUniqueStringArray(counterparties, 1, 16, isActor)) return false;
  if (p.has("commitments") && p.get("commitments") !== "none") return false;
  if (!isIntegerIn(p.get("delegate"), 0, 7)) return false;
  if (p.has("parent") && !isHashrefValue(p.get("parent"))) return false;

  const v = p.get("validity");
  if (!isObject(v) || !hasExactMembers(v, ["not_before", "not_after"])) return false;
  if (!isTimestampValue(v.get("not_before")) || !isTimestampValue(v.get("not_after"))) return false;

  const r = p.get("revocation");
  if (!isObject(r)) return false;
  const check = r.get("check");
  if (check === "none") {
    if (!hasExactMembers(r, ["check"])) return false;
  } else if (check === "status") {
    if (!hasExactMembers(r, ["check", "max_age"])) return false;
    if (!isIntegerIn(r.get("max_age"), 60, 31536000)) return false;
  } else {
    return false;
  }

  // Kind rule (RFC-0003 §4.1, since `warded/0.7`): `servers` and `resources` both
  // present (resource delegation) or both absent (consent delegation).
  if (p.has("servers") !== p.has("resources")) return false;
  if (p.has("servers")) {
    // A resource delegation: no `roles`, no `commitments`, no action in the
    // `agreement` namespace, and `counterparties` (exactly one) if and only
    // if `agreements`. Its `servers` and `resources` bound every root.
    if (p.has("roles") || p.has("commitments")) return false;
    if (actions.some(isAgreementNamespace)) return false;
    if (p.has("agreements") !== p.has("counterparties")) return false;
    if (p.has("counterparties") && (counterparties as string[]).length !== 1) return false;
  } else {
    // A consent delegation has `roles`; a consent root (no parent) carries
    // `agreements` or `counterparties`, or both (since `warded/0.3`).
    if (!p.has("roles")) return false;
    if (!p.has("parent") && !p.has("agreements") && !p.has("counterparties")) return false;
  }
  return true;
}

/** Reads a payload that passed D1. */
export function readDelegationPayload(p: JsonObject): DelegationPayload {
  const v = p.get("validity") as JsonObject;
  const r = p.get("revocation") as JsonObject;
  const check = r.get("check") as "status" | "none";
  return {
    issuer: p.get("issuer") as string,
    audience: p.get("audience") as string,
    actions: p.get("actions") as string[],
    roles: p.has("roles") ? (p.get("roles") as string[]) : null,
    servers: p.has("servers") ? (p.get("servers") as string[]) : null,
    resources: p.has("resources") ? (p.get("resources") as string[]) : null,
    agreements: p.has("agreements") ? (p.get("agreements") as string[]) : null,
    counterparties: p.has("counterparties") ? (p.get("counterparties") as string[]) : null,
    commitmentsNone: p.get("commitments") === "none",
    delegate: p.get("delegate") as number,
    parent: p.has("parent") ? (p.get("parent") as string) : null,
    notBefore: v.get("not_before") as string,
    notAfter: v.get("not_after") as string,
    check,
    maxAge: check === "status" ? (r.get("max_age") as number) : null,
  };
}

/** D3: window order, and the 24-hour cap on `check=none` links. */
export function delegationValidityOk(d: DelegationPayload): boolean {
  if (!(d.notBefore < d.notAfter)) return false;
  if (d.check === "none" && secs(d.notAfter) - secs(d.notBefore) > CHECK_NONE_MAX_WINDOW) return false;
  return true;
}

// ---------------------------------------------------------------------------
// S1: RFC-0003 §5.2 envelope and §5.1 payload.

export function statusSchemaOk(e: JsonValue): e is JsonObject {
  if (!envelopeOk(e)) return false;
  const p = e.get("payload") as JsonObject;
  if (!hasExactMembers(p, ["type", "spec", "issuer", "issued_at", "active", "revoked"])) return false;
  if (p.get("type") !== "warded.revocation-status") return false;
  if (p.get("spec") !== SPEC) return false;
  if (!isActor(p.get("issuer"))) return false;
  if (!isTimestampValue(p.get("issued_at"))) return false;
  const active = p.get("active");
  const revoked = p.get("revoked");
  if (!isUniqueStringArray(active, 0, 256, isHashrefValue)) return false;
  if (!isUniqueStringArray(revoked, 0, 256, isHashrefValue)) return false;
  const a = new Set(active);
  for (const id of revoked) if (a.has(id)) return false;
  return true;
}

// ---------------------------------------------------------------------------
// Revocation (RFC-0003 §8) and freshness (RFC-0003 §9)

function pairKey(issuer: string, id: string): string {
  return issuer + " " + id; // neither contains a space
}

/**
 * RevokedSet (RFC-0003 §8, RFC-0004 §8.6): `(S.issuer, id)` for every
 * `id ∈ S.revoked` of a usable status S, and, for a status S unusable at S8
 * whose `revoked` list counts for its own key, only for the ids of
 * delegations of the bundle whose `signature.key` equals `S.signature.key`.
 * Statuses unusable at S5, or at S8 with a key outside the issuer's chain,
 * count for nothing. Independent of the order of statuses and delegations.
 */
export class RevokedSet {
  private readonly pairs = new Set<string>();
  constructor(statuses: readonly RevocationStatus[], delegations: ReadonlyMap<string, Delegation>) {
    for (const s of statuses) {
      if (s.usable) {
        for (const id of s.revoked) this.pairs.add(pairKey(s.issuer, id));
      } else if (s.ownKeyOnly) {
        for (const id of s.revoked) {
          const d = delegations.get(id);
          if (d !== undefined && d.signatureKey === s.signatureKey) this.pairs.add(pairKey(s.issuer, id));
        }
      }
    }
  }
  has(issuer: string, id: string): boolean {
    return this.pairs.has(pairKey(issuer, id));
  }
}

/**
 * For a `check=status` link, the greatest `issued_at` among the usable
 * statuses that make it fresh at `at` (§9 conditions 1–4), or null if it is
 * not fresh.
 */
export function freshStatusTime(d: Delegation, statuses: readonly RevocationStatus[], at: string): string | null {
  if (d.check !== "status" || d.maxAge === null) throw new Error("freshStatusTime: not a check=status link");
  const lower = secs(at) - d.maxAge; // signed; may be negative
  let best: string | null = null;
  for (const s of statuses) {
    if (!s.usable) continue;
    if (s.issuer !== d.issuer) continue; // 1
    if (!s.active.has(d.id)) continue; // 2
    if (!(s.issuedAt <= at)) continue; // 3
    if (!(lower <= secs(s.issuedAt))) continue; // 4
    if (best === null || s.issuedAt > best) best = s.issuedAt;
  }
  return best;
}

// ---------------------------------------------------------------------------
// VerifyChain (RFC-0003 §10)

export interface AuthorityEntry {
  participant: string;
  signer: string;
  chain: string[];
  status_times: (string | null)[];
}

export type ChainOutcome =
  | { kind: "counted"; entry: AuthorityEntry }
  | { kind: "uncounted" }
  | { kind: "note"; code: string }
  | { kind: "fail"; code: string };

/**
 * VerifyChain's `context` (RFC-0003 §10.1, `warded/0.8`): the consent's
 * `authority` and `role`, and the agreement's `version_id`, whether it has a
 * `base` or a `resolves` member, its participant actors, its commitment
 * authors, and the op keys of its `did:warded` participants (the union of
 * `OpKeys(p)`, RFC-0002 §6.4, used at C14a).
 */
export interface ChainContext {
  authority: string;
  role: string;
  versionId: string;
  hasBaseOrResolves: boolean;
  participantActors: readonly string[];
  commitmentAuthors: readonly string[];
  partyOpKeys: ReadonlySet<string>;
}

function subset(c: readonly string[], p: readonly string[]): boolean {
  const ps = new Set(p);
  return c.every((x) => ps.has(x));
}

/** Optional caveat attenuation: if P has it, C has it and C ⊆ P. */
function optionalSubset(c: readonly string[] | null, p: readonly string[] | null): boolean {
  if (p === null) return true;
  return c !== null && subset(c, p);
}

/** Outcome of step C10 (RFC-0003 §10.2). */
export type ResolveOutcome =
  | { kind: "resolved"; chain: Delegation[] }
  | { kind: "uncounted" }
  | { kind: "note"; code: string }
  | { kind: "fail"; code: string };

/**
 * C10. Resolve, from leaf to root (RFC-0003 §10.2), starting at the leaf
 * id `authority`: a missing link is noted `E_AUTHORITY_MISSING`; a link
 * unusable at D9 is noted with its recorded key-state code; a link
 * unusable at D6 gives `uncounted` (its `E_UNSUPPORTED_ALG` was noted at
 * D6); an 8th link that still has a `parent` fails `E_AUTHORITY_CHAIN`
 * without looking that parent up. On success, `chain[0]` is the root and
 * `chain[n-1]` the leaf.
 */
export function resolveChain(authority: string, delegations: ReadonlyMap<string, Delegation>): ResolveOutcome {
  const collected: Delegation[] = [];
  let id = authority;
  for (let k = 1; k <= MAX_CHAIN; k++) {
    const d = delegations.get(id);
    if (d === undefined) return { kind: "note", code: "E_AUTHORITY_MISSING" };
    // Unusable at D9: note its recorded key-state code; at D6: uncounted.
    if (!d.usable) return d.keyStateCode !== null ? { kind: "note", code: d.keyStateCode } : { kind: "uncounted" };
    collected.push(d);
    if (d.parent === null) break;
    if (k === MAX_CHAIN) return { kind: "fail", code: "E_AUTHORITY_CHAIN" };
    id = d.parent;
  }
  return { kind: "resolved", chain: collected.reverse() };
}

/**
 * C12. Attenuation between every parent P and child C (RFC-0003 §10.2,
 * `warded/0.8`), the kind of the chain included: false means
 * `E_AMPLIFICATION`. A one-link chain always passes.
 */
export function attenuationOk(chain: readonly Delegation[]): boolean {
  for (let i = 1; i < chain.length; i++) {
    const P = chain[i - 1]!;
    const C = chain[i]!;
    const ok =
      // The kind of a chain is fixed by its root (RFC-0003 §7.8).
      (P.servers !== null) === (C.servers !== null) &&
      subset(C.actions, P.actions) &&
      optionalSubset(C.roles, P.roles) &&
      optionalSubset(C.servers, P.servers) &&
      optionalSubset(C.resources, P.resources) &&
      optionalSubset(C.agreements, P.agreements) &&
      optionalSubset(C.counterparties, P.counterparties) &&
      (!P.commitmentsNone || C.commitmentsNone) &&
      P.delegate >= 1 &&
      C.delegate <= P.delegate - 1 &&
      C.notBefore >= P.notBefore &&
      C.notAfter <= P.notAfter;
    if (!ok) return false;
  }
  return true;
}

/** C14. True if a link of the chain is revoked by its issuer (RFC-0003 §8). */
export function chainRevoked(chain: readonly Delegation[], revokedSet: RevokedSet): boolean {
  return chain.some((l) => revokedSet.has(l.issuer, l.id));
}

/** Outcome of step C15 (RFC-0003 §10.2). */
export type TimeOutcome =
  | { kind: "counted"; chain: string[]; statusTimes: (string | null)[] }
  | { kind: "note"; code: string };

/**
 * C15. Time-dependent checks (the only part of VerifyChain that reads
 * `at`), at most one note: the leaf window; then, if the root's issuer is a
 * `did:warded`, its key-state freshness (KeyFresh, RFC-0002 §7.6), whatever
 * `revocation.check` the links have; then the freshness of every
 * `check=status` link. On success, the `chain` and `status_times` of the
 * authority entry (RFC-0003 §10.3).
 */
export function chainTime(
  chain: readonly Delegation[],
  statuses: readonly RevocationStatus[],
  freshness: KeyFreshness,
  at: string,
): TimeOutcome {
  // C15.1
  const leaf = chain[chain.length - 1]!;
  if (at < leaf.notBefore) return { kind: "note", code: "E_AUTHORITY_NOT_YET_VALID" };
  if (at >= leaf.notAfter) return { kind: "note", code: "E_AUTHORITY_EXPIRED" };
  // C15.2: the root's issuer only; every other issuer is the audience of the
  // previous link, hence a `did:key`, for which KeyFresh is never called.
  const root = chain[0]!;
  if (isWardedActor(root.issuer)) {
    const code = freshness.note(root.issuer);
    if (code !== null) return { kind: "note", code };
  }
  // C15.3
  const statusTimes: (string | null)[] = [];
  for (const l of chain) {
    if (l.check === "none") {
      statusTimes.push(null);
      continue;
    }
    const t = freshStatusTime(l, statuses, at);
    if (t === null) return { kind: "note", code: "E_REVOCATION_STALE" };
    statusTimes.push(t);
  }
  // C15.4
  return { kind: "counted", chain: chain.map((l) => l.id), statusTimes };
}

/**
 * VerifyChain (RFC-0003 §10). Its `checkpoints` input is `freshness`, which
 * holds the usable witness checkpoints of the bundle with the derived key
 * state: only C15.2 reads it.
 */
export function verifyChain(
  participant: string,
  signer: string,
  context: ChainContext,
  delegations: ReadonlyMap<string, Delegation>,
  statuses: readonly RevocationStatus[],
  revokedSet: RevokedSet,
  freshness: KeyFreshness,
  at: string,
): ChainOutcome {
  // C10. Resolve, from leaf to root.
  const resolved = resolveChain(context.authority, delegations);
  if (resolved.kind !== "resolved") return resolved;
  const chain = resolved.chain;
  const n = chain.length;
  const root = chain[0]!;
  const leaf = chain[n - 1]!;

  // C11. Shape.
  {
    let ok = root.issuer === participant && leaf.audience === signer;
    for (let i = 1; i < n; i++) if (chain[i]!.issuer !== chain[i - 1]!.audience) ok = false;
    if (!ok) return { kind: "fail", code: "E_AUTHORITY_CHAIN" };
  }

  // C12. Attenuation, the kind of the chain included.
  if (!attenuationOk(chain)) return { kind: "fail", code: "E_AMPLIFICATION" };

  // C13. Leaf scope.
  {
    const actors = new Set(context.participantActors);
    // A resource delegation never makes a consent count (RFC-0003 §7.8).
    let ok = leaf.servers === null;
    if (!leaf.actions.includes(ACTION_CONSENT)) ok = false;
    if (leaf.roles === null || !leaf.roles.includes(context.role)) ok = false;
    // `agreements` is matched against the exact `version_id` (RFC-0003 §7.3,
    // ADR-0008 D2).
    if (leaf.agreements !== null && !leaf.agreements.includes(context.versionId)) ok = false;
    // An amendment (`base`) or a resolution agreement (`resolves`) needs an
    // `agreements` caveat on the root, which the principal signs; after C12
    // every link then has one, and by the clause above the leaf's lists
    // `version_id` (RFC-0003 §7.3, C13).
    if (context.hasBaseOrResolves && root.agreements === null) ok = false;
    if (leaf.counterparties !== null) {
      for (const a of context.participantActors) {
        if (a !== participant && !leaf.counterparties.includes(a)) ok = false;
      }
    }
    if (leaf.commitmentsNone && context.commitmentAuthors.includes(participant)) ok = false;
    for (const l of chain) if (actors.has(l.audience)) ok = false;
    if (!ok) return { kind: "fail", code: "E_SCOPE" };
  }

  // C14. Revocation.
  if (chainRevoked(chain, revokedSet)) return { kind: "fail", code: "E_REVOKED" };

  // C14a. Party keys: no link audience is an op key of a `did:warded`
  // participant.
  for (const l of chain) {
    if (context.partyOpKeys.has(l.audience)) return { kind: "note", code: "E_PARTY_KEY" };
  }

  // C15. Time-dependent checks (the only steps of VerifyChain that read `at`).
  const t = chainTime(chain, statuses, freshness, at);
  if (t.kind === "note") return t;
  return {
    kind: "counted",
    entry: { participant, signer, chain: t.chain, status_times: t.statusTimes },
  };
}
