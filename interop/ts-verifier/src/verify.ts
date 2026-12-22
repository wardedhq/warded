// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

// Bundle validation algorithm (RFC-0004 §8, `warded/0.8`), steps in their
// exact order (P1, B1–B2, A1–A8 with A7.1–A7.5, K1–K9, CP1–CP7, D1–D9,
// S1–S8, RevokedSet, C1–C15 with C9a, C9b and C14a, R1–R4), and the
// verification result object (RFC-0004 §9.3). Delegation and revocation
// status semantics and VerifyChain (C10–C15) are in authority.ts (RFC-0003);
// key events, KeyState and InChain are in keylog.ts, the checks H1–H6 of the
// supplied key history in history.ts, witness checkpoints and KeyFresh in
// witness.ts (RFC-0002). Steps D1–D9 and S1–S8 are shared with VerifyRequest
// (RFC-0007 §8.5, request.ts).

import { hashref, parse, taggedInput } from "./canonical.ts";
import type { JsonObject, JsonValue } from "./canonical.ts";
import {
  checkSignatureEncoding,
  ed25519Verify,
  fullMatch,
  isTimestamp,
  isValidKey,
  isWardedActor,
  parseDidKey,
} from "./identity.ts";
import {
  SPEC,
  byteCompare,
  continuityRank,
  envelopeOk,
  hasExactMembers,
  isActor,
  isAscendingHashrefArray,
  isHashrefValue,
  isIntegerIn,
  isNonce,
  isObject,
  isRole,
  isString,
  isStringBytes,
  isTimestampValue,
} from "./schema.ts";
import {
  RevokedSet,
  TAG_DELEGATION,
  TAG_DELEGATION_ID,
  TAG_REVOCATION_STATUS,
  TAG_REVOCATION_STATUS_ID,
  delegationSchemaOk,
  delegationValidityOk,
  readDelegationPayload,
  statusSchemaOk,
  verifyChain,
} from "./authority.ts";
import type { AuthorityEntry, Delegation, RevocationStatus } from "./authority.ts";
import { checkKeyHistory } from "./history.ts";
import type { KeyHistoryInput } from "./history.ts";
import { KeyLog, MAX_KEY_EVENTS, basisToPlain, reportToPlain, runKeyEvents, seal } from "./keylog.ts";
import type { IdentityReport, KeyBasisEntry, KeyHistory } from "./keylog.ts";
import { UsageError } from "./usage.ts";
import { KeyFreshness, MAX_WITNESS_CHECKPOINTS, freshnessToPlain, keyRevocation, runCheckpoints } from "./witness.ts";
import type { KeyFreshnessEntry, KeyRevocation } from "./witness.ts";

export { CONTINUITY, SPEC, continuityRank } from "./schema.ts";
export { UsageError } from "./usage.ts";
export type { KeyHistoryInput } from "./history.ts";
export type { AuthorityEntry } from "./authority.ts";
export type { IdentityReport, KeyBasisEntry } from "./keylog.ts";
export type { KeyFreshnessEntry, KeyRevocation } from "./witness.ts";

export type Verdict = "VALID" | "INVALID" | "INDETERMINATE";

/** A `depends_on` entry (RFC-0004 §4, §10.3): `version` only when present. */
export interface Dependency {
  agreement: string;
  version?: string;
}

/** A `resolves` member (RFC-0004 §4, §10.4). */
export interface Resolution {
  versions: string[];
  outcome: string;
  instruments: string[] | null;
}

export interface Result {
  verdict: Verdict;
  error: string | null;
  agreement_id: string | null;
  version_id: string | null;
  lineage: string[] | null;
  depends_on: Dependency[] | null;
  state: "ACCEPTED" | "PROPOSED" | null;
  missing_consents: string[] | null;
  window: "BEFORE_VALIDITY" | "WITHIN_VALIDITY" | "AFTER_VALIDITY" | null;
  key_revocation: KeyRevocation;
  identities: IdentityReport[] | null;
  key_basis: KeyBasisEntry[] | null;
  key_freshness: KeyFreshnessEntry[] | null;
  /** `snapshot_id` of each supplied key snapshot of a judged identity (RFC-0002 §7.5). */
  key_snapshots: string[] | null;
  delegation_revocation: "none" | "fresh" | "unchecked" | null;
  authority: AuthorityEntry[] | null;
  dependency_check: "unsupported";
  supersession: "unchecked";
}

export const TAG_AGREEMENT_VERSION = "warded/v1/agreement-version";
export const TAG_CONSENT = "warded/v1/consent";

const COMMITMENT_ID_RE = /^[a-z0-9][a-z0-9-]{0,62}$/;
const MAX_ELEMENTS = 32;
/** `version` is an integer from 1 to 32 (RFC-0004 §4, A1). */
export const MAX_VERSION = 32;
/** A bundle `lineage` holds at most 31 elements (RFC-0004 §7, B2). */
export const MAX_LINEAGE = MAX_VERSION - 1;
/** `resolves.outcome` values (RFC-0004 §4, handoff Decision C). */
export const OUTCOMES: readonly string[] = ["exception", "amendment", "replacement", "suspension", "termination"];

// ---------------------------------------------------------------------------
// Schemas

/**
 * The two modes of step A1 (RFC-0004 §4.1): in current mode `spec` is
 * exactly `SPEC` (the agreement of a bundle, and wherever a specification
 * says "A1–A5" without naming a mode); in continuity mode it is a member of
 * `CONTINUITY` (the elements of a lineage, A7.2, and the agreements read by
 * RFC-0005 `Structure`). Every other rule of A1, and A2–A5, are the same in
 * both modes: an object is closed under the current schema whatever its
 * label.
 */
export type A1Mode = "current" | "continuity";

// A1: every rule of RFC-0004 §4 except those deferred to A2–A8 (and the
// values of `base` and of the `depends_on` targets against the lineage, A7).
function agreementSchemaOk(a: JsonValue, mode: A1Mode): a is JsonObject {
  if (!isObject(a)) return false;
  if (
    !hasExactMembers(
      a,
      ["type", "spec", "version", "nonce", "created_at", "title", "participants", "commitments", "consent"],
      ["base", "intent", "validity", "origin", "depends_on", "resolves"],
    )
  )
    return false;
  if (a.get("type") !== "warded.agreement") return false;
  if (mode === "current" ? a.get("spec") !== SPEC : continuityRank(a.get("spec")) < 0) return false;

  const version = a.get("version");
  if (!isIntegerIn(version, 1, MAX_VERSION)) return false;
  // `base` present if and only if `version` ≥ 2.
  if (version >= 2) {
    if (!isHashrefValue(a.get("base"))) return false;
  } else if (a.has("base")) {
    return false;
  }

  if (!isNonce(a.get("nonce"), 16, 64)) return false;
  if (!isTimestampValue(a.get("created_at"))) return false;
  if (!isStringBytes(a.get("title"), 1, 256)) return false;
  if (a.has("intent") && !isStringBytes(a.get("intent"), 1, 4096)) return false;

  const participants = a.get("participants");
  if (!Array.isArray(participants) || participants.length < 2 || participants.length > 32) return false;
  for (const p of participants) {
    if (!isObject(p) || !hasExactMembers(p, ["actor", "role"])) return false;
    // Syntax rules of RFC-0002 §3.3, either form.
    if (!isActor(p.get("actor"))) return false;
    if (!isRole(p.get("role"))) return false;
  }

  const commitments = a.get("commitments");
  if (!Array.isArray(commitments) || commitments.length > 64) return false;
  const ids = new Set<string>();
  for (const c of commitments) {
    if (!isObject(c) || !hasExactMembers(c, ["id", "by", "text"])) return false;
    const id = c.get("id");
    if (!isString(id) || !fullMatch(COMMITMENT_ID_RE, id)) return false;
    if (ids.has(id)) return false;
    ids.add(id);
    if (!isActor(c.get("by"))) return false;
    if (!isStringBytes(c.get("text"), 1, 4096)) return false;
  }

  const consent = a.get("consent");
  if (!isObject(consent) || !hasExactMembers(consent, ["rule"])) return false;
  if (!isRole(consent.get("rule"))) return false; // same pattern as roles

  if (a.has("validity")) {
    const v = a.get("validity");
    if (!isObject(v) || !hasExactMembers(v, [], ["not_before", "not_after"]) || v.size < 1) return false;
    if (v.has("not_before") && !isTimestampValue(v.get("not_before"))) return false;
    if (v.has("not_after") && !isTimestampValue(v.get("not_after"))) return false;
  }

  if (a.has("origin")) {
    const o = a.get("origin");
    if (!Array.isArray(o) || o.length < 1 || o.length > 16) return false;
    const seen = new Set<string>();
    for (const h of o) {
      if (!isHashrefValue(h) || seen.has(h)) return false;
      seen.add(h);
    }
  }

  // `depends_on`: 1–16 dependency objects, each exactly `agreement` and an
  // optional `version` (both `hashref`), strictly ascending by `agreement`.
  if (a.has("depends_on")) {
    const d = a.get("depends_on");
    if (!Array.isArray(d) || d.length < 1 || d.length > 16) return false;
    let previous: string | null = null;
    for (const e of d) {
      if (!isObject(e) || !hasExactMembers(e, ["agreement"], ["version"])) return false;
      const target = e.get("agreement");
      if (!isHashrefValue(target)) return false;
      if (e.has("version") && !isHashrefValue(e.get("version"))) return false;
      if (previous !== null && !(byteCompare(previous, target) < 0)) return false;
      previous = target;
    }
  }

  // `resolves`: exactly `versions` (2–16, strictly ascending), `outcome`
  // (one of five values) and an optional `instruments` (1–16, strictly
  // ascending).
  if (a.has("resolves")) {
    const r = a.get("resolves");
    if (!isObject(r) || !hasExactMembers(r, ["versions", "outcome"], ["instruments"])) return false;
    if (!isAscendingHashrefArray(r.get("versions"), 2, 16)) return false;
    const outcome = r.get("outcome");
    if (!isString(outcome) || !OUTCOMES.includes(outcome)) return false;
    if (r.has("instruments") && !isAscendingHashrefArray(r.get("instruments"), 1, 16)) return false;
  }
  return true;
}

// C1: RFC-0004 §6.2 envelope and §6.1 payload (with optional `authority`).
function consentSchemaOk(e: JsonValue): e is JsonObject {
  if (!envelopeOk(e)) return false;
  const p = e.get("payload") as JsonObject;
  if (
    !hasExactMembers(
      p,
      ["type", "spec", "agreement_id", "version_id", "participant", "role", "decision", "signed_at"],
      ["authority"],
    )
  )
    return false;
  if (p.get("type") !== "warded.consent") return false;
  if (p.get("spec") !== SPEC) return false;
  if (!isHashrefValue(p.get("agreement_id"))) return false;
  if (!isHashrefValue(p.get("version_id"))) return false;
  if (!isActor(p.get("participant"))) return false;
  if (!isRole(p.get("role"))) return false;
  if (p.get("decision") !== "accept") return false;
  if (!isTimestampValue(p.get("signed_at"))) return false;
  if (p.has("authority") && !isHashrefValue(p.get("authority"))) return false;
  return true;
}

function isOptionalArray(bundle: JsonObject, name: string, max: number = MAX_ELEMENTS): boolean {
  if (!bundle.has(name)) return true;
  const v = bundle.get(name);
  return Array.isArray(v) && v.length <= max;
}

// ---------------------------------------------------------------------------
// Algorithm

/** The agreement as RFC-0004 steps A1–A5 read it. */
export interface CheckedAgreement {
  ok: true;
  /** The label: a member of `CONTINUITY` (exactly `SPEC` in current mode). */
  spec: string;
  /** `rank(spec)` (RFC-0004 §4.1), used by the order rule of A7.2. */
  rank: number;
  version: number;
  /** `base`, present if and only if `version` ≥ 2. */
  base: string | null;
  participants: { actor: string; role: string }[];
  commitmentAuthors: string[];
  notBefore: string | undefined;
  notAfter: string | undefined;
  /** `depends_on` exactly as in the bytes, `[]` when absent. */
  dependsOn: Dependency[];
  resolves: Resolution | null;
}

/**
 * RFC-0004 steps A1–A5 on one agreement object alone (schema, unique
 * participants, participant keys, commitment authors, validity order).
 * They read nothing but that object, so they apply to a lineage element
 * (A7.2) and to an embedded agreement in RFC-0005 (§9.8.1, `Structure`),
 * both with A1 in continuity mode; the agreement of a bundle is checked in
 * current mode (RFC-0004 §4.1). A value that is not an object fails A1
 * (`E_SCHEMA`).
 */
export function checkAgreement(agreement: JsonValue, mode: A1Mode = "current"): CheckedAgreement | { ok: false; code: string } {
  // A1, in the given mode.
  if (!agreementSchemaOk(agreement, mode)) return { ok: false, code: "E_SCHEMA" };
  const spec = agreement.get("spec") as string;
  const participants = (agreement.get("participants") as JsonObject[]).map((p) => ({
    actor: p.get("actor") as string,
    role: p.get("role") as string,
  }));
  const commitmentAuthors = (agreement.get("commitments") as JsonObject[]).map((c) => c.get("by") as string);

  // A2
  {
    const seen = new Set<string>();
    for (const p of participants) {
      if (seen.has(p.actor)) return { ok: false, code: "E_DUPLICATE_PARTICIPANT" };
      seen.add(p.actor);
    }
  }

  // A3: rules 5–6 for each `did:key` participant; a `did:warded` has no
  // key to check here.
  for (const p of participants) {
    if (isWardedActor(p.actor)) continue;
    if (!isValidKey(parseDidKey(p.actor)!)) return { ok: false, code: "E_KEY" };
  }

  // A4
  const actors = new Set(participants.map((p) => p.actor));
  for (const by of commitmentAuthors) {
    if (!actors.has(by)) return { ok: false, code: "E_UNKNOWN_PARTICIPANT" };
  }

  // A5
  const validity = agreement.get("validity");
  const notBefore = isObject(validity) ? (validity.get("not_before") as string | undefined) : undefined;
  const notAfter = isObject(validity) ? (validity.get("not_after") as string | undefined) : undefined;
  if (notBefore !== undefined && notAfter !== undefined && !(notBefore < notAfter)) {
    return { ok: false, code: "E_VALIDITY" };
  }

  const dependsOn: Dependency[] = ((agreement.get("depends_on") as JsonObject[] | undefined) ?? []).map((e) => {
    const d: Dependency = { agreement: e.get("agreement") as string };
    if (e.has("version")) d.version = e.get("version") as string;
    return d;
  });
  let resolves: Resolution | null = null;
  const r = agreement.get("resolves");
  if (isObject(r)) {
    resolves = {
      versions: r.get("versions") as string[],
      outcome: r.get("outcome") as string,
      instruments: r.has("instruments") ? (r.get("instruments") as string[]) : null,
    };
  }
  return {
    ok: true,
    spec,
    rank: continuityRank(spec),
    version: agreement.get("version") as number,
    base: agreement.has("base") ? (agreement.get("base") as string) : null,
    participants,
    commitmentAuthors,
    notBefore,
    notAfter,
    dependsOn,
    resolves,
  };
}

/** Outcome of RFC-0004 step A7 (A7.1 to A7.5). */
export type LineageOutcome =
  | { kind: "ok"; agreementId: string; lineageIds: string[] }
  | { kind: "fail"; code: string }
  | { kind: "halt"; code: string };

/**
 * RFC-0004 step A7 on an agreement that passed A1–A5 (`checked`, in current
 * mode for the agreement of a bundle, in continuity mode for RFC-0005
 * `Structure`), its `version_id` (A6) and the lineage `L` (`[]` when
 * absent). It reads only the bytes of the agreement and of the lineage, so
 * RFC-0005 `Structure` (§9.8.1) runs it on an embedded element.
 */
export function checkLineage(checked: CheckedAgreement, versionId: string, L: readonly JsonValue[]): LineageOutcome {
  const n = checked.version;

  // A7.1 Count.
  if (L.length > n - 1) return { kind: "fail", code: "E_LINEAGE" };
  if (L.length < n - 1) return { kind: "halt", code: "E_LINEAGE_MISSING" };

  // A7.2 Elements: L[k] passes A1–A5 on its own, A1 in continuity mode
  // (§4.1); then its version is k + 1; then, if k ≥ 1, the rank of its
  // label is not below the previous element's. Each element is checked
  // completely before the next.
  const elements: CheckedAgreement[] = [];
  for (let k = 0; k <= n - 2; k++) {
    const c = checkAgreement(L[k]!, "continuity");
    if (!c.ok) return { kind: "fail", code: c.code };
    if (c.version !== k + 1) return { kind: "fail", code: "E_LINEAGE" };
    if (k >= 1 && !(elements[k - 1]!.rank <= c.rank)) return { kind: "fail", code: "E_LINEAGE" };
    elements.push(c);
  }
  // Then the last element's rank is not above the agreement's. On a bundle
  // the agreement passed A1 in current mode, so this cannot fail; it can in
  // `Structure`, whose agreement is read in continuity mode.
  if (n >= 2 && !(elements[n - 2]!.rank <= checked.rank)) return { kind: "fail", code: "E_LINEAGE" };
  const lineageIds = L.map((x) => hashref(TAG_AGREEMENT_VERSION, x));

  // A7.3 Hash links.
  for (let k = 1; k <= n - 2; k++) {
    if (elements[k]!.base !== lineageIds[k - 1]) return { kind: "fail", code: "E_LINEAGE" };
  }
  if (n >= 2 && checked.base !== lineageIds[n - 2]) return { kind: "fail", code: "E_LINEAGE" };

  // A7.4 No removal: actors(L[k]) ⊆ actors(L[k + 1]), and the last element's
  // actors ⊆ actors(agreement). Roles may change.
  const contains = (later: CheckedAgreement, earlier: CheckedAgreement): boolean => {
    const actors = new Set(later.participants.map((p) => p.actor));
    return earlier.participants.every((p) => actors.has(p.actor));
  };
  for (let k = 0; k <= n - 3; k++) {
    if (!contains(elements[k + 1]!, elements[k]!)) return { kind: "fail", code: "E_PARTICIPANT_DROPPED" };
  }
  if (n >= 2 && !contains(checked, elements[n - 2]!)) return { kind: "fail", code: "E_PARTICIPANT_DROPPED" };

  // A7.5 Identifier, then self-dependency (for the agreement being verified
  // only; lineage elements' `depends_on` has no other effect). A7.5 reads
  // `depends_on` only from an agreement labelled `SPEC`: one labelled with
  // an earlier value of the continuity set, which only `Structure` reads,
  // contributes structure only (RFC-0004 §4.1, A7.5, §13 "Semantic drift";
  // RFC-0005 §9.8.1): its `depends_on` is checked by A1 and has no other
  // effect.
  const agreementId = n === 1 ? versionId : lineageIds[0]!;
  for (const d of checked.spec === SPEC ? checked.dependsOn : []) {
    if (d.agreement === agreementId) return { kind: "fail", code: "E_DEPENDENCY" };
    if (d.version !== undefined && lineageIds.includes(d.version)) return { kind: "fail", code: "E_DEPENDENCY" };
  }
  return { kind: "ok", agreementId, lineageIds };
}

function invalid(error: string): Result {
  return {
    verdict: "INVALID",
    error,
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
  };
}

/** Verifies a signature value (steps 1–4 then 5); returns an error code or null. */
export function checkSignature(value: string, key: Uint8Array, message: Uint8Array): string | null {
  const sig = checkSignatureEncoding(value);
  if (sig === null) return "E_SIGNATURE_ENCODING";
  if (!ed25519Verify(key, message, sig)) return "E_SIGNATURE";
  return null;
}

/** Outcome of steps D1–D9, S1–S8 and the construction of `RevokedSet`. */
export type ObjectsOutcome =
  | { ok: false; code: string }
  | { ok: true; delegations: Map<string, Delegation>; statuses: RevocationStatus[]; revokedSet: RevokedSet };

/**
 * Steps D1–D9 for each element of `delegations`, then S1–S8 for each
 * element of `revocations`, both in array order and whether or not any
 * chain uses them (RFC-0004 §8.5, §8.6), then `RevokedSet` (RFC-0003 §8).
 * Notes (D6, S5, S8) are appended to `indeterminate` in step order; the
 * first failure stops the run. VerifyRequest runs the same steps on a
 * request bundle (RFC-0007 §8.5), with the same codes.
 */
export function checkDelegationsAndStatuses(
  delegationElements: readonly JsonValue[],
  statusElements: readonly JsonValue[],
  keyLog: KeyLog,
  indeterminate: string[],
): ObjectsOutcome {
  const fail = (code: string): ObjectsOutcome => ({ ok: false, code });
  // D1–D9, each delegation in array order.
  const delegations = new Map<string, Delegation>();
  for (const e of delegationElements) {
    // D1
    if (!delegationSchemaOk(e)) return fail("E_SCHEMA");
    const payload = e.get("payload") as JsonObject;
    const sig = e.get("signature") as JsonObject;
    const signer = sig.get("key") as string;
    const d = readDelegationPayload(payload);
    const issuerWarded = isWardedActor(d.issuer);
    // D2: the issuer if it is a `did:key`, then the audience.
    if (!issuerWarded && !isValidKey(parseDidKey(d.issuer)!)) return fail("E_KEY");
    if (!isValidKey(parseDidKey(d.audience)!)) return fail("E_KEY");
    // D3
    if (!delegationValidityOk(d)) return fail("E_VALIDITY");
    // D4
    const id = hashref(TAG_DELEGATION_ID, payload);
    if (delegations.has(id)) return fail("E_DUPLICATE_DELEGATION");
    const entry: Delegation = { ...d, id, usable: false, signatureKey: signer, keyStateCode: null };
    delegations.set(id, entry);
    // D5
    const signerKey = parseDidKey(signer)!;
    if (!issuerWarded) {
      if (signer !== d.issuer) return fail("E_SIGNER_MISMATCH");
    } else if (!isValidKey(signerKey)) {
      return fail("E_KEY");
    }
    // D6
    if (sig.get("alg") !== "Ed25519") {
      indeterminate.push("E_UNSUPPORTED_ALG");
      continue;
    }
    // D7, D8
    const sigError = checkSignature(sig.get("value") as string, signerKey, taggedInput(TAG_DELEGATION, payload));
    if (sigError !== null) return fail(sigError);
    entry.usable = true;
    // D9: a note is recorded with the delegation, not noted here.
    if (issuerWarded) {
      const ks = keyLog.keyState(d.issuer, signer, () => seal(TAG_DELEGATION, payload));
      if (!ks.ok) {
        entry.usable = false;
        entry.keyStateCode = ks.code;
      }
    }
  }

  // S1–S8, each revocation status in array order.
  const statuses: RevocationStatus[] = [];
  const statusIds = new Set<string>();
  for (const e of statusElements) {
    // S1
    if (!statusSchemaOk(e)) return fail("E_SCHEMA");
    const payload = e.get("payload") as JsonObject;
    const sig = e.get("signature") as JsonObject;
    const signer = sig.get("key") as string;
    const issuer = payload.get("issuer") as string;
    const issuerWarded = isWardedActor(issuer);
    // S2
    if (!issuerWarded && !isValidKey(parseDidKey(issuer)!)) return fail("E_KEY");
    // S3
    const id = hashref(TAG_REVOCATION_STATUS_ID, payload);
    if (statusIds.has(id)) return fail("E_DUPLICATE_REVOCATION");
    statusIds.add(id);
    const status: RevocationStatus = {
      id,
      usable: false,
      issuer,
      issuedAt: payload.get("issued_at") as string,
      active: new Set(payload.get("active") as string[]),
      revoked: new Set(payload.get("revoked") as string[]),
      signatureKey: signer,
      ownKeyOnly: false,
    };
    statuses.push(status);
    // S4
    const signerKey = parseDidKey(signer)!;
    if (!issuerWarded) {
      if (signer !== issuer) return fail("E_SIGNER_MISMATCH");
    } else if (!isValidKey(signerKey)) {
      return fail("E_KEY");
    }
    // S5
    if (sig.get("alg") !== "Ed25519") {
      indeterminate.push("E_UNSUPPORTED_ALG");
      continue;
    }
    // S6, S7
    const sigError = checkSignature(sig.get("value") as string, signerKey, taggedInput(TAG_REVOCATION_STATUS, payload));
    if (sigError !== null) return fail(sigError);
    status.usable = true;
    // S8: polarity (RFC-0002 §7.4).
    if (issuerWarded) {
      const ks = keyLog.keyState(issuer, signer, () => seal(TAG_REVOCATION_STATUS, payload));
      if (!ks.ok) {
        status.usable = false;
        if (keyLog.inChain(issuer, signer)) status.ownKeyOnly = true;
        else indeterminate.push(ks.code);
      }
    }
  }

  // RevokedSet (RFC-0003 §8, RFC-0004 §8.6).
  return { ok: true, delegations, statuses, revokedSet: new RevokedSet(statuses, delegations) };
}

/**
 * The check of the verification time that the three entry points make first
 * (RFC-0004 §8.1, RFC-0005 §9.1, RFC-0007 §8.1), then H1–H6 on the supplied
 * key history. Either failure is a usage error, whatever the bundle.
 */
export function checkInputs(at: string, history: KeyHistoryInput | undefined): KeyHistory {
  if (!isTimestamp(at)) throw new UsageError("invalid verification time: " + JSON.stringify(at));
  return checkKeyHistory(history);
}

/**
 * Verifies a bundle given as raw bytes at verification time `at`, with the
 * key history that the relying party supplies, if any (RFC-0004 §8). Throws
 * UsageError if `at` is not a valid timestamp or if the history fails H1–H6
 * (RFC-0002 §6.6).
 */
export function verifyBundle(input: Uint8Array, at: string, history?: KeyHistoryInput): Result {
  return runBundle(input, at, checkInputs(at, history));
}

/**
 * RFC-0004 §8 from step P1, for a valid `at` and a supplied key history that
 * passed H1–H6. The embedded runs of VerifyNegotiation (RFC-0005 §9.8) and
 * of VerifyRequest (RFC-0007 §8.7) receive that of the outer call.
 */
export function runBundle(input: Uint8Array, at: string, history: KeyHistory): Result {
  const indeterminate: string[] = [];
  let halted = false;
  let agreementId: string | null = null;
  let versionId: string | null = null;
  let lineageIds: string[] | null = null;
  let dependsOn: Dependency[] | null = null;
  let state: "ACCEPTED" | "PROPOSED" | null = null;
  let missing: string[] | null = null;
  let window: Result["window"] = null;
  // Authority entries with the participant's position in `participants`.
  const authorityEntries: { position: number; entry: AuthorityEntry }[] = [];
  // `valid_consents` (RFC-0004 §8.1).
  const validConsents = new Set<string>();
  // The key state of K1–K9, with the `judged` actors and `basis_entries`.
  let keyLog = KeyLog.empty();
  // KeyFresh over that state and the usable checkpoints of CP1–CP7, at `at`.
  let freshness = new KeyFreshness(keyLog, [], at);

  const finish = (): Result => {
    let authority: AuthorityEntry[] | null = null;
    let delegationRevocation: Result["delegation_revocation"] = null;
    let revocation: KeyRevocation = "unsupported";
    let identities: IdentityReport[] | null = null;
    let keyBasis: KeyBasisEntry[] | null = null;
    let keyFreshness: KeyFreshnessEntry[] | null = null;
    let keySnapshots: string[] | null = null;
    if (!halted) {
      authority = authorityEntries
        .slice()
        .sort((a, b) => a.position - b.position)
        .map((x) => x.entry);
      if (authority.length === 0) delegationRevocation = "none";
      else if (authority.some((e) => e.status_times.some((t) => t === null))) delegationRevocation = "unchecked";
      else delegationRevocation = "fresh";
      // `key_revocation` over the relied-on actors, `valid_consents`
      // (RFC-0002 §9.4).
      revocation = keyRevocation(validConsents, keyLog);
      identities = keyLog.judgedReports();
      keyBasis = keyLog.keyBasis();
      keyFreshness = freshness.entries(identities);
      keySnapshots = keyLog.judgedSnapshots();
    }
    // `agreement_id`, `lineage` and `depends_on` are set from A7.5 on, so
    // they stay null on a run halted at B1 or A7.1 (§9.3).
    const common = {
      agreement_id: agreementId,
      version_id: versionId,
      lineage: lineageIds,
      depends_on: dependsOn,
      state,
      missing_consents: missing,
      key_revocation: revocation,
      identities,
      key_basis: keyBasis,
      key_freshness: keyFreshness,
      key_snapshots: keySnapshots,
      delegation_revocation: delegationRevocation,
      authority,
      dependency_check: "unsupported" as const,
      supersession: "unchecked" as const,
    };
    if (indeterminate.length > 0) {
      return { verdict: "INDETERMINATE", error: indeterminate[0]!, ...common, window: null };
    }
    return { verdict: "VALID", error: null, ...common, window };
  };
  const halt = (code: string): Result => {
    indeterminate.push(code);
    halted = true;
    return finish();
  };

  // P1
  const parsed = parse(input);
  if (!parsed.ok) return invalid(parsed.error);
  const bundle = parsed.value;

  // B1
  if (!isObject(bundle) || !isString(bundle.get("spec"))) return invalid("E_SCHEMA");
  if (bundle.get("spec") !== SPEC) return halt("E_UNSUPPORTED_SPEC");

  // B2
  if (
    !hasExactMembers(
      bundle,
      ["type", "spec", "agreement", "consents"],
      ["lineage", "delegations", "revocations", "key_events", "witness_checkpoints"],
    )
  )
    return invalid("E_SCHEMA");
  if (bundle.get("type") !== "warded.bundle") return invalid("E_SCHEMA");
  const agreement = bundle.get("agreement");
  const consents = bundle.get("consents");
  if (!isObject(agreement)) return invalid("E_SCHEMA");
  if (!isOptionalArray(bundle, "lineage", MAX_LINEAGE)) return invalid("E_SCHEMA");
  if (!Array.isArray(consents) || consents.length > MAX_ELEMENTS) return invalid("E_SCHEMA");
  if (!isOptionalArray(bundle, "delegations") || !isOptionalArray(bundle, "revocations")) return invalid("E_SCHEMA");
  if (!isOptionalArray(bundle, "key_events", MAX_KEY_EVENTS)) return invalid("E_SCHEMA");
  if (!isOptionalArray(bundle, "witness_checkpoints", MAX_WITNESS_CHECKPOINTS)) return invalid("E_SCHEMA");
  const lineageElements = (bundle.get("lineage") as JsonValue[] | undefined) ?? [];
  const delegationElements = (bundle.get("delegations") as JsonValue[] | undefined) ?? [];
  const statusElements = (bundle.get("revocations") as JsonValue[] | undefined) ?? [];
  const keyEventElements = (bundle.get("key_events") as JsonValue[] | undefined) ?? [];
  const checkpointElements = (bundle.get("witness_checkpoints") as JsonValue[] | undefined) ?? [];

  // A1–A5, A1 in current mode (RFC-0004 §4.1): the agreement of a bundle
  // carries exactly `SPEC`, whatever its lineage elements carry.
  const checked = checkAgreement(agreement, "current");
  if (!checked.ok) return invalid(checked.code);
  const { participants, commitmentAuthors, notBefore, notAfter } = checked;

  // A6
  versionId = hashref(TAG_AGREEMENT_VERSION, agreement);

  // A7 (A7.1–A7.5)
  const lineage = checkLineage(checked, versionId, lineageElements);
  if (lineage.kind === "fail") return invalid(lineage.code);
  if (lineage.kind === "halt") return halt(lineage.code);
  agreementId = lineage.agreementId;
  lineageIds = lineage.lineageIds;
  dependsOn = checked.dependsOn;

  // A8
  const rule = (agreement.get("consent") as JsonObject).get("rule");
  const ruleUnsupported = rule !== "unanimous";
  if (ruleUnsupported) indeterminate.push("E_UNSUPPORTED_CONSENT_RULE");

  // K1–K9 (RFC-0002 §6) on the bundle's key events, then the supplied ones:
  // pending notes once K1–K7 have run for every element; the derived state is
  // then fixed for D9, S8, C9a and C14a.
  const kel = runKeyEvents(keyEventElements, history);
  if (!kel.ok) return invalid(kel.code);
  indeterminate.push(...kel.notes);
  keyLog = kel.log;

  // CP1–CP7 (§8.4a, RFC-0002 §6.5) for each witness checkpoint; the usable
  // ones are then fixed for C9b, C15 and `key_freshness`.
  const checkpoints = runCheckpoints(checkpointElements);
  if (!checkpoints.ok) return invalid(checkpoints.code);
  indeterminate.push(...checkpoints.notes);
  freshness = new KeyFreshness(keyLog, checkpoints.usable, at);

  // D1–D9 for each delegation, S1–S8 for each status, then RevokedSet.
  const objects = checkDelegationsAndStatuses(delegationElements, statusElements, keyLog, indeterminate);
  if (!objects.ok) return invalid(objects.code);
  const { delegations, statuses, revokedSet } = objects;

  // The op keys of the `did:warded` participants (C14a).
  const partyOpKeys = new Set<string>();
  for (const p of participants) {
    if (isWardedActor(p.actor)) for (const k of keyLog.opKeys(p.actor)) partyOpKeys.add(k);
  }

  // C1–C15, each consent in array order (C9a, C9b, C14a).
  const seenParticipants = new Set<string>();
  const participantActors = participants.map((p) => p.actor);
  for (const e of consents) {
    // C1
    if (!consentSchemaOk(e)) return invalid("E_SCHEMA");
    const payload = e.get("payload") as JsonObject;
    const sig = e.get("signature") as JsonObject;
    const participant = payload.get("participant") as string;
    const authority = payload.has("authority") ? (payload.get("authority") as string) : null;
    const signer = sig.get("key") as string;
    const participantWarded = isWardedActor(participant);

    // C2
    if (payload.get("agreement_id") !== agreementId || payload.get("version_id") !== versionId) {
      return invalid("E_WRONG_AGREEMENT");
    }
    // C3
    const position = participants.findIndex((p) => p.actor === participant);
    if (position < 0) return invalid("E_NOT_PARTICIPANT");
    // C4
    if (payload.get("role") !== participants[position]!.role) return invalid("E_ROLE_MISMATCH");
    // C5
    if (seenParticipants.has(participant)) return invalid("E_DUPLICATE_CONSENT");
    seenParticipants.add(participant);
    // C6
    const signerKey = parseDidKey(signer)!;
    if (authority === null && !participantWarded) {
      // The key was validated at A3 (C3 and C6 make it a participant key).
      if (signer !== participant) return invalid("E_SIGNER_MISMATCH");
    } else if (authority === null) {
      if (!isValidKey(signerKey)) return invalid("E_KEY");
    } else {
      if (signer === participant) return invalid("E_SIGNER_MISMATCH");
      if (!isValidKey(signerKey)) return invalid("E_KEY");
    }
    // C7
    if (sig.get("alg") !== "Ed25519") {
      indeterminate.push("E_UNSUPPORTED_ALG");
      continue;
    }
    // C8, C9
    const sigError = checkSignature(sig.get("value") as string, signerKey, taggedInput(TAG_CONSENT, payload));
    if (sigError !== null) return invalid(sigError);
    if (authority === null && !participantWarded) {
      validConsents.add(participant);
      continue;
    }
    if (authority === null) {
      // C9a
      const ks = keyLog.keyState(participant, signer, () => seal(TAG_CONSENT, payload));
      if (!ks.ok) {
        indeterminate.push(ks.code);
        continue;
      }
      // C9b: a witnessed participant counts only if it is fresh at `at`.
      const notFresh = freshness.note(participant);
      if (notFresh !== null) indeterminate.push(notFresh);
      else validConsents.add(participant);
      continue;
    }
    // C10–C15 (with C14a)
    const outcome = verifyChain(
      participant,
      signer,
      {
        authority,
        role: payload.get("role") as string,
        versionId,
        hasBaseOrResolves: checked.base !== null || checked.resolves !== null,
        participantActors,
        commitmentAuthors,
        partyOpKeys,
      },
      delegations,
      statuses,
      revokedSet,
      freshness,
      at,
    );
    switch (outcome.kind) {
      case "fail":
        return invalid(outcome.code);
      case "note":
        indeterminate.push(outcome.code);
        break;
      case "uncounted":
        break;
      case "counted":
        validConsents.add(participant);
        authorityEntries.push({ position, entry: outcome.entry });
        break;
    }
  }

  // R1–R4
  if (!ruleUnsupported) {
    // R2
    missing = participants.filter((p) => !validConsents.has(p.actor)).map((p) => p.actor);
    // R3
    if (missing.length === 0) {
      state = "ACCEPTED";
    } else {
      state = "PROPOSED";
      indeterminate.push("E_CONSENT_MISSING");
    }
    // R4
    if (state === "ACCEPTED" && indeterminate.length === 0) {
      if (notBefore !== undefined && at < notBefore) window = "BEFORE_VALIDITY";
      else if (notAfter !== undefined && at >= notAfter) window = "AFTER_VALIDITY";
      else window = "WITHIN_VALIDITY";
    }
  }

  return finish();
}

/** The result as a plain object with the field order of §9.3. */
export function resultToPlain(r: Result): Record<string, unknown> {
  return {
    verdict: r.verdict,
    error: r.error,
    agreement_id: r.agreement_id,
    version_id: r.version_id,
    lineage: r.lineage,
    depends_on:
      r.depends_on === null
        ? null
        : r.depends_on.map((d) => (d.version === undefined ? { agreement: d.agreement } : { agreement: d.agreement, version: d.version })),
    state: r.state,
    missing_consents: r.missing_consents,
    window: r.window,
    key_revocation: r.key_revocation,
    identities: r.identities === null ? null : r.identities.map(reportToPlain),
    key_basis: r.key_basis === null ? null : r.key_basis.map(basisToPlain),
    key_freshness: r.key_freshness === null ? null : r.key_freshness.map(freshnessToPlain),
    key_snapshots: r.key_snapshots,
    delegation_revocation: r.delegation_revocation,
    authority:
      r.authority === null
        ? null
        : r.authority.map((e) => ({
            participant: e.participant,
            signer: e.signer,
            chain: e.chain,
            status_times: e.status_times,
          })),
    dependency_check: r.dependency_check,
    supersession: r.supersession,
  };
}

/** Serializes a Result as one line of JSON with the field order of §9.3. */
export function resultToJson(r: Result): string {
  return JSON.stringify(resultToPlain(r));
}
