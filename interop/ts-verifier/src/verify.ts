// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

// Bundle validation algorithm (RFC-0004 §8), steps in their exact order
// (P1, B1–B2, A1–A8, D1–D8, S1–S7, RevokedSet, C1–C15, R1–R4), and the
// verification result object (RFC-0004 §9.3). Delegation and revocation
// status semantics and VerifyChain (C10–C15) are in authority.ts (RFC-0003).

import { hashref, parse, taggedInput } from "./canonical.ts";
import type { JsonObject, JsonValue } from "./canonical.ts";
import {
  checkSignatureEncoding,
  ed25519Verify,
  fullMatch,
  isTimestamp,
  isValidKey,
  parseDidKey,
} from "./identity.ts";
import {
  SPEC,
  envelopeOk,
  hasExactMembers,
  isHashrefValue,
  isIdentifier,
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

export { SPEC } from "./schema.ts";
export type { AuthorityEntry } from "./authority.ts";

export type Verdict = "VALID" | "INVALID" | "INDETERMINATE";

export interface Result {
  verdict: Verdict;
  error: string | null;
  agreement_id: string | null;
  version_id: string | null;
  state: "ACCEPTED" | "PROPOSED" | null;
  missing_consents: string[] | null;
  window: "BEFORE_VALIDITY" | "WITHIN_VALIDITY" | "AFTER_VALIDITY" | null;
  key_revocation: "unsupported";
  delegation_revocation: "none" | "fresh" | "unchecked" | null;
  authority: AuthorityEntry[] | null;
}

/** Raised when `at` is not a valid timestamp (RFC-0004 §8.1): no result. */
export class UsageError extends Error {}

export const TAG_AGREEMENT_VERSION = "warded/v1/agreement-version";
export const TAG_CONSENT = "warded/v1/consent";

const COMMITMENT_ID_RE = /^[a-z0-9][a-z0-9-]{0,62}$/;
const MAX_ELEMENTS = 32;

// ---------------------------------------------------------------------------
// Schemas

// A1: every rule of RFC-0004 §4 except those deferred to A2–A8.
function agreementSchemaOk(a: JsonObject): boolean {
  if (
    !hasExactMembers(
      a,
      ["type", "spec", "version", "nonce", "created_at", "title", "participants", "commitments", "consent"],
      ["intent", "validity", "origin"],
    )
  )
    return false;
  if (a.get("type") !== "warded.agreement") return false;
  if (a.get("spec") !== SPEC) return false;

  const version = a.get("version");
  if (typeof version !== "number" || !Number.isInteger(version) || version < 1) return false;

  if (!isNonce(a.get("nonce"), 16, 64)) return false;
  if (!isTimestampValue(a.get("created_at"))) return false;
  if (!isStringBytes(a.get("title"), 1, 256)) return false;
  if (a.has("intent") && !isStringBytes(a.get("intent"), 1, 4096)) return false;

  const participants = a.get("participants");
  if (!Array.isArray(participants) || participants.length < 2 || participants.length > 32) return false;
  for (const p of participants) {
    if (!isObject(p) || !hasExactMembers(p, ["actor", "role"])) return false;
    if (!isIdentifier(p.get("actor"))) return false;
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
    if (!isIdentifier(c.get("by"))) return false;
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
  if (!isIdentifier(p.get("participant"))) return false;
  if (!isRole(p.get("role"))) return false;
  if (p.get("decision") !== "accept") return false;
  if (!isTimestampValue(p.get("signed_at"))) return false;
  if (p.has("authority") && !isHashrefValue(p.get("authority"))) return false;
  return true;
}

function isOptionalArray(bundle: JsonObject, name: string): boolean {
  if (!bundle.has(name)) return true;
  const v = bundle.get(name);
  return Array.isArray(v) && v.length <= MAX_ELEMENTS;
}

// ---------------------------------------------------------------------------
// Algorithm

/** The agreement as RFC-0004 steps A1–A5 read it. */
export interface CheckedAgreement {
  ok: true;
  participants: { actor: string; role: string }[];
  keys: Map<string, Uint8Array>;
  commitmentAuthors: string[];
  notBefore: string | undefined;
  notAfter: string | undefined;
}

/**
 * RFC-0004 steps A1–A5 on the agreement object alone (schema, unique
 * participants, participant keys, commitment authors, validity order).
 * They read nothing but the agreement, so RFC-0005 §10.1 can apply them to
 * an embedded agreement independently of its bundle.
 */
export function checkAgreement(agreement: JsonObject): CheckedAgreement | { ok: false; code: string } {
  // A1
  if (!agreementSchemaOk(agreement)) return { ok: false, code: "E_SCHEMA" };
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

  // A3
  const keys = new Map<string, Uint8Array>();
  for (const p of participants) {
    const a = parseDidKey(p.actor)!;
    if (!isValidKey(a)) return { ok: false, code: "E_KEY" };
    keys.set(p.actor, a);
  }

  // A4
  for (const by of commitmentAuthors) {
    if (!keys.has(by)) return { ok: false, code: "E_UNKNOWN_PARTICIPANT" };
  }

  // A5
  const validity = agreement.get("validity");
  const notBefore = isObject(validity) ? (validity.get("not_before") as string | undefined) : undefined;
  const notAfter = isObject(validity) ? (validity.get("not_after") as string | undefined) : undefined;
  if (notBefore !== undefined && notAfter !== undefined && !(notBefore < notAfter)) {
    return { ok: false, code: "E_VALIDITY" };
  }
  return { ok: true, participants, keys, commitmentAuthors, notBefore, notAfter };
}

function invalid(error: string): Result {
  return {
    verdict: "INVALID",
    error,
    agreement_id: null,
    version_id: null,
    state: null,
    missing_consents: null,
    window: null,
    key_revocation: "unsupported",
    delegation_revocation: null,
    authority: null,
  };
}

/** Verifies a signature value (steps 1–4 then 5); returns an error code or null. */
function checkSignature(value: string, key: Uint8Array, message: Uint8Array): string | null {
  const sig = checkSignatureEncoding(value);
  if (sig === null) return "E_SIGNATURE_ENCODING";
  if (!ed25519Verify(key, message, sig)) return "E_SIGNATURE";
  return null;
}

/**
 * Verifies a bundle given as raw bytes at verification time `at`
 * (RFC-0004 §8). Throws UsageError if `at` is not a valid timestamp.
 */
export function verifyBundle(input: Uint8Array, at: string): Result {
  if (!isTimestamp(at)) throw new UsageError("invalid verification time: " + JSON.stringify(at));

  const indeterminate: string[] = [];
  let halted = false;
  let agreementId: string | null = null;
  let versionId: string | null = null;
  let state: "ACCEPTED" | "PROPOSED" | null = null;
  let missing: string[] | null = null;
  let window: Result["window"] = null;
  // Authority entries with the participant's position in `participants`.
  const authorityEntries: { position: number; entry: AuthorityEntry }[] = [];

  const finish = (): Result => {
    let authority: AuthorityEntry[] | null = null;
    let delegationRevocation: Result["delegation_revocation"] = null;
    if (!halted) {
      authority = authorityEntries
        .slice()
        .sort((a, b) => a.position - b.position)
        .map((x) => x.entry);
      if (authority.length === 0) delegationRevocation = "none";
      else if (authority.some((e) => e.status_times.some((t) => t === null))) delegationRevocation = "unchecked";
      else delegationRevocation = "fresh";
    }
    const common = {
      agreement_id: agreementId,
      version_id: versionId,
      state,
      missing_consents: missing,
      key_revocation: "unsupported" as const,
      delegation_revocation: delegationRevocation,
      authority,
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
  if (!hasExactMembers(bundle, ["type", "spec", "agreement", "consents"], ["delegations", "revocations"]))
    return invalid("E_SCHEMA");
  if (bundle.get("type") !== "warded.bundle") return invalid("E_SCHEMA");
  const agreement = bundle.get("agreement");
  const consents = bundle.get("consents");
  if (!isObject(agreement)) return invalid("E_SCHEMA");
  if (!Array.isArray(consents) || consents.length > MAX_ELEMENTS) return invalid("E_SCHEMA");
  if (!isOptionalArray(bundle, "delegations") || !isOptionalArray(bundle, "revocations")) return invalid("E_SCHEMA");
  const delegationElements = (bundle.get("delegations") as JsonValue[] | undefined) ?? [];
  const statusElements = (bundle.get("revocations") as JsonValue[] | undefined) ?? [];

  // A1–A5
  const checked = checkAgreement(agreement);
  if (!checked.ok) return invalid(checked.code);
  const { participants, keys, commitmentAuthors, notBefore, notAfter } = checked;

  // A6
  if (agreement.get("version") !== 1) return halt("E_UNSUPPORTED_VERSION");

  // A7
  versionId = hashref(TAG_AGREEMENT_VERSION, agreement);
  agreementId = versionId;

  // A8
  const rule = (agreement.get("consent") as JsonObject).get("rule");
  const ruleUnsupported = rule !== "unanimous";
  if (ruleUnsupported) indeterminate.push("E_UNSUPPORTED_CONSENT_RULE");

  // D1–D8, each delegation in array order.
  const delegations = new Map<string, Delegation>();
  for (const e of delegationElements) {
    // D1
    if (!delegationSchemaOk(e)) return invalid("E_SCHEMA");
    const payload = e.get("payload") as JsonObject;
    const sig = e.get("signature") as JsonObject;
    const d = readDelegationPayload(payload);
    // D2
    const issuerKey = parseDidKey(d.issuer)!;
    if (!isValidKey(issuerKey)) return invalid("E_KEY");
    if (!isValidKey(parseDidKey(d.audience)!)) return invalid("E_KEY");
    // D3
    if (!delegationValidityOk(d)) return invalid("E_VALIDITY");
    // D4
    const id = hashref(TAG_DELEGATION_ID, payload);
    if (delegations.has(id)) return invalid("E_DUPLICATE_DELEGATION");
    const entry: Delegation = { ...d, id, usable: false };
    delegations.set(id, entry);
    // D5
    if (sig.get("key") !== d.issuer) return invalid("E_SIGNER_MISMATCH");
    // D6
    if (sig.get("alg") !== "Ed25519") {
      indeterminate.push("E_UNSUPPORTED_ALG");
      continue;
    }
    // D7, D8
    const sigError = checkSignature(sig.get("value") as string, issuerKey, taggedInput(TAG_DELEGATION, payload));
    if (sigError !== null) return invalid(sigError);
    entry.usable = true;
  }

  // S1–S7, each revocation status in array order.
  const statuses: RevocationStatus[] = [];
  const statusIds = new Set<string>();
  for (const e of statusElements) {
    // S1
    if (!statusSchemaOk(e)) return invalid("E_SCHEMA");
    const payload = e.get("payload") as JsonObject;
    const sig = e.get("signature") as JsonObject;
    const issuer = payload.get("issuer") as string;
    // S2
    const issuerKey = parseDidKey(issuer)!;
    if (!isValidKey(issuerKey)) return invalid("E_KEY");
    // S3
    const id = hashref(TAG_REVOCATION_STATUS_ID, payload);
    if (statusIds.has(id)) return invalid("E_DUPLICATE_REVOCATION");
    statusIds.add(id);
    const status: RevocationStatus = {
      id,
      usable: false,
      issuer,
      issuedAt: payload.get("issued_at") as string,
      active: new Set(payload.get("active") as string[]),
      revoked: new Set(payload.get("revoked") as string[]),
    };
    statuses.push(status);
    // S4
    if (sig.get("key") !== issuer) return invalid("E_SIGNER_MISMATCH");
    // S5
    if (sig.get("alg") !== "Ed25519") {
      indeterminate.push("E_UNSUPPORTED_ALG");
      continue;
    }
    // S6, S7
    const sigError = checkSignature(sig.get("value") as string, issuerKey, taggedInput(TAG_REVOCATION_STATUS, payload));
    if (sigError !== null) return invalid(sigError);
    status.usable = true;
  }

  const revokedSet = new RevokedSet(statuses);

  // C1–C15, each consent in array order.
  const validConsents = new Set<string>();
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
    let signerKey: Uint8Array;
    if (authority === null) {
      if (signer !== participant) return invalid("E_SIGNER_MISMATCH");
      signerKey = keys.get(participant)!;
    } else {
      if (signer === participant) return invalid("E_SIGNER_MISMATCH");
      signerKey = parseDidKey(signer)!;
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
    if (authority === null) {
      validConsents.add(participant);
      continue;
    }
    // C10–C15
    const outcome = verifyChain(
      participant,
      signer,
      {
        authority,
        role: payload.get("role") as string,
        agreementId,
        participantActors,
        commitmentAuthors,
      },
      delegations,
      statuses,
      revokedSet,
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
    state: r.state,
    missing_consents: r.missing_consents,
    window: r.window,
    key_revocation: r.key_revocation,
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
  };
}

/** Serializes a Result as one line of JSON with the field order of §9.3. */
export function resultToJson(r: Result): string {
  return JSON.stringify(resultToPlain(r));
}
