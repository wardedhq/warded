// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

// Bundle validation algorithm (RFC-0004 §8), steps in their exact order, and
// the verification result object (RFC-0004 §9.3).

import { hashref, parse, taggedInput, utf8Length } from "./canonical.ts";
import type { JsonObject, JsonValue } from "./canonical.ts";
import {
  checkSignatureEncoding,
  ed25519Verify,
  fullMatch,
  b64urlDecode,
  isHashref,
  isTimestamp,
  isValidKey,
  parseDidKey,
} from "./identity.ts";

export type Verdict = "VALID" | "INVALID" | "INDETERMINATE";

export interface Result {
  verdict: Verdict;
  error: string | null;
  agreement_id: string | null;
  version_id: string | null;
  state: "ACCEPTED" | "PROPOSED" | null;
  missing_consents: string[] | null;
  window: "BEFORE_VALIDITY" | "WITHIN_VALIDITY" | "AFTER_VALIDITY" | null;
  revocation: "none";
}

/** Raised when `at` is not a valid timestamp (RFC-0004 §8.1): no result. */
export class UsageError extends Error {}

export const SPEC = "warded/0.1";
export const TAG_AGREEMENT_VERSION = "warded/v1/agreement-version";
export const TAG_CONSENT = "warded/v1/consent";

const ROLE_RE = /^[a-z][a-z0-9-]{0,62}$/;
const COMMITMENT_ID_RE = /^[a-z0-9][a-z0-9-]{0,62}$/;
const ALG_RE = /^[A-Za-z0-9-]{1,32}$/;
const SIG_VALUE_RE = /^[A-Za-z0-9_-]{1,128}$/;

// ---------------------------------------------------------------------------
// Schema helpers

function isObject(v: JsonValue | undefined): v is JsonObject {
  return v instanceof Map;
}
function isString(v: JsonValue | undefined): v is string {
  return typeof v === "string";
}

/** Object is closed: every required member present, nothing unlisted. */
function hasExactMembers(o: JsonObject, required: string[], optional: string[] = []): boolean {
  for (const r of required) if (!o.has(r)) return false;
  for (const k of o.keys()) if (!required.includes(k) && !optional.includes(k)) return false;
  return true;
}

function isStringBytes(v: JsonValue | undefined, min: number, max: number): boolean {
  if (!isString(v)) return false;
  const n = utf8Length(v);
  return n >= min && n <= max;
}

function isRole(v: JsonValue | undefined): v is string {
  return isString(v) && fullMatch(ROLE_RE, v);
}

function isIdentifier(v: JsonValue | undefined): v is string {
  return isString(v) && parseDidKey(v) !== null;
}

function isTimestampValue(v: JsonValue | undefined): v is string {
  return isString(v) && isTimestamp(v);
}

function isHashrefValue(v: JsonValue | undefined): v is string {
  return isString(v) && isHashref(v);
}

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

  const nonce = a.get("nonce");
  if (!isString(nonce)) return false;
  const nb = b64urlDecode(nonce);
  if (nb === null || nb.length < 16 || nb.length > 64) return false;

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

// C1: RFC-0004 §6.2 envelope and §6.1 payload.
function consentSchemaOk(e: JsonValue): boolean {
  if (!isObject(e) || !hasExactMembers(e, ["payload", "signature"])) return false;
  const p = e.get("payload");
  if (
    !isObject(p) ||
    !hasExactMembers(p, ["type", "spec", "agreement_id", "version_id", "participant", "role", "decision", "signed_at"])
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

  const s = e.get("signature");
  if (!isObject(s) || !hasExactMembers(s, ["alg", "key", "value"])) return false;
  const alg = s.get("alg");
  if (!isString(alg) || !fullMatch(ALG_RE, alg)) return false;
  if (!isIdentifier(s.get("key"))) return false;
  const value = s.get("value");
  if (!isString(value) || !fullMatch(SIG_VALUE_RE, value)) return false;
  return true;
}

// ---------------------------------------------------------------------------
// Algorithm

function invalid(error: string): Result {
  return {
    verdict: "INVALID",
    error,
    agreement_id: null,
    version_id: null,
    state: null,
    missing_consents: null,
    window: null,
    revocation: "none",
  };
}

/**
 * Verifies a bundle given as raw bytes at verification time `at`
 * (RFC-0004 §8). Throws UsageError if `at` is not a valid timestamp.
 */
export function verifyBundle(input: Uint8Array, at: string): Result {
  if (!isTimestamp(at)) throw new UsageError("invalid verification time: " + JSON.stringify(at));

  const indeterminate: string[] = [];
  let agreementId: string | null = null;
  let versionId: string | null = null;
  let state: "ACCEPTED" | "PROPOSED" | null = null;
  let missing: string[] | null = null;
  let window: Result["window"] = null;

  const finish = (): Result => {
    if (indeterminate.length > 0) {
      return {
        verdict: "INDETERMINATE",
        error: indeterminate[0]!,
        agreement_id: agreementId,
        version_id: versionId,
        state: state === "PROPOSED" ? "PROPOSED" : null,
        missing_consents: missing,
        window: null,
        revocation: "none",
      };
    }
    return {
      verdict: "VALID",
      error: null,
      agreement_id: agreementId,
      version_id: versionId,
      state,
      missing_consents: missing,
      window,
      revocation: "none",
    };
  };

  // P1
  const parsed = parse(input);
  if (!parsed.ok) return invalid(parsed.error);
  const bundle = parsed.value;

  // B1
  if (!isObject(bundle) || !isString(bundle.get("spec"))) return invalid("E_SCHEMA");
  if (bundle.get("spec") !== SPEC) {
    indeterminate.push("E_UNSUPPORTED_SPEC");
    return finish();
  }

  // B2
  if (!hasExactMembers(bundle, ["type", "spec", "agreement", "consents"])) return invalid("E_SCHEMA");
  if (bundle.get("type") !== "warded.bundle") return invalid("E_SCHEMA");
  const agreement = bundle.get("agreement");
  const consents = bundle.get("consents");
  if (!isObject(agreement)) return invalid("E_SCHEMA");
  if (!Array.isArray(consents) || consents.length > 32) return invalid("E_SCHEMA");

  // A1
  if (!agreementSchemaOk(agreement)) return invalid("E_SCHEMA");
  const participants = (agreement.get("participants") as JsonObject[]).map((p) => ({
    actor: p.get("actor") as string,
    role: p.get("role") as string,
  }));

  // A2
  {
    const seen = new Set<string>();
    for (const p of participants) {
      if (seen.has(p.actor)) return invalid("E_DUPLICATE_PARTICIPANT");
      seen.add(p.actor);
    }
  }

  // A3
  const keys = new Map<string, Uint8Array>();
  for (const p of participants) {
    const a = parseDidKey(p.actor)!;
    if (!isValidKey(a)) return invalid("E_KEY");
    keys.set(p.actor, a);
  }

  // A4
  for (const c of agreement.get("commitments") as JsonObject[]) {
    if (!keys.has(c.get("by") as string)) return invalid("E_UNKNOWN_PARTICIPANT");
  }

  // A5
  const validity = agreement.get("validity");
  const notBefore = isObject(validity) ? (validity.get("not_before") as string | undefined) : undefined;
  const notAfter = isObject(validity) ? (validity.get("not_after") as string | undefined) : undefined;
  if (notBefore !== undefined && notAfter !== undefined && !(notBefore < notAfter)) return invalid("E_VALIDITY");

  // A6
  if (agreement.get("version") !== 1) {
    indeterminate.push("E_UNSUPPORTED_VERSION");
    return finish();
  }

  // A7
  versionId = hashref(TAG_AGREEMENT_VERSION, agreement);
  agreementId = versionId;

  // A8
  const rule = (agreement.get("consent") as JsonObject).get("rule");
  const ruleUnsupported = rule !== "unanimous";
  if (ruleUnsupported) indeterminate.push("E_UNSUPPORTED_CONSENT_RULE");

  // C1–C9
  const validConsents = new Set<string>();
  const seenParticipants = new Set<string>();
  for (const e of consents) {
    // C1
    if (!consentSchemaOk(e)) return invalid("E_SCHEMA");
    const env = e as JsonObject;
    const payload = env.get("payload") as JsonObject;
    const sig = env.get("signature") as JsonObject;
    const participant = payload.get("participant") as string;

    // C2
    if (payload.get("agreement_id") !== agreementId || payload.get("version_id") !== versionId) {
      return invalid("E_WRONG_AGREEMENT");
    }
    // C3
    const declared = participants.find((p) => p.actor === participant);
    if (declared === undefined) return invalid("E_NOT_PARTICIPANT");
    // C4
    if (payload.get("role") !== declared.role) return invalid("E_ROLE_MISMATCH");
    // C5
    if (seenParticipants.has(participant)) return invalid("E_DUPLICATE_CONSENT");
    seenParticipants.add(participant);
    // C6
    if (sig.get("key") !== participant) return invalid("E_SIGNER_MISMATCH");
    // C7
    if (sig.get("alg") !== "Ed25519") {
      indeterminate.push("E_UNSUPPORTED_ALG");
      continue;
    }
    // C8
    const sigBytes = checkSignatureEncoding(sig.get("value") as string);
    if (sigBytes === null) return invalid("E_SIGNATURE_ENCODING");
    // C9
    const message = taggedInput(TAG_CONSENT, payload);
    if (!ed25519Verify(keys.get(participant)!, message, sigBytes)) return invalid("E_SIGNATURE");
    validConsents.add(participant);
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
    if (state === "ACCEPTED") {
      if (notBefore !== undefined && at < notBefore) window = "BEFORE_VALIDITY";
      else if (notAfter !== undefined && at >= notAfter) window = "AFTER_VALIDITY";
      else window = "WITHIN_VALIDITY";
    }
  }

  return finish();
}

/** Serializes a Result as one line of JSON with the field order of §9.3. */
export function resultToJson(r: Result): string {
  return JSON.stringify({
    verdict: r.verdict,
    error: r.error,
    agreement_id: r.agreement_id,
    version_id: r.version_id,
    state: r.state,
    missing_consents: r.missing_consents,
    window: r.window,
    revocation: r.revocation,
  });
}
