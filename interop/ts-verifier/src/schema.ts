// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

// Schema helpers shared by the agreement, consent, delegation, revocation
// status, negotiation, key event and request checks (RFC-0004 §3, RFC-0003
// §3, RFC-0002 §3 and §5, RFC-0007 §3).

import { utf8Length } from "./canonical.ts";
import type { JsonObject, JsonValue } from "./canonical.ts";
import { b64urlDecode, fullMatch, isDidWarded, isHashref, isTimestamp, parseDidKey } from "./identity.ts";

/**
 * The one supported `spec` value (RFC-0004 §3, B1): every bundle, the
 * agreement of a bundle, and every consent, delegation, status, genesis,
 * event, request and request bundle carry exactly this value.
 */
export const SPEC = "warded/0.8";

/**
 * The continuity set of `warded/0.8` (RFC-0004 §4.1, ADR-0011): the `spec`
 * values an agreement object may carry where it is read in continuity mode
 * (a lineage element, A7.2, and an agreement read by RFC-0005 `Structure`).
 * Its last member is the version's own value; `"warded/0.7"` is the floor.
 */
export const CONTINUITY: readonly string[] = ["warded/0.7", SPEC];

/**
 * `rank(s)` (RFC-0004 §4.1): the 0-based index of `s` in `CONTINUITY`, or
 * -1 if `s` is not a member. Membership is exact string equality (RFC-0002
 * §4): a near miss such as `"warded/0.70"` or `"Warded/0.7"`, an earlier or
 * a later value, and any value that is not a string are not members.
 */
export function continuityRank(s: JsonValue | undefined): number {
  return isString(s) ? CONTINUITY.indexOf(s) : -1;
}

export const ROLE_RE = /^[a-z][a-z0-9-]{0,62}$/;
/** Action pattern (RFC-0003 §4.1, §7.1). */
export const ACTION_RE = /^[a-z][a-z0-9-]{0,62}(\.[a-z][a-z0-9-]{0,62}){0,3}$/;
/**
 * Resource identifier pattern (RFC-0007 §4.1, RFC-0003 §4.1): a scheme of
 * 1–16 characters, a colon, and 1–256 printable ASCII characters other than
 * space (`[!-~]` is U+0021–U+007E), which may include further colons.
 */
export const RESOURCE_RE = /^[a-z][a-z0-9-]{0,15}:[!-~]{1,256}$/;
export const ALG_RE = /^[A-Za-z0-9-]{1,32}$/;
export const SIG_VALUE_RE = /^[A-Za-z0-9_-]{1,128}$/;

export function isObject(v: JsonValue | undefined): v is JsonObject {
  return v instanceof Map;
}

export function isString(v: JsonValue | undefined): v is string {
  return typeof v === "string";
}

/** Integer (the parser only yields safe integers for integral numbers). */
export function isIntegerIn(v: JsonValue | undefined, min: number, max: number): v is number {
  return typeof v === "number" && Number.isInteger(v) && v >= min && v <= max;
}

/** Object is closed: every required member present, nothing unlisted. */
export function hasExactMembers(o: JsonObject, required: string[], optional: string[] = []): boolean {
  for (const r of required) if (!o.has(r)) return false;
  for (const k of o.keys()) if (!required.includes(k) && !optional.includes(k)) return false;
  return true;
}

export function isStringBytes(v: JsonValue | undefined, min: number, max: number): boolean {
  if (!isString(v)) return false;
  const n = utf8Length(v);
  return n >= min && n <= max;
}

export function isRole(v: JsonValue | undefined): v is string {
  return isString(v) && fullMatch(ROLE_RE, v);
}

export function isAction(v: JsonValue | undefined): v is string {
  return isString(v) && fullMatch(ACTION_RE, v);
}

export function isResource(v: JsonValue | undefined): v is string {
  return isString(v) && fullMatch(RESOURCE_RE, v);
}

/**
 * True for an action in the `agreement` namespace, reserved for consent
 * authority (RFC-0003 §4.1, §7.1; RFC-0007 §4.1): its first segment, the
 * part before the first `.` or the whole action if it has none, is
 * `agreement`. Covers `agreement`, `agreement.consent` and every
 * `agreement.x`.
 */
export function isAgreementNamespace(action: string): boolean {
  const dot = action.indexOf(".");
  return (dot < 0 ? action : action.slice(0, dot)) === "agreement";
}

/**
 * A `did:key` satisfying the syntax rules 1–4 of RFC-0002 §3.1: the only
 * form allowed for `signature.key`, a delegation `audience`, and the `key`,
 * `compromised` and signature keys of a key event (RFC-0002 §3.3).
 */
export function isIdentifier(v: JsonValue | undefined): v is string {
  return isString(v) && parseDidKey(v) !== null;
}

/** A `did:warded` satisfying rule W1 of RFC-0002 §3.2. */
export function isDidWardedValue(v: JsonValue | undefined): v is string {
  return isString(v) && isDidWarded(v);
}

/**
 * Actor identifier, either form (RFC-0002 §3.3): a `did:key` satisfying
 * rules 1–4 or a `did:warded` satisfying W1. The prefixes make the two
 * forms disjoint.
 */
export function isActor(v: JsonValue | undefined): v is string {
  return isIdentifier(v) || isDidWardedValue(v);
}

export function isTimestampValue(v: JsonValue | undefined): v is string {
  return isString(v) && isTimestamp(v);
}

export function isHashrefValue(v: JsonValue | undefined): v is string {
  return isString(v) && isHashref(v);
}

/** `b64url` decoding to min..max bytes. */
export function isNonce(v: JsonValue | undefined, min: number, max: number): boolean {
  if (!isString(v)) return false;
  const b = b64urlDecode(v);
  return b !== null && b.length >= min && b.length <= max;
}

/** Array of min..max unique strings (exact comparison), each satisfying `ok`. */
export function isUniqueStringArray(
  v: JsonValue | undefined,
  min: number,
  max: number,
  ok: (s: JsonValue) => boolean,
): v is string[] {
  if (!Array.isArray(v) || v.length < min || v.length > max) return false;
  const seen = new Set<string>();
  for (const e of v) {
    if (!isString(e) || !ok(e) || seen.has(e)) return false;
    seen.add(e);
  }
  return true;
}

/**
 * Ascending order of the UTF-8 bytes of two strings. Every value this
 * implementation orders is a `hashref` or an actor identifier, which are
 * ASCII, so UTF-16 code-unit order equals byte order (RFC-0004 §3, RFC-0005
 * §4).
 */
export function byteCompare(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

/**
 * Array of min..max `hashref` values in strictly ascending byte order (hence
 * unique): RFC-0004 §4 `resolves.versions` and `resolves.instruments`,
 * RFC-0005 §6.1 `prev` and §6.2 `declare-conflict.versions`.
 */
export function isAscendingHashrefArray(v: JsonValue | undefined, min: number, max: number): v is string[] {
  if (!Array.isArray(v) || v.length < min || v.length > max) return false;
  for (let i = 0; i < v.length; i++) {
    const h = v[i];
    if (!isHashrefValue(h)) return false;
    if (i > 0 && !(byteCompare(v[i - 1] as string, h) < 0)) return false;
  }
  return true;
}

/**
 * Array of min..max strings in strictly ascending byte order (hence unique),
 * each satisfying `ok`: RFC-0002 §5.4 `compromised`, `digests` and `seals`.
 */
export function isAscendingStringArray(
  v: JsonValue | undefined,
  min: number,
  max: number,
  ok: (s: JsonValue) => boolean,
): v is string[] {
  if (!Array.isArray(v) || v.length < min || v.length > max) return false;
  for (let i = 0; i < v.length; i++) {
    const s = v[i]!;
    if (!isString(s) || !ok(s)) return false;
    if (i > 0 && !(byteCompare(v[i - 1] as string, s) < 0)) return false;
  }
  return true;
}

/**
 * Signed envelope shape shared by consents (RFC-0004 §6.2), delegations
 * (RFC-0003 §4.2), revocation statuses (RFC-0003 §5.2), negotiation events
 * (RFC-0005 §6.3) and requests (RFC-0007 §4.2), except the payload, which
 * the caller checks.
 * `signature.key` is a `did:key` (rules 1–4): a `did:warded` there is
 * `E_SCHEMA` (RFC-0002 §3.3).
 */
export function envelopeOk(e: JsonValue): e is JsonObject {
  if (!isObject(e) || !hasExactMembers(e, ["payload", "signature"])) return false;
  if (!isObject(e.get("payload"))) return false;
  const s = e.get("signature");
  if (!isObject(s) || !hasExactMembers(s, ["alg", "key", "value"])) return false;
  const alg = s.get("alg");
  if (!isString(alg) || !fullMatch(ALG_RE, alg)) return false;
  if (!isIdentifier(s.get("key"))) return false;
  const value = s.get("value");
  if (!isString(value) || !fullMatch(SIG_VALUE_RE, value)) return false;
  return true;
}
