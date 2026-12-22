// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

// Request validation algorithm VerifyRequest (RFC-0007 §8, `warded/0.8`),
// steps in their exact order (P1, QB1–QB2, Q1–Q5, K1–K9, CP1–CP7 per
// witness checkpoint, D1–D9 per delegation, S1–S8 per status, RevokedSet,
// C10, C11, C12, QS, C14, QA, QT), the identifiers and tags of §6, and the
// result object (§9.2). K1–K9 are those of RFC-0002 §6 (keylog.ts), CP1–CP7
// those of RFC-0002 §6.5 (witness.ts), D1–D9 and S1–S8 those of RFC-0004
// §8.5–§8.6 (verify.ts), and C10, C12, C14 and C15 those of RFC-0003 §10.2
// (authority.ts), run unchanged. The embedded agreement bundle is verified
// at QA by RFC-0004 (verify.ts) on its canonical bytes, with its own key
// events and witness checkpoints, and with the supplied key history of the
// request (RFC-0002 §6.6), which reaches both runs.

import { hashref, parse, serialize, taggedInput } from "./canonical.ts";
import type { JsonObject, JsonValue } from "./canonical.ts";
import { isValidKey, parseDidKey, secs } from "./identity.ts";
import {
  SPEC,
  envelopeOk,
  hasExactMembers,
  isAction,
  isActor,
  isAgreementNamespace,
  isHashrefValue,
  isIdentifier,
  isNonce,
  isObject,
  isResource,
  isString,
  isTimestampValue,
} from "./schema.ts";
import { attenuationOk, chainRevoked, chainTime, resolveChain } from "./authority.ts";
import type { Delegation } from "./authority.ts";
import { KeyLog, MAX_KEY_EVENTS, basisToPlain, reportToPlain, runKeyEvents } from "./keylog.ts";
import type { IdentityReport, KeyBasisEntry } from "./keylog.ts";
import { checkDelegationsAndStatuses, checkInputs, checkSignature, runBundle } from "./verify.ts";
import type { KeyHistoryInput, Result, Verdict } from "./verify.ts";
import { KeyFreshness, MAX_WITNESS_CHECKPOINTS, freshnessToPlain, keyRevocation, runCheckpoints } from "./witness.ts";
import type { KeyFreshnessEntry, KeyRevocation } from "./witness.ts";

/** Hash tag of `request_id` (RFC-0007 §6, RFC-0006 §5). */
export const TAG_REQUEST_ID = "warded/v1/request-id";
/** Hash tag of the arguments digest `args` (RFC-0007 §6, RFC-0006 §5). */
export const TAG_REQUEST_ARGS = "warded/v1/request-args";
/** Signature tag of requests (RFC-0007 §6, RFC-0006 §6.2). */
export const TAG_REQUEST = "warded/v1/request";

/** Maximum lifetime `secs(expires_at) - secs(issued_at)` of a request (Q1). */
export const MAX_REQUEST_LIFETIME = 300;
/** Allowance for an agent whose clock is ahead (QT): a `warded/0.8` constant. */
export const ISSUED_AT_ALLOWANCE = 60;
/** A chain has at most 8 links, hence at most 8 delegations (§5.1). */
export const MAX_REQUEST_DELEGATIONS = 8;
/** At most 32 revocation statuses in a request bundle (§5.1). */
export const MAX_REQUEST_REVOCATIONS = 32;

/** The arguments state of Q5. */
export type ArgsState = "verified" | "undisclosed" | "none";

/** The `authority` member of a request result (RFC-0007 §9.2). */
export interface RequestAuthority {
  chain: string[];
  status_times: (string | null)[];
}

/**
 * The `agreement` summary (RFC-0007 §9.2), copied from the embedded
 * RFC-0004 result; five `null` values if QA ended at its step 1.
 */
export interface AgreementSummary {
  verdict: Verdict | null;
  error: string | null;
  version_id: string | null;
  window: Result["window"];
  /** The list of the embedded run only; `null` if it halted or did not run. */
  key_snapshots: Result["key_snapshots"];
}

export interface RequestResult {
  verdict: Verdict;
  error: string | null;
  request_id: string | null;
  owner: string | null;
  agent: string | null;
  server: string | null;
  action: string | null;
  resource: string | null;
  resources: string[] | null;
  args: ArgsState | null;
  authority: RequestAuthority | null;
  delegation_revocation: "fresh" | "unchecked" | null;
  key_revocation: KeyRevocation;
  identities: IdentityReport[] | null;
  key_basis: KeyBasisEntry[] | null;
  key_freshness: KeyFreshnessEntry[] | null;
  /**
   * `snapshot_id` of each supplied key snapshot of an identity that the run
   * of the request bundle judged (RFC-0002 §7.5), without those that only
   * the embedded run judged.
   */
  key_snapshots: string[] | null;
  agreement: AgreementSummary | null;
}

/** An INVALID or halted result: every field `null` but the constants. */
function emptyResult(verdict: Verdict, error: string): RequestResult {
  return {
    verdict,
    error,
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
}

/** `array` member of at most `max` elements, or absent. */
function isOptionalArray(bundle: JsonObject, name: string, max: number): boolean {
  if (!bundle.has(name)) return true;
  const v = bundle.get(name);
  return Array.isArray(v) && v.length <= max;
}

/** Q1: the request envelope (§4.2) and payload (§4.1). */
function requestSchemaOk(q: JsonValue | undefined): q is JsonObject {
  // §4.2: exactly `payload` and `signature`; `signature` exactly `alg`, `key`
  // (a `did:key`, rules 1–4) and `value`, with their patterns.
  if (q === undefined || !envelopeOk(q)) return false;
  const p = q.get("payload") as JsonObject;
  if (
    !hasExactMembers(
      p,
      ["type", "spec", "issuer", "server", "action", "authority", "nonce", "issued_at", "expires_at"],
      ["resource", "args", "agreement"],
    )
  )
    return false;
  if (p.get("type") !== "warded.request") return false;
  if (p.get("spec") !== SPEC) return false;
  // `issuer`: a `did:key` only (rules 1–4); a `did:warded` is E_SCHEMA.
  if (!isIdentifier(p.get("issuer"))) return false;
  // `server`: either form, syntax rules only (RFC-0002 §3.3).
  if (!isActor(p.get("server"))) return false;
  // `action`: the action pattern, outside the reserved `agreement` namespace.
  const action = p.get("action");
  if (!isAction(action) || isAgreementNamespace(action)) return false;
  if (p.has("resource") && !isResource(p.get("resource"))) return false;
  if (p.has("args") && !isHashrefValue(p.get("args"))) return false;
  if (!isHashrefValue(p.get("authority"))) return false;
  if (p.has("agreement") && !isHashrefValue(p.get("agreement"))) return false;
  if (!isNonce(p.get("nonce"), 16, 64)) return false;
  const issuedAt = p.get("issued_at");
  const expiresAt = p.get("expires_at");
  if (!isTimestampValue(issuedAt) || !isTimestampValue(expiresAt)) return false;
  const lifetime = secs(expiresAt) - secs(issuedAt);
  if (lifetime < 1 || lifetime > MAX_REQUEST_LIFETIME) return false;
  return true;
}

/** The `participants[].actor` values of an agreement bundle that passed A1. */
function participantActors(agreementBundle: JsonObject): string[] {
  const agreement = agreementBundle.get("agreement");
  if (!isObject(agreement)) return [];
  const participants = agreement.get("participants");
  if (!Array.isArray(participants)) return [];
  const actors: string[] = [];
  for (const p of participants) {
    if (isObject(p)) {
      const actor = p.get("actor");
      if (isString(actor)) actors.push(actor);
    }
  }
  return actors;
}

/**
 * Verifies a request bundle given as raw bytes at verification time `at`,
 * with the key history that the relying party supplies, if any (RFC-0007
 * §8). Throws UsageError if `at` is not a valid timestamp or if the history
 * fails H1–H6 (RFC-0002 §6.6).
 */
export function verifyRequest(input: Uint8Array, at: string, historyInput?: KeyHistoryInput): RequestResult {
  const history = checkInputs(at, historyInput);

  const invalid = (code: string): RequestResult => emptyResult("INVALID", code);
  const indeterminate: string[] = [];
  // State of §8.1 used by the result.
  let requestId: string | null = null;
  let payload: JsonObject | null = null;
  let argsState: ArgsState | null = null;
  let keyLog = KeyLog.empty();
  let freshness = new KeyFreshness(keyLog, [], at); // KeyFresh, set after CP1–CP7
  let chain: Delegation[] | null = null; // set when the chain is resolved
  let authority: RequestAuthority | null = null; // set when the chain is counted
  let agreementSummary: AgreementSummary | null = null; // set when QA ran

  const finish = (): RequestResult => {
    const p = payload!;
    const owner = chain === null ? null : chain[0]!.issuer;
    let delegationRevocation: RequestResult["delegation_revocation"] = null;
    if (authority !== null) delegationRevocation = chain!.some((l) => l.check === "none") ? "unchecked" : "fresh";
    // The one relied-on actor is the owner, only if the chain was counted
    // (RFC-0002 §9.4).
    const revocation = keyRevocation(authority !== null ? [owner!] : [], keyLog);
    const identities = keyLog.judgedReports();
    return {
      verdict: indeterminate.length > 0 ? "INDETERMINATE" : "VALID",
      error: indeterminate.length > 0 ? indeterminate[0]! : null,
      request_id: requestId,
      owner,
      agent: p.get("issuer") as string,
      server: p.get("server") as string,
      action: p.get("action") as string,
      resource: p.has("resource") ? (p.get("resource") as string) : null,
      resources: chain === null ? null : chain[chain.length - 1]!.resources,
      args: argsState,
      authority,
      delegation_revocation: delegationRevocation,
      key_revocation: revocation,
      identities,
      key_basis: keyLog.keyBasis(),
      key_freshness: freshness.entries(identities),
      key_snapshots: keyLog.judgedSnapshots(),
      agreement: agreementSummary,
    };
  };

  // P1
  const parsed = parse(input);
  if (!parsed.ok) return invalid(parsed.error);
  const bundle = parsed.value;

  // QB1
  if (!isObject(bundle) || !isString(bundle.get("spec"))) return invalid("E_SCHEMA");
  // The only halt of VerifyRequest.
  if (bundle.get("spec") !== SPEC) return emptyResult("INDETERMINATE", "E_UNSUPPORTED_SPEC");

  // QB2
  if (
    !hasExactMembers(
      bundle,
      ["type", "spec", "request", "delegations"],
      ["args", "revocations", "key_events", "witness_checkpoints", "agreement"],
    )
  )
    return invalid("E_SCHEMA");
  if (bundle.get("type") !== "warded.request-bundle") return invalid("E_SCHEMA");
  if (!isObject(bundle.get("request"))) return invalid("E_SCHEMA");
  if (bundle.has("args") && !isObject(bundle.get("args"))) return invalid("E_SCHEMA");
  const delegationElements = bundle.get("delegations");
  if (!Array.isArray(delegationElements) || delegationElements.length > MAX_REQUEST_DELEGATIONS) return invalid("E_SCHEMA");
  if (!isOptionalArray(bundle, "revocations", MAX_REQUEST_REVOCATIONS)) return invalid("E_SCHEMA");
  if (!isOptionalArray(bundle, "key_events", MAX_KEY_EVENTS)) return invalid("E_SCHEMA");
  if (!isOptionalArray(bundle, "witness_checkpoints", MAX_WITNESS_CHECKPOINTS)) return invalid("E_SCHEMA");
  if (bundle.has("agreement") && !isObject(bundle.get("agreement"))) return invalid("E_SCHEMA");
  const statusElements = (bundle.get("revocations") as JsonValue[] | undefined) ?? [];
  const keyEventElements = (bundle.get("key_events") as JsonValue[] | undefined) ?? [];
  const checkpointElements = (bundle.get("witness_checkpoints") as JsonValue[] | undefined) ?? [];

  // Q1. Schema, then `request_id`.
  const q = bundle.get("request");
  if (!requestSchemaOk(q)) return invalid("E_SCHEMA");
  const p = q.get("payload") as JsonObject;
  const sig = q.get("signature") as JsonObject;
  payload = p;
  requestId = hashref(TAG_REQUEST_ID, p);
  const issuer = p.get("issuer") as string;

  // Q2. Signer.
  const issuerKey = parseDidKey(issuer)!;
  if (!isValidKey(issuerKey)) return invalid("E_KEY");
  if (sig.get("key") !== issuer) return invalid("E_SIGNER_MISMATCH");

  // Q3. Algorithm: an unsupported `alg` is noted and Q4 is skipped.
  if (sig.get("alg") !== "Ed25519") {
    indeterminate.push("E_UNSUPPORTED_ALG");
  } else {
    // Q4. Signature, under the key `p.issuer`.
    const sigError = checkSignature(sig.get("value") as string, issuerKey, taggedInput(TAG_REQUEST, p));
    if (sigError !== null) return invalid(sigError);
  }

  // Q5. Disclosures, in order.
  if ((bundle.has("args") && !p.has("args")) || (bundle.has("agreement") && !p.has("agreement"))) return invalid("E_SCHEMA");
  if (bundle.has("args") && hashref(TAG_REQUEST_ARGS, bundle.get("args")!) !== p.get("args")) return invalid("E_REQUEST_ARGS");
  argsState = bundle.has("args") ? "verified" : p.has("args") ? "undisclosed" : "none";

  // K1–K9 (RFC-0002 §6) on the request bundle's own key events, then the
  // supplied ones.
  const kel = runKeyEvents(keyEventElements, history);
  if (!kel.ok) return invalid(kel.code);
  indeterminate.push(...kel.notes);
  keyLog = kel.log;

  // CP1–CP7 (RFC-0002 §6.5) on the request bundle's own checkpoints, which
  // only QT and `key_freshness` read.
  const checkpoints = runCheckpoints(checkpointElements);
  if (!checkpoints.ok) return invalid(checkpoints.code);
  indeterminate.push(...checkpoints.notes);
  freshness = new KeyFreshness(keyLog, checkpoints.usable, at);

  // D1–D9 for each delegation, S1–S8 for each status, then RevokedSet
  // (RFC-0004 §8.5–§8.6, with the same codes).
  const objects = checkDelegationsAndStatuses(delegationElements, statusElements, keyLog, indeterminate);
  if (!objects.ok) return invalid(objects.code);
  const { delegations, statuses, revokedSet } = objects;

  // C10. Resolve from `p.authority`. A note, or a link unusable at D6,
  // leaves the chain unresolved: C11 to QT are skipped.
  const resolved = resolveChain(p.get("authority") as string, delegations);
  if (resolved.kind === "fail") return invalid(resolved.code);
  if (resolved.kind === "note") indeterminate.push(resolved.code);
  if (resolved.kind !== "resolved") return finish();
  chain = resolved.chain;
  const n = chain.length;
  const leaf = chain[n - 1]!;
  const owner = chain[0]!.issuer;

  // C11. Shape, without the participant clause of RFC-0003.
  {
    let ok = leaf.audience === issuer;
    for (let i = 1; i < n; i++) if (chain[i]!.issuer !== chain[i - 1]!.audience) ok = false;
    if (!ok) return invalid("E_AUTHORITY_CHAIN");
  }

  // C12. Attenuation, kinds, `servers` and `resources` included.
  if (!attenuationOk(chain)) return invalid("E_AMPLIFICATION");

  // QS. Scope: a group with a single code.
  {
    let ok = leaf.servers !== null && leaf.servers.includes(p.get("server") as string);
    if (!leaf.actions.includes(p.get("action") as string)) ok = false;
    if (p.has("resource") && (leaf.resources === null || !leaf.resources.includes(p.get("resource") as string))) ok = false;
    if ((leaf.agreements !== null) !== p.has("agreement")) ok = false;
    if (leaf.agreements !== null && p.has("agreement") && !leaf.agreements.includes(p.get("agreement") as string)) ok = false;
    if (!ok) return invalid("E_SCOPE");
  }

  // C14. Revocation.
  if (chainRevoked(chain, revokedSet)) return invalid("E_REVOKED");

  // QA. Agreement binding, only if the leaf has `agreements`.
  if (leaf.agreements !== null) {
    const embedded = bundle.get("agreement");
    if (embedded === undefined) {
      // 1. No embedded bundle.
      indeterminate.push("E_AGREEMENT_UNCONFIRMED");
      agreementSummary = { verdict: null, error: null, version_id: null, window: null, key_snapshots: null };
    } else {
      // 2. An independent RFC-0004 run on the canonical bytes, at `at`, with
      // the same supplied key history: the key events and checkpoints of the
      // request bundle take no part in it.
      const r = runBundle(serialize(embedded), at, history);
      // 3.
      if (r.verdict === "INVALID") return invalid("E_AGREEMENT");
      agreementSummary = { verdict: r.verdict, error: r.error, version_id: r.version_id, window: r.window, key_snapshots: r.key_snapshots };
      if (r.version_id === null) {
        // 4. Halted at RFC-0004 B1.
        indeterminate.push("E_AGREEMENT_UNCONFIRMED");
      } else {
        // 5. Conditions on the bytes only.
        const actors = participantActors(embedded as JsonObject);
        const counterparty = leaf.counterparties === null ? undefined : leaf.counterparties[0];
        if (
          r.version_id !== p.get("agreement") ||
          !actors.includes(owner) ||
          counterparty === undefined ||
          !actors.includes(counterparty)
        )
          return invalid("E_AGREEMENT");
        // 6. Conditions that depend on `at`.
        if (r.verdict === "INDETERMINATE" || r.window !== "WITHIN_VALIDITY") indeterminate.push("E_AGREEMENT_UNCONFIRMED");
      }
    }
  }

  // QT. Time: both parts run, each notes at most one code. Part 2 is C15,
  // with the key-state freshness of a witnessed owner at `at`.
  const atSecs = secs(at);
  if (secs(p.get("issued_at") as string) > atSecs + ISSUED_AT_ALLOWANCE) indeterminate.push("E_REQUEST_NOT_YET_VALID");
  else if (atSecs >= secs(p.get("expires_at") as string)) indeterminate.push("E_REQUEST_EXPIRED");
  const t = chainTime(chain, statuses, freshness, at);
  if (t.kind === "note") indeterminate.push(t.code);
  else authority = { chain: t.chain, status_times: t.statusTimes };

  return finish();
}

/** The result as a plain object with the field order of RFC-0007 §9.2. */
export function requestResultToPlain(r: RequestResult): Record<string, unknown> {
  return {
    verdict: r.verdict,
    error: r.error,
    request_id: r.request_id,
    owner: r.owner,
    agent: r.agent,
    server: r.server,
    action: r.action,
    resource: r.resource,
    resources: r.resources,
    args: r.args,
    authority: r.authority === null ? null : { chain: r.authority.chain, status_times: r.authority.status_times },
    delegation_revocation: r.delegation_revocation,
    key_revocation: r.key_revocation,
    identities: r.identities === null ? null : r.identities.map(reportToPlain),
    key_basis: r.key_basis === null ? null : r.key_basis.map(basisToPlain),
    key_freshness: r.key_freshness === null ? null : r.key_freshness.map(freshnessToPlain),
    key_snapshots: r.key_snapshots,
    agreement:
      r.agreement === null
        ? null
        : {
            verdict: r.agreement.verdict,
            error: r.agreement.error,
            version_id: r.agreement.version_id,
            window: r.agreement.window,
            key_snapshots: r.agreement.key_snapshots,
          },
  };
}

/** Serializes a request result as one line of JSON (RFC-0007 §9.2 order). */
export function requestResultToJson(r: RequestResult): string {
  return JSON.stringify(requestResultToPlain(r));
}
