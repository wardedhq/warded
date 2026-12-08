// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

// Negotiation validation algorithm VerifyNegotiation (RFC-0005 §9), steps in
// their exact order (P1, B1–B2, N1–N5, V1–V8 per event, G1, G2, O1–O3 per
// embedded bundle, O4, Z1–Z4), candidates and state (§10), and the result
// object (§11.3). Each embedded RFC-0004 bundle is verified by the unchanged
// RFC-0004 entry point (verify.ts) on its canonical bytes.

import { hashref, parse, serialize, taggedInput } from "./canonical.ts";
import type { JsonObject, JsonValue } from "./canonical.ts";
import { checkSignatureEncoding, ed25519Verify, fullMatch, isTimestamp, isValidKey, parseDidKey } from "./identity.ts";
import {
  SPEC,
  envelopeOk,
  hasExactMembers,
  isHashrefValue,
  isIdentifier,
  isNonce,
  isObject,
  isString,
  isStringBytes,
  isTimestampValue,
  isUniqueStringArray,
} from "./schema.ts";
import { TAG_AGREEMENT_VERSION, UsageError, checkAgreement, resultToPlain, verifyBundle } from "./verify.ts";

export const TAG_NEGOTIATION_ID = "warded/v1/negotiation-id";
export const TAG_NEGOTIATION_EVENT_ID = "warded/v1/negotiation-event-id";
export const TAG_NEGOTIATION_EVENT = "warded/v1/negotiation-event";

export const MAX_EVENTS = 256;
export const MAX_AGREEMENTS = 16;
export const MAX_PREV = 16;
export const MAX_FOUNDERS = 32;
export const SUPPORTED_POLICY = "member-invite";

const POLICY_RE = /^[a-z][a-z0-9-]{0,62}$/;
const KINDS = ["join", "propose", "invite", "reject", "withdraw"] as const;
type Kind = (typeof KINDS)[number];

/** Members added by each kind to the common payload (§6.2). */
const KIND_MEMBERS: Record<Kind, { required: string[]; optional: string[] }> = {
  join: { required: [], optional: ["invite"] },
  propose: { required: ["agreement"], optional: ["counters"] },
  invite: { required: ["invitee", "proposal"], optional: [] },
  reject: { required: ["proposal"], optional: ["reason"] },
  withdraw: { required: ["proposal"], optional: [] },
};
const COMMON_MEMBERS = ["type", "spec", "negotiation_id", "actor", "kind", "prev", "signed_at"];

export type NegotiationVerdict = "VALID" | "INVALID" | "INDETERMINATE";
export type NegotiationState = "OPEN" | "UNDER_DISCUSSION" | "PARTIALLY_RESOLVED" | "RESOLVED" | "NO_AGREEMENT";
export type CandidateStatus = "ACCEPTED" | "UNATTRIBUTED" | "WITHDRAWN" | "REJECTED" | "PENDING";

/** Candidate object (§10.1); `result` is the RFC-0004 §9.3 result as plain JSON. */
export interface Candidate {
  version_id: string;
  agreement_id: string | null;
  proposals: string[];
  proposers: string[];
  counters: string[];
  participants: string[] | null;
  unadmitted: string[] | null;
  rejected_by: string[];
  withdrawn: boolean;
  status: CandidateStatus;
  result: Record<string, unknown> | null;
}

export interface InertEntry {
  event: string;
  code: string;
}

/** Result object (§11.3). */
export interface NegotiationResult {
  verdict: NegotiationVerdict;
  error: string | null;
  negotiation_id: string | null;
  state: NegotiationState | null;
  members: string[] | null;
  heads: string[] | null;
  inert: InertEntry[] | null;
  ignored_agreements: string[] | null;
  candidates: Candidate[] | null;
  key_revocation: "unsupported";
  conflict_check: "unsupported";
  time: "declared";
}

/** One element of `events` after V1–V5 (all of them, if G1 is reached). */
interface Event {
  id: string;
  actor: string;
  kind: Kind;
  prev: string[];
  payload: JsonObject;
  usable: boolean;
}

/** Ascending order of the UTF-8 bytes; every sorted value here is ASCII (§4). */
function byteCompare(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

/** Sorted, without duplicates (§4). */
function sortedUnique(values: Iterable<string>): string[] {
  return [...new Set(values)].sort(byteCompare);
}

function str(o: JsonObject, k: string): string | undefined {
  const v = o.get(k);
  return typeof v === "string" ? v : undefined;
}

// ---------------------------------------------------------------------------
// Schemas

// N1: every rule of §5.1 except founder uniqueness (N2), founder key
// validity (N3) and the supported policy value (N5).
function genesisSchemaOk(g: JsonObject): boolean {
  if (
    !hasExactMembers(
      g,
      ["type", "spec", "nonce", "created_at", "title", "founders", "admission"],
      ["intent", "origin"],
    )
  )
    return false;
  if (g.get("type") !== "warded.negotiation") return false;
  if (g.get("spec") !== SPEC) return false;
  if (!isNonce(g.get("nonce"), 16, 64)) return false;
  if (!isTimestampValue(g.get("created_at"))) return false;
  if (!isStringBytes(g.get("title"), 1, 256)) return false;
  if (g.has("intent") && !isStringBytes(g.get("intent"), 1, 4096)) return false;
  const founders = g.get("founders");
  if (!Array.isArray(founders) || founders.length < 1 || founders.length > MAX_FOUNDERS) return false;
  for (const f of founders) if (!isIdentifier(f)) return false;
  const admission = g.get("admission");
  if (!isObject(admission) || !hasExactMembers(admission, ["policy"])) return false;
  const policy = admission.get("policy");
  if (!isString(policy) || !fullMatch(POLICY_RE, policy)) return false;
  if (g.has("origin") && !isUniqueStringArray(g.get("origin"), 1, 16, isHashrefValue)) return false;
  return true;
}

// V1: §6.3 envelope and §6.1 / §6.2 payload for its kind.
function eventSchemaOk(e: JsonValue): e is JsonObject {
  if (!envelopeOk(e)) return false;
  const p = e.get("payload") as JsonObject;
  const kind = p.get("kind");
  if (!isString(kind) || !(KINDS as readonly string[]).includes(kind)) return false;
  const k = KIND_MEMBERS[kind as Kind];
  if (!hasExactMembers(p, [...COMMON_MEMBERS, ...k.required], k.optional)) return false;
  if (p.get("type") !== "warded.negotiation-event") return false;
  if (p.get("spec") !== SPEC) return false;
  if (!isHashrefValue(p.get("negotiation_id"))) return false;
  if (!isIdentifier(p.get("actor"))) return false;
  const prev = p.get("prev");
  if (!Array.isArray(prev) || prev.length > MAX_PREV) return false;
  for (let i = 0; i < prev.length; i++) {
    const h = prev[i];
    if (!isHashrefValue(h)) return false;
    if (i > 0 && !(byteCompare(prev[i - 1] as string, h) < 0)) return false; // strictly ascending
  }
  if (!isTimestampValue(p.get("signed_at"))) return false;
  switch (kind as Kind) {
    case "join":
      if (p.has("invite") && !isHashrefValue(p.get("invite"))) return false;
      break;
    case "propose":
      if (!isHashrefValue(p.get("agreement"))) return false;
      if (p.has("counters") && !isHashrefValue(p.get("counters"))) return false;
      break;
    case "invite":
      if (!isIdentifier(p.get("invitee"))) return false;
      if (!isHashrefValue(p.get("proposal"))) return false;
      break;
    case "reject":
      if (!isHashrefValue(p.get("proposal"))) return false;
      if (p.has("reason") && !isStringBytes(p.get("reason"), 1, 1024)) return false;
      break;
    case "withdraw":
      if (!isHashrefValue(p.get("proposal"))) return false;
      break;
  }
  return true;
}

// ---------------------------------------------------------------------------
// Algorithm

function emptyResult(verdict: NegotiationVerdict, error: string, negotiationId: string | null): NegotiationResult {
  return {
    verdict,
    error,
    negotiation_id: negotiationId,
    state: null,
    members: null,
    heads: null,
    inert: null,
    ignored_agreements: null,
    candidates: null,
    key_revocation: "unsupported",
    conflict_check: "unsupported",
    time: "declared",
  };
}

const fail = (code: string): NegotiationResult => emptyResult("INVALID", code, null);

/**
 * Verifies a negotiation bundle given as raw bytes at verification time `at`
 * (RFC-0005 §9). Throws UsageError if `at` is not a valid timestamp.
 */
export function verifyNegotiation(input: Uint8Array, at: string): NegotiationResult {
  if (!isTimestamp(at)) throw new UsageError("invalid verification time: " + JSON.stringify(at));

  const notes: string[] = [];

  // P1
  const parsed = parse(input);
  if (!parsed.ok) return fail(parsed.error);
  const bundle = parsed.value;

  // B1
  if (!isObject(bundle) || !isString(bundle.get("spec"))) return fail("E_SCHEMA");
  if (bundle.get("spec") !== SPEC) return emptyResult("INDETERMINATE", "E_UNSUPPORTED_SPEC", null);

  // B2
  if (!hasExactMembers(bundle, ["type", "spec", "negotiation", "events"], ["agreements"])) return fail("E_SCHEMA");
  if (bundle.get("type") !== "warded.negotiation-bundle") return fail("E_SCHEMA");
  const genesis = bundle.get("negotiation");
  if (!isObject(genesis)) return fail("E_SCHEMA");
  const eventElements = bundle.get("events");
  if (!Array.isArray(eventElements) || eventElements.length > MAX_EVENTS) return fail("E_SCHEMA");
  let agreementElements: JsonValue[] = [];
  if (bundle.has("agreements")) {
    const a = bundle.get("agreements");
    if (!Array.isArray(a) || a.length > MAX_AGREEMENTS) return fail("E_SCHEMA");
    agreementElements = a;
  }

  // N1
  if (!genesisSchemaOk(genesis)) return fail("E_SCHEMA");
  const founders = genesis.get("founders") as string[];
  const origin = new Set((genesis.get("origin") as string[] | undefined) ?? []);

  // N2
  if (new Set(founders).size !== founders.length) return fail("E_DUPLICATE_PARTICIPANT");

  // N3
  for (const f of founders) {
    if (!isValidKey(parseDidKey(f)!)) return fail("E_KEY");
  }
  const founderSet = new Set(founders);

  // N4
  const negotiationId = hashref(TAG_NEGOTIATION_ID, genesis);

  // N5
  if ((genesis.get("admission") as JsonObject).get("policy") !== SUPPORTED_POLICY) {
    return emptyResult("INDETERMINATE", "E_UNSUPPORTED_ADMISSION_POLICY", negotiationId);
  }

  // V1–V8, each event in array order.
  const events: Event[] = [];
  const ids = new Set<string>();
  for (const e of eventElements) {
    // V1
    if (!eventSchemaOk(e)) return fail("E_SCHEMA");
    const payload = e.get("payload") as JsonObject;
    const sig = e.get("signature") as JsonObject;
    const actor = payload.get("actor") as string;
    // V2
    if (payload.get("negotiation_id") !== negotiationId) return fail("E_WRONG_NEGOTIATION");
    // V3
    const actorKey = parseDidKey(actor)!;
    if (!isValidKey(actorKey)) return fail("E_KEY");
    const invitee = str(payload, "invitee");
    if (invitee !== undefined && !isValidKey(parseDidKey(invitee)!)) return fail("E_KEY");
    // V4
    const id = hashref(TAG_NEGOTIATION_EVENT_ID, payload);
    if (ids.has(id)) return fail("E_DUPLICATE_EVENT");
    ids.add(id);
    // V5
    if (sig.get("key") !== actor) return fail("E_SIGNER_MISMATCH");
    const ev: Event = {
      id,
      actor,
      kind: payload.get("kind") as Kind,
      prev: payload.get("prev") as string[],
      payload,
      usable: false,
    };
    events.push(ev);
    // V6
    if (sig.get("alg") !== "Ed25519") {
      notes.push("E_UNSUPPORTED_ALG");
      continue;
    }
    // V7
    const sigBytes = checkSignatureEncoding(sig.get("value") as string);
    if (sigBytes === null) return fail("E_SIGNATURE_ENCODING");
    // V8
    if (!ed25519Verify(actorKey, taggedInput(TAG_NEGOTIATION_EVENT, payload), sigBytes)) return fail("E_SIGNATURE");
    ev.usable = true;
  }

  // G1: least fixpoint of resolution over usable events.
  const resolved = new Map<string, Event>();
  for (let changed = true; changed; ) {
    changed = false;
    for (const ev of events) {
      if (!ev.usable || resolved.has(ev.id)) continue;
      if (ev.prev.every((p) => resolved.has(p))) {
        resolved.set(ev.id, ev);
        changed = true;
      }
    }
  }
  for (const ev of events) {
    if (ev.usable && !resolved.has(ev.id) && ev.prev.some((p) => !ids.has(p))) notes.push("E_EVENT_MISSING");
  }

  // G2: admission, parents before children (memoized recursion over the DAG).
  const ancestors = new Map<string, Set<string>>();
  const anc = (ev: Event): Set<string> => {
    let s = ancestors.get(ev.id);
    if (s !== undefined) return s;
    s = new Set<string>();
    for (const p of ev.prev) {
      s.add(p);
      for (const x of anc(resolved.get(p)!)) s.add(x);
    }
    ancestors.set(ev.id, s);
    return s;
  };
  const admittedMemo = new Map<string, string | null>(); // event_id → inert code, or null if admitted
  const admitted = (id: string): boolean => decide(resolved.get(id)!) === null;
  /** "an admitted X in Anc(e)" for the event named `ref`. */
  const admittedInAnc = (a: Set<string>, ref: string | undefined, kind: Kind): Event | undefined => {
    if (ref === undefined || !a.has(ref)) return undefined;
    const target = resolved.get(ref)!;
    return target.kind === kind && admitted(ref) ? target : undefined;
  };
  const decide = (ev: Event): string | null => {
    const memo = admittedMemo.get(ev.id);
    if (memo !== undefined) return memo;
    const a = anc(ev);
    let code: string | null = null;
    if (ev.kind === "join") {
      const invite = str(ev.payload, "invite");
      if (founderSet.has(ev.actor)) {
        // join 1
        if (invite !== undefined) code = "E_NOT_INVITED";
      } else {
        // join 2
        const inv = admittedInAnc(a, invite, "invite");
        if (inv === undefined || str(inv.payload, "invitee") !== ev.actor) code = "E_NOT_INVITED";
      }
    } else {
      // 1. Member(actor, e)
      let member = false;
      for (const x of a) {
        const y = resolved.get(x)!;
        if (y.kind === "join" && y.actor === ev.actor && admitted(x)) {
          member = true;
          break;
        }
      }
      if (!member) code = "E_NOT_MEMBER";
      // 2. body references name admitted proposals in Anc(e)
      if (code === null) {
        const refs: string[] = [];
        if (ev.kind === "propose") {
          const c = str(ev.payload, "counters");
          if (c !== undefined) refs.push(c);
        } else {
          refs.push(str(ev.payload, "proposal")!);
        }
        for (const r of refs) {
          if (admittedInAnc(a, r, "propose") === undefined) {
            code = "E_CAUSALITY";
            break;
          }
        }
      }
      // 3. invite: invitee differs from actor
      if (code === null && ev.kind === "invite" && str(ev.payload, "invitee") === ev.actor) code = "E_SELF_INVITE";
      // 4. withdraw: actor made the referenced proposal
      if (code === null && ev.kind === "withdraw") {
        if (resolved.get(str(ev.payload, "proposal")!)!.actor !== ev.actor) code = "E_NOT_PROPOSER";
      }
      // 5. propose: agreement not in genesis.origin
      if (code === null && ev.kind === "propose" && origin.has(str(ev.payload, "agreement")!)) {
        code = "E_ORIGIN_PROPOSED";
      }
    }
    admittedMemo.set(ev.id, code);
    return code;
  };
  // Parents first, so that the recursion above stays shallow.
  const order: Event[] = [];
  {
    const done = new Set<string>();
    const visit = (ev: Event): void => {
      if (done.has(ev.id)) return;
      done.add(ev.id);
      for (const p of ev.prev) visit(resolved.get(p)!);
      order.push(ev);
    };
    for (const ev of resolved.values()) visit(ev);
  }
  for (const ev of order) {
    anc(ev);
    decide(ev);
  }
  const admittedEvents = order.filter((ev) => admittedMemo.get(ev.id) === null);

  // O1–O3, each embedded bundle in array order.
  const proposedByWellFormed = new Set(
    events.filter((ev) => ev.kind === "propose").map((ev) => str(ev.payload, "agreement")!),
  );
  const elements = new Map<string, JsonObject>(); // vid → element
  for (const a of agreementElements) {
    // O1
    if (!isObject(a) || !isObject(a.get("agreement"))) return fail("E_SCHEMA");
    const vid = hashref(TAG_AGREEMENT_VERSION, a.get("agreement") as JsonObject);
    // O2
    if (elements.has(vid)) return fail("E_DUPLICATE_AGREEMENT");
    // O3
    if (!proposedByWellFormed.has(vid)) return fail("E_UNREFERENCED_AGREEMENT");
    elements.set(vid, a);
  }

  // O4
  const admittedProposes = admittedEvents.filter((ev) => ev.kind === "propose");
  const candidateIds = sortedUnique(admittedProposes.map((ev) => str(ev.payload, "agreement")!));
  const results = new Map<string, Record<string, unknown> | null>();
  for (const v of candidateIds) {
    const a = elements.get(v);
    if (a === undefined) {
      notes.push("E_PROPOSAL_CONTENT_MISSING");
      results.set(v, null);
    } else {
      results.set(v, resultToPlain(verifyBundle(serialize(a), at)));
    }
  }

  // Z1
  const members = sortedUnique(admittedEvents.filter((ev) => ev.kind === "join").map((ev) => ev.actor));
  const memberSet = new Set(members);
  const cited = new Set<string>();
  for (const ev of resolved.values()) for (const p of ev.prev) cited.add(p);
  const heads = sortedUnique([...resolved.keys()].filter((id) => !cited.has(id)));
  const inert: InertEntry[] = [];
  for (const [id, code] of admittedMemo) if (code !== null) inert.push({ event: id, code });
  inert.sort((x, y) => byteCompare(x.event, y.event));
  const candidateSet = new Set(candidateIds);
  const ignored = sortedUnique([...elements.keys()].filter((vid) => !candidateSet.has(vid)));

  // Z2, Z3
  const admittedRejects = admittedEvents.filter((ev) => ev.kind === "reject");
  const withdrawnProposals = new Set(
    admittedEvents.filter((ev) => ev.kind === "withdraw").map((ev) => str(ev.payload, "proposal")!),
  );
  const candidates: Candidate[] = candidateIds.map((v) => {
    const ps = admittedProposes.filter((ev) => str(ev.payload, "agreement") === v);
    const proposals = sortedUnique(ps.map((ev) => ev.id));
    const proposalSet = new Set(proposals);
    const result = results.get(v)!;
    let participants: string[] | null = null;
    const a = elements.get(v);
    if (a !== undefined) {
      const checked = checkAgreement(a.get("agreement") as JsonObject);
      if (checked.ok) participants = checked.participants.map((p) => p.actor);
    }
    const unadmitted = participants === null ? null : participants.filter((p) => !memberSet.has(p));
    const rejectedBy = sortedUnique(
      admittedRejects.filter((ev) => proposalSet.has(str(ev.payload, "proposal")!)).map((ev) => ev.actor),
    );
    const withdrawn = proposals.every((id) => withdrawnProposals.has(id));
    const verdict = result === null ? null : result.verdict;
    let status: CandidateStatus;
    if (verdict === "VALID" && unadmitted !== null && unadmitted.length === 0) status = "ACCEPTED";
    else if (verdict === "VALID" && unadmitted !== null && unadmitted.length > 0) status = "UNATTRIBUTED";
    else if (withdrawn) status = "WITHDRAWN";
    else if (participants !== null && rejectedBy.some((r) => participants!.includes(r))) status = "REJECTED";
    else status = "PENDING";
    return {
      version_id: v,
      agreement_id: result === null ? null : (result.agreement_id as string | null),
      proposals,
      proposers: sortedUnique(ps.map((ev) => ev.actor)),
      counters: sortedUnique(
        ps.map((ev) => str(ev.payload, "counters")).filter((c): c is string => c !== undefined),
      ),
      participants,
      unadmitted,
      rejected_by: rejectedBy,
      withdrawn,
      status,
      result,
    };
  });

  // Z4
  const anyAccepted = candidates.some((c) => c.status === "ACCEPTED");
  const anyOpen = candidates.some((c) => c.status === "PENDING" || c.status === "UNATTRIBUTED");
  let state: NegotiationState;
  if (candidates.length === 0) state = "OPEN";
  else if (anyOpen && !anyAccepted) state = "UNDER_DISCUSSION";
  else if (anyAccepted && anyOpen) state = "PARTIALLY_RESOLVED";
  else if (anyAccepted) state = "RESOLVED";
  else state = "NO_AGREEMENT";

  return {
    verdict: notes.length > 0 ? "INDETERMINATE" : "VALID",
    error: notes.length > 0 ? notes[0]! : null,
    negotiation_id: negotiationId,
    state,
    members,
    heads,
    inert,
    ignored_agreements: ignored,
    candidates,
    key_revocation: "unsupported",
    conflict_check: "unsupported",
    time: "declared",
  };
}

/** Serializes a NegotiationResult as one line of JSON with the field order of §11.3. */
export function negotiationResultToJson(r: NegotiationResult): string {
  return JSON.stringify({
    verdict: r.verdict,
    error: r.error,
    negotiation_id: r.negotiation_id,
    state: r.state,
    members: r.members,
    heads: r.heads,
    inert: r.inert === null ? null : r.inert.map((i) => ({ event: i.event, code: i.code })),
    ignored_agreements: r.ignored_agreements,
    candidates:
      r.candidates === null
        ? null
        : r.candidates.map((c) => ({
            version_id: c.version_id,
            agreement_id: c.agreement_id,
            proposals: c.proposals,
            proposers: c.proposers,
            counters: c.counters,
            participants: c.participants,
            unadmitted: c.unadmitted,
            rejected_by: c.rejected_by,
            withdrawn: c.withdrawn,
            status: c.status,
            result: c.result,
          })),
    key_revocation: r.key_revocation,
    conflict_check: r.conflict_check,
    time: r.time,
  });
}
