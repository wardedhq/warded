// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

// Negotiation validation algorithm VerifyNegotiation (RFC-0005 §9,
// `warded/0.8`), steps in their exact order (P1, B1–B2, N1–N5, K1–K9, V1–V8
// per event, V9, G1, G2, O1–O3 per embedded bundle, O4, O5, Z1–Z5),
// `Structure` (§9.8.1, with A1 in continuity mode), candidates and state
// (§10), declared conflicts (§10.4), and the result object (§11.3). Each
// embedded RFC-0004 bundle of a candidate is verified by RFC-0004
// (verify.ts) on its canonical bytes, with its own key events and witness
// checkpoints (the outer `key_events` never apply to it), and with the
// supplied key history of the call (RFC-0002 §6.6), which reaches the outer
// record and every candidate; subjects are read for their structure only.
// The outer record reads no verification time and carries no checkpoints: V9
// judges the key that signed an event, never the freshness of its actor
// (§9.1).

import { hashref, parse, serialize, taggedInput } from "./canonical.ts";
import type { JsonObject, JsonValue } from "./canonical.ts";
import {
  checkSignatureEncoding,
  ed25519Verify,
  fullMatch,
  isValidKey,
  isWardedActor,
  parseDidKey,
} from "./identity.ts";
import {
  SPEC,
  byteCompare,
  envelopeOk,
  hasExactMembers,
  isActor,
  isAscendingHashrefArray,
  isHashrefValue,
  isNonce,
  isObject,
  isString,
  isStringBytes,
  isTimestampValue,
  isUniqueStringArray,
} from "./schema.ts";
import {
  MAX_LINEAGE,
  TAG_AGREEMENT_VERSION,
  checkAgreement,
  checkInputs,
  checkLineage,
  resultToPlain,
  runBundle,
} from "./verify.ts";
import type { KeyHistoryInput } from "./verify.ts";
import { KeyLog, MAX_KEY_EVENTS, basisToPlain, reportToPlain, runKeyEvents, seal } from "./keylog.ts";
import type { IdentityReport, KeyBasisEntry } from "./keylog.ts";

export const TAG_NEGOTIATION_ID = "warded/v1/negotiation-id";
export const TAG_NEGOTIATION_EVENT_ID = "warded/v1/negotiation-event-id";
export const TAG_NEGOTIATION_EVENT = "warded/v1/negotiation-event";

export const MAX_EVENTS = 256;
export const MAX_AGREEMENTS = 16;
export const MAX_PREV = 16;
export const MAX_FOUNDERS = 32;
export const SUPPORTED_POLICY = "member-invite";

const POLICY_RE = /^[a-z][a-z0-9-]{0,62}$/;
// `resolve` stays reserved and unused (§6.5): like any other value outside
// this list it is E_SCHEMA at V1.
const KINDS = ["join", "propose", "invite", "reject", "withdraw", "declare-conflict"] as const;
type Kind = (typeof KINDS)[number];

/** Members added by each kind to the common payload (§6.2). */
const KIND_MEMBERS: Record<Kind, { required: string[]; optional: string[] }> = {
  join: { required: [], optional: ["invite"] },
  propose: { required: ["agreement"], optional: ["counters"] },
  invite: { required: ["invitee", "proposal"], optional: [] },
  reject: { required: ["proposal"], optional: ["reason"] },
  withdraw: { required: ["proposal"], optional: [] },
  "declare-conflict": { required: ["versions"], optional: ["reason"] },
};
const COMMON_MEMBERS = ["type", "spec", "negotiation_id", "actor", "kind", "prev", "signed_at"];

export type NegotiationVerdict = "VALID" | "INVALID" | "INDETERMINATE";
export type NegotiationState = "OPEN" | "UNDER_DISCUSSION" | "PARTIALLY_RESOLVED" | "RESOLVED" | "NO_AGREEMENT";
export type CandidateStatus = "ACCEPTED" | "UNATTRIBUTED" | "WITHDRAWN" | "REJECTED" | "PENDING";

/** Candidate object (§10.1); `result` is the RFC-0004 §9.3 result as plain JSON. */
export interface Candidate {
  version_id: string;
  version: number | null;
  agreement_id: string | null;
  amends_origin: boolean;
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

/** Subject object of a conflict (§10.4.2). */
export interface ConflictSubject {
  version_id: string;
  agreement_id: string | null;
  later_versions: string[];
}

/** Resolution object (§10.4.3). */
export interface ConflictResolution {
  version_id: string;
  outcome: string;
  missing_affected: string[] | null;
  missing_instruments: string[];
  effective: boolean;
}

/** Conflict object (§10.4.2). */
export interface Conflict {
  versions: string[];
  subjects: ConflictSubject[];
  declarations: string[];
  declared_by: string[];
  affected: string[] | null;
  resolutions: ConflictResolution[];
  status: "RESOLVED" | "UNRESOLVED";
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
  conflicts: Conflict[] | null;
  /** Never `"fresh"`, even when every actor is witnessed (§11.3). */
  key_revocation: "unsupported" | "unchecked";
  identities: IdentityReport[] | null;
  key_basis: KeyBasisEntry[] | null;
  /** `snapshot_id` of each supplied key snapshot of an identity judged at V9 (RFC-0002 §7.5). */
  key_snapshots: string[] | null;
  conflict_check: "declared";
  time: "declared";
}

/** One element of `events` after V1–V5 (all of them, if G1 is reached). */
interface Event {
  id: string;
  actor: string;
  kind: Kind;
  prev: string[];
  payload: JsonObject;
  /** `signature.key`. */
  signer: string;
  usable: boolean;
  /** Usable, and for a `did:warded` actor judged ok at V9 (§8). */
  established: boolean;
}

/** Sorted, without duplicates (§4). */
function sortedUnique(values: Iterable<string>): string[] {
  return [...new Set(values)].sort(byteCompare);
}

/**
 * Element-wise order of conflict keys (§4): the first differing element
 * decides, in byte order; a proper prefix sorts first. Never by
 * concatenation.
 */
function compareKeys(a: readonly string[], b: readonly string[]): number {
  const n = Math.min(a.length, b.length);
  for (let i = 0; i < n; i++) {
    const c = byteCompare(a[i]!, b[i]!);
    if (c !== 0) return c;
  }
  return a.length - b.length;
}

function sameKey(a: readonly string[], b: readonly string[]): boolean {
  return a.length === b.length && a.every((x, i) => x === b[i]);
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
  // Syntax rules of RFC-0002 §3.3, either form.
  for (const f of founders) if (!isActor(f)) return false;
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
  if (!isActor(p.get("actor"))) return false;
  // `prev`: 0–16 `hashref` values, strictly ascending.
  if (!isAscendingHashrefArray(p.get("prev"), 0, MAX_PREV)) return false;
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
      if (!isActor(p.get("invitee"))) return false;
      if (!isHashrefValue(p.get("proposal"))) return false;
      break;
    case "reject":
      if (!isHashrefValue(p.get("proposal"))) return false;
      if (p.has("reason") && !isStringBytes(p.get("reason"), 1, 1024)) return false;
      break;
    case "withdraw":
      if (!isHashrefValue(p.get("proposal"))) return false;
      break;
    case "declare-conflict":
      // `versions`: 2–16 `hashref` values, strictly ascending (the key).
      if (!isAscendingHashrefArray(p.get("versions"), 2, 16)) return false;
      if (p.has("reason") && !isStringBytes(p.get("reason"), 1, 1024)) return false;
      break;
  }
  return true;
}

/**
 * `Structure(a)` (§9.8.1): read from the bytes of `a.agreement` and
 * `a.lineage` only, never from the bundle's `spec`, consents, delegations,
 * statuses, any result or `at`. All four values are null when no element
 * exists for the version.
 */
interface Structure {
  participants: string[] | null;
  version: number | null;
  lineage: string[] | null;
  agreementId: string | null;
  /**
   * `resolves` of an agreement that passes A1–A5 and carries `SPEC`, else
   * null: an agreement labelled with an earlier value of the continuity set
   * contributes structure only, and its `resolves` is never read (§10.4.2,
   * RFC-0004 §4.1).
   */
  resolves: { versions: string[]; outcome: string; instruments: string[] | null } | null;
}

const NO_STRUCTURE: Structure = { participants: null, version: null, lineage: null, agreementId: null, resolves: null };

function structureOf(a: JsonObject, vid: string): Structure {
  // `participants` and `version`: RFC-0004 A1–A5 on `a.agreement` alone,
  // A1 in continuity mode (RFC-0004 §4.1): its `spec` may be any value of
  // the continuity set, although its own bundle halts at B1.
  const checked = checkAgreement(a.get("agreement")!, "continuity");
  if (!checked.ok) return NO_STRUCTURE;
  const s: Structure = {
    participants: checked.participants.map((p) => p.actor),
    version: checked.version,
    lineage: null,
    agreementId: null,
    resolves: checked.spec === SPEC ? checked.resolves : null,
  };
  // `lineage` and `agreement_id`: `a.lineage` absent or an array of at most
  // 31 elements, and A7.1–A7.5 with no fail and no halt (`vid` is the
  // agreement's `version_id`, A6). A7.2 includes its order rule, so an
  // agreement whose rank is below its last lineage element's gets null.
  const lineage = a.has("lineage") ? a.get("lineage") : [];
  if (Array.isArray(lineage) && lineage.length <= MAX_LINEAGE) {
    const r = checkLineage(checked, vid, lineage);
    if (r.kind === "ok") {
      s.lineage = r.lineageIds;
      s.agreementId = r.agreementId;
    }
  }
  return s;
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
    conflicts: null,
    key_revocation: "unsupported",
    identities: null,
    key_basis: null,
    key_snapshots: null,
    conflict_check: "declared",
    time: "declared",
  };
}

const fail = (code: string): NegotiationResult => emptyResult("INVALID", code, null);

/**
 * Verifies a negotiation bundle given as raw bytes at verification time `at`,
 * with the key history that the relying party supplies, if any (RFC-0005 §9).
 * Throws UsageError if `at` is not a valid timestamp or if the history fails
 * H1–H6 (RFC-0002 §6.6).
 */
export function verifyNegotiation(input: Uint8Array, at: string, historyInput?: KeyHistoryInput): NegotiationResult {
  const history = checkInputs(at, historyInput);

  const notes: string[] = [];

  // P1
  const parsed = parse(input);
  if (!parsed.ok) return fail(parsed.error);
  const bundle = parsed.value;

  // B1
  if (!isObject(bundle) || !isString(bundle.get("spec"))) return fail("E_SCHEMA");
  if (bundle.get("spec") !== SPEC) return emptyResult("INDETERMINATE", "E_UNSUPPORTED_SPEC", null);

  // B2 (§7.1: a `witness_checkpoints` member is not allowed here).
  if (!hasExactMembers(bundle, ["type", "spec", "negotiation", "events"], ["agreements", "key_events"])) {
    return fail("E_SCHEMA");
  }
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
  let keyEventElements: JsonValue[] = [];
  if (bundle.has("key_events")) {
    const k = bundle.get("key_events");
    if (!Array.isArray(k) || k.length > MAX_KEY_EVENTS) return fail("E_SCHEMA");
    keyEventElements = k;
  }

  // N1
  if (!genesisSchemaOk(genesis)) return fail("E_SCHEMA");
  const founders = genesis.get("founders") as string[];
  const origin = new Set((genesis.get("origin") as string[] | undefined) ?? []);

  // N2
  if (new Set(founders).size !== founders.length) return fail("E_DUPLICATE_PARTICIPANT");

  // N3: rules 5–6 for each `did:key` founder.
  for (const f of founders) {
    if (!isWardedActor(f) && !isValidKey(parseDidKey(f)!)) return fail("E_KEY");
  }
  const founderSet = new Set(founders);

  // N4
  const negotiationId = hashref(TAG_NEGOTIATION_ID, genesis);

  // N5
  if ((genesis.get("admission") as JsonObject).get("policy") !== SUPPORTED_POLICY) {
    return emptyResult("INDETERMINATE", "E_UNSUPPORTED_ADMISSION_POLICY", negotiationId);
  }

  // K1–K9 (RFC-0002 §6) on the outer `key_events`, then the supplied ones:
  // pending notes once K1–K7 have run for every element. The derived state is
  // used by V9 only.
  const kel = runKeyEvents(keyEventElements, history);
  if (!kel.ok) return fail(kel.code);
  notes.push(...kel.notes);
  const keyLog: KeyLog = kel.log;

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
    const signer = sig.get("key") as string;
    // V3: `actor`, then `invitee`, each if it is a `did:key`.
    if (!isWardedActor(actor) && !isValidKey(parseDidKey(actor)!)) return fail("E_KEY");
    const invitee = str(payload, "invitee");
    if (invitee !== undefined && !isWardedActor(invitee) && !isValidKey(parseDidKey(invitee)!)) return fail("E_KEY");
    // V4
    const id = hashref(TAG_NEGOTIATION_EVENT_ID, payload);
    if (ids.has(id)) return fail("E_DUPLICATE_EVENT");
    ids.add(id);
    // V5
    const signerKey = parseDidKey(signer)!;
    if (!isWardedActor(actor)) {
      if (signer !== actor) return fail("E_SIGNER_MISMATCH");
    } else if (!isValidKey(signerKey)) {
      return fail("E_KEY");
    }
    const ev: Event = {
      id,
      actor,
      kind: payload.get("kind") as Kind,
      prev: payload.get("prev") as string[],
      payload,
      signer,
      usable: false,
      established: false,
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
    // V8: under `signature.key` (validated in V3 or V5).
    if (!ed25519Verify(signerKey, taggedInput(TAG_NEGOTIATION_EVENT, payload), sigBytes)) return fail("E_SIGNATURE");
    ev.usable = true;
    ev.established = true;
  }

  // V9: each usable event of a `did:warded` actor, in ascending `event_id`
  // order. A note makes the event unestablished: still usable (G1), never
  // admitted (G2).
  const judgedEvents = events.filter((ev) => ev.usable && isWardedActor(ev.actor)).sort((a, b) => byteCompare(a.id, b.id));
  for (const ev of judgedEvents) {
    const ks = keyLog.keyState(ev.actor, ev.signer, () => seal(TAG_NEGOTIATION_EVENT, ev.payload));
    if (!ks.ok) {
      notes.push(ks.code);
      ev.established = false;
    }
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
  // event_id → inert code, or null if admitted; unestablished events (V9)
  // are neither and never enter this map.
  const admittedMemo = new Map<string, string | null>();
  const admitted = (id: string): boolean => {
    const ev = resolved.get(id)!;
    return ev.established && decide(ev) === null;
  };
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
      // `declare-conflict` has no other check: no body event reference, and
      // admission never depends on its `versions`.
      // 2. body references name admitted proposals in Anc(e)
      if (code === null && ev.kind !== "declare-conflict") {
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
    if (ev.established) decide(ev);
  }
  const admittedEvents = order.filter((ev) => ev.established && admittedMemo.get(ev.id) === null);

  // O1–O3, each embedded bundle in array order. O3 counts every
  // well-formed `propose` and `declare-conflict` (admitted, inert,
  // unestablished, unresolved or unusable); every element of `events` is
  // well-formed here.
  const namedByWellFormed = new Set<string>();
  for (const ev of events) {
    if (ev.kind === "propose") namedByWellFormed.add(str(ev.payload, "agreement")!);
    else if (ev.kind === "declare-conflict") for (const v of ev.payload.get("versions") as string[]) namedByWellFormed.add(v);
  }
  const elements = new Map<string, JsonObject>(); // vid → element
  for (const a of agreementElements) {
    // O1
    if (!isObject(a) || !isObject(a.get("agreement"))) return fail("E_SCHEMA");
    const vid = hashref(TAG_AGREEMENT_VERSION, a.get("agreement") as JsonObject);
    // O2
    if (elements.has(vid)) return fail("E_DUPLICATE_AGREEMENT");
    // O3
    if (!namedByWellFormed.has(vid)) return fail("E_UNREFERENCED_AGREEMENT");
    elements.set(vid, a);
  }
  const structures = new Map<string, Structure>(); // memoized Structure(V)
  const structure = (v: string): Structure => {
    let s = structures.get(v);
    if (s === undefined) {
      const a = elements.get(v);
      s = a === undefined ? NO_STRUCTURE : structureOf(a, v);
      structures.set(v, s);
    }
    return s;
  };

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
      results.set(v, resultToPlain(runBundle(serialize(a), at, history)));
    }
  }

  // O5: subjects, read for their structure only (never run through
  // RFC-0004); no fail and no note.
  const admittedDeclarations = admittedEvents.filter((ev) => ev.kind === "declare-conflict");
  const subjectIds = sortedUnique(admittedDeclarations.flatMap((ev) => ev.payload.get("versions") as string[]));
  for (const v of subjectIds) structure(v);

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
  const subjectSet = new Set(subjectIds);
  const ignored = sortedUnique([...elements.keys()].filter((vid) => !candidateSet.has(vid) && !subjectSet.has(vid)));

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
    // `participants`, `version`, `agreement_id` and `amends_origin` come
    // from Structure(V), never from `result` (§10.1).
    const st = structure(v);
    const participants = st.participants;
    const amendsOrigin =
      st.agreementId !== null && [...(st.lineage ?? []), st.agreementId].some((x) => origin.has(x));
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
      version: st.version,
      agreement_id: st.agreementId,
      amends_origin: amendsOrigin,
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

  // Z5: one conflict per distinct key, sorted element-wise (§10.4).
  // InForce(V): a candidate whose result is VALID and WITHIN_VALIDITY.
  const inForce = (v: string): boolean => {
    if (!candidateSet.has(v)) return false;
    const r = results.get(v);
    return r !== undefined && r !== null && r.verdict === "VALID" && r.window === "WITHIN_VALIDITY";
  };
  // `later_versions` of each version S: the candidates and subjects W
  // (never ignored elements), in ascending order, whose Structure lineage
  // contains S. Only embedded elements have a lineage, so this index is
  // built once instead of scanning every candidate and subject for each
  // subject of each key.
  const laterVersions = new Map<string, string[]>();
  for (const W of sortedUnique([...candidateIds, ...subjectIds])) {
    for (const S of structure(W).lineage ?? []) {
      const list = laterVersions.get(S);
      if (list === undefined) laterVersions.set(S, [W]);
      else list.push(W);
    }
  }
  const keys: string[][] = [];
  for (const ev of admittedDeclarations) {
    const k = ev.payload.get("versions") as string[];
    if (!keys.some((x) => sameKey(x, k))) keys.push(k);
  }
  keys.sort(compareKeys);
  const conflicts: Conflict[] = keys.map((K) => {
    const declarations = admittedDeclarations.filter((ev) => sameKey(ev.payload.get("versions") as string[], K));
    const subjects: ConflictSubject[] = K.map((S) => ({
      version_id: S,
      agreement_id: structure(S).agreementId,
      later_versions: [...(laterVersions.get(S) ?? [])],
    }));
    let affected: string[] | null = [];
    for (const S of K) {
      const ps = structure(S).participants;
      if (ps === null) {
        affected = null;
        break;
      }
      affected.push(...ps);
    }
    if (affected !== null) affected = sortedUnique(affected);
    const resolutions: ConflictResolution[] = [];
    // A resolution candidate R: participants(R) not null, its agreement
    // labelled `SPEC` (Structure gives `resolves` only then) and a `resolves`
    // whose `versions` equal K (§10.4.2).
    for (const R of candidateIds) {
      const st = structure(R);
      if (st.participants === null || st.resolves === null || !sameKey(st.resolves.versions, K)) continue;
      const rParticipants = new Set(st.participants);
      const missingAffected = affected === null ? null : affected.filter((x) => !rParticipants.has(x));
      const missingInstruments = (st.resolves.instruments ?? []).filter(
        (I) =>
          !inForce(I) ||
          (st.resolves!.outcome === "amendment" && !K.some((k) => structure(I).lineage?.includes(k) ?? false)),
      );
      resolutions.push({
        version_id: R,
        outcome: st.resolves.outcome,
        missing_affected: missingAffected,
        missing_instruments: missingInstruments,
        effective:
          affected !== null &&
          missingAffected !== null &&
          missingAffected.length === 0 &&
          missingInstruments.length === 0 &&
          inForce(R),
      });
    }
    return {
      versions: K,
      subjects,
      declarations: sortedUnique(declarations.map((ev) => ev.id)),
      declared_by: sortedUnique(declarations.map((ev) => ev.actor)),
      affected,
      resolutions,
      status: resolutions.some((r) => r.effective) ? "RESOLVED" : "UNRESOLVED",
    };
  });

  // `key_revocation` over the actors of the established events (RFC-0002
  // §9.4): "unchecked" if there is one and every such actor is a
  // `did:warded`, witnessed or not; never "fresh", since the withholding of
  // key events from the outer record is not bounded (§11.2).
  const established = events.filter((ev) => ev.established);
  const keyRevocation =
    established.length > 0 && established.every((ev) => isWardedActor(ev.actor)) ? "unchecked" : "unsupported";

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
    conflicts,
    key_revocation: keyRevocation,
    identities: keyLog.judgedReports(),
    key_basis: keyLog.keyBasis(),
    key_snapshots: keyLog.judgedSnapshots(),
    conflict_check: "declared",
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
            version: c.version,
            agreement_id: c.agreement_id,
            amends_origin: c.amends_origin,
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
    conflicts:
      r.conflicts === null
        ? null
        : r.conflicts.map((c) => ({
            versions: c.versions,
            subjects: c.subjects.map((s) => ({
              version_id: s.version_id,
              agreement_id: s.agreement_id,
              later_versions: s.later_versions,
            })),
            declarations: c.declarations,
            declared_by: c.declared_by,
            affected: c.affected,
            resolutions: c.resolutions.map((x) => ({
              version_id: x.version_id,
              outcome: x.outcome,
              missing_affected: x.missing_affected,
              missing_instruments: x.missing_instruments,
              effective: x.effective,
            })),
            status: c.status,
          })),
    key_revocation: r.key_revocation,
    identities: r.identities === null ? null : r.identities.map(reportToPlain),
    key_basis: r.key_basis === null ? null : r.key_basis.map(basisToPlain),
    key_snapshots: r.key_snapshots,
    conflict_check: r.conflict_check,
    time: r.time,
  });
}
