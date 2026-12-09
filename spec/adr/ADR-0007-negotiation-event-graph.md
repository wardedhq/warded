# ADR-0007 — Negotiation as a signed event graph (M3)

- Status: Accepted (2026-12-08, maintainer decisions D1–D6 below; specified
  in RFC-0005, `warded/0.4`)
- License of this document: CC-BY-4.0
- Handoff §18 questions addressed: 6 (exact semantics of partial
  agreements) and 7 (concurrency and optimistic version control), for M3.
  Question 9 (conflict detection boundaries) is deferred to M4; questions
  11 and 12 (durable delegated consent) stay with the evidence work.
- Related: RFC-0004 (agreements), RFC-0003 and ADR-0005 (delegation,
  retroactive revocation), ADR-0006 (resource capabilities, M5)

## Context

M3 must let independent actors negotiate new cooperation without a central
server (handoff §6–§8, §12 steps 2–9): open a negotiation, propose, invite a
new participant, let that participant check the proposal and accept
participation, and end with a new agreement (`AGR-002`) that every verifier
recognizes, while the original agreement (`AGR-001`) stays unchanged. Three
handoff decisions are fixed: agreements are independent (A), admission is
open but consent-based (B), conflicts are explicit (C, M4).

Constraints inherited from M1 and M2:

- verification is offline and deterministic: bytes plus `at`, no clock, no
  network, no registry; Go and TypeScript must agree byte for byte;
- INVALID depends only on the bytes and is permanent for those bytes
  (adding or fixing data yields a different bundle); anything not
  understood fails closed;
- an agreement is created only by its participants' RFC-0004 consents;
  delegated consent is retroactively revocable (ADR-0005);
- the negotiation is a multi-writer record: members, outsiders and
  assemblers can all add or withhold events, so no single party can be
  trusted to order or complete it.

## Decision

1. **Signed event graph.** A negotiation is identified by the hash of an
   unsigned genesis (`warded/v1/negotiation-id`). Each event is a closed
   object signed by its actor (`warded/v1/negotiation-event`), identified
   by the hash of its payload (`warded/v1/negotiation-event-id`), and names
   its causal parents in a sorted `prev`. Five kinds: `join`, `propose`,
   `invite`, `reject`, `withdraw`. The negotiation bundle carries the
   genesis, the events and the RFC-0004 bundles of proposed agreements.
2. **Positive causal rules only.** Every admission rule requires something
   to exist among the admitted ancestors of an event ("the actor has an
   admitted join", "the referenced proposal is an admitted ancestor"). No
   rule forbids something from having happened before, because authors
   choose their own parents and could evade any negative rule. Hence no
   per-author sequence numbers, no leave, conclude or seal events, and no
   "latest response" semantics.
3. **Inert events.** An authentic, well-formed event that breaks a
   negotiation rule is listed in `inert` with a code and contributes
   nothing; it does not change the verdict and does not affect descendants
   unless they reference it in their body (D1). INVALID is reserved for
   defective bytes, which include a schema violation in a signed event.
4. **Consent is the only binding act.** There is no accept event. A
   candidate agreement is accepted exactly when its own embedded RFC-0004
   bundle is VALID; the negotiation never filters, orders or selects
   consents (D2).
5. **Candidates keyed by `version_id`.** Every distinct version named by an
   admitted proposal is one candidate, whoever proposed it and however many
   times. Each candidate reports its proposers, counters, participants,
   participants not admitted, rejections, withdrawal, a status (ACCEPTED,
   UNATTRIBUTED, WITHDRAWN, REJECTED, PENDING, first match wins) and the
   RFC-0004 result verbatim.
6. **Outer verdict independent of inner results.** The negotiation verdict
   (VALID / INVALID / INDETERMINATE) depends only on the negotiation bundle
   bytes. An embedded result that is INVALID (for example after a
   retroactive revocation) changes only that candidate's status (NEG-008).
7. **Derived, non-terminal state.** OPEN, UNDER_DISCUSSION,
   PARTIALLY_RESOLVED, RESOLVED, NO_AGREEMENT, computed over the event set
   held, exhaustive and mutually exclusive (D6).
8. **Admission policy `member-invite`.** Any member may invite; a
   non-founder becomes a member only through its own join citing an
   admitted invitation addressed to it; founders join without invitation.
   Attribution (ACCEPTED rather than UNATTRIBUTED) requires every
   participant of the candidate to be a member; agreements declared as
   origin cannot be proposed (D4).
9. **Explicit limits in every result.** `key_revocation: "unsupported"`,
   `conflict_check: "unsupported"`, `time: "declared"`.
10. **Version.** Every object moves to `warded/0.4`; RFC-0004 and RFC-0003
    schemas are unchanged apart from `spec` (D3).

## Alternatives considered

Three complete designs were written independently, then challenged
adversarially by two reviewers. The adopted design is based on the first,
which scored best (6.5 and 7 out of 10), with grafts from the other two and
a fix or an explicit deferral for every fatal or serious challenge.

| Design | Summary | Why not adopted as is |
|---|---|---|
| **Minimal** (base of the decision) | Signed events, member-invite admission, embedded RFC-0004 bundles, one proposer per version | Fatal flaws, both fixed: (1) any embedded INVALID result made the whole negotiation INVALID, so a retroactive revocation (§12 step 12) erased every outcome, including an unrelated self-signed agreement (NEG-008); fixed by decision 6. (2) A second `propose` of the same version was `E_DUPLICATE_PROPOSAL`, so any member could poison the record or, by withholding the original, become the recorded proposer; fixed by decision 5. Serious issues also fixed: rule-breaking events poisoned the record (decision 3), agreements could be smuggled when the inner run halted (RFC-0005 O1–O3), "usable" and "resolved" were mixed up (RFC-0005 §8), an invite `role` check could turn INDETERMINATE into INVALID once content arrived (the member was removed). |
| **Full graph** | Event graph with negative gates (leave, conclude, invite withdrawal, unanimous approval of admissions), consents carried in `respond` events, selection of one consent per participant | Fatal: (1) gates whose parents the author chooses bind only honest authors: an author can cite parents that exclude a leave, a conclusion, a veto or an approval, so withdraw, leave, conclude and unanimous approval are advisory; (2) consent selection by hash tie-break is grindable: a member can make its bogus delegated consent sort first and make a valid agreement fail; (3) filtering consents by negotiation causality lets the negotiation report "not accepted" while a plain RFC-0004 bundle of the same consents is VALID, contradicting Decision A. Grafted: inert events, candidates keyed by `version_id`, embedded results verbatim, verification of the canonical re-serialization, sorted `prev`, permutation vectors. |
| **Security-first** | Per-author sequence chains, equivocation as INVALID, a final `seal` event giving terminal states, nested INVALID propagating | Fatal: (1) the seal is a liveness trap: after one member seals, any other member's later event can never be covered, so terminal states become unreachable forever, also through honest concurrency; (2) equivocation as INVALID and propagated nested INVALID give any member, or a revoker, a kill switch on the shared record; (3) the state rules overlapped and were not exhaustive, so two implementations would disagree. Grafted: the `conflict_check` and `time` markers, the ACCEPTED / UNATTRIBUTED split, the circumvention vector (delegation scoped to AGR-001 used for AGR-002), the threat table, version-1-only drafts and reserved M4 kind names. |

Other options rejected along the way: a total order, sequencer or lock
(requires a trusted party; the state is a pure function of the event set
instead); per-author chains as proof of equivocation (unnecessary while no
rule is negative; deferred); an `E_UNSUPPORTED_EVENT_KIND` note for unknown
kinds (new kinds arrive under a new `spec`, so B1 halts first; an unknown
kind is `E_SCHEMA`); `E_NEG_*` code prefixes (codes stay unprefixed, as in
RFC-0004).

## Maintainer decisions

Taken on 2026-12-08. Every decision follows the recommended option.

- **D1 — Authentic events that break a negotiation rule: (A) inert per
  event.** The event is listed in `inert` with a code, contributes nothing
  to the state, and the verdict is unaffected; descendants are affected only
  if their body references it. Rejected: (B) the whole record becomes
  INVALID, as RFC-0004 bundle poisoning, with assemblers dropping bad
  events: any member could kill the record, and dropping an event orphans
  its honest descendants; (C) inert, and every descendant rejected too: a
  malicious head could orphan every honest event that cites it.
- **D2 — Acceptance and partial agreements (Q6): (A) only unanimous
  RFC-0004 consent to a proposed version binds.** There is no accept event.
  A partial agreement is an independent agreement among a subset of the
  members, produced by its own proposal. RFC-0004 is unchanged apart from
  `spec`. Rejected: (B) a non-binding accept or intent event besides the
  consent: needs rules for an intent that contradicts the consent, which
  proved ambiguous; (C) threshold or k-of-n consent rules inside one
  agreement: changes what VALID means in RFC-0004 and risks binding parties
  to a cooperation other than the one they signed (NEG-009).
- **D3 — Protocol version: (A) every object moves to `warded/0.4`.**
  Agreement, consent, delegation and status schemas are unchanged apart
  from `spec`; every M2 vector is re-minted. The gateway is untouched (it
  does not reference the protocol `spec` string). Rejected: (B) negotiation
  objects on `warded/0.4` while embedded bundles stay on `warded/0.3`: each
  verifier would support a set of values, a new divergence risk; (C) a
  separate layer version such as `warded-negotiation/0.1`: a two-axis
  compatibility matrix from the first negotiation milestone.
- **D4 — Attribution: (A) a VALID candidate is ACCEPTED iff every
  participant has an admitted join anywhere in the set; proposals of
  agreements listed in `genesis.origin` are inert (`E_ORIGIN_PROPOSED`).**
  Otherwise it is UNATTRIBUTED. Documented limit: an older VALID agreement
  not declared as origin can still be re-proposed and attributed;
  attribution means "proposed and admitted here". Rejected for M3, kept as
  an M4 candidate: (B) per-version binding, each non-founder participant's
  join coming through an invite that names a proposal of this exact
  version (strongest, but every counter-proposal needs new invites and
  joins). Rejected: (C) no admission gate, consent alone counting: admission
  would be decorative and §12's "Charlie is invited and accepts" would not
  be verifiable.
- **D5 — Agents and negotiation events: (A) self-signed events only in
  M3** (`signature.key` equals `actor`). Agents act for principals only
  through RFC-0004 delegated consent, scoped `agreements: [V]` once the
  draft exists. Negotiation events are non-binding, so delegating them
  protects nothing in M3. Rejected for M3: (B) an optional `authority` on
  events with a new action, reusing VerifyChain under the existing
  caveats: RFC-0003 has no caveat that limits authority to one negotiation,
  which reopens circumvention; (C) B plus a new `negotiations` caveat: the
  right long-term shape, but it changes RFC-0003 and its vectors. C is the
  first M3.1 / M4 item, with its own ADR.
- **D6 — Finality: (A) derived states only** (OPEN, UNDER_DISCUSSION,
  PARTIALLY_RESOLVED, RESOLVED, NO_AGREEMENT), relative to the event set,
  none terminal; withholding stays undetectable offline. Rejected for M3:
  (B) a re-sealable unanimous attestation over `heads` giving a SEALED flag:
  detects divergent views but costs liveness and adds surface; designed
  with the M4 conflict work; (C) report-only expiry evaluated at `at`: no
  protection while `signed_at` is a declaration (AN-007).

## Clarifications made while specifying

The synthesized design left a few points open. RFC-0005 resolves each one
in the more conservative direction:

- **Candidate `agreement_id`** is copied from the embedded RFC-0004 result
  and is `null` whenever RFC-0004 did not compute it (INVALID or halted
  inner run, missing content), instead of being asserted equal to
  `version_id`: a version that is not version 1 has no derivable
  `agreement_id` in `warded/0.4`. *Superseded in `warded/0.5` by
  ADR-0008: the candidate `agreement_id` is read from the agreement bytes
  and lineage (RFC-0005 §9.8.1), whatever the inner verdict.*
- **`participants` and `unadmitted`** are read from the agreement object
  of the embedded element whenever it passes RFC-0004 A1–A5, checked on
  the agreement alone; they are `null` only when the content is absent or
  the agreement itself fails those steps. They do not depend on the inner
  verdict, so a junk consent, delegation or status added to a candidate's
  bundle (RFC-0004 §13 poisoning), or a retroactive revocation, cannot hide
  a participant's recorded rejection (NEG-011).
  An earlier draft of RFC-0005 read them only from inner runs with a
  non-null `version_id`, which let anyone turn REJECTED into PENDING
  without signing anything; that rule was replaced after review (see
  "Maintainer decisions after review").
- **O3 uses "well-formed"**: since any failure in V1–V5 stops the
  algorithm, every event reaching O3 is well-formed; an embedded bundle
  passes O3 if any `propose` element names it, whether admitted, inert,
  unresolved or unusable, so INVALID never depends on admission. Because an
  inert `propose` (for example an outsider's) is enough, bytes can ride
  along in a VALID record; they are never verified, and their `vid`s are
  reported in a result field `ignored_agreements`, so smuggling is visible
  rather than silent. INVALID `E_UNREFERENCED_AGREEMENT` is permanent for
  the bytes but curable by adding a `propose`: like every INVALID, it is a
  judgement on one byte string, not on the negotiation.
- **`Anc(e)` follows `prev` through inert events.** An inert event never
  satisfies "an admitted X in `Anc(e)`", but events reachable only through
  it stay in `Anc(e)`, so a member's event whose only parent is an inert
  outsider event built on the member's join is admitted (D1: descendants
  are affected only by body references).
- **Assembly and client rules.** Assemblers deduplicate events by
  `event_id` keeping a copy whose signature verifies, since `event_id` does
  not cover the signature. Clients never build on a proposal whose content
  they do not hold, so a proposal whose content is never published has no
  honest descendants and can be dropped.
- **Body references must be causal ancestors.** Only `prev` drives
  resolution and `E_EVENT_MISSING`. A body reference (`invite`, `counters`,
  `proposal`) to an event that is present but not reachable through `prev`
  makes the event inert (`E_NOT_INVITED` or `E_CAUSALITY`), never
  INDETERMINATE.
- **A founder's join that carries an invite is inert** (`E_NOT_INVITED`),
  rather than admitted with the invite ignored.
- **`heads`** is computed over resolved events, inert ones included: it
  describes the set held, not the admitted state.
- **The admission policy** is checked in two steps, as RFC-0004 does for
  `consent.rule`: its pattern at N1 (`E_SCHEMA`), its supported value at N5
  (halt, because no event can be evaluated under an unknown policy).
- **Reserved kind names** are limited to the two named by the design,
  `declare-conflict` and `resolve`.
- **Depth.** An element of `agreements` whose own depth exceeds 30 makes
  the whole negotiation bundle `E_DEPTH`, even when, verified alone, it
  would halt at RFC-0004 B1 (another `spec`) and be INDETERMINATE. Every
  schema-conforming `warded/0.4` bundle has depth at most 5 and is
  unaffected (RFC-0005 §7.3).
- **Origin check and amendments.** `E_ORIGIN_PROPOSED` compares a proposed
  `version_id` with `origin` `agreement_id`s, which is sound only while
  every version other than 1 halts at RFC-0004 A6. M4 must compare the
  candidate's `agreement_id` instead when it lifts A6 (RFC-0005 §12.4).
  *Superseded by ADR-0008, decision D5 (`warded/0.5`): the check stays a
  hash comparison of the proposed `version_id`, and amendments of an
  origin agreement are flagged `amends_origin`.*

## Maintainer decisions after review (2026-12-08)

Review of the first RFC-0005 draft raised five points that D1–D6 did not
settle. The maintainer decided them as follows.

- **R1. `participants` from the agreement bytes: adopted.** A candidate's
  `participants` and `unadmitted` come from `a.agreement` whenever it
  passes RFC-0004 A1–A5 on its own, whatever the inner verdict. Rejected:
  `null` unless the inner run computed a `version_id` (the first draft),
  which let bundle poisoning or a revocation hide a REJECTED candidate.
- **R2. `ignored_agreements` and `E_UNREFERENCED_AGREEMENT`: adopted.**
  Elements named only by non-admitted proposes are reported in
  `ignored_agreements` and never verified; an element that no well-formed
  `propose` names stays INVALID. Rejected: (a) dropping
  `E_UNREFERENCED_AGREEMENT` so the result is monotone under removal of
  events; (b) requiring a non-inert `propose` in O3, which would turn
  INDETERMINATE into INVALID when the ancestors of an unresolved `propose`
  arrive and it proves inert.
- **R3. Missing content stays an outer INDETERMINATE note.** A member that
  proposes content it never publishes keeps the record INDETERMINATE; this
  is consistent with `E_EVENT_MISSING`, and the client rule (no honest
  descendants of a proposal whose content one does not hold) lets an
  assembler drop the proposal (RFC-0005 §7.2, §17). Rejected: a
  per-candidate condition, which would weaken what outer VALID asserts.
- **R4. Status precedence unchanged.** UNATTRIBUTED precedes WITHDRAWN and
  REJECTED and counts as open-like: an agreement that exists (inner VALID)
  is never reported as rejected or withdrawn. Members can therefore keep
  the state from RESOLVED or NO_AGREEMENT; since no state is terminal
  (D6), this is documented as state pinning (RFC-0005 §17). Rejected:
  moving WITHDRAWN/REJECTED ahead of UNATTRIBUTED, or redefining the state
  partition.
- **R5. Self-invite is inert, not a schema error.** An `invite` whose
  `invitee` equals its `actor` is inert `E_SELF_INVITE` at G2, in line
  with D1: INVALID stays reserved for defects of the bytes. Rejected:
  `E_SCHEMA` (the first draft).

## Consequences

- RFC-0005 specifies the objects, the validation order (P1, B1–B2, N1–N5,
  V1–V8, G1, G2, O1–O4, Z1–Z4), the result object and the codes. RFC-0006
  registers two hash tags and one signature tag. RFC-0002, RFC-0003 and
  RFC-0004 move to `warded/0.4` with unchanged schemas; `warded/0.3`
  bundles halt with `E_UNSUPPORTED_SPEC` (RFC-0004 §14.3).
- The RFC-0004 entry point is reused unchanged on the canonical
  re-serialization of each embedded bundle; no refactoring of the existing
  verifiers is needed to embed them.
- A new `VerifyNegotiation` entry point and a `negotiation/` vector
  category; every `agreement/` vector is re-minted under `warded/0.4`.
- Consumers must read per-candidate status: a VALID negotiation is not an
  accepted agreement, not a complete record and not conflict-free.
- Agents do not appear in the negotiation record in M3; "autonomous"
  negotiation by agents waits for D5 (C).
- Delegated consents inside a negotiation keep the retroactive revocation
  of ADR-0005; the result shows it per candidate. Consent receipts remain
  evidence work.
- Revisiting any decision above after release requires a new `spec` value.
