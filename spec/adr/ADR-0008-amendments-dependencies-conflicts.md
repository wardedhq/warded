# ADR-0008 — Amendments, dependencies and conflicts (M4)

- Status: Accepted (2026-12-08, maintainer decisions D1–D6 and
  confirmations 1–7 below; specified in RFC-0004, RFC-0005 and RFC-0003,
  `warded/0.5`)
- Follow-up (2026-12-10): ADR-0011 (`warded/0.8`) discharges the debt of
  decision D4 for agreements (carry-forward amendments over a continuity
  set); nothing else decided here changes.
- License of this document: CC-BY-4.0
- Handoff §18 questions addressed: 4 (agreement identifier derivation, for
  versions 2 and later), 8 (dependency invalidation semantics: declaration
  only, evaluation deferred) and 9 (conflict detection boundaries: declared
  conflicts only). Question 7 (concurrency and optimistic version
  control) is touched but not answered: amendments may fork, no optimistic
  version check exists, and supersession is not evaluated (`supersession:
  "unchecked"`, D1). Question 6 (partial agreements) is unchanged from
  ADR-0007.
- Related: RFC-0004 (agreements, amendments, `depends_on`, `resolves`),
  RFC-0005 (negotiation, `declare-conflict`, conflicts), RFC-0003
  (delegation scope), ADR-0005 (retroactive revocation), ADR-0007
  (negotiation event graph and its decisions D1–D6, R1–R5)

## Context

M4 must deliver, without a central server and with offline, deterministic
verification (handoff §6.3, §9, §12 steps 10–11, EPIC 4):

- **explicit functional dependencies** between agreements (Decision A,
  AN-002);
- **explicit conflicts** between agreements, never resolved by unilateral
  modification, resolved only with the explicit consent of the actors whose
  rights or obligations are affected, with the possible outcomes limited
  exception, amendment, new replacement agreement, suspension, termination
  and unresolved conflict (Decision C, AN-004, AN-005, NEG-011);
- **amendments**: agreement versions 2 and later, as new immutable
  versions (AN-006, NEG-006), the AGREEMENT_AMENDMENT outcome;
- the MVP steps 10 ("a conflict with another agreement is declared") and
  11 ("the affected actors explicitly approve or reject its resolution").

The maintainer fixed the scope: dependencies, conflicts, resolution with the
consent of the affected actors, and amendments. Out of scope: agent-signed
negotiation events (M3.1), sealing and closure, leave and expiry, and
lifecycle (EPIC 5).

Constraints inherited from M1–M3:

- verification is a pure function of bytes and `at`; INVALID depends only on
  the bytes; anything not understood fails closed; Go and TypeScript must
  agree byte for byte;
- an agreement exists only through its participants' RFC-0004 consents;
  delegated consent is retroactively revocable (ADR-0005);
- negotiation admission is a function of hashes, rules are positive and
  causal, rule-breaking events are inert, and inner results never become
  the outer verdict (ADR-0007);
- `warded/0.4` left two hooks: the reserved kinds `declare-conflict` and
  `resolve` (RFC-0005 §6.5), and a written requirement that M4 compare a
  candidate's `agreement_id` with `genesis.origin` (RFC-0005 §12.4 item 2
  in `warded/0.4`).

## Decision

1. **No new object family, bundle type, entry point or domain tag.** M4
   adds three things on existing objects: agreement versions ≥ 2 with a
   hash-linked `lineage`; two new agreement members, `depends_on` and
   `resolves`; and the RFC-0005 kind `declare-conflict`. No RFC-0007 is
   created: amendments and declarations are RFC-0004 objects, conflicts are
   negotiation events.
2. **Amendments (D1).** `version` is an integer from 1 to 32. A version
   n ≥ 2 names its predecessor's `version_id` in `base` and travels with a
   bundle `lineage` holding the agreement objects of versions 1 to n − 1,
   without consents. RFC-0004 step A7 checks the count, each element
   (A1–A5 on its own), the hash links, and that no actor of an earlier
   version is removed; `agreement_id` is the `version_id` of version 1.
   Consent to version n by its own participants (unanimous, unchanged)
   suffices; earlier versions need not be shown accepted.
3. **Exact-version delegation scope (D2).** The RFC-0003 `agreements`
   caveat is matched against `version_id`; a delegated consent to an
   agreement with `base` or `resolves` needs an `agreements` caveat on the
   root of its chain, which the principal signs, so that every link
   (the leaf included) lists that `version_id` (see "D2 as specified"
   below).
4. **Conflicts (D3).** Any member may sign a `declare-conflict` naming 2–16
   versions (sorted; the key). A resolution is an ordinary candidate whose
   agreement declares `resolves` with `versions` equal to the key, an
   `outcome` label, and optional `instruments`. A conflict is RESOLVED when
   one resolution is effective: its participants include every actor of
   every conflicting version, it is in force (inner VALID and within its
   window), and its instruments are in force. Declarations and resolutions
   never change any inner result, candidate status, negotiation state or
   verdict. A subject whose content is absent or fails RFC-0004 A1–A5 adds
   no note: it is reported with `agreement_id: null`, its conflict with
   `affected: null`, and that conflict is never RESOLVED (RFC-0005 O5;
   confirmation 2 below). `resolve` stays reserved and unused.
5. **Dependencies (D6).** `depends_on` is a sorted list of `{agreement,
   version?}` targets, consented as part of the version, echoed in every
   RFC-0004 result, rejected when self-referential, never evaluated
   (`dependency_check: "unsupported"`).
6. **Origin check (D5).** RFC-0005 G2 keeps comparing the proposed
   `version_id` with `genesis.origin`; candidates gain `amends_origin`;
   `origin` may list `version_id`s.
7. **Nothing semantic is detected.** Every derived report is relative to the
   material held and says so: `conflict_check: "declared"`, `supersession:
   "unchecked"`, `dependency_check: "unsupported"`.
8. **Version (D4).** Every object moves to `warded/0.5`, the single value a
   `warded/0.5` verifier supports.

## Alternatives considered

Three complete designs were written independently, then challenged
adversarially by two reviewers. The adopted design is based on the first,
which scored best (7 and 7 out of 10, no fatal flaw), with grafts from the
other two and a fix or an explicit deferral for every fatal or serious
challenge.

| Design | Summary | Why not adopted as is |
|---|---|---|
| **Minimal** (base of the decision) | Participant-superset amendments with a lineage of agreement objects; `depends_on` and `resolves` agreement members; `declare-conflict` events; resolution as a candidate agreement | No fatal flaw. Serious issues, all fixed: a counterparties-only delegate could consent to an amendment or to a resolution waiving the principal's rights, and `agreements: [AGR-001]` covered every future version (fixed by D2); resolution keys could go stale after an amendment (`later_versions`); `instruments` were not checked (`missing_instruments`); subject checks were underspecified (one byte-only `Structure()` function); the version cap overlapped two codes (`E_UNSUPPORTED_VERSION` retired); overlapping keys and sorting were ambiguous (exact-key matching, element-wise order); requiring every affected agent to join cost liveness (consent suffices); the 0.4 origin MUST was silently contradicted (D5). |
| **Structural** (scores 6 and 4) | Lifecycle-style graph: ending edges (`replaces`, `terminates`), `current` and `ended` flags, supersession giving NOT_CURRENT, three-valued effective and dependency states (YES / NO / UNKNOWN), structural detection classes, a standalone conflict object and an agreement-set container | Fatal: scope creep into EPIC 5. Ending edges, currency flags and three-valued evaluation are lifecycle semantics under another name; they would freeze Q8 and termination semantics before lifecycle evidence exists, and could later disagree with it. Grafted: `E_LINEAGE_MISSING` as an INDETERMINATE halt keeping `version_id`; a distinct `E_PARTICIPANT_DROPPED`; the `lineage` result key; "in force" (inner VALID and within window) for resolutions and instruments; `origin` listing `version_id`s; optional version pinning of dependency targets. |
| **Security-first** (scores 4 and 4) | Union consent (base and new participants), consented removal of participants, a nested lineage of full bundles each verified ACCEPTED, a standalone signed conflict object with a standing rule | Fatal: (1) retroactive kill switch: verifying every lineage bundle at `at` lets a revocation, or the expiry, of a delegation used in version 1 make version 5 INVALID or INDETERMINATE permanently, a unilateral veto by a former participant (NEG-006, NEG-008); (2) lineage decays with time: any amendment of an agreement that ever used a short-lived agent consent stops verifying; (3) its justification (agreement_id hijack through a fake base) holds only if removal is allowed, which M4 excludes; under the superset rule nested acceptance is unnecessary. Grafted: exact-version delegation scope; the `depends_on` echo in the standalone result; per-resolution uncovered actors (`missing_affected`) and instruments that must be in force; `amends_origin` and the explicit flagging of the RFC-0005 §12.4 contradiction. |

Other options rejected along the way: per-nonce conflict identifiers (a
redeclaration with a new nonce would create a second conflict; the key is
the version set instead); a positive-evidence dependency report (D6
option B, easily misread as "satisfied"); requiring a resolution to be
ACCEPTED rather than VALID (D3 option C); a `resolve` approval event
signed by each affected actor (D3 option D, a second approval channel
that duplicates consent, which ADR-0007 D2 rejected).

## Maintainer decisions

Taken on 2026-12-08. Every decision follows the recommended option.

- **D1 — Amendment model: (A) participant superset plus a lineage of
  agreement objects without consents.** The participants of version n
  include every actor of every earlier version (no removal); `agreement_id`
  is derived from version 1 through the hash-linked lineage; unanimous
  consent to version n suffices, and earlier versions need not be shown
  accepted; forks are not detected (`supersession: "unchecked"`); exit
  through an amendment waits for EPIC 5. It is the only option that is both
  safe against `agreement_id` hijack and immune to retroactive cascades.
  Rejected: (B) union consent, removal with the removed actor's consent,
  and a nested lineage of full bundles each verified ACCEPTED: a revocation
  or expiry in an old version invalidates every later version (retroactive
  kill switch), C3, C4 and R2 change, and the clean-room surface is the
  largest; (C) the new version's participants only, lineage as in A but no
  superset rule: a subset can drop actors and rewrite a shared agreement,
  and a fake intermediate version hijacks the `agreement_id` (NEG-006,
  AN-004); (D) no amendments in M4, replacement agreements with provenance
  only: the maintainer's scope item and AGREEMENT_AMENDMENT are not
  delivered.
- **D2 — Delegated consent to amendments and resolutions: (C) the
  `agreements` caveat matches `version_id` (identical for version 1), and a
  delegated consent to an agreement with `base` or `resolves` requires a
  leaf `agreements` caveat containing that exact `version_id`, otherwise
  `E_SCOPE`.** RFC-0003 changes accordingly (§7.3, C13), with the
  requirement placed on the root of the chain so that re-delegation
  cannot bypass it ("D2 as specified" below). Exact-version
  authority is a bytes-only check, needs no M2 or M3 vector change, and
  matches the M3 practice of scoping a delegation to `[V]` once the draft
  exists; "any future version" delegations become impossible until a
  lineage-wide caveat is designed. Rejected: (A) keep RFC-0003 §7.3 and add
  guidance: a delegate scoped `agreements: [AGR-001]`, or a
  counterparties-only delegate, could consent to an amendment rewriting the
  principal's commitments or to a resolution waiving its rights; (B)
  require a leaf `agreements` caveat containing the `agreement_id`: closes
  the counterparties-only route, but `agreements: [AGR-001]` still covers
  every future amendment; (D) self-signed consents only for amendments and
  resolutions: excludes the agent use case the protocol exists for.
- **D3 — Conflict representation and resolution rule: (A) a
  `declare-conflict` negotiation event (any admitted member, unilateral,
  non-binding, keyed by the sorted version set); the resolution is an
  ordinary candidate agreement with `resolves`, effective iff in force
  (inner VALID, within its window), its participants include the affected
  set (the union of the subjects' participants), and its instruments are in
  force.** The `resolve` kind stays reserved and unused. It reuses consent,
  delegation, `reject` and admission, keeps admission hash-only, and B can
  be added later without changing A's semantics. Rejected: (B) a standalone
  signed `warded.conflict` object with a standing rule, plus a
  `warded.agreement-set` container and a VerifySet entry point:
  declarations would work outside negotiations with no gatekeeping, but at
  two to four new domain tags, a new entry point and a container, about two
  to three times the clean-room surface; (C) as A, but a resolution must be
  ACCEPTED (every participant joined the negotiation): stronger admission
  evidence at the cost of liveness; (D) a `resolve` event signed by each
  affected actor: a second approval channel duplicating consent, which
  ADR-0007 D2 rejected.
- **D4 — `warded/0.4` agreements under `warded/0.5`: (C) every object moves
  to `warded/0.5`, and a cross-spec continuity mechanism must ship before
  1.0.** Lineage elements and conflict subjects must be `warded/0.5`, so a
  `warded/0.4` agreement can be amended or named in a conflict only after
  being re-minted, which gives it new identifiers. One supported value per
  verifier is kept (ADR-0007 D3). Rejected: (A) the same move without
  recording the debt: the problem recurs with every bump and would stay
  implicit; (B) lineage elements and subjects accept `warded/0.4` and
  `warded/0.5` under their own schemas: brings back the compatibility
  matrix ADR-0007 D3 rejected, with rules specified per version.
- **D5 — Origin check versus RFC-0005 §12.4 item 2: (A) G2 check 5 stays a
  hash comparison of the proposed `version_id` with `genesis.origin`;
  candidates gain `amends_origin`; `origin` may list `version_id`s;
  §12.4 is amended explicitly here.** Admission stays content-independent,
  relabelling version 1 is still blocked by hash, and an amendment of an
  origin agreement needs every origin participant's consent. Rejected: (B)
  implement the `warded/0.4` MUST (G2 compares the Structure-derived
  `agreement_id` with `origin`): admission would depend on embedded bytes,
  breaking "admission fixed by hashes", and AGREEMENT_AMENDMENT of the
  origin would be impossible exactly where it belongs; (C) compare at
  candidate level and give such candidates a new non-ACCEPTED status:
  changes the status precedence (ADR-0007 R4) and the state partition.
- **D6 — Dependencies (handoff Q8): (A) declaration only.** `depends_on`
  `[{agreement, version?}]`, consented, echoed in the RFC-0004 result,
  self-reference rejected (`E_DEPENDENCY`), `dependency_check:
  "unsupported"`; evaluation deferred to EPIC 5. Dependency failure needs
  suspension, termination and currency, which do not exist yet; the pin
  keeps that future choice open. Rejected: (B) A plus a positive-evidence
  report (EVIDENCED / NOT_EVIDENCED) against the material present: needs a
  source of target bundles, and the label is easily misread as "satisfied";
  (C) full three-valued evaluation with supersession, endings and
  fixpoints: lifecycle by another name and the highest Go/TypeScript
  divergence risk; (D) a bare list of `agreement_id`s with no pin: later
  evaluation could not tell "these exact bytes" from "this cooperation".

## D2 as specified: the root, not only the leaf

Decision D2 was worded as a requirement on the **leaf** of the chain. A
leaf-only rule can be bypassed by re-delegation: RFC-0003 attenuation lets
a child add an `agreements` caveat when its parent has none. Alice issues
Agent A a root restricted by `counterparties` only, with `delegate: 1`
(legal, and the M2 practice before a draft exists); once an amendment or
a resolution exists, Agent A issues a child to a second key it controls,
listing that version, and signs Alice's consent with it. The chain passes
the shape, attenuation and leaf-scope checks, and the consent counts,
although Alice never saw the bytes: exactly what D2 exists to prevent.

RFC-0003 §7.3 and C13 therefore require the `agreements` caveat on the
**root**, the link the principal signs. With subset attenuation (C12)
every later link then has `agreements`, and the leaf rule makes each list
the `version_id`; the leaf requirement of D2 still holds, and is implied.
This is a strict strengthening that follows D2's stated purpose (the
principal names the exact version); no M2 or M3 vector and no one-link
chain changes. The maintainer confirmed it (confirmation 1 below).

## Amendment of RFC-0005 §12.4 (`warded/0.4`)

`warded/0.4` RFC-0005 §12.4 item 2 said: when amendments lift RFC-0004 A6,
"M4 MUST therefore compare the candidate's `agreement_id`, derived from the
agreement bytes, with `origin`". ADR-0007 repeated it in its
clarifications, and RFC-0005 §17 and §18 announced it.

**That requirement is withdrawn by decision D5.** In `warded/0.5`:

- G2 check 5 compares the proposed `version_id` with `genesis.origin`, as
  in `warded/0.4`. Version 1 of an origin agreement (whose `agreement_id`
  equals its `version_id`) still can never be a candidate.
- A version n ≥ 2 of an origin agreement is admitted as a proposal and
  reported with `amends_origin: true`. It can be ACCEPTED only with the
  consent of every one of its participants, which include every actor of
  the origin agreement (RFC-0004 A7.4).
- A genesis may list exact later `version_id`s in `origin` to make those
  versions unproposable.

RFC-0005 §12.4 is rewritten accordingly, and §17 and §18 no longer
announce the change. An implementation that follows the `warded/0.4` text
of §12.4 item 2 does not conform to `warded/0.5`.

## Other changes recorded

- **`E_UNSUPPORTED_VERSION` is retired.** A `version` outside 1–32 is
  `E_SCHEMA` at RFC-0004 A1; versions 2–32 are verified. Each input has
  one code; a later change of the range needs a new `spec` value, on which
  B1 halts first.
- **RFC-0003 §7.3 scope change** (D2): the `agreements` caveat names
  exact versions. For a version 1 agreement without `resolves` every
  outcome is unchanged.
- **Missing subject content changes no verdict** (confirmation 2 below).
  Unlike an admitted proposal without content (ADR-0007, R3), a
  declaration whose subject content is absent or fails RFC-0004 A1–A5 adds
  no note and has no verdict code: the subject is reported with
  `agreement_id: null`, the conflict with `affected: null`, and the
  conflict can never be RESOLVED. Declarations stay purely non-binding
  (RFC-0005 §1, §6.2, §9.10, §16, §17), an honest declarer naming a
  private agreement need not disclose it for the record to be VALID, and
  no client rule applies to declarations.
- **Candidate `agreement_id`** is read from the bytes of the agreement and
  its `lineage` through `Structure()`, no longer copied from the inner
  result (ADR-0007 clarification superseded), in line with R1: a junk
  consent, delegation or status, or another bundle `spec`, can no longer
  hide which agreement a candidate belongs to. The `lineage` is not
  covered by the `version_id`, so withholding or altering it still makes
  `agreement_id` `null` and `amends_origin` `false`, but only on a
  candidate whose inner result is then not VALID and which cannot be
  ACCEPTED (RFC-0005 §10.1, §17 lineage poisoning).

## Clarifications made while specifying

The synthesized design left some points open. The RFCs resolve each one in
the more conservative direction:

- **`Structure()`** (RFC-0005 §9.8.1) is the single byte-only function
  used for candidates and subjects alike: `participants` and `version`
  when the agreement passes RFC-0004 A1–A5 (with `spec` `"warded/0.5"`);
  `lineage` and `agreement_id` when, in addition, the element's `lineage`
  is absent or an array of at most 31 elements and RFC-0004 A7.1–A7.5 pass
  with no fail and no halt. It never reads consents, delegations, statuses,
  the bundle `spec` or `at`. All four values are `null` when no element
  exists for the version.
- **Element-wise sorting.** Conflict keys are compared element by element
  in byte order, a proper prefix first; never by concatenation (RFC-0005
  §4).
- **Exact-key matching.** A resolution belongs to a conflict only if its
  `resolves.versions` equals the key exactly; subset and superset keys are
  different conflicts.
- **InForce(V)** holds iff `V` is a candidate with a non-null result whose
  verdict is VALID and whose `window` is WITHIN_VALIDITY. An instrument
  that is not a candidate of this negotiation is never in force here.
- **Resolution entries** are listed only for candidates whose agreement
  passes RFC-0004 A1–A5 (`participants` not `null`), so that `resolves` is
  read only from a schema-valid agreement; a candidate whose agreement
  fails A1–A5 cannot be a resolution.
- **`amends_origin`** is `false` when the candidate's `agreement_id` is
  `null`, that is, unless the agreement passes RFC-0004 A1–A5 and A7.1–A7.5
  (including the self-dependency check of A7.5) pass on it and its
  lineage: absent content, an A1–A5 failure, a missing, extra or defective
  lineage, a `lineage` that is not an array of at most 31 elements, or a
  self-dependent `depends_on`.
- **`amends_origin` flags later versions only.** If `origin` lists only
  the `version_id` of a version n ≥ 2, the earlier versions of that
  agreement can be proposed and are reported with `amends_origin: false`.
  RFC-0005 §12.4 adds an authoring rule that verifiers cannot check: a
  genesis that lists any version of an agreement SHOULD also list its
  `agreement_id`.
- **Dependency pairs** are not checked for consistency: a pinned `version`
  that belongs to another agreement than the entry's `agreement` is
  echoed as it is; consumers MUST check the pin before relying on it
  (RFC-0004 §10.3). The self-dependency rule already rejects an entry
  whose `agreement` is the agreement's own `agreement_id` or whose
  `version` is in its lineage, whatever the other member says, so no
  extension of A7.5 was needed.
- **Outcome labels.** `instruments` is optional for every outcome, so a
  resolution with the outcome `"amendment"` or `"replacement"` and no
  instruments is effective on consent and force alone; the label is
  checked only through the instruments listed (RFC-0005 §10.4.3).
  Confirmed by the maintainer (confirmation 4 below).
- **Instruments are ordinary agreements**: their own consents need no
  exact-version scope (a replacement agreement can be consented by a
  `counterparties`-only delegate); the exact-version consent of every
  affected actor to the resolution names each instrument by hash
  (RFC-0003 §12, RFC-0005 §10.4.3).
- **`later_versions`** is computed over candidates and subjects only (not
  over `ignored_agreements`), from their `Structure()` lineage; a `null`
  lineage contains nothing. For the `"amendment"` instrument check, a
  `null` lineage likewise contains no key version.
- **`missing_instruments`** keeps the ascending order of
  `resolves.instruments`; `missing_affected` keeps the order of `affected`.
- **Subjects are never verified.** A subject that is also a candidate is
  run once, as a candidate. An element that is neither a candidate nor a
  subject is listed in `ignored_agreements`.
- **Note order.** O5 adds no notes, so the order of notes is that of
  `warded/0.4` (V6, G1, O4); every note of one step carries one code, so
  the first note does not depend on array order.
- **A7 details.** Each lineage element is checked completely (A1 to A5,
  then its `version`) before the next. Self-dependency (`E_DEPENDENCY`) is
  checked for the agreement being verified only; the `depends_on`,
  `resolves` and `origin` of lineage elements are checked for syntax only.
  A7.4 compares actor sets: roles may change between versions. B2 checks
  only that `lineage` is an array of at most 31 elements; a lineage shorter
  than required halts at A7.1 before its elements are inspected, so a
  halted result does not assert their validity (as for every halt).
- **Result keys.** On `E_LINEAGE_MISSING`, `version_id` is set and
  `agreement_id`, `lineage`, `depends_on`, `state`, `missing_consents`,
  `window`, `delegation_revocation` and `authority` are `null`. `depends_on`
  is echoed exactly as in the agreement bytes, `[]` when absent.
- **`resolves` is unconstrained against the agreement's own lineage.** No
  rule forbids an amendment from also declaring `resolves`; it is then
  evaluated as any resolution. No rule was added beyond the design.
- **Reserved name.** The retired code `E_UNSUPPORTED_VERSION` MUST NOT be
  reused with another meaning, and the reserved kind `resolve` MUST NOT be
  given a meaning other than conflict resolution, restating the
  `warded/0.4` reservation now that `declare-conflict` is defined.
- **Delegation caveat entries** stay plain `hashref` values: a verifier
  does not check that they are `version_id`s; a value that is not the
  consented version's `version_id` simply does not match.

## Maintainer confirmations (2026-12-08)

The adversarial review of the written specification raised seven points
on which the texts had taken a provisional position. The maintainer
confirmed each on 2026-12-08, with the recommended option; the
alternatives are kept for the record.

1. **D2 on the root: (A).** The root of the chain must carry the exact
   `agreements` caveat, hence every link (RFC-0003 §7.3, "D2 as specified"
   above). Rejected: (B) the literal leaf-only rule, bypassable by
   re-delegation from a `counterparties`-only root; (C) additionally
   allowing only one-link chains for amendments and resolutions, which
   closes the same hole but forbids legitimate sub-delegation under an
   exact root.
2. **Missing conflict subject content: (B), no note.** A declaration whose
   subject content is absent, or whose subject fails RFC-0004 A1–A5, adds
   no note: the subject is reported with `agreement_id: null` and the
   conflict with `affected: null`, so it can never be RESOLVED, and the
   verdict is unaffected (VALID if nothing else). O5 still computes the
   subjects. The verdict code that the review had added for this case,
   and the client rule of RFC-0005 §7.2 that existed for it, are removed.
   This keeps declarations purely non-binding, needs no disclosure of a
   private subject, and removes a client MUST; `affected: null` already
   makes explicit that a conflict was not computed from present content.
   Rejected: (A) keep an O5 note making the record INDETERMINATE (the R3
   precedent of ADR-0007), which let one member's declaration keep the
   record from being established until an assembler dropped it.
3. **Stale keys: (A).** `affected` is the union of the participants of
   the exact key versions (D3); RESOLVED covers those versions only, and
   consumers MUST NOT read it as resolving the agreements as a whole
   (RFC-0005 §10.4.4). Rejected: (B) include in `affected` the
   participants of every later version present in the material; (C) make
   a resolution ineffective while any subject has `later_versions`. Both
   depend on which later versions are presented, so a holder can withhold
   them, and (C) would block every amendment resolution whose instrument
   is a later version of a subject; currency is EPIC 5.
4. **Outcome labels without instruments: (A).** `instruments` stays
   optional for every outcome; the label is consented, and checked only
   through the instruments listed (RFC-0005 §10.4.3). Rejected: (B) for
   `"amendment"`, require that the resolution agreement or at least one
   instrument be a later version of a key version; (C) require
   `instruments` for `"amendment"` and `"replacement"` at RFC-0004 A1,
   which breaks a resolution agreement that is itself the amendment.
5. **Keys larger than 15 versions: (A).** `versions` stays at 2–16 and
   `agreements` at 0–16; a key of 16 versions can be declared but never
   RESOLVED in one bundle (RFC-0005 §17). Rejected: (B) cap `versions` and
   `resolves.versions` at 15; (C) raise the `agreements` limit (for
   example to 48), which changes an M3 limit and the denial of service
   bound for an edge case.
6. **Delegated consent to instruments: (A).** Instruments are ordinary
   agreements (RFC-0003 §12). Rejected: (B) an instrument counts only if
   every delegated consent in its result is under a root scoped to its
   `version_id`: a new result fact, and D2 extended to agreements that do
   not carry `base` or `resolves`.
7. **Origin listing a later version only: (A).** An authoring rule:
   a genesis that lists any version of an agreement SHOULD also list its
   `agreement_id` (RFC-0005 §12.4 item 4). Rejected: (B) the same rule as
   a MUST, still unverifiable; (C) flag earlier versions by reading origin
   content, which admission never does.

### Editorial choices recorded

Two further choices were made conservatively while writing. They are
editorial, not protocol decisions, and are not among the confirmations
above:

- **Milestone labels in RFC-0005 §18.** Items that `warded/0.4` labelled
  "M4" but that the M4 scope excludes (closure and sealing, leave and
  expiry, other admission policies, per-version invite binding) are now
  labelled "Later (out of M4 scope)"; delegated negotiation events are
  labelled "M3.1". No milestone was assigned beyond what the scope
  statement says.
- **`THREAT_MODEL.md`.** The design's document plan lists new threat-model
  rows (forks, delegation exposure, declaration spam and poisoning, subject
  privacy, affected sets above 32, no exit through amendment). They are
  written in RFC-0004 §13 and RFC-0005 §17, but `THREAT_MODEL.md` itself,
  outside `spec/`, is not updated by this change.

## Debt recorded (D4)

**A cross-spec continuity mechanism MUST ship before 1.0.** Under
`warded/0.5`, an agreement made under `warded/0.4` cannot be amended, named
in a lineage or named as a conflict subject: it must be re-minted, which
changes its `agreement_id`. Every future `spec` bump will orphan existing
agreement identifiers in the same way. This is acceptable only while the
protocol is pre-release and no agreement is deployed. Before 1.0, a
mechanism must let a version under one `spec` value name a predecessor
under an earlier one (or otherwise carry an agreement's identity across
`spec` values) without bringing back a per-version compatibility matrix.

*Note (`warded/0.6`, M2b): ADR-0009 (decision D5) pays a first
instalment of this debt for identities only: key events carry no `spec`
member, so a `did:warded` identifier survives every later bump
(RFC-0002 §5.8). Agreements, and the seals that cover statements, still
have to be re-minted at each bump; the rest of this debt remains due
before 1.0 (ADR-0009, "Debt recorded").*

*Note (`warded/0.8`, M6): discharged by ADR-0011. A `warded/0.8` lineage
may hold agreement objects labelled `warded/0.7`, read with the current
schema and for their structure only (RFC-0004 §4.1), so an agreement made
under `warded/0.7` keeps its `agreement_id` when its participants carry it
forward with an amendment, and can be named as a conflict subject. A
stability rule binds every later version (RFC-0004 §4.1.1), so the next
bump does not orphan identities again. Statements are re-issued under each
version, never re-minted. Agreements made under `warded/0.6` or earlier
are below the floor of the set and stay as this section describes.*

## Consequences

- RFC-0004 is revised in place to `warded/0.5`: new agreement members
  (`base`, `depends_on`, `resolves`), the bundle `lineage`, `agreement_id`
  derived from the lineage, steps A6 and A7 rewritten, C13 matched on
  `version_id`, new result keys (`lineage`, `depends_on`,
  `dependency_check`, `supersession`), new codes `E_LINEAGE`,
  `E_PARTICIPANT_DROPPED`, `E_DEPENDENCY`, `E_LINEAGE_MISSING`, and
  `E_UNSUPPORTED_VERSION` retired (RFC-0004 §14.4).
- RFC-0005 is revised in place to `warded/0.5`: the `declare-conflict`
  kind, O3 and the new O5, `Structure()`, the new Z5, candidate members
  `version` and `amends_origin`, the `conflicts` result key,
  `conflict_check: "declared"`, no new verdict code (a missing subject
  adds no note), §12.4 rewritten, the MVP steps 10 and 11 (RFC-0005
  §21.4).
- RFC-0003 changes the `agreements` scope rule and VerifyChain's context
  (RFC-0003 §15). RFC-0002 and RFC-0006 change only their `spec` value; the
  domain tag registry is unchanged.
- Both verifiers must implement the changes, and every `agreement/` and
  `negotiation/` vector is re-minted under `warded/0.5`, with the M4
  coverage listed in `testvectors/README.md`. The intended differences from
  the `warded/0.4` expected results are the `spec` value and identifiers,
  the new result keys (constant, empty, or `null` on INVALID and halted
  runs), the new candidate members, the candidate `agreement_id` now set
  from the agreement bytes where the inner result is INVALID or halted at
  B1 (`null` under `warded/0.4`), and the inputs whose outcome changes
  (version 2 without lineage, and the depth vector element moving to
  `warded/0.6`).
- EPIC 4 of the handoff is delivered in part. Delivered: explicit
  dependencies (declared), registration of conflict events,
  identification of affected participants (structural), collection of
  explicit resolution consent, resolution outcomes (as consented labels,
  with instruments checked). Not delivered: evaluating dependency validity
  and enforcing dependency failure behavior (D6, deferred to EPIC 5), and
  detecting declared constraint conflicts (only conflicts declared by a
  member are reported; detection is deferred, RFC-0005 §18). Authority
  validation and escalation prevention were delivered by M2 and are
  extended here by D2.
- Consumers must read more markers: an RFC-0004 VALID result is not
  current (`supersession: "unchecked"`) and may be conditional
  (`depends_on`); a negotiation reports declared conflicts only, and a
  RESOLVED conflict is a consented label, not a semantic guarantee.
- Agreements made under `warded/0.4` must be re-minted before they can be
  amended or named in a conflict (D4 debt above).
- Revisiting any decision above after release requires a new `spec` value.
