# Warded Protocol specifications

License: CC-BY-4.0 (see `LICENSE`).

The protocol vision, principles and backlog are in
`docs/PROJECT_HANDOFF.md`. This directory holds the normative documents.

Current protocol version: **`warded/0.6`** (pre-release; it supersedes
`warded/0.5`, `warded/0.4`, `warded/0.3`, `warded/0.2` and `warded/0.1`,
see RFC-0004 §14). The `warded/0.6` bump comes with M2b (identity rotation
and recovery; ADR-0009). Both verifiers, the Go reference verifier
(`protocol/`) and the clean-room TypeScript verifier
(`interop/ts-verifier/`), implement `warded/0.6`, M1 to M4 and M2b, and
agree on every shared vector, re-minted under `warded/0.6`, the `keys/`
category of key event logs included.

## Milestone M1 — signed agreements, verified independently

Goal: a multi-party agreement that two independent implementations (Go,
TypeScript) verify with identical results, with no server.

| Document | Content | Status |
|---|---|---|
| [RFC-0006](RFC-0006-canonical-json-and-signatures.md) | Canonical JSON profile, encodings, integer time arithmetic, hashing, Ed25519 profile, domain tag registry | Draft, normative for M1 to M4 and M2b |
| [RFC-0002](RFC-0002-identity.md) | `did:key` Ed25519 actor identifiers (M1); rotatable `did:warded` identities and key events since `warded/0.6` (M2b, below) | Draft, normative for M1 to M4 and M2b |
| [RFC-0004](RFC-0004-agreements.md) | Agreement, consent, bundle, identifiers, validation algorithm, VALID/INVALID/INDETERMINATE | Draft, normative for M1 to M4 and M2b; embedded unchanged by RFC-0005 |
| [testvectors/README.md](../testvectors/README.md) | Conformance vector format and required coverage | Draft |

## Milestone M2 — delegated consent and verifiable revocation

Goal: an agent consents for a participant through a verifiable, attenuating
delegation chain; the participant revokes that authority and every
independent verifier sees it, with explicit freshness.

State: specified (RFC-0003, RFC-0004; `warded/0.3`, carried unchanged into
`warded/0.4`) and implemented by both verifiers (`protocol/`,
`interop/ts-verifier/`), which agree on every vector, re-minted under
`warded/0.6`; the design (ADR-0005) is *Accepted* (maintainer decisions of
2026-12-08). `warded/0.5` (M4) matches the `agreements` caveat on exact
versions (RFC-0003 §7.3).

| Document | Content | Status |
|---|---|---|
| [RFC-0003](RFC-0003-delegation-and-revocation.md) | Delegation and revocation status objects, identifiers, caveats and attenuation, revocation (union) and freshness (positive) semantics, VerifyChain (C10–C15), meaning of VALID for delegated consent | Draft, normative for M2 to M4 and M2b (called by RFC-0004 inside RFC-0005) |
| [RFC-0004](RFC-0004-agreements.md) | Bundle members `delegations` / `revocations`, consent `authority`, full validation order (P1, B1–B2, A1–A8, D1–D8, S1–S7, C1–C15, R1–R4, as of `warded/0.3`; current order in RFC-0004 §8.1), result object, error codes | Draft, normative for M1 to M4 and M2b; embedded unchanged by RFC-0005 |
| [RFC-0006](RFC-0006-canonical-json-and-signatures.md) | `secs()` (§4.2), new hash and signature tags (§5, §6.2) | Draft, normative for M1 to M4 and M2b |
| [ADR-0005](adr/ADR-0005-delegation-and-revocation.md) | Design choice and alternatives | Accepted |
| [testvectors/README.md](../testvectors/README.md) | M2 required coverage | Draft |

## Milestone M3 — autonomous negotiation

Goal: independent actors negotiate in a signed event graph; a newcomer is
invited and admitted only by its own signed join; a new agreement comes out
of the negotiation only through its participants' RFC-0004 consents; the
original agreement stays unchanged; two independent verifiers derive the
same result with no server (handoff §12 steps 2–9).

State: specified (RFC-0005, `warded/0.4`); design and maintainer decisions
D1–D6 recorded in ADR-0007 (*Accepted*, 2026-12-08). The Go reference
verifier, the clean-room TypeScript verifier and the `negotiation/` vectors
implement it; both verifiers reproduce every vector, re-minted under
`warded/0.6`.

| Document | Content | Status |
|---|---|---|
| [RFC-0005](RFC-0005-negotiation.md) | Genesis, signed events (`join`, `propose`, `invite`, `reject`, `withdraw`), negotiation bundle, `VerifyNegotiation` (P1, B1–B2, N1–N5, V1–V8, G1, G2, O1–O4, Z1–Z4 in `warded/0.4`), inert events, candidates and status, negotiation state, result object, error codes, security considerations, MVP walkthrough | Draft, normative for M3, M4 and M2b |
| [RFC-0004](RFC-0004-agreements.md) | Embedded unchanged; `warded/0.4` (§14.3) | Draft, normative for M1 to M4 and M2b; embedded unchanged by RFC-0005 |
| [RFC-0003](RFC-0003-delegation-and-revocation.md) | Called unchanged by each embedded RFC-0004 run; `warded/0.4` | Draft, normative for M2 to M4 and M2b (called by RFC-0004 inside RFC-0005) |
| [RFC-0006](RFC-0006-canonical-json-and-signatures.md) | New hash tags `warded/v1/negotiation-id`, `warded/v1/negotiation-event-id`; signature tag `warded/v1/negotiation-event` | Draft, normative for M1 to M4 and M2b |
| [ADR-0007](adr/ADR-0007-negotiation-event-graph.md) | Event graph, positive causal rules, inert events, candidates by `version_id`, outer verdict independent of inner results; alternatives; decisions D1–D6 | Accepted |
| [testvectors/README.md](../testvectors/README.md) | `negotiation/` category and M3 required coverage | Draft |

## Milestone M4 — amendments, dependencies and conflicts

Goal: agreements can be amended by new versions that keep every earlier
actor and need their consent; functional dependencies are declared
explicitly; a member can declare a conflict between agreement versions, and
the conflict counts as resolved only through an agreement that every
affected actor consented to; two independent verifiers derive the same
result with no server (handoff §6.3 Decision C, §12 steps 10–11, EPIC 4).

State: specified (`warded/0.5`); design and maintainer decisions D1–D6
recorded in ADR-0008 (*Accepted*, 2026-12-08). The Go reference verifier
and the clean-room TypeScript verifier implement it; both reproduce every
`agreement/` and `negotiation/` vector, re-minted under `warded/0.5` with
the M4 coverage added, and again under `warded/0.6`.

| Document | Content | Status |
|---|---|---|
| [RFC-0004](RFC-0004-agreements.md) | Versions 1–32 with `base` and a bundle `lineage`, `agreement_id` derived from the lineage, no removal of an actor (A7), `depends_on` (declared, never evaluated), `resolves`, result keys `lineage`, `depends_on`, `dependency_check`, `supersession`, codes `E_LINEAGE`, `E_PARTICIPANT_DROPPED`, `E_DEPENDENCY`, `E_LINEAGE_MISSING` (`E_UNSUPPORTED_VERSION` retired); §14.2 | Draft, normative for M1 to M4 and M2b; embedded unchanged by RFC-0005 |
| [RFC-0005](RFC-0005-negotiation.md) | `declare-conflict` kind, `Structure()`, steps O5 and Z5, candidate `version`, `agreement_id` from the bytes and `amends_origin`, `conflicts` and `conflict_check: "declared"` (declarations never change the verdict), origin and amendments (§12.4 rewritten), MVP steps 10–11; §21.2 | Draft, normative for M3, M4 and M2b |
| [RFC-0003](RFC-0003-delegation-and-revocation.md) | `agreements` caveat matched on `version_id`; exact-version scope, on the root of the chain, required for amendments and resolutions (§7.3, C13); §15 | Draft, normative for M2 to M4 and M2b |
| [RFC-0002](RFC-0002-identity.md), [RFC-0006](RFC-0006-canonical-json-and-signatures.md) | `spec` value only; no new domain tag | Draft, normative for M1 to M4 and M2b |
| [ADR-0008](adr/ADR-0008-amendments-dependencies-conflicts.md) | Design, alternatives, decisions D1–D6, amendment of RFC-0005 §12.4, cross-spec continuity debt | Accepted |
| [testvectors/README.md](../testvectors/README.md) | M4 required coverage (the `warded/0.5` re-mint is recorded in RFC-0004 §14.2 and RFC-0005 §21.2) | Draft |

## Milestone M2b — identity rotation and recovery

Goal: an actor can replace its signing key, and recover from the loss or
theft of a key, with no server, registry or clock; every verifier judges a
signature made for a rotatable identity from the key events carried with
the evidence, with identical results in both implementations; existing
`did:key` identities keep working unchanged (handoff §18 questions 1, 11
and 12).

State: specified (`warded/0.6`) and implemented in both verifiers; design
and maintainer decisions D1–D6 recorded in ADR-0009 (*Accepted*,
2026-12-09), with maintainer confirmations 1–12 of the same day
(confirmation 10: a status signed by a key that is not judged ok revokes
only the delegations that key signed; confirmation 11: K9 rejects a
rotation whose new op key an earlier state of its chain committed as a
rotation key; confirmation 12: withholding or adding authentic key events
can flip a result to or from `E_REVOKED`). The Go reference verifier and
the clean-room TypeScript verifier implement it; both reproduce every
vector, re-minted under `warded/0.6`, and the new `keys/` vectors (key
event logs verified alone, RFC-0002 §8).

| Document | Content | Status |
|---|---|---|
| [RFC-0002](RFC-0002-identity.md) | Rewritten: `did:key` (unchanged, non-transferable) and `did:warded` (self-certifying); key events (inception, rotation, terminal rotation), salted rotation-key commitments, statement seals, signer rules separating the hot op key from cold m-of-n rotation keys; reserved key event types; K1–K9 and derived key state; KeyState, InChain and polarity; `identities` and `key_basis`; VerifyKeyEvents and its codes; meaning and limits; operations (informative, §11) | Draft, normative for M1 to M4 and M2b |
| [RFC-0006](RFC-0006-canonical-json-and-signatures.md) | `did:warded` format; hash tags `warded/v1/key-event-id`, `warded/v1/next-key`, `warded/v1/statement-seal`; signature tag `warded/v1/key-event`; key events carry no `spec` | Draft, normative for M1 to M4 and M2b |
| [RFC-0004](RFC-0004-agreements.md) | Bundle `key_events`; steps K1–K9, D9 (noted at C10 when a chain reaches the delegation), S8 (noted only for a key outside the issuer's chain), C9a and C14a; D5, S4 and C6 by actor form; `RevokedSet` polarity; computed `key_revocation`, `identities`, `key_basis`; codes `E_DUPLICATE_KEY_EVENT`, `E_KEL`, `E_KEL_AUTHORITY`, `E_UNSUPPORTED_KEY_EVENT`, `E_KEL_MISSING`, `E_KEY_UNKNOWN`, `E_KEY_COMPROMISED`, `E_KEL_DUPLICITY`, `E_PARTY_KEY`; §14.1 | Draft, normative for M1 to M4 and M2b; embedded unchanged by RFC-0005 |
| [RFC-0003](RFC-0003-delegation-and-revocation.md) | `did:warded` issuers, `did:key` audiences; revocations by a compromised key still apply to the delegations it signed, freshness does not; step C14a (`E_PARTY_KEY`, a delegate that is a participant's op key); declared key compromise (§11.3); identity keys (§11.4); §15 | Draft, normative for M2 to M4 and M2b |
| [RFC-0005](RFC-0005-negotiation.md) | Negotiation `key_events`; step V9 (unestablished events: they take part in resolution, are never admitted and are not inert; `event_id` order); outer key events never apply to embedded bundles; outer `key_revocation`, `identities`, `key_basis`; depth 8; §21.1 | Draft, normative for M3, M4 and M2b |
| [ADR-0009](adr/ADR-0009-identity-rotation-and-recovery.md) | Prior art, four designs and their scores, decisions D1–D6, designer choices, explicit statements, clarifications, maintainer confirmations 1–12, deferred items, debt | Accepted |
| [testvectors/README.md](../testvectors/README.md) | Re-mint under `warded/0.6`, `keys/` category, M2b required coverage | Draft |

## Decisions

| ADR | Decision | Status |
|---|---|---|
| [ADR-0001](adr/ADR-0001-component-licensing.md) | Separate licenses per component | Accepted |
| [ADR-0002](adr/ADR-0002-repository-layout.md) | Independent `protocol/` Go module | Accepted |
| [ADR-0003](adr/ADR-0003-canonicalization.md) | RFC 8785 JCS with a strict input profile | Accepted |
| [ADR-0004](adr/ADR-0004-signature-profile.md) | Ed25519 strict profile, domain tags, did:key, content IDs | Proposed |
| [ADR-0005](adr/ADR-0005-delegation-and-revocation.md) | Delegation chains, union revocation, positive freshness, warded-jcs objects, no open-ended roots | Accepted |
| [ADR-0006](adr/ADR-0006-warded-ucan-boundary.md) | Consent authority stays native; resource capabilities (M5) use an existing system, UCAN as reference candidate | Accepted |
| [ADR-0007](adr/ADR-0007-negotiation-event-graph.md) | Negotiation as a signed event graph: positive causal rules, inert events, consent as the only binding act, `warded/0.4` | Accepted |
| [ADR-0008](adr/ADR-0008-amendments-dependencies-conflicts.md) | Amendments by participant-superset lineage, exact-version delegation scope, declared conflicts resolved by consented agreements, declared-only dependencies, `warded/0.5` | Accepted |
| [ADR-0009](adr/ADR-0009-identity-rotation-and-recovery.md) | Rotatable `did:warded` identities: self-certifying key event logs carried in bundles, cold m-of-n rotation keys, declared compromise with sealed survivors, tips reported without freshness, spec-free key events, `did:key` static; `warded/0.6` | Accepted |

## Planned documents

RFC-0001 Constitution. Lifecycle (EPIC 5: supersession, ending,
suspension, termination, dependency evaluation) will extend RFC-0004 and
RFC-0005 under a new `spec` value. Witness checkpoints for identity key
state (M2b.1, ADR-0009 decision D4) will extend RFC-0002 with a key
event of a reserved type `warded.key-event.*`, which `warded/0.6`
verifiers note (`E_UNSUPPORTED_KEY_EVENT`) rather than reject. Resource
capabilities (M5) will not extend RFC-0003: they
use an existing capability system, UCAN as reference candidate
(ADR-0006).

## Open questions carried forward

From handoff §18, not decided by M1 to M4 and M2b: freshness of identity
key state, bounding withheld key events (Q12, witness checkpoints planned
as M2b.1); third-party time evidence against backdating and repudiation
(Q11, Q12, evidence work); dependency invalidation semantics (Q8,
declared only in M4, evaluation in EPIC 5); conflict detection beyond
declarations (Q9); evidence retention and privacy (Q10); legal
interpretation (Q14); a cross-spec continuity mechanism for agreement
identities, required before 1.0 (ADR-0008, D4); compaction of key event
logs, required before 1.0 (ADR-0009). The gateway moved to its own
repository, wardedhq/warded-mcp (ADR-0002, update of 2026-12-08).

Decided for M2b (ADR-0009, Accepted, decisions D1–D6 and maintainer
confirmations 1–12):

- identity model (Q1, D1): rotatable `did:warded` identities,
  self-certifying from their inception, whose key event logs travel in
  bundles and are verified offline; no registry, resolver or witness;
- historical signatures (Q11, D2): after a routine rotation, earlier keys
  keep counting (superseded); a hard rotation declares a key compromised,
  retroactively, and its statements count only if sealed or re-signed;
  a status signed by a key that is not judged ok but is in its issuer's
  chain still revokes the delegations that key signed, and only those
  (confirmation 10); repudiation is possible and visible; a forged
  signature for a `did:warded` is INDETERMINATE, not INVALID;
- recovery (D3): cold m-of-n rotation keys, separate from the hot op key;
  guardians who sign a rotation never become signers of statements
  through it, and no rotation key ever becomes an op key of its chain
  (confirmation 11), so a thief of an op key alone can neither fork the
  identity, declare a compromise nor terminate it from the chain that
  introduced that key (the one exception needs a fork made by the
  rotation keys themselves: RFC-0002 §10, Op key theft);
- freshness (Q12, in part, D4): results report each judged identity's tip,
  fork and compromised keys; `key_revocation` is `"unchecked"` when every
  relied-on actor is a `did:warded`; witness checkpoints are planned as
  M2b.1 and `"fresh"` is reserved; withholding or adding authentic key
  events can flip a result to or from `E_REVOKED`, accepted by design
  (confirmation 12);
- versioning (D5): key events carry no `spec`, so identities survive
  version bumps (seals, which cover a statement's `spec`, do not);
- `did:key` (D6): unchanged, static forever, no link; M2b does not protect
  agreements whose participants are `did:key` identities.

Decided for M4 (ADR-0008, Accepted, decisions D1–D6 and maintainer
confirmations 1–7):

- amendments (D1): versions 2 to 32 keep every earlier actor, carry a
  hash-linked lineage of earlier agreement objects, share the
  `agreement_id` of version 1, and need only their own unanimous consent;
  forks are not detected and exit through amendment waits for EPIC 5;
- delegated consent (D2): the `agreements` caveat names exact versions, and
  amendments and resolution agreements need such a caveat;
- conflicts (D3): declared by a member with `declare-conflict`, resolved
  only by a candidate agreement with `resolves` that every affected actor
  consented to and that is in force; nothing is detected; declarations
  never change the verdict: a subject whose content is missing is
  reported with `agreement_id: null`, its conflict with `affected: null`,
  never RESOLVED (confirmation 2);
- `warded/0.4` agreements must be re-minted to be amended (D4);
- the origin check stays a hash comparison and amendments of an origin
  agreement are flagged (D5);
- dependencies are declared, consented and reported, never evaluated (D6).

Decided for M3 (ADR-0007, Accepted, decisions D1–D6):

- partial agreements (Q6, partially): only unanimous RFC-0004 consent to a
  proposed version binds; a partial agreement is an independent agreement
  among a subset of the members, from its own proposal (D2). Amendments and
  "X only if Y" dependencies between agreements are decided for M4
  (ADR-0008);
- concurrency (Q7, for M3): no total order, sequencer or lock; the result is
  a pure function of the event set; concurrent proposals coexist; the same
  version proposed twice is one candidate; equivocation has no effect beyond
  what the events say. Closure and finality (detecting withheld events)
  remain open (D6);
- rule-breaking events are inert, not INVALID (D1); attribution requires
  every participant's admitted join, and origin agreements cannot be
  proposed (D4); agents sign no negotiation events in M3 (D5, a
  negotiation-scoped caveat is the first M3.1 item);
- the protocol moves to `warded/0.4` (D3).

Decided for M2 (ADR-0005, Accepted; ADR-0006, Accepted): positive
revocation freshness (Q12), retroactive revocation, the 24-hour cap on
`check=none` delegations, no open-ended root delegations (`warded/0.3`), and
consent authority kept native (Q5). Still open after M2 and M3:

- resource capabilities for M5: UCAN or Biscuit, confirmed by the M5 ADR
  (ADR-0006);
- time evidence or countersigned consent receipts that would make delegated
  consents durable (Q11, Q12; deferred by ADR-0007 to the evidence work);
- deferred: ancestor revocation and a `subject` member, a lineage-wide
  (every future version) scope, standalone authority checks for consent
  authority. `version_id`-level scoping is decided by ADR-0008 (D2).
