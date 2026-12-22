# Warded Protocol specifications

License: CC-BY-4.0 (see `LICENSE`).

The protocol vision, principles and backlog are in
`docs/PROJECT_HANDOFF.md`. This directory holds the normative documents.

Current protocol version: **`warded/0.8`** (pre-release; it supersedes
`warded/0.7`, `warded/0.6`, `warded/0.5`, `warded/0.4`, `warded/0.3`,
`warded/0.2` and `warded/0.1`, see RFC-0004 §14). The `warded/0.8` bump
comes with M6; it was built on a release branch while `main` stayed
`warded/0.7` (ADR-0011, decision M6-1). Its three parts are agreement
continuity (ADR-0011), witness checkpoints for the key state of
`did:warded` identities (ADR-0012), and compaction of key event logs
(ADR-0013: key snapshots, and key history that a verifier supplies beside
the bundle). All three are specified; the Go reference verifier
(`protocol/`) and the clean-room TypeScript verifier
(`interop/ts-verifier/`) implement them, and both reproduce every vector,
re-minted under `warded/0.8`, with the frozen `warded/0.7` fixtures of
`testvectors/continuity/`.

## Milestone M1 — signed agreements, verified independently

Goal: a multi-party agreement that two independent implementations (Go,
TypeScript) verify with identical results, with no server.

| Document | Content | Status |
|---|---|---|
| [RFC-0006](RFC-0006-canonical-json-and-signatures.md) | Canonical JSON profile, encodings, integer time arithmetic, hashing, Ed25519 profile, domain tag registry | Draft, normative for M1 to M6 and M2b |
| [RFC-0002](RFC-0002-identity.md) | `did:key` Ed25519 actor identifiers (M1); rotatable `did:warded` identities and key events since `warded/0.6` (M2b, below); witnessed key events and witness checkpoints since `warded/0.8` (M6, below) | Draft, normative for M1 to M6 and M2b |
| [RFC-0004](RFC-0004-agreements.md) | Agreement, consent, bundle, identifiers, validation algorithm, VALID/INVALID/INDETERMINATE | Draft, normative for M1 to M6 and M2b; embedded unchanged by RFC-0005 and RFC-0007 |
| [testvectors/README.md](../testvectors/README.md) | Conformance vector format and required coverage | Draft |

## Milestone M2 — delegated consent and verifiable revocation

Goal: an agent consents for a participant through a verifiable, attenuating
delegation chain; the participant revokes that authority and every
independent verifier sees it, with explicit freshness.

State: specified (RFC-0003, RFC-0004; `warded/0.3`, carried unchanged into
`warded/0.4`) and implemented by both verifiers (`protocol/`,
`interop/ts-verifier/`), which agree on every vector, re-minted under
`warded/0.8`; the design (ADR-0005) is *Accepted* (maintainer decisions of
2026-12-08). `warded/0.5` (M4) matches the `agreements` caveat on exact
versions (RFC-0003 §7.3).

| Document | Content | Status |
|---|---|---|
| [RFC-0003](RFC-0003-delegation-and-revocation.md) | Delegation and revocation status objects, identifiers, caveats and attenuation, revocation (union) and freshness (positive) semantics, VerifyChain (C10–C15), meaning of VALID for delegated consent | Draft, normative for M2 to M6 and M2b (called by RFC-0004, inside RFC-0005, and by RFC-0007) |
| [RFC-0004](RFC-0004-agreements.md) | Bundle members `delegations` / `revocations`, consent `authority`, full validation order (P1, B1–B2, A1–A8, D1–D8, S1–S7, C1–C15, R1–R4, as of `warded/0.3`; current order in RFC-0004 §8.1), result object, error codes | Draft, normative for M1 to M6 and M2b; embedded unchanged by RFC-0005 and RFC-0007 |
| [RFC-0006](RFC-0006-canonical-json-and-signatures.md) | `secs()` (§4.2), new hash and signature tags (§5, §6.2) | Draft, normative for M1 to M6 and M2b |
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
`warded/0.8`.

| Document | Content | Status |
|---|---|---|
| [RFC-0005](RFC-0005-negotiation.md) | Genesis, signed events (`join`, `propose`, `invite`, `reject`, `withdraw`), negotiation bundle, `VerifyNegotiation` (P1, B1–B2, N1–N5, V1–V8, G1, G2, O1–O4, Z1–Z4 in `warded/0.4`), inert events, candidates and status, negotiation state, result object, error codes, security considerations, MVP walkthrough | Draft, normative for M3, M4, M2b and M6 |
| [RFC-0004](RFC-0004-agreements.md) | Embedded unchanged; `warded/0.4` (§14.5) | Draft, normative for M1 to M6 and M2b; embedded unchanged by RFC-0005 and RFC-0007 |
| [RFC-0003](RFC-0003-delegation-and-revocation.md) | Called unchanged by each embedded RFC-0004 run; `warded/0.4` | Draft, normative for M2 to M6 and M2b (called by RFC-0004, inside RFC-0005, and by RFC-0007) |
| [RFC-0006](RFC-0006-canonical-json-and-signatures.md) | New hash tags `warded/v1/negotiation-id`, `warded/v1/negotiation-event-id`; signature tag `warded/v1/negotiation-event` | Draft, normative for M1 to M6 and M2b |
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
the M4 coverage added, and again under `warded/0.6`, `warded/0.7` and
`warded/0.8`.

| Document | Content | Status |
|---|---|---|
| [RFC-0004](RFC-0004-agreements.md) | Versions 1–32 with `base` and a bundle `lineage`, `agreement_id` derived from the lineage, no removal of an actor (A7), `depends_on` (declared, never evaluated), `resolves`, result keys `lineage`, `depends_on`, `dependency_check`, `supersession`, codes `E_LINEAGE`, `E_PARTICIPANT_DROPPED`, `E_DEPENDENCY`, `E_LINEAGE_MISSING` (`E_UNSUPPORTED_VERSION` retired); §14.4 | Draft, normative for M1 to M6 and M2b; embedded unchanged by RFC-0005 and RFC-0007 |
| [RFC-0005](RFC-0005-negotiation.md) | `declare-conflict` kind, `Structure()`, steps O5 and Z5, candidate `version`, `agreement_id` from the bytes and `amends_origin`, `conflicts` and `conflict_check: "declared"` (declarations never change the verdict), origin and amendments (§12.4 rewritten), MVP steps 10–11; §21.4 | Draft, normative for M3, M4, M2b and M6 |
| [RFC-0003](RFC-0003-delegation-and-revocation.md) | `agreements` caveat matched on `version_id`; exact-version scope, on the root of the chain, required for amendments and resolutions (§7.3, C13); §15 | Draft, normative for M2 to M6 and M2b |
| [RFC-0002](RFC-0002-identity.md), [RFC-0006](RFC-0006-canonical-json-and-signatures.md) | `spec` value only; no new domain tag | Draft, normative for M1 to M6 and M2b |
| [ADR-0008](adr/ADR-0008-amendments-dependencies-conflicts.md) | Design, alternatives, decisions D1–D6, amendment of RFC-0005 §12.4, cross-spec continuity debt | Accepted |
| [testvectors/README.md](../testvectors/README.md) | M4 required coverage (the `warded/0.5` re-mint is recorded in RFC-0004 §14.4 and RFC-0005 §21.4) | Draft |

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
vector, re-minted under `warded/0.8`, and the `keys/` vectors (key event
logs verified alone, RFC-0002 §8).

| Document | Content | Status |
|---|---|---|
| [RFC-0002](RFC-0002-identity.md) | Rewritten: `did:key` (unchanged, non-transferable) and `did:warded` (self-certifying); key events (inception, rotation, terminal rotation), salted rotation-key commitments, statement seals, signer rules separating the hot op key from cold m-of-n rotation keys; reserved key event types; K1–K9 and derived key state; KeyState, InChain and polarity; `identities` and `key_basis`; VerifyKeyEvents and its codes; meaning and limits; operations (informative, §11) | Draft, normative for M1 to M6 and M2b |
| [RFC-0006](RFC-0006-canonical-json-and-signatures.md) | `did:warded` format; hash tags `warded/v1/key-event-id`, `warded/v1/next-key`, `warded/v1/statement-seal`; signature tag `warded/v1/key-event`; key events carry no `spec` | Draft, normative for M1 to M6 and M2b |
| [RFC-0004](RFC-0004-agreements.md) | Bundle `key_events`; steps K1–K9, D9 (noted at C10 when a chain reaches the delegation), S8 (noted only for a key outside the issuer's chain), C9a and C14a; D5, S4 and C6 by actor form; `RevokedSet` polarity; computed `key_revocation`, `identities`, `key_basis`; codes `E_DUPLICATE_KEY_EVENT`, `E_KEL`, `E_KEL_AUTHORITY`, `E_UNSUPPORTED_KEY_EVENT`, `E_KEL_MISSING`, `E_KEY_UNKNOWN`, `E_KEY_COMPROMISED`, `E_KEL_DUPLICITY`, `E_PARTY_KEY`; §14.3 | Draft, normative for M1 to M6 and M2b; embedded unchanged by RFC-0005 and RFC-0007 |
| [RFC-0003](RFC-0003-delegation-and-revocation.md) | `did:warded` issuers, `did:key` audiences; revocations by a compromised key still apply to the delegations it signed, freshness does not; step C14a (`E_PARTY_KEY`, a delegate that is a participant's op key); declared key compromise (§11.3); identity keys (§11.4); §15 | Draft, normative for M2 to M6 and M2b |
| [RFC-0005](RFC-0005-negotiation.md) | Negotiation `key_events`; step V9 (unestablished events: they take part in resolution, are never admitted and are not inert; `event_id` order); outer key events never apply to embedded bundles; outer `key_revocation`, `identities`, `key_basis`; depth 8; §21.3 | Draft, normative for M3, M4, M2b and M6 |
| [ADR-0009](adr/ADR-0009-identity-rotation-and-recovery.md) | Prior art, four designs and their scores, decisions D1–D6, designer choices, explicit statements, clarifications, maintainer confirmations 1–12, deferred items, debt | Accepted |
| [testvectors/README.md](../testvectors/README.md) | Re-mint under `warded/0.6`, `keys/` category, M2b required coverage | Draft |

## Milestone M5 — resource delegations and requests

Goal: an owner gives a named agent narrow, expiring and revocable
authority over resources that a resource server controls; the agent signs
each operation it asks for; the server checks it before acting, from
signed bytes and its own time alone, and refuses anything else; one
revocation status stops the agent's resource and consent authority
together, and two independent verifiers reproduce every decision (handoff
§5.1, §10, §12 steps 12–13; ADR-0006 as amended).

State: specified (`warded/0.7`); design, maintainer decisions MD1–MD4,
decisions D2–D6 of the first M5 round as carried, and the
specification-level decisions recorded in ADR-0010 (*Accepted*,
2026-12-09), with maintainer confirmations 1–5 of 2026-12-10. ADR-0006 is
amended: Warded accepts no external capability format. The Go reference
verifier and the clean-room TypeScript verifier implement it; both
reproduce every `agreement/` and `negotiation/` vector, re-minted under
`warded/0.7` with the M5 coverage added, and the new `request/` vectors
(VerifyRequest); every vector is re-minted again under `warded/0.8` (M6). Enforcement is merged in the WhatsApp gateway
(wardedhq/warded-mcp), off by default; its profile is summarized in
ADR-0010 and is not part of the protocol.

| Document | Content | Status |
|---|---|---|
| [RFC-0007](RFC-0007-resource-requests.md) | New: `warded.request` (one server, one action, one resource or the granted set, an arguments digest, the leaf `delegation_id`, an optional bound agreement version, a nonce, a lifetime of at most 300 s), `warded.request-bundle`, `request_id`, VerifyRequest (P1, QB1–QB2, Q1–Q5, K1–K9, D1–D9, S1–S8, C10, C11, C12, QS, C14, QA, QT), result object, codes `E_REQUEST_ARGS`, `E_AGREEMENT`, `E_AGREEMENT_UNCONFIRMED`, `E_REQUEST_NOT_YET_VALID`, `E_REQUEST_EXPIRED`; server obligations (assembly from the server's own store, single use, re-verification after a wait); meaning and limits | Draft, normative for M5 and M6 |
| [RFC-0003](RFC-0003-delegation-and-revocation.md) | Resource delegations: members `servers` and `resources`, the kind of a chain fixed by its root (§4.1, §7.8); C12 kind and subset clauses (`E_AMPLIFICATION`); C13 rejects a resource leaf; one status revokes delegations of both kinds; §15 | Draft, normative for M2 to M6 and M2b (called by RFC-0004, inside RFC-0005, and by RFC-0007) |
| [RFC-0004](RFC-0004-agreements.md) | D1 kind rules; resource delegations are validated in agreement bundles and never make a consent count; verified unchanged inside VerifyRequest at step QA; §14.2 | Draft, normative for M1 to M6 and M2b; embedded unchanged by RFC-0005 and RFC-0007 |
| [RFC-0005](RFC-0005-negotiation.md) | `spec` value; operations blocked after revocation are specified by RFC-0007 (§18, §19 step 13); §21.2 | Draft, normative for M3, M4, M2b and M6 |
| [RFC-0006](RFC-0006-canonical-json-and-signatures.md) | Hash tags `warded/v1/request-id`, `warded/v1/request-args`; signature tag `warded/v1/request` | Draft, normative for M1 to M6 and M2b |
| [RFC-0002](RFC-0002-identity.md) | Actor forms in requests (`issuer` a `did:key`, `server` either form) and in `servers`; request bundles carry key events; `key_revocation` of a request result relies on the owner | Draft, normative for M1 to M6 and M2b |
| [ADR-0010](adr/ADR-0010-m5-resource-requests.md) | Context, two design rounds and their scores, decisions MD1–MD4 and D2–D6 as carried, specification-level decisions, the warded-mcp enforcement profile (summary, not normative), explicit statements, clarifications, maintainer confirmations 1–5, deferred items, debt | Accepted |
| [ADR-0006](adr/ADR-0006-warded-ucan-boundary.md) | Amendment of 2026-12-09: section 2 superseded, section 3 amended, the criteria answered natively | Accepted, amended |
| [testvectors/README.md](../testvectors/README.md) | Re-mint under `warded/0.7`, `request/` category, M5 required coverage | Draft |

## Milestone M6 — agreement continuity, witness checkpoints and key snapshots (`warded/0.8`)

One bump carries three topics (decision M6-1): agreement continuity,
witness checkpoints (M2b.1), and compaction of key event logs by key
snapshots and supplied key history. They share the step order of
RFC-0004 §8 and RFC-0007 §8.1 and one set of bounds (RFC-0002 §6.4 and
§10, RFC-0004 §13, RFC-0005 §17, RFC-0007 §5.3); the vectors named `x-*`
combine them (testvectors/README.md, "Required coverage for M6
integration").

### Agreement continuity

Goal: an agreement keeps its identity when the protocol version changes.
Its participants carry it forward with an ordinary amendment, consented
under the new rules, whose lineage holds the earlier agreement objects
byte for byte; no per-version rules, and still one bundle `spec` per
verifier.

State: continuity specified (`warded/0.8`); design and maintainer
decisions M6-1 to M6-3 recorded in ADR-0011 (*Accepted*, 2026-12-10),
which discharges the cross-spec continuity debt of ADR-0008 (decision D4)
for agreements and closes its seal part (ADR-0009) by construction. The
Go reference verifier and the clean-room TypeScript verifier implement
it; both reproduce every vector. Every `agreement/`, `negotiation/` and
`request/` vector is re-minted under `warded/0.8`, and the frozen
`warded/0.7` agreement objects live in
`testvectors/continuity/warded-0.7/`.

| Document | Content | Status |
|---|---|---|
| [RFC-0004](RFC-0004-agreements.md) | Continuity set `["warded/0.7", "warded/0.8"]` and the two modes of A1 (§4.1); stability rule S1–S5 binding on every later version (§4.1.1); A7.2 membership (`E_SCHEMA`) and order (`E_LINEAGE`); the label of a lineage element as a declaration, earlier-labelled objects as structure only; amendments across protocol versions (§10.2); archival verification by release tags; §14.1 | Draft, normative for M1 to M6 and M2b; embedded unchanged by RFC-0005 and RFC-0007 |
| [RFC-0005](RFC-0005-negotiation.md) | `Structure` in continuity mode for candidates, subjects and instruments; `resolves` read from current-value agreements only; §12.4 item 7; the cross-spec continuity row leaves §18; §21.1 | Draft, normative for M3, M4, M2b and M6 |
| [RFC-0007](RFC-0007-resource-requests.md) | Lineage elements of the embedded bundle may carry a value of the continuity set (§3); records of another `spec` value (§11.8); requests bound to an old version fail closed (§13); §16 | Draft, normative for M5 and M6 |
| [RFC-0003](RFC-0003-delegation-and-revocation.md), [RFC-0002](RFC-0002-identity.md), [RFC-0006](RFC-0006-canonical-json-and-signatures.md) | `spec` value; a carry-forward needs an exact-version root caveat (RFC-0003 §7.3); statements are re-issued, never re-minted (RFC-0002 §5.8); the agreement identity constructions are frozen (RFC-0006 §5) | Draft, normative for M1 to M6 and M2b |
| [ADR-0011](adr/ADR-0011-agreement-continuity.md) | Context, decisions M6-1 to M6-3 and the options rejected, designer choices, explicit statements, clarifications 1–3 made while implementing, deferred items, debt | Accepted |
| [testvectors/README.md](../testvectors/README.md) | Re-mint under `warded/0.8`, continuity fixtures (S5), required coverage for M6 continuity | Draft |

### Witness checkpoints (M2b.1)

Goal: leaving a rotation or a compromise declaration of a `did:warded`
identity out of a bundle stops helping after a time that the identity
chose, as leaving out a delegation revocation does (RFC-0003 §9), with no
server, registry or clock in the verifier. An identity designates
witnesses and a maximum age in its own key events; what it grants counts
only if enough of those witnesses have vouched, recently enough at the
verification time, for key events that the bundle, or the key history that
the verifier supplies, holds. Withdrawing never needs a witness.

State: specified (`warded/0.8`); design and maintainer decisions M6-4,
M6-5 and the part of M6-9 on key freshness recorded in ADR-0012
(*Accepted*, 2026-12-10), which discharges decision D4 of ADR-0009. The Go
reference verifier and the clean-room TypeScript verifier implement it;
both reproduce every vector. An identity that designates no witnesses, and
every `did:key`, is judged as before.

| Document | Content | Status |
|---|---|---|
| [RFC-0002](RFC-0002-identity.md) | Witnessed key events, type `"warded.key-event.witnessed"` with a `witnesses` member (up to 8 keys, a threshold, a maximum age; §5.10); witness checkpoints and the rules WO-1 to WO-9 of a witness (§5.11); witness clauses of K7 and K9; `Witnesses(X)` (§6.4); CP1–CP7 (§6.5); KeyFresh (§7.6); `key_freshness` (§7.5) and `key_revocation: "fresh"` (§9.4); the bound on withholding and what it does not cover (§9.3); the versioning rule for key event formats: outcomes are frozen, not text (§5.8); operations (informative, §11) | Draft, normative for M1 to M6 and M2b |
| [RFC-0006](RFC-0006-canonical-json-and-signatures.md) | Hash tag `warded/v1/witness-checkpoint-id`; signature tag `warded/v1/witness-checkpoint`; checkpoints carry no `spec` | Draft, normative for M1 to M6 and M2b |
| [RFC-0004](RFC-0004-agreements.md) | Bundle `witness_checkpoints`; steps CP1–CP7 (§8.4a) and C9b; computed `key_freshness`; codes `E_DUPLICATE_CHECKPOINT`, `E_KEY_STATE_STALE`, `E_KEY_STATE_CONFLICT`; §14.1 | Draft, normative for M1 to M6 and M2b; embedded unchanged by RFC-0005 and RFC-0007 |
| [RFC-0003](RFC-0003-delegation-and-revocation.md) | Step C15.2: the root issuer of a chain, if witnessed, must be fresh; revocation unchanged; §15 | Draft, normative for M2 to M6 and M2b |
| [RFC-0007](RFC-0007-resource-requests.md) | Request bundle `witness_checkpoints`; steps CP1–CP7, and C15.2 at QT.2; `key_freshness`; what a server does with the checkpoints it holds (§11.1); §16 | Draft, normative for M5 and M6 |
| [RFC-0005](RFC-0005-negotiation.md) | No checkpoints in the outer record, which reads no verification time and never says `"fresh"`; each embedded bundle carries its own; candidate results gain `key_freshness`; §21.1 | Draft, normative for M3, M4, M2b and M6 |
| [ADR-0012](adr/ADR-0012-witness-checkpoints.md) | Context, prior art, decisions M6-4, M6-5 and M6-9 (part) and the options rejected, designer choices, residual risks R1–R8, explicit statements, clarifications 1–9, deferred items, debt | Accepted |
| [testvectors/README.md](../testvectors/README.md) | `key_freshness` in every result, `keys/` outputs monotone across versions, required coverage for M6 witnesses | Draft |

### Key snapshots and supplied key history

Goal: an identity stays verifiable when its history no longer fits in a
bundle, and one history, held once, serves a bundle and every bundle
embedded in it. A verifier gives, beside the bundle, the key event logs
that it holds, or a summary that it made itself of the older part. Nothing
in a bundle changes, nothing is fetched, and what a verifier merely trusts
never makes a result INVALID by a failing key step.

State: specified (`warded/0.8`); design and maintainer decisions M6-6 to
M6-8 and the part of M6-9 on key snapshots recorded in ADR-0013
(*Accepted*, 2026-12-10), which discharges the compaction that ADR-0009
required before 1.0. The Go reference verifier and the clean-room
TypeScript verifier implement it, and both reproduce every vector. A
verifier that supplies nothing judges every bundle as before.

| Document | Content | Status |
|---|---|---|
| [RFC-0002](RFC-0002-identity.md) | Key snapshots: format, `snapshot_id`, properties E1, E2 and F (§5.12); supplied key history and its checks H1–H6 (§6.6); presented key events, the merge at K3, steps K8a and KC, the conflicts of K9 (§6.1–§6.4); KS0 (§7.1); `key_snapshots` (§7.5); the entry points CheckKeySnapshot (§8.1) and SnapshotKeyEvents (§8.2); the floor against rollback (§9.3); meaning and limits (§9.7); operations (informative, §11) | Draft, normative for M1 to M6 and M2b |
| [RFC-0006](RFC-0006-canonical-json-and-signatures.md) | Hash tag `warded/v1/key-snapshot-id`; key snapshots carry no `spec` and no signature | Draft, normative for M1 to M6 and M2b |
| [RFC-0004](RFC-0004-agreements.md) | Optional input: the supplied key history, checked after `at` and before P1 (§8.1); usage errors; what INVALID depends on (§9.1); computed `key_snapshots`; code `E_KEY_SNAPSHOT_CONFLICT`; bounds (§13); §14.1 | Draft, normative for M1 to M6 and M2b; embedded unchanged by RFC-0005 and RFC-0007 |
| [RFC-0005](RFC-0005-negotiation.md) | The same input for VerifyNegotiation, passed to every embedded run (O4); an embedded result equals the standalone one with the same `at` and the same history (§3); outer and candidate `key_snapshots`; §21.1 | Draft, normative for M3, M4, M2b and M6 |
| [RFC-0007](RFC-0007-resource-requests.md) | The same input for VerifyRequest, passed to the run of QA step 2; `key_snapshots`, of the request and, in the `agreement` summary, of the embedded run; what a server holds, supplies and records (§11.1, §11.5, §11.8); §16 | Draft, normative for M5 and M6 |
| [RFC-0003](RFC-0003-delegation-and-revocation.md) | Keys of issuers are judged from the presented key events, supplied ones included; no object and no step changes; §15 | Draft, normative for M2 to M6 and M2b |
| [ADR-0013](adr/ADR-0013-key-snapshots-and-supplied-key-history.md) | Context, why a trust input is unavoidable, prior art, decisions M6-6 to M6-8 and M6-9 (part) and the options rejected, designer choices, threats, residual limits, explicit statements, clarifications 1–24, deferred items, debt discharged | Accepted |
| [testvectors/README.md](../testvectors/README.md) | `key_history` in descriptors, usage errors, `key_snapshots` in every result, `snapshots/` category, required coverage for M6 key snapshots | Draft |

## Decisions

| ADR | Decision | Status |
|---|---|---|
| [ADR-0001](adr/ADR-0001-component-licensing.md) | Separate licenses per component | Accepted |
| [ADR-0002](adr/ADR-0002-repository-layout.md) | Independent `protocol/` Go module | Accepted |
| [ADR-0003](adr/ADR-0003-canonicalization.md) | RFC 8785 JCS with a strict input profile | Accepted |
| [ADR-0004](adr/ADR-0004-signature-profile.md) | Ed25519 strict profile, domain tags, did:key, content IDs | Proposed |
| [ADR-0005](adr/ADR-0005-delegation-and-revocation.md) | Delegation chains, union revocation, positive freshness, warded-jcs objects, no open-ended roots | Accepted |
| [ADR-0006](adr/ADR-0006-warded-ucan-boundary.md) | Consent authority stays native; resource capabilities (M5) were to use an existing system, UCAN as reference candidate (section 2, superseded by ADR-0010) | Accepted, amended by ADR-0010 |
| [ADR-0007](adr/ADR-0007-negotiation-event-graph.md) | Negotiation as a signed event graph: positive causal rules, inert events, consent as the only binding act, `warded/0.4` | Accepted |
| [ADR-0008](adr/ADR-0008-amendments-dependencies-conflicts.md) | Amendments by participant-superset lineage, exact-version delegation scope, declared conflicts resolved by consented agreements, declared-only dependencies, `warded/0.5` | Accepted |
| [ADR-0009](adr/ADR-0009-identity-rotation-and-recovery.md) | Rotatable `did:warded` identities: self-certifying key event logs carried in bundles, cold m-of-n rotation keys, declared compromise with sealed survivors, tips reported without freshness, spec-free key events, `did:key` static; `warded/0.6` | Accepted |
| [ADR-0010](adr/ADR-0010-m5-resource-requests.md) | Warded-native resource authority: resource delegations (`servers`, `resources`) whose kind is fixed by the root, per-call requests signed by the agent and checked by VerifyRequest, agreement binding at step QA, single use as a server obligation, one revocation mechanism for both kinds, no external capability format; `warded/0.7` | Accepted |
| [ADR-0011](adr/ADR-0011-agreement-continuity.md) | Agreement continuity: a continuity set of `spec` values for lineage elements, carry-forward amendments that keep `agreement_id`, earlier-labelled objects as structure only, a stability rule binding every later version, statements re-issued and never re-minted; one `warded/0.8` bump on a release branch; frozen outcomes, not text | Accepted |
| [ADR-0012](adr/ADR-0012-witness-checkpoints.md) | Witness checkpoints for identity key state (M2b.1): witnesses and a maximum age designated in key events, a version-free checkpoint naming the latest key event a witness accepted, grants of a witnessed identity counted only when fresh (INDETERMINATE otherwise, never INVALID), withdrawals never gated; `warded/0.8` | Accepted |
| [ADR-0013](adr/ADR-0013-key-snapshots-and-supplied-key-history.md) | Compaction of key event logs: two optional verifier inputs never read from a bundle, key event logs and unsigned key snapshots that a verifier makes itself, one record per key event, the same history for every embedded run, a defect against a record a conflict (INDETERMINATE) and a defect of the history alone a usage error; `warded/0.8` | Accepted |

## Planned documents

RFC-0001 Constitution. Lifecycle (EPIC 5: supersession, ending, suspension,
termination, dependency evaluation) will extend RFC-0004 and RFC-0005 under
a new `spec` value. Every type `warded.key-event.*` other than
`warded.key-event.witnessed` stays reserved: `warded/0.8` verifiers note
such a key event (`E_UNSUPPORTED_KEY_EVENT`) rather than reject it.
Prospective revocation, durable evidence of past operations and signed
receipts for resource operations belong to the evidence work (EPIC 5;
ADR-0010). An informative document for the warded-mcp profile may follow
the gateway's documentation work (ADR-0010).

## Open questions carried forward

From handoff §18, not decided by M1 to M6 and M2b: a bound on key events
withheld from identities that designate no witnesses, from the log before
an identity adopted them, and from the outer record of a negotiation (Q12,
answered by ADR-0012 for the grants of witnessed identities); third-party
time evidence against backdating and repudiation (Q11, Q12, evidence work);
dependency invalidation semantics (Q8, declared only in M4, evaluation in
EPIC 5); conflict detection beyond declarations (Q9); evidence retention
and privacy (Q10); legal interpretation (Q14). The cross-spec continuity
mechanism for agreement identities (ADR-0008, D4) and the compaction of key
event logs (ADR-0009) are decided for M6 (below). The gateway moved to its
own repository, wardedhq/warded-mcp (ADR-0002, update of 2026-12-08).

Decided for M6 (ADR-0011, ADR-0012 and ADR-0013, Accepted, maintainer
decisions M6-1 to M6-9 of 2026-12-10):

- release (M6-1): continuity, witness checkpoints and compaction share
  one `warded/0.8` bump, built on a release branch while `main` stayed
  `warded/0.7`; continuity was mandatory in it, a late topic would have
  moved to `warded/0.9`, and compaction was never to ship before
  witnesses; all three landed;
- frozen formats (M6-2): outcomes are frozen, not text; a new format
  reuses tags where its construction is unchanged, and an agreement
  change that cannot keep the stability rule defines a new object type;
- continuity (M6-3): carry-forward amendments over the continuity set
  `["warded/0.7", "warded/0.8"]`; a lineage label outside the set is
  INVALID `E_SCHEMA`, and labels never decrease along a lineage
  (`E_LINEAGE`); earlier-labelled objects contribute structure only;
  statements, negotiations and requests are re-issued under each
  version, never re-minted; results under an earlier version come from
  that version's tagged verifier;
- witnesses (Q12, M6-4): an identity designates its witnesses, a threshold
  and a maximum age in its own key events, from its inception or from any
  rotation; a consent that it signs, or a delegation chain that it roots,
  counts only while the identity is fresh, and is otherwise INDETERMINATE
  (`E_KEY_STATE_STALE`, or `E_KEY_STATE_CONFLICT` when a designated witness
  names a key event that the verifier does not see), never INVALID; the
  revocations it signs are never gated; an identity without witnesses stays
  `"unchecked"`; a verifier input that requires witnessing is deferred; a
  fork from a state without witnesses leaves the keys introduced before it
  ungated, a documented limit that the maintainer decided to keep in
  `warded/0.8` (2026-12-22; RFC-0002 §9.3, ADR-0012 clarification 9);
- checkpoints (M6-5): a signed statement of six members, without a `spec`
  value, that names the latest key event its witness accepted; it proves
  no time for any statement, and no agreement among witnesses;
- reporting (M6-9): `key_freshness` gives the state of each witnessed
  identity judged and the time it rests on; `key_snapshots` names each
  supplied key snapshot whose identity was judged, and the `agreement`
  summary of a request result carries that of the embedded run (maintainer
  decision of 2026-12-22);
- key history (M6-6): two optional inputs of a verifier, never read from a
  bundle: key event logs, which prove themselves and act as if the bundle
  and every bundle embedded in it held them, and key snapshots, unsigned
  summaries that a verifier makes itself and vouches for; making and
  checking one is normative, and gives the same bytes in every
  implementation;
- key snapshots (M6-7): one record per key event, with the witnesses it
  designated, without seals and signatures, so that a later rotation is
  checked exactly wherever it attaches; a seal of a summarized rotation
  counts only if that rotation is presented;
- what a supplied history can change (M6-8): a defect that only a key
  snapshot shows is INDETERMINATE `E_KEY_SNAPSHOT_CONFLICT`, never INVALID;
  a defect of the history alone is a usage error, without a result; a run
  judges an identity from at most about 2048 key events.

Decided for M5 (ADR-0010, Accepted, decisions MD1–MD4, decisions D2–D6
of the first M5 round as carried, and maintainer confirmations 1–5):

- capability representation (Q5): native Warded objects, resource
  delegations (RFC-0003 delegations with `servers` and `resources`) and
  per-call requests (RFC-0007), checked by both verifiers; no UCAN or
  Biscuit, and no compatibility claimed (MD1; ADR-0006 amended);
- kinds: the kind of a chain is fixed by its root; a link of another kind
  is `E_AMPLIFICATION`; a resource delegation never makes a consent count
  and a consent delegation never authorizes a request; a VALID agreement
  never grants authority over a resource;
- revocation and freshness for resource authority (Q12): RFC-0003
  statuses, positive freshness and retroactive union revocation; one
  owner status revokes an agent's resource and consent authority
  together (MD3);
- replay: single use of `request_id` is an obligation of the server;
  VerifyRequest stays a pure function of the bytes and `at` (*and, since
  `warded/0.8`, of the key history that the server supplies, ADR-0013*);
  the 300-second lifetime and the 60-second allowance are fixed by
  `warded/0.7` (*and unchanged in `warded/0.8`*);
- agreement binding: checked by VerifyRequest (step QA), on an embedded
  RFC-0004 bundle that must be VALID, within its validity period, of the
  named version, with the owner and the single counterparty among its
  participants;
- owners: the gateway's owner is a `did:key` kept out of every MCP path;
  delegations of a `did:warded` owner are judged against its key events
  (MD4), such owners are accepted in DID-only mode in M5, and creating
  them from the gateway is M5.1; the gateway uses the reference code
  (MD2); a VALID result names its owner, which every relying party
  compares with the owner it recognizes (RFC-0007 §11.2, §11.9).

Decided for M2b (ADR-0009, Accepted, decisions D1–D6 and maintainer
confirmations 1–12):

- identity model (Q1, D1): rotatable `did:warded` identities,
  self-certifying from their inception, whose key event logs travel in
  bundles and are verified offline; no registry, resolver or witness
  (*since `warded/0.8`, an identity may designate witnesses, still verified
  offline from the bundle, ADR-0012, and a verifier may supply the logs
  that it holds, ADR-0013*);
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
  M2b.1 and `"fresh"` is reserved (*both decided for `warded/0.8` by
  ADR-0012*); withholding or adding authentic key events can flip a result
  to or from `E_REVOKED`, accepted by design (confirmation 12);
- versioning (D5): key events carry no `spec`, so identities survive
  version bumps (seals, which cover a statement's `spec`, do not)
  (*statements are re-issued under each version, never re-minted,
  ADR-0011*);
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
- `warded/0.4` agreements must be re-minted to be amended (D4) (*from
  `warded/0.7` on, agreements cross a bump by a carry-forward, ADR-0011*);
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
  (ADR-0006) (*decided by ADR-0010: Warded-native resource delegations and
  requests, `warded/0.7`, no external capability format*);
- time evidence or countersigned consent receipts that would make delegated
  consents durable (Q11, Q12; deferred by ADR-0007 to the evidence work);
- deferred: ancestor revocation and a `subject` member, a lineage-wide
  (every future version) scope, standalone authority checks for consent
  authority. `version_id`-level scoping is decided by ADR-0008 (D2).
