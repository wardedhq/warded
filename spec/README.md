# Warded Protocol specifications

License: CC-BY-4.0 (see `LICENSE`).

The protocol vision, principles and backlog are in
`docs/PROJECT_HANDOFF.md`. This directory holds the normative documents.

Current protocol version: **`warded/0.4`** (pre-release; it supersedes
`warded/0.3`, `warded/0.2` and `warded/0.1`, see RFC-0004 §14). The
`warded/0.4` bump comes with M3; agreement, consent, delegation and status
schemas are unchanged apart from `spec`.

## Milestone M1 — signed agreements, verified independently

Goal: a multi-party agreement that two independent implementations (Go,
TypeScript) verify with identical results, with no server.

| Document | Content | Status |
|---|---|---|
| [RFC-0006](RFC-0006-canonical-json-and-signatures.md) | Canonical JSON profile, encodings, integer time arithmetic, hashing, Ed25519 profile, domain tag registry | Draft, normative for M1, M2 and M3 |
| [RFC-0002](RFC-0002-identity.md) | `did:key` Ed25519 actor identifiers (M1 subset) | Draft, normative for M1, M2 and M3 (partial) |
| [RFC-0004](RFC-0004-agreements.md) | Agreement, consent, bundle, identifiers, validation algorithm, VALID/INVALID/INDETERMINATE | Draft, normative for M1 and M2; embedded unchanged by RFC-0005 for M3 |
| [testvectors/README.md](../testvectors/README.md) | Conformance vector format and required coverage | Draft |

## Milestone M2 — delegated consent and verifiable revocation

Goal: an agent consents for a participant through a verifiable, attenuating
delegation chain; the participant revokes that authority and every
independent verifier sees it, with explicit freshness.

State: specified (RFC-0003, RFC-0004; `warded/0.3`, carried unchanged into
`warded/0.4`) and implemented by both verifiers (`protocol/`,
`interop/ts-verifier/`), which agree on every vector; the design (ADR-0005)
is *Accepted* (maintainer decisions of 2026-12-08). The implementations
move to `warded/0.4` with M3.

| Document | Content | Status |
|---|---|---|
| [RFC-0003](RFC-0003-delegation-and-revocation.md) | Delegation and revocation status objects, identifiers, caveats and attenuation, revocation (union) and freshness (positive) semantics, VerifyChain (C10–C15), meaning of VALID for delegated consent | Draft, normative for M2 and M3 (called by RFC-0004 inside RFC-0005) |
| [RFC-0004](RFC-0004-agreements.md) | Bundle members `delegations` / `revocations`, consent `authority`, full validation order (P1, B1–B2, A1–A8, D1–D8, S1–S7, C1–C15, R1–R4), result object, error codes | Draft, normative for M1 and M2; embedded unchanged by RFC-0005 for M3 |
| [RFC-0006](RFC-0006-canonical-json-and-signatures.md) | `secs()` (§4.2), new hash and signature tags (§5, §6.2) | Draft, normative for M1, M2 and M3 |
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
implement it; both verifiers reproduce every vector.

| Document | Content | Status |
|---|---|---|
| [RFC-0005](RFC-0005-negotiation.md) | Genesis, signed events (`join`, `propose`, `invite`, `reject`, `withdraw`), negotiation bundle, `VerifyNegotiation` (P1, B1–B2, N1–N5, V1–V8, G1, G2, O1–O4, Z1–Z4), inert events, candidates and status, negotiation state, result object, error codes, security considerations, MVP walkthrough | Draft, normative for M3 |
| [RFC-0004](RFC-0004-agreements.md) | Embedded unchanged; `warded/0.4` (§14.1) | Draft, normative for M1 and M2; embedded unchanged by RFC-0005 for M3 |
| [RFC-0003](RFC-0003-delegation-and-revocation.md) | Called unchanged by each embedded RFC-0004 run; `warded/0.4` | Draft, normative for M2 and M3 (called by RFC-0004 inside RFC-0005) |
| [RFC-0006](RFC-0006-canonical-json-and-signatures.md) | New hash tags `warded/v1/negotiation-id`, `warded/v1/negotiation-event-id`; signature tag `warded/v1/negotiation-event` | Draft, normative for M1, M2 and M3 |
| [ADR-0007](adr/ADR-0007-negotiation-event-graph.md) | Event graph, positive causal rules, inert events, candidates by `version_id`, outer verdict independent of inner results; alternatives; decisions D1–D6 | Accepted |
| [testvectors/README.md](../testvectors/README.md) | `negotiation/` category and M3 required coverage | Draft |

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

## Planned documents

RFC-0001 Constitution. Conflicts and dependencies (M4) will extend
RFC-0005 through the reserved event kinds and a new `spec` value. Identity
rotation and recovery (M2b) will extend RFC-0002.
Resource capabilities (M5) will not extend RFC-0003: they use an existing
capability system, UCAN as reference candidate (ADR-0006).

## Open questions carried forward

From handoff §18, not decided by M1, M2 or M3: identity rotation, recovery
and key compromise (M2b, Q1, Q11); amendments (M4); dependency and conflict
semantics (M4, Q8, Q9); evidence retention and privacy (Q10); legal
interpretation (Q14). The gateway moved to its own repository,
wardedhq/warded-mcp (ADR-0002, update of 2026-12-08).

Decided for M3 (ADR-0007, Accepted, decisions D1–D6):

- partial agreements (Q6, partially): only unanimous RFC-0004 consent to a
  proposed version binds; a partial agreement is an independent agreement
  among a subset of the members, from its own proposal (D2). Amendments and
  "X only if Y" dependencies between agreements remain M4;
- concurrency (Q7, for M3): no total order, sequencer or lock; the result is
  a pure function of the event set; concurrent proposals coexist; the same
  version proposed twice is one candidate; equivocation has no effect beyond
  what the events say. Closure and finality (detecting withheld events)
  remain open (D6, M4);
- rule-breaking events are inert, not INVALID (D1); attribution requires
  every participant's admitted join, and origin agreements cannot be
  proposed (D4); agents sign no negotiation events in M3 (D5, a
  negotiation-scoped caveat is the first M3.1 / M4 item);
- the protocol moves to `warded/0.4` (D3).

Decided for M2 (ADR-0005, Accepted; ADR-0006, Accepted): positive
revocation freshness (Q12), retroactive revocation, the 24-hour cap on
`check=none` delegations, no open-ended root delegations (`warded/0.3`), and
consent authority kept native (Q5). Still open after M2 and M3:

- resource capabilities for M5: UCAN or Biscuit, confirmed by the M5 ADR
  (ADR-0006);
- time evidence or countersigned consent receipts that would make delegated
  consents durable (Q11, Q12; deferred by ADR-0007 to the evidence work);
- deferred: ancestor revocation and a `subject` member, `version_id`-level
  scoping, standalone authority checks for consent authority.
