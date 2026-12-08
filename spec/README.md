# Warded Protocol specifications

License: CC-BY-4.0 (see `LICENSE`).

The protocol vision, principles and backlog are in
`docs/PROJECT_HANDOFF.md`. This directory holds the normative documents.

Current protocol version: **`warded/0.3`** (pre-release; it supersedes
`warded/0.2` and `warded/0.1`, see RFC-0004 §14).

## Milestone M1 — signed agreements, verified independently

Goal: a multi-party agreement that two independent implementations (Go,
TypeScript) verify with identical results, with no server.

| Document | Content | Status |
|---|---|---|
| [RFC-0006](RFC-0006-canonical-json-and-signatures.md) | Canonical JSON profile, encodings, integer time arithmetic, hashing, Ed25519 profile, domain tag registry | Draft, normative for M1 and M2 |
| [RFC-0002](RFC-0002-identity.md) | `did:key` Ed25519 actor identifiers (M1 subset) | Draft, normative for M1 and M2 |
| [RFC-0004](RFC-0004-agreements.md) | Agreement, consent, bundle, identifiers, validation algorithm, VALID/INVALID/INDETERMINATE | Draft, normative for M1 and M2 |
| [testvectors/README.md](../testvectors/README.md) | Conformance vector format and required coverage | Draft |

## Milestone M2 — delegated consent and verifiable revocation

Goal: an agent consents for a participant through a verifiable, attenuating
delegation chain; the participant revokes that authority and every
independent verifier sees it, with explicit freshness.

State: specified (RFC-0003, RFC-0004, `warded/0.3`) and implemented by both
verifiers (`protocol/`, `interop/ts-verifier/`), which agree on every
vector; the design (ADR-0005) is *Accepted* (maintainer decisions of
2026-12-08).

| Document | Content | Status |
|---|---|---|
| [RFC-0003](RFC-0003-delegation-and-revocation.md) | Delegation and revocation status objects, identifiers, caveats and attenuation, revocation (union) and freshness (positive) semantics, VerifyChain (C10–C15), meaning of VALID for delegated consent | Draft, normative for M2 |
| [RFC-0004](RFC-0004-agreements.md) | Bundle members `delegations` / `revocations`, consent `authority`, full validation order (P1, B1–B2, A1–A8, D1–D8, S1–S7, C1–C15, R1–R4), result object, error codes | Draft, normative for M1 and M2 |
| [RFC-0006](RFC-0006-canonical-json-and-signatures.md) | `secs()` (§4.2), new hash and signature tags (§5, §6.2) | Draft, normative for M1 and M2 |
| [ADR-0005](adr/ADR-0005-delegation-and-revocation.md) | Design choice and alternatives | Accepted |
| [testvectors/README.md](../testvectors/README.md) | M2 required coverage | Draft |

## Decisions

| ADR | Decision | Status |
|---|---|---|
| [ADR-0001](adr/ADR-0001-component-licensing.md) | Separate licenses per component | Accepted |
| [ADR-0002](adr/ADR-0002-repository-layout.md) | Independent `protocol/` Go module | Accepted |
| [ADR-0003](adr/ADR-0003-canonicalization.md) | RFC 8785 JCS with a strict input profile | Accepted |
| [ADR-0004](adr/ADR-0004-signature-profile.md) | Ed25519 strict profile, domain tags, did:key, content IDs | Proposed |
| [ADR-0005](adr/ADR-0005-delegation-and-revocation.md) | Delegation chains, union revocation, positive freshness, warded-jcs objects, no open-ended roots | Accepted |
| [ADR-0006](adr/ADR-0006-warded-ucan-boundary.md) | Consent authority stays native; resource capabilities (M5) use an existing system, UCAN as reference candidate | Accepted |

## Planned documents

RFC-0001 Constitution, RFC-0005 Autonomous negotiation as a signed event
graph (M3). Identity rotation and recovery (M2b) will extend RFC-0002.
Resource capabilities (M5) will not extend RFC-0003: they use an existing
capability system, UCAN as reference candidate (ADR-0006).

## Open questions carried forward

From handoff §18, not decided by M1 or M2: identity rotation, recovery and
key compromise (M2b, Q1, Q11); partial-agreement semantics and amendments
(M3); negotiation concurrency (M3, event graph agreed in principle);
dependency and conflict semantics (M4); evidence retention and privacy;
legal interpretation; whether the gateway moves under `gateway/` (ADR-0002).

Decided for M2 (ADR-0005, Accepted; ADR-0006, Accepted): positive
revocation freshness (Q12), retroactive revocation, the 24-hour cap on
`check=none` delegations, no open-ended root delegations (`warded/0.3`), and
consent authority kept native (Q5). Still open after M2:

- resource capabilities for M5: UCAN or Biscuit, confirmed by the M5 ADR
  (ADR-0006);
- time evidence or countersigned consent receipts that would make delegated
  consents durable (Q11, Q12; M3 or evidence work);
- deferred: ancestor revocation and a `subject` member, `version_id`-level
  scoping, standalone authority checks for consent authority.
