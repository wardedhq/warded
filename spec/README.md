# Warded Protocol specifications

License: CC-BY-4.0 (see `LICENSE`).

The protocol vision, principles and backlog are in
`docs/PROJECT_HANDOFF.md`. This directory holds the normative documents.

## Milestone M1 — signed agreements, verified independently

Goal: a multi-party agreement that two independent implementations (Go,
TypeScript) verify with identical results, with no server.

| Document | Content | Status |
|---|---|---|
| [RFC-0006](RFC-0006-canonical-json-and-signatures.md) | Canonical JSON profile, encodings, hashing, Ed25519 profile | Draft, normative for M1 |
| [RFC-0002](RFC-0002-identity.md) | `did:key` Ed25519 actor identifiers (M1 subset) | Draft, normative for M1 |
| [RFC-0004](RFC-0004-agreements.md) | Agreement, consent, bundle, identifiers, validation algorithm, VALID/INVALID/INDETERMINATE | Draft, normative for M1 |
| [testvectors/README.md](../testvectors/README.md) | Conformance vector format | Draft |

## Decisions

| ADR | Decision | Status |
|---|---|---|
| [ADR-0001](adr/ADR-0001-component-licensing.md) | Separate licenses per component | Accepted |
| [ADR-0002](adr/ADR-0002-repository-layout.md) | Independent `protocol/` Go module | Accepted |
| [ADR-0003](adr/ADR-0003-canonicalization.md) | RFC 8785 JCS with a strict input profile | Accepted |
| [ADR-0004](adr/ADR-0004-signature-profile.md) | Ed25519 strict profile, domain tags, did:key, content IDs | Proposed |

## Planned documents

RFC-0001 Constitution, RFC-0003 Capabilities and delegation (M2),
RFC-0005 Autonomous negotiation as a signed event graph (M3).

## Open questions carried forward

From handoff §18, not decided by M1: identity rotation and recovery (M2b),
capability representation (M2), revocation freshness sources (M2),
partial-agreement semantics and amendments (M3), negotiation concurrency
(M3, event graph agreed in principle), dependency and conflict semantics
(M4), evidence retention and privacy, legal interpretation, and whether the
gateway moves under `gateway/` (ADR-0002).
