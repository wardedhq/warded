# Warded — Project Context & Development Handoff

**Document:** Claude Code Development Handoff  
**Project:** Warded  
**Repository:** https://github.com/wardedhq/warded  
**Protocol version target:** 0.1  
**Current focus:** Autonomous Negotiation & Sovereign Cooperation  
**Status:** Architecture defined, implementation and repository state to be assessed.

---

# 1. YOUR MISSION

You are taking over the technical development of **Warded**, an ambitious open-source project designed to establish an open, decentralized infrastructure for sovereign cooperation between humans, organizations, applications and artificial intelligence agents.

Your responsibility is to:

1. Understand the project's vision and constitutional principles.
2. Inspect the existing repository and identify what has already been implemented.
3. Evaluate the current architecture against the specifications in this document.
4. Identify gaps, inconsistencies, technical risks and incomplete implementations.
5. Establish a practical implementation plan.
6. Continue development incrementally, with tests and security validation.
7. Preserve the project's long-term architectural direction without prematurely implementing unnecessary infrastructure.

Do not assume the repository is empty.

Do not blindly overwrite existing work.

Do not generate an entirely new architecture before inspecting the current implementation.

The repository's actual state is the source of truth for implementation status. This document is the source of truth for the intended product direction and current architectural decisions.

# 2. THE VISION

## 2.1 What is Warded?

Warded is an open protocol for sovereign digital cooperation.

Its ambition is to rethink how humans, organizations and autonomous artificial intelligence systems cooperate on the Internet.

Today, digital cooperation depends heavily on centralized platforms, proprietary identity systems, isolated permission models and implicit trust relationships.

Warded aims to provide a common, verifiable language through which independent actors can:

- Establish identities.
- Express intentions.
- Define commitments.
- Delegate authority.
- Negotiate cooperation.
- Create agreements.
- Verify consent.
- Exchange evidence.
- Manage dependencies.
- Revoke permissions.
- Exit cooperation.
- Establish new forms of cooperation autonomously.

Warded must not become another centralized platform controlling these relationships.

It must provide infrastructure that independent actors can implement, operate and verify without depending on a common Warded server.

## 2.2 Foundational statement

> Warded does not decide whom you should trust. Warded gives you the means to decide what you can trust, verify what others claim, and cooperate without surrendering your sovereignty.

Another central principle:

> Warded does not enforce agreement. It enables sovereign cooperation.

## 2.3 Long-term ambition

Warded is not merely:

- An AI security gateway.
- An identity provider.
- An authorization service.
- A blockchain project.
- A DAO.
- A token.

These may be useful components, but they are not the ultimate purpose.

The long-term ambition is an open infrastructure for an Internet in which humans, organizations, applications and autonomous agents can establish verifiable relationships and cooperate without surrendering control to a central authority.

The project should progressively support:

1. A Universal Trust Protocol.
2. Autonomous Agent Cooperation.
3. An Internet of Sovereign Actors.

The immediate engineering priority is the protocol foundation, not the entire ecosystem.

# 3. CONSTITUTIONAL PRINCIPLES

These principles are architectural constraints.

Every major technical decision should be evaluated against them.

## 3.1 Sovereignty

Every actor retains control over the resources and commitments they legitimately control.

No external actor can assume authority over another actor's resources without valid authorization.

## 3.2 Explicit Consent

Participation does not imply consent.

An invitation does not imply acceptance.

An agent cannot assume permissions.

Consent must be explicit, verifiable and scoped.

## 3.3 Least Authority

Every delegation must grant only the authority required for its purpose.

Delegated authority cannot exceed the authority of the delegator.

## 3.4 Revocability

Authority must be revocable by its legitimate owner.

Revocation must be verifiable.

The protocol must distinguish revocation from termination, withdrawal and expiration.

## 3.5 Verifiability

Identities, signatures, permissions, commitments and relevant lifecycle events must be independently verifiable.

## 3.6 Privacy by Design

Cooperation must not require unnecessary disclosure.

Sensitive documents, conversations and personal information must not be stored publicly on a blockchain.

## 3.7 Pluralism

Warded must not impose a universal moral framework.

Different actors may have different values, objectives and policies.

The protocol establishes neutral structural guarantees rather than imposing a single worldview.

## 3.8 Interoperability

No implementation or provider should own the protocol.

Independent implementations must be able to exchange and verify the same objects.

## 3.9 Open Infrastructure

Specifications, reference implementations and conformance tests should be publicly available.

## 3.10 Neutral Governance

Community governance can evolve the shared protocol.

It cannot take control of individual users' resources, private permissions or personal agreements.

## 3.11 Constitutional Integrity

Economic and political mechanisms cannot override the fundamental principles of sovereignty, consent and privacy.

## 3.12 Negotiated Cooperation

Independent actors must be able to negotiate changes to their cooperation without being forced to share identical interests, values or objectives.

Disagreement is a legitimate state, not necessarily a protocol failure.

---

# 4. FUNDAMENTAL ARCHITECTURAL DECISION: AGREEMENT

The fundamental unit of Warded is **The Agreement**.

The fundamental primitive is cooperation.

However, cooperation must be based on verifiable identities, evidence, consent and delegation.

## 4.1 Definition

A Warded Agreement is:

> A verifiable, structured expression of cooperation between two or more actors, defining their intentions, commitments, authorities, constraints, evidence requirements and termination conditions.

An agreement is not automatically a legally binding contract.

Depending on its context, it may represent:

- Technical consent.
- An operational convention.
- A mandate.
- A commercial arrangement.
- A delegation of authority.
- A legally binding contract, where applicable law provides that effect.

The protocol must not claim to determine legal validity universally.

## 4.2 Agreement components

An agreement should support:

1. Participants.
2. Intent.
3. Authority.
4. Commitments.
5. Constraints.
6. Evidence requirements.
7. Dispute resolution.
8. Lifecycle.

## 4.3 Core object distinction

These objects must remain conceptually separate:

| Object | Purpose |
|---|---|
| Actor | Human, organization or software entity |
| Identity | Verifiable identity and control of keys |
| Agreement | Accepted cooperation |
| Commitment | Declared obligation |
| Capability | Technical authorization |
| Delegation | Transfer of bounded authority |
| Policy | Conditions governing an action |
| Evidence | Supporting proof |
| Attestation | Signed assertion by an actor |
| Event | Verifiable lifecycle event |
| Negotiation | Process for reaching or changing cooperation |
| Proposal | Suggested change or cooperation |
| Response | Participant's position |
| Outcome | Formal result of negotiation |
| Dependency | Explicit relationship between objects |
| Dispute | Formal disagreement |
| Resolution | Recorded outcome of a dispute |

A commitment is not a capability.

A capability does not automatically prove that a commitment has been fulfilled.

---

# 5. AUTHORITY AND GOVERNANCE

Warded has several distinct authority domains.

## 5.1 Resource Authority

The legitimate owner or controller of a resource defines who can access it and under which conditions.

## 5.2 Agreement Authority

Participants define their cooperative commitments within the limits of their legitimate authority.

## 5.3 Protocol Governance

The community maintains shared specifications, compatibility and protocol evolution.

## 5.4 Network Governance

The network's governance manages collective infrastructure, economic parameters and shared resources.

These domains must not be confused.

A DAO vote cannot grant an AI agent permission to access someone's private files.

A validator cannot override a participant's consent.

A protocol maintainer cannot unilaterally change a private agreement.

---

# 6. AUTONOMOUS NEGOTIATION SPECIFICATION v0.1

This is the current primary development focus.

## 6.1 Objective

Autonomous Negotiation enables independent actors to negotiate, create, modify and terminate cooperation agreements.

A negotiation can produce:

- Agreement amendments.
- Partial agreements.
- Operational decisions.
- Temporary compromises.
- Autonomous cooperation.
- Multiple new agreements.
- New participants.
- Recorded disagreement.
- Suspension.
- Exit.
- Termination.

A negotiation may begin without an existing agreement.

## 6.2 Fundamental definition

> An Autonomous Negotiation is a verifiable process through which independent actors may propose, evaluate, accept, reject, and establish new forms of cooperation without requiring the consent of participants whose rights and obligations are not affected.

## 6.3 Three confirmed architectural decisions

These decisions have been explicitly selected and must be preserved.

### Decision A — Agreement independence: INDEPENDENT

A new agreement is independent by default.

Every agreement has:

- Its own identifier.
- Its own version.
- Its own participants.
- Its own consent requirements.
- Its own lifecycle.
- Its own revocation conditions.

A new agreement does not automatically inherit permissions, obligations or constraints from its origin.

It may reference an origin agreement for provenance.

Functional dependencies must be declared explicitly.

### Decision B — Participant admission: OPEN

A negotiation may invite new actors.

A new actor must:

1. Have a verifiable identity under the applicable profile.
2. Receive an explicit invitation.
3. Understand the proposed role and associated commitments.
4. Accept participation explicitly.
5. Satisfy the applicable admission policy.

Open participation does not mean automatic admission.

### Decision C — Agreement conflicts: EXPLICIT

Conflicts between agreements must be represented explicitly.

A conflict cannot be resolved through unilateral modification.

Resolution requires explicit consent from actors whose rights or obligations are affected.

Possible resolutions:

- Limited exception.
- Amendment.
- New replacement agreement.
- Suspension.
- Termination.
- Unresolved conflict.

A formal engine may detect structural contradictions and declared constraints.

It must not pretend to understand every semantic contradiction.

---

# 7. NEGOTIATION DATA MODEL

The following conceptual model should guide implementation.

```text
Negotiation
├── id
├── version
├── status
├── origin_agreements[]
├── participants[]
├── admission_policy
├── proposals[]
│   ├── author
│   ├── scope
│   ├── proposed_changes
│   └── required_consents[]
├── responses[]
├── evidence[]
└── outcomes[]
    ├── type
    ├── decisions[]
    ├── created_agreements[]
    ├── updated_agreements[]
    ├── unresolved_issues[]
    └── signatures[]
```

## 7.1 Negotiation

The process container.

A negotiation can exist without an origin agreement.

## 7.2 Proposal

A formal proposal submitted by an authorized participant.

It should include:

- Proposal ID.
- Author.
- Negotiation ID.
- Base version, if applicable.
- Scope.
- Proposed changes.
- Affected participants.
- Required consents.
- Expiration conditions.
- Evidence references.

## 7.3 Response

A signed response to a proposal.

Possible response types:

- ACCEPT.
- REJECT.
- COUNTER_PROPOSE.
- WITHDRAW.

A response must identify the exact proposal version it addresses.

## 7.4 Outcome

The formal result of a negotiation.

Possible result types:

```text
AGREEMENT_AMENDMENT
PARTIAL_AGREEMENT
OPERATIONAL_DECISION
TEMPORARY_COMPROMISE
AUTONOMOUS_COOPERATION
MULTI_AGREEMENT
NO_AGREEMENT
DISAGREEMENT_RECORDED
COOPERATION_SUSPENSION
COOPERATION_EXIT
COOPERATION_TERMINATION
```

An outcome may contain several decisions.

For example, one negotiation may produce a new agreement between Alice and Bob while recording an unresolved disagreement between Alice and Charlie.

---

# 8. NEGOTIATION LIFECYCLE

The negotiation and its resulting agreements have separate state machines.

## 8.1 Negotiation states

```text
OPEN
  ↓
PROPOSAL_SUBMITTED
  ↓
UNDER_DISCUSSION
  ↕
COUNTER_PROPOSAL
  ↓
OUTCOME_PROPOSED
  ↓
CONSENT_PENDING
  ↓
RESOLVED / PARTIALLY_RESOLVED
```

Alternative terminal states:

```text
NO_AGREEMENT
WITHDRAWN
EXPIRED
```

A resolved negotiation does not imply that all generated agreements are active.

## 8.2 Agreement states

```text
DRAFT
  ↓
PROPOSED
  ↓
ACCEPTED
  ↓
ACTIVE
  ↓
SUSPENDED / TERMINATED / EXPIRED
```

Definitions:

- ACCEPTED: all required consents have been obtained.
- ACTIVE: entry conditions are satisfied.
- SUSPENDED: cooperation temporarily interrupted.
- TERMINATED: cooperation ended.
- EXPIRED: validity period elapsed.

---

# 9. NORMATIVE INVARIANTS

These invariants are mandatory for a conforming implementation.

| ID | Rule |
|---|---|
| AN-001 | Every new agreement is structurally independent by default. |
| AN-002 | Functional dependencies must be explicit. |
| AN-003 | New participants must explicitly consent. |
| AN-004 | All affected actors must consent to changes affecting their rights or obligations. |
| AN-005 | Conflicts require explicit resolution. |
| AN-006 | Substantive changes create new immutable versions. |
| AN-007 | Evidence must distinguish declarations from verified facts. |
| AN-008 | Private information must not be exposed unnecessarily. |
| NEG-001 | Negotiation itself grants no authority. |
| NEG-002 | Participation does not imply consent. |
| NEG-003 | An actor cannot be committed without valid authority. |
| NEG-004 | Every autonomous agreement has its own lifecycle. |
| NEG-005 | Delegation cannot amplify authority. |
| NEG-006 | Existing agreements cannot be silently modified. |
| NEG-007 | Unaffected participants have no automatic veto. |
| NEG-008 | Refusal does not automatically invalidate unrelated agreements. |
| NEG-009 | Signatures are bound to exact versions and content. |
| NEG-010 | Revocation freshness must be explicit. |
| NEG-011 | Disagreement is a valid outcome. |
| NEG-012 | Evidence provenance must be verifiable. |

Important security rule:

A new negotiation must never be used to circumvent a restriction that genuinely applies to the proposed cooperation.

---

# 10. SECURITY AND CRYPTOGRAPHY

The following technical decisions still require formalization.

Potential initial choices:

- Go for the reference implementation.
- Ed25519 as a candidate signature profile.
- Deterministic serialization.
- Cryptographic content hashing.
- Explicit nonces and expiration.
- Public-key rotation and revocation.
- Merkle commitments where justified.
- Independent verification.

Do not assume that arbitrary JSON serialization is deterministic.

Define an explicit canonicalization profile before signing structured protocol objects.

Do not invent custom cryptographic algorithms.

Prefer established, maintained cryptographic libraries.

Security requirements:

- Replay protection.
- Signature verification.
- Key rotation.
- Revocation.
- Delegation validation.
- Capability scope enforcement.
- Expiration.
- Version integrity.
- Dependency validation.
- Privacy-preserving evidence references.

The resource server must enforce access control.

A signed agreement must never automatically replace the authorization checks of the system controlling the resource.

---

# 11. REFERENCE ARCHITECTURE

Keep the protocol independent of the network.

```text
Warded Protocol
│
├── Identity Engine
├── Authority Engine
├── Capability Engine
├── Agreement Engine
├── Negotiation Engine
├── Commitment Engine
├── Dependency Engine
├── Conflict Engine
├── Evidence Engine
├── Lifecycle Engine
└── Revocation Engine

Reference Implementations
│
├── Go SDK
├── TypeScript SDK
├── Independent Verifier
├── HTTP Adapter
└── MCP Adapter

Warded Network
│
├── Agreement Registry
├── Negotiation Outcome Registry
├── Evidence Commitments
├── Revocation Registry
├── Shared State Proofs
└── Governance
```

The network is optional for basic protocol operation.

An independent implementation must be able to create and verify agreements without a centralized Warded server.

## 11.1 Blockchain strategy

The long-term blockchain direction is a sovereign network for decentralized verification of trust relationships.

The blockchain's fundamental purpose is:

> Enable independent actors to verify trust relationships without depending on a central authority.

It is not primarily a payment blockchain.

It is not a universal identity database.

It must not store private conversations, documents, keys or sensitive permissions in plaintext.

Potential future technology:

- Cosmos SDK.
- CometBFT.
- Proof of Stake.

These are candidates to evaluate, not an instruction to start implementing the blockchain immediately.

The protocol must work before the blockchain exists.

## 11.2 Token strategy

A dual utility/governance token and DAO model have been explored.

However:

- No token is required for basic protocol use.
- No token holding grants authority over another actor's resources.
- No token economics should be finalized before network utility and security requirements are demonstrated.
- Legal and regulatory review will be required before any public token offering.

Do not implement tokenomics in the current MVP.

---

# 12. CURRENT MVP DEFINITION

The first MVP should demonstrate autonomous cooperation without requiring a centralized authority.

## Scenario

Actors:

- Alice: human resource owner.
- Agent A: software agent delegated by Alice.
- Bob: independent organization.
- Charlie: new potential participant.

Initial agreement:

```text
AGR-001
Alice + Agent A + Bob
```

Process:

1. Alice, Agent A and Bob establish an initial agreement.
2. Alice and Bob open a negotiation.
3. They propose a new autonomous cooperation.
4. Charlie is invited.
5. Charlie verifies the proposal and accepts.
6. Alice, Bob and Charlie sign the new agreement.
7. Warded creates `AGR-002`.
8. An independent verifier validates all signatures and conditions.
9. `AGR-001` remains unchanged.
10. A conflict with another agreement is declared.
11. The affected actors explicitly approve or reject its resolution.
12. Alice revokes a capability.
13. Operations requiring that capability are blocked.

Expected result:

- Autonomous agreement creation works.
- Admission is open but consent-based.
- Existing agreements remain unchanged.
- Authority cannot be amplified.
- Conflicts cannot be resolved unilaterally.
- Revocation is verifiable.
- Independent implementations agree on the result.

## MVP success criterion

Two independent implementations must be able to understand and verify the same agreement and its negotiation outcome without depending on a common central server.

This is more important than building a large feature set.

---

# 13. DEVELOPMENT BACKLOG

Use these Epics as the intended development structure.

## EPIC 0 — Protocol Foundations

Priority: P0.

- RFC-AN-001: Autonomous Negotiation Specification.
- RFC-AN-002: Agreement and Negotiation Data Model.
- RFC-AN-003: Consent and Authority Model.
- RFC-AN-004: Lifecycle and State Transitions.
- RFC-AN-005: Dependency and Conflict Model.
- RFC-AN-006: Threat Model.
- Define normalized errors.
- Define compatibility rules.

## EPIC 1 — Identity & Cryptographic Primitives

Priority: P0.

- Identity interface.
- Public-key verification.
- Signature profile.
- Canonical serialization.
- Content hashing.
- Nonce and replay protection.
- Key rotation and revocation.
- Signature conformance tests.

## EPIC 2 — Negotiation Engine

Priority: P0.

- Create negotiation.
- Register participants.
- Submit proposal.
- Submit counter-proposal.
- Accept, reject and withdraw.
- Invite new participant.
- Validate admission policy.
- Track required consents.
- Generate negotiation outcomes.
- Enforce negotiation state machine.

## EPIC 3 — Agreement Engine

Priority: P0.

- Create agreement.
- Generate unique agreement IDs.
- Manage versions.
- Register participants and roles.
- Collect independent signatures.
- Validate activation conditions.
- Support partial agreements.
- Support multiple agreements per outcome.
- Preserve provenance.
- Enforce independent lifecycle.

## EPIC 4 — Authority, Dependencies & Conflicts

Priority: P0.

- Validate delegated authority.
- Prevent capability escalation.
- Create explicit dependencies.
- Evaluate dependency validity.
- Detect declared constraint conflicts.
- Register conflict events.
- Identify affected participants.
- Collect explicit conflict-resolution consent.
- Implement conflict resolution outcomes.
- Enforce dependency failure behavior.

## EPIC 5 — Evidence & Lifecycle

Priority: P1.

- Evidence interfaces.
- Signed lifecycle events.
- Outcome verification.
- Agreement history.
- Revocation integration.
- Expiration handling.
- Dispute references.
- Privacy-preserving evidence references.

## EPIC 6 — SDKs & Interoperability

Priority: P1.

- Go SDK.
- TypeScript SDK.
- HTTP adapter.
- MCP adapter.
- Independent verifier CLI.
- Shared test vectors.
- Cross-implementation test suite.
- Compatibility tests.

## EPIC 7 — Warded Network Integration

Priority: P2.

- Agreement registry.
- Negotiation outcome registry.
- Evidence commitments.
- Revocation registry.
- State and inclusion proofs.
- Dependency references.
- Network synchronization.
- Testnet integration.

---

# 14. DEVELOPMENT ORDER

Recommended sequence:

### Phase 1 — Formalization

Finalize the protocol contracts, models, invariants and threat model.

### Phase 2 — Core Engine

Implement identities, signatures, negotiation, agreements and consent.

### Phase 3 — Autonomous Cooperation

Implement open admission, independent agreements, dependencies and explicit conflicts.

### Phase 4 — Verification

Build independent verification, adversarial tests and interoperability.

### Phase 5 — Network

Only after the local protocol is validated, integrate a shared decentralized registry.

Do not reverse this order just because blockchain implementation is technically interesting.

---

# 15. CODE SIZE ESTIMATES

Previous planning estimates:

| Scope | Approximate LOC |
|---|---:|
| Functional prototype | 2,000–4,000 |
| Secure interoperable MVP | 8,000–15,000 |
| Full protocol and network | 25,000–50,000+ |

These are rough planning estimates, not targets.

Do not write code to reach a line count.

Prioritize correctness, security, maintainability and test coverage.

The first useful milestone should be a complete end-to-end autonomous cooperation scenario.

---

# 16. IMMEDIATE INSTRUCTIONS FOR CLAUDE CODE

Start by inspecting the repository.

Do not modify files immediately.

## Step 1 — Repository audit

Inspect:

- Existing folder structure.
- Git status.
- Existing branches and recent commits.
- Go module and dependencies.
- Existing packages and interfaces.
- Existing tests.
- Existing documentation.
- CI workflows.
- Implementations created by previous parallel agents.
- TODOs and incomplete stubs.

Identify which of the following already exist:

- Encrypted storage.
- Keyring.
- Security policy.
- Audit log.
- Send confirmation.
- Untrusted content marking.
- WhatsApp client.
- MCP server.
- CLI.
- Documentation and CI.

These were previously planned as parallel implementation areas. Their actual completion must be verified rather than assumed.

## Step 2 — Architecture assessment

Produce a report containing:

1. Current repository architecture.
2. Existing working functionality.
3. Incomplete functionality.
4. Security concerns.
5. Inconsistencies with this specification.
6. Reusable components.
7. Components requiring refactoring.
8. Recommended implementation sequence.

Explicitly distinguish existing implementation from proposed architecture.

## Step 3 — Reconciliation

The initial Warded concept included a security gateway for protecting private conversations from AI misuse.

The project has since evolved into a broader open cooperation protocol.

Do not automatically discard useful existing security gateway functionality.

Evaluate how it could become a practical application or reference implementation of the protocol.

The gateway should enforce authority and resource access, while the protocol defines the interoperable trust and cooperation model.

## Step 4 — Implementation plan

Before substantial modifications, produce:

- Proposed repository structure.
- Technical architecture.
- RFC file organization.
- GitHub Epic and issue mapping.
- Dependency graph.
- Initial milestone.
- Test strategy.

Do not create a large number of redundant abstractions.

## Step 5 — Incremental implementation

After the audit and plan:

1. Implement or complete the foundational models.
2. Implement validation and cryptographic primitives.
3. Implement negotiation state transitions.
4. Implement agreement creation and independent lifecycle.
5. Implement explicit consent.
6. Implement dependency and conflict handling.
7. Implement independent verification.
8. Add adversarial tests.
9. Update documentation.

Keep changes incremental and reviewable.

Run tests after every meaningful milestone.

Never claim security validation merely because unit tests pass.

---

# 17. ENGINEERING REQUIREMENTS

## Code quality

- Clear package boundaries.
- Small, testable interfaces.
- Explicit error handling.
- Strong input validation.
- Deterministic behavior.
- Minimal global state.
- No unnecessary abstractions.
- No hidden authorization assumptions.

## Security

- Never invent cryptographic primitives.
- Never store private keys in source code.
- Never log secrets or sensitive user content.
- Never trust unsigned external data.
- Never treat an agent's claims as authorization.
- Never confuse a signature with proof of legitimate authority.
- Never bypass resource-server enforcement.
- Never silently activate an agreement with missing consent.

## Testing

Every core module must have:

- Unit tests.
- Invalid input tests.
- Negative authorization tests.
- Replay tests where applicable.
- Version consistency tests.
- Integration tests.
- Adversarial scenarios.

The conformance suite should eventually be usable by third-party implementations.

## Git practices

- Preserve existing work.
- Use small, focused commits.
- Avoid committing secrets, sessions, private keys or sensitive logs.
- Update documentation alongside protocol changes.
- Keep generated artifacts out of commits unless intentionally required.
- Do not delete the existing security gateway functionality without an explicit architectural reason.

---

# 18. IMPORTANT DESIGN QUESTIONS STILL OPEN

Do not silently invent final answers for these subjects.

Record and evaluate them during implementation.

1. Exact identity model and recovery mechanism.
2. Canonical serialization profile.
3. Signature and hash algorithm profiles.
4. Agreement identifier derivation.
5. Capability representation.
6. Exact semantics of partial agreements.
7. Concurrency and optimistic version control.
8. Dependency invalidation semantics.
9. Conflict detection boundaries.
10. Evidence retention and privacy.
11. Key compromise and historical signature handling.
12. Offline verification and revocation freshness.
13. Cross-implementation conformance format.
14. Legal interpretation of agreement types.

When a decision is required, present alternatives, trade-offs and a recommendation rather than silently making a foundational decision.

---

# 19. DEFINITION OF DONE

A feature is not complete simply because its implementation compiles.

For core protocol functionality, completion requires:

- Specification documented.
- Invariants identified.
- Implementation complete.
- Unit tests passing.
- Negative tests passing.
- Relevant security tests passing.
- Integration tests passing.
- Documentation updated.
- No unresolved critical security issue.
- Compatibility impact assessed.

For the MVP, an independent verifier must be able to validate a complete autonomous cooperation scenario.

---

# 20. FINAL DIRECTION

The objective is not to build the biggest system as quickly as possible.

The objective is to build a protocol whose guarantees remain valid even when its participants do not trust one another.

Warded should make it possible for:

- Humans to retain control over their resources.
- Organizations to cooperate across platforms.
- AI agents to act within explicitly delegated authority.
- Independent systems to verify agreements.
- New forms of cooperation to emerge autonomously.
- Participants to disagree without surrendering sovereignty.
- The ecosystem to evolve without a central authority controlling it.

The most important architectural principle is:

**An actor may request authority. It must never assume authority.**

And the most important product principle is:

**Cooperation should be possible without requiring central trust.**

Start by auditing the existing repository, then propose the smallest technically sound next step.

Build the foundation before building the ecosystem.