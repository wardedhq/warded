# ADR-0006 — Boundary between Warded consent authority and resource capabilities (UCAN)

- Status: Accepted for the boundary (sections 1 and 3; 2026-12-08,
  maintainer decision: consent authority stays native to Warded, resource
  capabilities use an existing system). Section 2 names UCAN as the
  reference candidate for M5; the M5 ADR confirms it, or switches to
  Biscuit, against the criteria listed there.
- Amended on 2026-12-09 by ADR-0010 (still Accepted): section 2 is
  superseded and section 3 amended; resource authority is Warded-native
  in `warded/0.7` (RFC-0003 resource delegations, RFC-0007 requests). See
  the section "Amendment (2026-12-09, ADR-0010)" at the end. The text
  before that section keeps its wording of 2026-12-08, apart from the
  earlier note of ADR-0009 in section 2.
- Depends on: ADR-0004 (*Proposed*) and ADR-0005 (*Accepted* on
  2026-12-08). If ADR-0005's
  freshness model or its `check: "none"` cap changes, the revocation
  argument of section 1 is re-examined.
- License of this document: CC-BY-4.0
- Handoff §18 questions addressed: 5 (capability representation); 12
  (revocation freshness) for resource capabilities only
- Related: ADR-0002 (independent `protocol/` module), ADR-0003 (JCS),
  ADR-0004 (signature profile), ADR-0005 (M2 delegation and revocation)

## Context

The handoff keeps two objects apart (§4.3, table): a **delegation** is a
"Transfer of bounded authority", a **capability** is a "Technical
authorization", and "A commitment is not a capability." It also requires
(§10) that "The resource server must enforce access control." and that "A
signed agreement must never automatically replace the authorization checks
of the system controlling the resource."

Warded therefore needs two different kinds of authority:

1. **Consent authority (M2).** The authority to consent to an agreement on
   behalf of a participant: "Agent A may accept, for Alice, agreements of
   this kind, in this role, with these counterparties". It is checked by
   any verifier, offline, from a bundle (RFC-0003, RFC-0004).
2. **Resource capabilities (M5).** The authority to perform an operation on
   a resource: "this agent may read these WhatsApp chats" or "may send to
   this contact after confirmation". It is checked by the system that
   controls the resource (the gateway, which becomes Warded's reference
   resource server in M5), at the moment of the operation.

Before this ADR, the roadmap planned to cover both with Warded's own format:
RFC-0003 delegations for consent, extended in M5 with resource caveats and
a standalone authority check (ADR-0005, "Deferred items"). An external
review on 2026-12-08 recommended the opposite: adopt UCAN as Warded's
authorization and delegation layer for everything, and focus Warded on
negotiation and agreements. This ADR settles where the boundary lies.

### UCAN and Biscuit as of 2026-12-08 (primary sources)

UCAN ([ucan-wg/spec], [ucan-wg/delegation], [ucan-wg/invocation],
[ucan-wg/revocation]):

- The spec, delegation and invocation texts on `main` are headed
  "Version 1.0.0", but no 1.0.0 is tagged or released: the newest tag of
  the spec repository is `v1.0-rc.1` (2024-08-07), and the core text was
  still amended in place on 2026-10-22 (canonical signatures made
  mandatory, #211; a fix to the shared policy fixture, #209). Revocation
  is `v1.0.0-rc.1` (last changed 2025-07-14), and the core spec rates it
  RECOMMENDED, not REQUIRED. The container format is `v0.1.0`.
- Tokens are DAG-CBOR envelopes `[signature, {h: varsig header,
  "ucan/<tag>@<version>": payload}]`, identified by CIDv1 (SHA-256,
  DAG-CBOR). Other encodings (DAG-JSON) are for presentation only;
  signatures are verified over DAG-CBOR.
- A delegation has `iss`, `aud`, `sub`, one `cmd` (a slash path; shorter
  commands prove longer ones), `pol` (a policy language with jq-like
  selectors, comparisons, `like` globs, `and`/`or`/`not`, `all`/`any`),
  `nonce`, `meta` (signed, but "not delegated authority"), `nbf`, `exp`.
  `sub: null` is a "powerline" that delegates all future authority
  regardless of subject (the prior subject in the chain is substituted at
  validation; a powerline must not be the root). There is no delegation
  depth limit.
- An invocation carries `prf`, the ordered list of delegation CIDs from the
  subject to the invoker, and `args`, which must satisfy every policy in the
  chain. The executor performs it and must check ownership of external
  resources at execution time.
- Required cryptosuite: SHA-256; Ed25519 (RECOMMENDED), P-256, secp256k1;
  `did:key`.
- Revocation is an invocation naming a delegation CID. Any issuer upstream
  in the chain may revoke, and the authority to revoke may itself be
  delegated to a principal outside the chain. There is no global list:
  "the Agent that controls a resource MUST maintain a cache of Revocations
  for which it is the Subject" and MAY cache gossiped revocations about
  other subjects. Revocation is eventually consistent, with **no positive
  or time-bounded freshness proof** of non-revocation. The revocation text
  still uses pre-1.0 invocation fields (`do: "ucan/revoke"`, `iff`), so no
  1.0-shaped revocation format exists yet.
- Implementations: Go [`github.com/ucan-wg/go-ucan`] v1.2.0 (2026-09-12,
  Apache-2.0 OR MIT; delegation, invocation, policy and container; **no
  revocation**, no promise; it predates the spec commits #209 and #211 and
  links the delegation spec at branch `v1_ipld`). TypeScript:
  `@ucans/ucans` targets 0.8.1 and is unmaintained; `iso-ucan` 3.0.0 uses
  1.0 token shapes but does not claim conformance. Rust: `rs-ucan` targets
  `v1.0.0-rc.1`, with no 1.0 release on crates.io.
- Shared fixtures exist in the spec repository (`fixtures/1.0.0/`:
  delegation, invocation, policy; none for revocation).

Biscuit ([eclipse-biscuit/biscuit]), the main alternative: an Eclipse
Foundation incubating project (Apache-2.0) with a versioned specification
(block versions v3.0 to v3.3); Protobuf tokens made of signed blocks
(Ed25519 by default, P-256); a Datalog dialect whose evaluation limits are
left to implementations; offline attenuation by appending blocks;
revocation identifiers per block checked against a list held by the
verifier, with no freshness mechanism; Go `biscuit-go` v2.2.2 (no
third-party blocks); 38 official cross-implementation samples.

## Decision

### 1. Consent authority stays native (RFC-0003)

The authority to consent to an agreement on someone's behalf remains the
`warded.delegation` and `warded.revocation-status` objects of RFC-0003,
verified by `VerifyChain`. It is not expressed as UCAN, in either direction,
for `warded/0.x`.

Reasons:

- **One verification surface for third-party verifiers.** This is the
  deciding reason. Every Warded object is canonical JSON (ADR-0003), hashed
  and signed under domain tags (ADR-0004), and two independent
  implementations must agree byte for byte with no dependency beyond the
  standard library (ADR-0002). UCAN tokens would add DAG-CBOR, CIDs,
  multibase and varsig to both verifiers, and to every third party that
  checks a consent.
- **Positive freshness for third-party verifiers.** A consent verifier is
  an arbitrary third party, offline, possibly long after the fact. Neither
  model lets it detect a revocation that is withheld from it. UCAN bounds
  that exposure only by the delegation's `exp`. RFC-0003 bounds it by
  `max_age`, independently of the delegation window, for `check: "status"`
  links (and by the window, at most 24 h, for `check: "none"` links), and a
  status that omits a link from `active` fails closed. ADR-0005 rejected
  negative-only statuses, the model UCAN revocation follows, because they
  fail open when an issuer forgets a revoked id. This argues against UCAN's
  revocation specification rather than against UCAN tokens as such
  (positive statuses could be layered over UCAN CIDs); the encoding cost
  above is what rules out the tokens themselves.
- **Scoping UCAN does not model natively.** Consent authority is scoped by
  agreement, role and counterparties, forbids a delegate that is a party to
  the agreement (`E_SCOPE`, ADR-0005 decision of 2026-12-08), and limits
  depth (`delegate`). Encoding this in UCAN would need a custom command
  namespace, a pinned subset of `pol`, and rules outside UCAN anyway.
- **Stability.** UCAN 1.0 has no tagged release and its revocation part is
  a candidate in pre-1.0 shapes. Pinning a commit is acceptable for one
  resource server that chooses its library (section 2), not for a format
  that every third-party consent verifier must implement identically.

ADR-0005's conceptual mapping to UCAN 1.0 stays as documentation. No wire
compatibility is claimed.

### 2. Warded defines no capability format of its own for resources

For resource operations (M5 onwards), Warded will **not** extend RFC-0003
with resource caveats, and will not design its own capability token. It
adopts an existing capability system. **UCAN 1.0 (delegation, invocation,
policy) is the reference candidate**; Biscuit is the documented alternative.

UCAN fits this side better than consent because the verifier is the
resource server itself, at the time of the operation, enforcing its own
policy; it can pin one library and one spec revision. On revocation, UCAN
requires the agent that controls a resource to keep a cache of revocations
for which it is the Subject. That is the gateway only if M5 makes the
gateway's DID the `sub` and root issuer of resource delegations (UCAN's
"wrapping existing systems" pattern). If the account owner's DID is the
`sub`, the gateway is only the Executor, and M5 must itself require the
gateway to keep that cache and to accept revocations. Either way, a
revocation that reaches the gateway applies to every later operation it
executes. A revocation that cannot reach it (another device, an
intermediate delegate, the gateway offline) is bounded only by `exp`; each
additional resource server needs its own delivery; and an auditor checking
a past operation is an offline verifier again. M5 must therefore bound
exposure positively, not only by delivery.

The M5 ADR confirms UCAN, or switches to Biscuit, against these criteria,
each backed by test vectors:

- **Pinned revision.** A spec commit SHA (not "1.0") that the Go library
  used by the gateway actually targets, with the shared `fixtures/1.0.0/`
  passing. `go-ucan` v1.2.0 predates spec commits #209 and #211: M5 pins a
  revision it supports, or waits for a release tested against the pinned
  fixtures.
- **Subject and revocation.** Whose DID is `sub` (gateway or owner); which
  revocation wire format is accepted (the revocation text is pre-1.0 and
  `go-ucan` does not implement it); how the gateway receives and stores
  revocations; and a **positive bound** on undelivered revocations: a
  maximum `exp` for every delegation in a chain that allows a send, and/or
  delegations accepted only after local enrollment by the owner through
  the CLI (no MCP tool). Vector: an unenrolled or expired chain is refused.
- **Replay.** Invocations are single-use (CID or nonce recorded) with a
  short `exp`. Vector: a replayed send is refused.
- **Clock and limits.** The clock and skew used for `nbf`/`exp`; a maximum
  proof-chain length and token size (UCAN has none); powerlines
  (`sub: null`) refused unless the M5 ADR justifies them.
- **Binding.** The gateway's own DID, and checks that invocation `aud` and
  `sub` are the expected DIDs.
- **Composition with the gateway's controls.** A capability is necessary,
  never sufficient: the local policy, human confirmation of every send and
  rate limits still apply, and confirmations are still counted.
- **Audit.** The audit log records the invocation CID and the proof CIDs.
- **Key compromise.** The maximum exposure window for a compromised agent
  key; owner-key compromise is M2b. *(ADR-0009, `warded/0.6`: an owner
  that is a `did:warded` can rotate and declare a compromised op key in
  its key events; a `did:key` owner still cannot. How capabilities follow
  a rotation is left to M5.)*
- **Policy subset.** The `pol` features the gateway accepts (Biscuit: the
  pinned Datalog limits), so that a policy means the same in every
  implementation that issues it.
- **Commands.** A command namespace for gateway operations (for example
  `/warded/wa/read`, `/warded/wa/send`) outside the reserved `/ucan`.
- **Dependency placement.** The capability library is a dependency of the
  gateway module only; `protocol/` stays standard-library only (ADR-0002).

### 3. The two layers stay independent

- A VALID agreement never grants a capability (handoff §10); a valid
  capability never proves consent (this ADR), nor that a commitment was
  fulfilled (handoff §4.3). A resource server applies its own policy and
  may require both.
- If a resource server requires an agreement for an operation, the
  binding MUST be enforced by a policy (`pol` over `args`, or the Biscuit
  equivalent) in the delegation issued by the subject; the subject's DID
  MUST be a participant of that agreement; the bundle is verified at the
  server's clock; and only VALID permits the operation (INDETERMINATE,
  including `E_REVOCATION_STALE`, fails closed). UCAN `meta` MUST NOT be
  used for authorization: it is signed but not delegated authority, so an
  invoker could name any agreement there. The exact binding is specified,
  with vectors, by the M5 ADR.
- The same `did:key` Ed25519 identity may act in both layers. Whether one
  key signs in both is an M5 decision. Signing inputs cannot be confused: a
  Warded signing input starts with a `warded/v1/…` tag (byte `0x77`,
  RFC-0006 §6.2), while UCAN signs the DAG-CBOR encoding of its two-entry
  `SigPayload` map (first byte `0xa2`).

## Alternatives considered

| Option | Why not adopted |
|---|---|
| **UCAN for both consent and resources** (external review, 2026-12-08) | Adds a second encoding and signature surface to both independent verifiers and to every third-party consent verifier; brings UCAN's negative, eventually consistent revocation to offline verifiers; does not model agreement, role or party scoping natively; UCAN 1.0 is untagged and its revocation is a pre-1.0 candidate. Cost, not a reason: it would also replace the specified and tested M2. |
| **Native for both** (plan before this ADR) | Warded would build and maintain a third capability system next to UCAN and Biscuit, with no ecosystem, for a problem they already address at the resource server. Its advantage, lost here: one revocation path for an agent's consent authority and its resource access. |
| **Pluggable authorization engine for consent** (adapter interface, UCAN as first engine) | A consent verdict must be identical in every implementation and for every verifier; a pluggable engine makes VALID depend on which engine a verifier runs. Acceptable for resources, where one server enforces its own policy. |
| **Biscuit as reference for M5** | Kept as alternative. Its revocation model is equivalent to UCAN's (a list held by the verifier). `go-ucan` lacks revocation while `biscuit-go` lacks third-party blocks (needed only if M5 uses third-party attestations); Datalog limits would have to be pinned by the gateway. Biscuit has a versioned specification and official cross-implementation samples. UCAN is preferred because it shares `did:key` and Ed25519 with Warded identities. |

## Consequences

- M2 (RFC-0003) is unchanged by this ADR. ADR-0005's deferred item
  "resource caveats (M5), reusing VerifyChain" is replaced by this ADR; the
  standalone authority check stays deferred, for consent authority only.
  ADR-0002's planned `capability/` package in `protocol/` is no longer
  planned.
- The M5 milestone becomes: the gateway checks capabilities (UCAN, or
  Biscuit per the M5 ADR) for resource operations, on top of its local
  policy and human confirmation, and may require a VALID Warded agreement
  under the rules of section 3.
- **Two revocation paths.** An agent's consent delegation (Warded) and its
  resource capability (UCAN) are revoked separately: revoking one does not
  affect the other. M5 tooling must offer a single "revoke this agent"
  action that revokes both, and the documentation must say so.
- Interoperability claims stay precise: Warded is not UCAN-compatible and
  says so; a future mapping or adapter needs its own ADR and vectors.
- Revisiting section 1 needs a new `spec` value; sections 2 and 3 are
  confirmed or amended by the M5 ADR.

## Amendment (2026-12-09, ADR-0010)

On 2026-12-09 the maintainer rejected every external capability format for
M5 (no UCAN, no Biscuit), then chose to extend the specification
(ADR-0010, decision MD1). **In M5, resource operations no longer use an
external capability system: Warded defines resource delegations and
requests natively, in `warded/0.7`.** A resource delegation is an RFC-0003
delegation with the members `servers` and `resources` (RFC-0003 §4.1,
§7.8); each operation is asked by a `warded.request` signed by the agent
and checked by VerifyRequest (RFC-0007), in both independent verifiers.
The sections above keep their wording of 2026-12-08, apart from the
earlier note of ADR-0009 (2026-12-09) in section 2; this section says
what still holds and what is superseded.

### What still holds

- **Section 1, unchanged.** Consent authority stays native (RFC-0003) for
  the reasons given there. The deciding reason, one verification surface,
  now also covers resource authority: requests and resource delegations
  are canonical JSON signed under domain tags, so no verifier needs
  DAG-CBOR, CIDs, multibase or varsig.
- **Necessary, never sufficient.** A VALID VerifyRequest result is
  necessary and never sufficient: the resource server keeps its own
  policy, human confirmations and limits, and still counts confirmations
  (RFC-0007 §11.2; the "Composition" criterion of section 2).
- **The separation of consent and access** (section 3, first bullet). A
  VALID agreement never grants authority over a resource (RFC-0004 §9.2);
  a resource delegation never makes a consent count (RFC-0003 C13), a
  consent delegation never authorizes a request (RFC-0007 step QS), and a
  VALID request result proves neither consent nor that a commitment was
  fulfilled.
- **The binding criteria** (section 3, second bullet), with the mechanism
  renamed. The binding is an optional restriction that an issuer of the
  chain chooses, the owner or a delegate narrowing its grant (ADR-0010,
  D5): the caveats `agreements` and `counterparties` of the resource
  delegation chain whose root the subject issued. When a chain carries
  them, the subject (the owner, `chain[0].issuer`) and the counterparty
  MUST be participants of the agreement; the embedded agreement bundle is
  verified at the server's time; only VALID permits the operation, and
  anything INDETERMINATE fails closed. This is step QA of RFC-0007, with
  vectors. A server whose own policy requires a binding for an operation
  refuses a request that is unbound, or bound to another version or
  counterparty (RFC-0007 §11.2). The sentence on UCAN `meta` is moot.
- **One identity in both layers** (section 3, third bullet). The same
  `did:key` may act in both layers, and one key may sign in both: there
  is now a single signature construction, and the domain tags of RFC-0006
  keep the signing inputs of requests, delegations and consents apart.
- **Precise interoperability claims.** Warded is not UCAN-compatible and
  says so; ADR-0005's conceptual mapping stays documentation only; a
  future mapping or adapter needs its own ADR and vectors.

### What is superseded

- **Section 2 as a whole**: the commitment not to extend RFC-0003 with
  resource caveats and not to design a capability token, UCAN as the
  reference candidate, Biscuit as the alternative, and the criteria as
  conditions on an external system. Resource authority is native in
  `warded/0.7`; no external capability format is accepted in M5;
  adapters, if ever wanted, are deferred, each with its own ADR and
  vectors.
- **In section 3**, the mechanism of the binding (`pol` over `args`, or
  the Biscuit equivalent), as above.
- **In the Consequences**: ADR-0005's deferred item "resource caveats
  (M5), reusing VerifyChain" is reinstated in a narrower form (exact-match
  `servers` and `resources` caveats, used through requests), while the
  standalone authority check stays deferred for consent authority;
  ADR-0002's `capability/` package stays dropped, since requests live in
  `protocol/request` and VerifyRequest in `protocol/verifier`; the M5
  milestone is the gateway verifying requests under resource delegations
  (RFC-0007), on top of its local policy and human confirmation; and
  **"Two revocation paths" becomes one mechanism**: RFC-0003 statuses
  revoke delegations of both kinds, so one owner status revokes an
  agent's consent and resource authority together (ADR-0010, MD3).

### The criteria of section 2, answered natively

| Criterion | Answer in `warded/0.7` |
|---|---|
| Pinned revision | `warded/0.7` itself: RFC-0003 and RFC-0007, with `request/` vectors that the Go and the clean-room TypeScript verifiers both pass |
| Subject and revocation | The owner is `chain[0].issuer`, and the server checks it is the owner it recognizes (RFC-0007 §11.2). Revocation uses RFC-0003 statuses, which the server stores and always includes (§11.1). Positive bound: `max_age` freshness and the validity window; in warded-mcp, enrollment by the owner's CLI only and window caps (ADR-0010). Vectors: unknown, expired and stale chains are refused |
| Replay | `request_id` is single-use, a server obligation (RFC-0007 §11.4), with a lifetime of at most 300 seconds fixed by the specification. Replay is tested by the server's tests, since a verifier holds no state |
| Clock and limits | The server's time is `at`, with a 60-second allowance on `issued_at`; chains of at most 8 links (the gateway enrolls one); bundles of at most 1 MiB; no powerlines, since every resource delegation names its `servers` and `resources` |
| Binding | `request.server` must be in the leaf's `servers` (QS), and the server checks that `result.server` is itself (§11.2); the agent is the leaf's audience and signs the request (C11, Q2) |
| Composition | Unchanged: necessary, never sufficient (§11.2) |
| Audit | Records keep `request_id`, the chain's `delegation_id` values and the exact request bundle (RFC-0007 §11.8) |
| Key compromise | An agent key: revoke its delegations, one status for both kinds. An owner: delegations of a `did:warded` owner are judged against its key events (RFC-0004 D9 and S8), which answers how authority follows a rotation; a `did:key` owner still cannot rotate (ADR-0010) |
| Policy subset | Exact-match caveats only: `actions`, `servers`, `resources`, `agreements`, `counterparties`; no policy language |
| Commands | Actions defined by each server profile (warded-mcp: `msg.read`, `msg.send`); the `agreement` namespace is reserved for consent authority |
| Dependency placement | `protocol/` stays standard-library only (ADR-0002); the gateway depends on the protocol module and on no capability library |

The cost recorded against "Native for both" in the table of alternatives
stands: Warded now maintains a capability format of its own, with no
ecosystem. ADR-0010 keeps it small (two members, one object, exact
matching, steps shared with consent verification) and obtains the
advantage that row named: one revocation path for an agent's consent
authority and its resource access. Handoff §18, question 5, is decided
for resources: native Warded objects.

[ucan-wg/spec]: https://github.com/ucan-wg/spec
[ucan-wg/delegation]: https://github.com/ucan-wg/delegation
[ucan-wg/invocation]: https://github.com/ucan-wg/invocation
[ucan-wg/revocation]: https://github.com/ucan-wg/revocation
[`github.com/ucan-wg/go-ucan`]: https://pkg.go.dev/github.com/ucan-wg/go-ucan
[eclipse-biscuit/biscuit]: https://github.com/eclipse-biscuit/biscuit
