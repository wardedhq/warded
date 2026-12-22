# ADR-0010 — Warded-native resource delegations and requests (M5)

- Status: Accepted (2026-12-09, maintainer decisions MD1–MD4 and the
  specification-level decisions below, with decisions D2–D6 of the first
  M5 design round as carried; specified in RFC-0003, RFC-0007, RFC-0002,
  RFC-0004, RFC-0005 and RFC-0006, `warded/0.7`); maintainer
  confirmations 1–5 of 2026-12-10.
- Amends: ADR-0006, whose section 2 is superseded and section 3 amended,
  as ADR-0006 provides ("sections 2 and 3 are confirmed or amended by the
  M5 ADR"); ADR-0006 carries an amendment section pointing here.
- License of this document: CC-BY-4.0
- Protocol version: `warded/0.7`, which supersedes `warded/0.6` without
  compatibility.
- Handoff §18 questions addressed: 5 (capability representation) is
  decided for resource operations: native Warded objects. 12 (offline
  verification and revocation freshness) is answered for resource
  authority: RFC-0003 positive freshness applies to it. 10 (evidence
  retention and privacy) and 11 (key compromise) are answered in part:
  decision records are re-verifiable request bundles, and resource
  delegations of a `did:warded` owner follow its key events.
- Related: ADR-0002 (`protocol/` stays standard-library only), ADR-0004
  (signature profile), ADR-0005 (RFC-0003; its deferred resource caveats
  are reinstated here in a narrower form), ADR-0006 (boundary, amended),
  ADR-0008 (decision D4, cross-spec continuity debt), ADR-0009 (identity
  rotation; "capabilities after rotation" was left to M5)

## Context

### The gateway before M5

wardedhq/warded-mcp (GPL-3.0-or-later) is Warded's first resource server:
a single Go binary that speaks MCP over stdio, opens no port, and exposes
four tools, `list_chats`, `get_messages`, `search_messages` and
`send_message`. Its controls are local:

- per-chat read and write allowlists in a signed policy that only its CLI
  changes, narrowing with a code typed in the terminal and widening
  through a native OS dialog; no MCP tool reads or changes the policy;
- a human confirmation of every send (MCP elicitation or an OS dialog),
  with hourly and daily limits and a count of declined confirmations;
- encrypted storage, and an HMAC-chained audit log.

These rules are global: every connected MCP client gets the same access,
nothing records which agent asked for what, and the gateway holds no
signing key. The handoff requires the resource server to enforce access
control and forbids a signed agreement from replacing that check (§10),
keeps a commitment apart from a capability (§4.3), puts resource authority
with the system that controls the resource (§5.1), and ends the MVP
scenario with "Alice revokes a capability" and "Operations requiring that
capability are blocked" (§12, steps 12 and 13).

### What ADR-0006 asked, and what changed

ADR-0006 kept consent authority native (RFC-0003, its section 1) and gave
resource operations to an existing capability system, UCAN 1.0 as the
reference candidate and Biscuit as the alternative (section 2), to be
confirmed by the M5 ADR against eleven criteria backed by vectors. It
asked the M5 ADR to specify how a resource server binds an operation to a
Warded agreement (section 3), and to provide one "revoke this agent"
action across what it called two revocation paths (Consequences).
ADR-0009 left to M5 how capabilities follow a rotation of the owner's key.

A first M5 design round followed ADR-0006: four designs (UCAN, Biscuit,
an MCP-native UCAN profile and a minimal native gate) and six maintainer
decisions D1–D6 of 2026-12-09, D1 choosing an own standard-library UCAN
profile checker. Later the same day the maintainer **rejected every
external capability format for M5** (no UCAN, no Biscuit): resource
authority is Warded-native, through RFC-0003 delegations from the owner to
named agents, with Warded consent where relevant. A second round of three
designs answered that decision, and the maintainer chose to extend the
specification (MD1). This ADR records both rounds and the result.

### The state of the art on 2026-12-09

- **MCP authorization** (specification 2026-07-28): an HTTP server is an
  OAuth 2.1 resource server, but a stdio server SHOULD NOT follow the
  authorization specification. MCP has nothing for per-call authority,
  agent identity or delegation chains. A statement carried in
  `params._meta` under a reverse-DNS key sits outside MCP authorization
  and does not conflict with it on stdio.
- **UCAN and Biscuit**: the facts recorded in ADR-0006 still held (UCAN
  1.0 untagged, its revocation a pre-1.0 candidate with no time-bounded
  freshness; Biscuit tokens bearer tokens with no DID). They are recorded
  for the history of the decision; they are no longer criteria.
- **Other systems.** Macaroons verify only with the root secret; ZCAP-LD
  needs RDF canonicalization; GNAP, OAuth RAR and DPoP assume an
  authorization server and HTTP; the IETF individual draft on attenuating
  agent tokens binds a per-call proof to a tool and its exact arguments,
  as the request of this ADR does, but defines no revocation.
- **Comparable demonstrations** (Tenuo, `@grantor/mcp`, an SD-JWT tool
  governance demo, Auth0 for AI Agents) follow one script: a narrow grant
  lets a call through, an out-of-scope call is refused, a replay is
  refused, a revocation stops the next call, and someone else checks the
  record offline. Most fake the last step or keep revocation online only.

## Decision

1. **Resource delegations.** An RFC-0003 delegation with the new members
   `servers` (1–8 actor identifiers) and `resources` (1–64 opaque resource
   identifiers, exact match) is a **resource delegation**; one without
   them is a consent delegation (RFC-0003 §4.1, §7.8). The kind of a chain
   is fixed by its root: C12 fails `E_AMPLIFICATION` when a child changes
   kind, C13 rejects a resource leaf for a consent, and RFC-0007 rejects a
   consent leaf for a request (`E_SCOPE`). A resource delegation has no
   `roles`, no `commitments` and no action in the `agreement` namespace.
   It is issued, attenuated, revoked and kept fresh exactly like a consent
   delegation, by the same objects and steps.
2. **Requests.** Each operation is asked by a `warded.request` signed by
   the agent, the audience of the leaf: one server, one action, one
   resource or the granted set, a digest of the exact arguments, the leaf
   `delegation_id`, an optional bound agreement version, a nonce, and a
   lifetime of at most 300 seconds (RFC-0007 §4).
3. **VerifyRequest.** A pure function of the request bundle bytes and
   `at` (RFC-0007 §8): it reuses K1–K9, D1–D9, S1–S8, `RevokedSet`, C10,
   C12, C14 and C15 unchanged, adds request, scope, agreement and time
   steps, and reports the owner (`chain[0].issuer`), the agent, the
   server, the action, the resource and the granted set. INVALID never
   depends on `at`. Five codes are new.
4. **Server obligations** (RFC-0007 §11): the server assembles bundles
   from its own store, executes only on VALID, checks that it is the
   server named and that the owner is the one it recognizes for every
   resource concerned, enforces single use until `expires_at + 60`
   seconds (with a low-water mark and one store per server identifier),
   verifies again after any human confirmation, restricts set operations
   to the granted set, and keeps its own access control. VALID is
   necessary, never sufficient. Any other relying party compares the
   owner and the server with those it expects.
5. **Agreement binding** (ADR-0006 section 3; D5), an optional
   restriction chosen by an issuer of the chain: a resource delegation
   with `agreements` and exactly one counterparty authorizes requests
   only while the named agreement version, embedded in the request
   bundle, is VALID at `at` and within its validity period, with the
   owner and the counterparty among its participants (RFC-0007 step
   QA).
6. **One revocation mechanism.** RFC-0003 statuses revoke delegations of
   both kinds; one owner status stops an agent's consents and requests
   together.
7. **`warded/0.7`.** RFC-0002, RFC-0003, RFC-0004, RFC-0005 and RFC-0006
   move to `warded/0.7`; every `agreement/` and `negotiation/` vector is
   re-minted, and a `request/` vector category is added.
8. **No external capability format.** Warded accepts no UCAN, Biscuit or
   other capability token in `warded/0.7`, and claims no compatibility
   with any.

## Alternatives considered

### Second round (Warded-native, after the decision of 2026-12-09)

Three complete designs were written independently and scored by three
reviewers (out of 10).

| Design | Scores | Fatal flaws found | Outcome |
|---|---|---|---|
| **profile-only**: no spec change; grants are `warded/0.6` delegations and the per-call request a gateway profile (`warded-rs/1`) checked by the Go reference only | 6.5, 6.5, 7 | none | Recommended by the designers; not chosen (MD1) |
| **spec-extension**: `warded/0.7` with `servers` and `resources` on delegations, a `warded.request` object and VerifyRequest, implemented in both verifiers | 6, 5, 6 | none | Chosen by the maintainer (MD1); the base of this ADR |
| **consent-first-demo**: an agent may message a contact only under a VALID two-party agreement with that contact, consented for the owner by the agent | 3.5, 4, 3.5 | A VALID agreement became send authority, against ADR-0006 section 3 and handoff §4.3; revoking the agent broke the owner's agreement, and the agreement lapsed with the agent's mandate; the recipient had no unilateral stop (consent cannot be withdrawn, RFC-0004 §1); every ordinary contact, who has no Warded key, was refused, so real use was nil; "Bob consented" presented uninterpreted prose as consent to be messaged | Rejected |

### First round (external capability systems, before the decision)

| Design | Scores | Fatal flaws found | Outcome |
|---|---|---|---|
| **ucan**: an own standard-library UCAN profile checker in the gateway | 6.5, 4.5, 6 | Missed ADR-0006's "Pinned revision" criterion (no library targeted the current text) and its "Dependency placement" criterion | Base of the first-round synthesis (decision D1); void since the maintainer rejected external formats |
| **mcp-native**: UCAN invocations in `_meta`, a capability module in this repository | 5.5, 4, 7 | Fail-open agreement binding: the agreement bundle, and so the owner's statuses, came from the caller in `_meta`; go-ucan in a module of this repository | Rejected; the `_meta` transport and the relay grafted |
| **minimal-native**: a native consent gate, no capability format | 4.5, 6.5, 4.5 | The owner key became a hot key in `warded serve`; it did not meet the M5 roadmap row or ADR-0006 section 2 without a decision; section 3 needed amending; its demo beats were reproducible with today's allowlist | Rejected then; its native direction became the maintainer's choice, with owner custody kept CLI-only (D2) |
| **biscuit**: Biscuit v3 tokens through biscuit-go | 5, 5.5, 5 | In the mode a stock client would run, the agent was chosen by an environment variable with no proof of possession: tokens were bearer tokens | Rejected |

### Other options

| Option | Why not adopted |
|---|---|
| UCAN profile (first-round D1) | Rejected by the maintainer. It also had no positive freshness, added a second encoding and signature surface, and kept two revocation paths |
| Biscuit | Rejected by the maintainer. Bearer tokens with no DID binding, Datalog limits to pin, no shared `did:key` story |
| Pure gateway profile over `warded/0.6` objects (profile-only, the designers' recommendation) | Not chosen by the maintainer (MD1): no request object that both verifiers check (the request would be checked by the Go reference only), resource meaning outside the RFCs, and normative files edited without a `spec` bump |
| A gateway-local profile (OD1, option B) | The agreement binding would sit in local policy, which amends ADR-0006 section 3, and nothing would be checked by both verifiers |
| New objects under a separate value (for example `warded-resource/1`) beside `warded/0.6` | Breaks the rule that one `spec` value names exactly what a verifier supports (RFC-0004 §3) |
| A new `warded.grant` object type | Duplicates attenuation, statuses and key judgement in both verifiers |
| Mixed delegations that authorize consent and resource actions in one object | Conditional roles and root rules, and a standing risk of cross-kind amplification |
| No request object: the session is labelled with an agent, whose delegation is checked on each call | Replay protection becomes vacuous; the arguments binding and the evidence become gateway declarations |
| Replay checked by the verifier (a "consumed ids" input) | A verifier reads only the bytes and `at` (RFC-0004 §8.1); replay is state at the executor |
| Time constants chosen by each server | The same bytes and `at` would give different verdicts |
| `check: "none"` resource delegations with windows of at most 24 hours | A daily re-grant pushes users back to "off" |
| Structured resource objects; wildcards or prefixes | Structure adds nothing that an opaque string does not; wildcards fail open and need matching rules in both verifiers |
| A reserved "every chat of this account" resource | An open-ended root, which RFC-0003 refuses for consent roots too |
| Prospective revocation (a status revokes only later requests) | Compares declared times and breaks RFC-0003's "statuses are never ordered" |

The honest cost, from ADR-0006's own reason against "native for both":
Warded now maintains a capability format of its own, with no ecosystem.
It is kept deliberately small: exact-match caveats only, no policy
language, no new primitive, and steps shared with consent verification.

## Maintainer decisions (2026-12-09)

### Decisions of the first round, as carried

- **D1 (own UCAN profile checker, with a go/no-go spike): superseded.**
  The rejection of external formats voids it. Its role, settling how the
  gateway judges authority and with which code, is taken by MD2 and by
  VerifyRequest in `protocol/verifier`. The spike, the UCAN fixtures, the
  go-ucan oracle and the DAG-CBOR codec are dropped.
- **D2 (owner `did:key` in a keychain item used only by the CLI; DID-only
  mode as the import path): kept, extended by MD4.** The owner key never
  enters `warded serve`, the relay or any MCP path; the signing log is
  written before release. ADR-0006's question "one key in both layers"
  becomes moot: one signature construction exists.
- **D3 (a signing relay per agent, native signing in the scripted demo
  agents): kept.** The relay signs a `warded.request` instead of a UCAN
  invocation.
- **D4 (time bounds): carried.** The maintainer's record carries it as
  "caps (send 7d, read 30d, request 300s; grant max_age = window)": send
  windows at most 7 days and read windows at most 30 days, which the owner
  can lower, caps of the warded-mcp profile; the demo uses 1 hour. The
  300-second request lifetime is now a constant of the specification,
  with the 60-second allowance (RFC-0007). "Grant `max_age` = window"
  conflicts, for read grants longer than 7 days, with the validated
  option A of OD7 ("`max_age` 7 d by default"); point 2 settled that
  conflict: the maintainer confirmed D4 as carried (confirmation 2).
- **D5 (optional, send-only, counterparty-mapped agreement binding): kept,
  moved into the specification** as step QA of RFC-0007, with vectors in
  both verifiers. The specification generalizes it: QA applies to any
  bound leaf, whatever its actions. "Send-only" stays in the warded-mcp
  profile, whose `agent grant --agreement` is accepted only with `--send`.
  The gateway flows for it (G7) may slip to M5.1.
- **D6 (reproducible decision records; gateway-signed receipts deferred to
  EPIC 5): kept, stronger.** The core of a record is the exact request
  bundle, which both verifiers re-check.

### MD1: Does M5 change the specification? — `warded/0.7` resource caveats now

Chosen by the maintainer. It is **not** the designers' recommendation,
which was a profile with editorial notes and a promotion review once the
profile had shipped and a second implementation of its checker existed.
It gives the strongest independent-verification story: both verifiers
check grants and requests, and "Alice revokes a capability; operations
requiring it are blocked" (handoff §12, steps 12 and 13) becomes a result
that two implementations reproduce.

Its cost is stated: every `agreement/` and `negotiation/` vector is
re-minted, about 80 request vectors are added, RFC-0007 is implemented in
Go and in the clean-room TypeScript verifier, M5 roughly doubles, and
resource semantics are frozen in the specification before any server has
used them.

Rejected:

- **Profile plus editorial notes** (the designers' recommendation): no
  spec change and nothing an existing verifier computes changes; resource
  meaning would live outside the RFCs, the request would be checked by Go
  only, and normative files would be edited without a bump.
- **Profile, RFC text untouched**: zero churn, but two RFCs would
  contradict this ADR until the next revision.

### MD2: How the gateway judges authority — the reference code, shared

Chosen: the gateway uses the reference module. Since `warded/0.7` adds
VerifyRequest to `protocol/verifier`, the gateway calls it, and the
experimental, standard-library-only helper `CheckLink(link, statuses,
keyEvents, at)` if it still needs to check one link (for example when it
enrolls an object), with a differential test against Verify. The gateway
pins a pseudo-version of the protocol module. The security-critical
steps then have one implementation, and `did:warded` owners come almost
for free.

CheckLink never authorizes an operation. It runs no request step (Q1–Q5),
no attenuation or kind check (C12) and no scope check (QS), so a consent
delegation or an out-of-scope grant can pass it. The gateway uses it only
for diagnostics when it enrolls an object; every operation, on every
path (fallbacks and internal errors included), requires a VALID
VerifyRequest result (RFC-0007 §11.2, item 1). The participant clause of
C11 has no meaning for a resource root, and CheckLink does not run it on
one; the gateway itself compares the root's issuer with the pinned owner.
A gateway test shows that a consent delegation that passes CheckLink is
refused at the gate.

Rejected: re-implementing the checks in the gateway (a second, GPL
implementation of the most sensitive steps, which can diverge and fail
open); exporting the helper and tagging `protocol/v0.6.0` (freezes the
whole API now; tagging stays a maintainer release action, see the
decision on the protocol pin).

### MD3: What `warded agent revoke` revokes — grants and consent delegations

Chosen: one owner-signed status revokes every delegation the signing log
shows was issued to the agent, resource and consent alike. Before asking
for the terminal code, the command lists the agreements that will lose an
established consent; `--grants-only` narrows the scope. This is the single
revoke that ADR-0006 asked for and the last beat of the demo. A
counterparty that relied on such an agreement can be surprised, and the
effect is retroactive (RFC-0003 §8, §11.3).

Rejected: grants only with a `--consents` flag ("revoke this agent" would
leave it able to consent for the owner); asking per agreement (cannot be
scripted, slow in an emergency).

### MD4: `did:warded` — a `did:key` owner, `did:warded` checked

Chosen: the owner keeps a `did:key` in a keychain item used only by the
CLI (D2). `did:warded` is supported wherever the reference code handles
it: counterparties and agreement participants, and resource delegations
issued by a `did:warded` owner, judged at D9 and S8 against the request
bundle's key events (RFC-0002 §7). Vectors cover a routine rotation and a
declared compromise. This answers ADR-0009's deferred row "capabilities
after rotation". Creating and rotating a `did:warded` owner from the
gateway CLI is M5.1.

Rejected: a `did:warded` owner created by the CLI in M5 (a key ceremony
and recovery UX in an already full milestone); an external `did:warded`
owner only (no external signer exists yet).

### Specification-level decisions

The maintainer chose an extended `warded.delegation` and validated option
A of every open decision of the spec-extension design.

| Question | Chosen | Rejected |
|---|---|---|
| Spec change (OD1) | A small extension, `warded/0.7`, implemented in both verifiers, with a mechanical re-mint | A gateway-local profile; new objects under a separate value |
| Shape of the grant (OD2) | Extend `warded.delegation` with `servers` and `resources`; the kind is fixed by the root; a cross-kind link is `E_AMPLIFICATION`; C13 rejects resource leaves and request scope rejects consent leaves | A new `warded.grant` type; mixed delegations |
| What authorizes each call (OD3) | A per-call `warded.request` signed by the agent (by the relay for stock clients) | A session label; the request plus a degraded label mode |
| Agreement binding (OD4) | Inside VerifyRequest (step QA), on an embedded RFC-0004 bundle, with vectors; the gateway flows (G7) may slip to M5.1 | Composition by the server; deferral to a later bump |
| Replay (OD5) | Single use is a server obligation, `request_id` recorded until `expires_at + 60` s; the verifier stays pure | A "consumed ids" input to the verifier |
| Time constants (OD6) | Fixed: lifetime at most 300 s (schema), allowance 60 s (QT) | Chosen by each server |
| Freshness and caps (OD7) | `check: "status"`, `max_age` 7 days by default and lowerable (the demo uses 1 hour), send windows at most 7 days and read windows at most 30 days, as a gateway profile; a weekly `owner renew` covers both kinds. For read grants longer than 7 days this conflicts with D4 as carried ("grant `max_age` = window"): point 2 | `check: "none"` with 24-hour windows; caps in the specification |
| Owner identity (OD8) | A `did:key` owner created by the CLI; `did:warded` owners accepted in DID-only mode in M5 (`owner kel import`, signing outside the gateway), part of G4 | `did:key` only; CLI-created `did:warded` owners now |
| Single revoke (OD9) | One owner status revoking every id issued to the agent | One status per kind |
| Evidence (OD10) | Decision records whose core is the exact request bundle | Plus gateway-signed receipts; HMAC audit only |
| Resource identifiers (OD11) | Opaque scheme-prefixed strings, exact match; the profile defines `wa:<JID>` and the alias rule | Structured objects; wildcards or prefixes |
| Read scope (OD12) | Explicit resources, at most 64 | A reserved "all chats" resource |
| Sub-delegation at the gateway (OD13) | The specification allows chains of up to 8 links; the gateway enrolls only owner-to-agent roots with `delegate: 0` | Two-link chains with agent statuses |
| Revocation semantics (OD14) | Union and retroactive, as RFC-0003; records read "VALID on the bytes held at `at`" | Prospective revocation |
| Protocol pin in warded-mcp (OD15) | A pseudo-version; the tag `protocol/v0.7.0` when the maintainer chooses to release | — |
| Group literals (OD16) | `--group` with a warning required only for send grants naming a group | Required for every grant naming a group |

## The warded-mcp enforcement profile (summary)

This section summarizes how warded-mcp uses `warded/0.7`. It is a
**profile of one resource server, not part of the Warded protocol**: it
has no `spec` value, and nothing in it changes a result of VerifyRequest.
What every server must do is RFC-0007 §7 and §11. The warded-mcp
repository is authoritative for the profile: this summary is an
informative snapshot of the design as decided on 2026-12-09, superseded
by the gateway's documentation, or by `spec/profiles/warded-mcp-1.md` if
that is written (clarification 21), wherever they differ. Existing gateway
behaviour is unchanged, and the new checks are off by default.

- **Actions.** `msg.read` covers `list_chats`, `get_messages` and
  `search_messages`; `msg.send` covers `send_message`. No hierarchy.
- **Owner and resources.** The gateway pins one owner, who controls every
  `wa:` resource of its WhatsApp account (RFC-0007 §11.2, item 3).
  Resources are `wa:<normalized JID>`, written by `agent grant` from the
  named contacts and chats with one shared normalizer (used by the relay,
  the gateway and the CLI). A contact's phone-number and LID forms are
  two identifiers, both listed in the grant (the alias rule); a send whose
  resolved JID is an alias must find that alias in `result.resources`, or
  is refused (`E_REQ_RECIPIENT`; `warded status` and the CLI, never the
  tool error, suggest `agent grant --refresh`).
- **Grants.** A delegation authorizes each of its actions on each of its
  resources (RFC-0003 §7.8), so `agent grant` signs one delegation per
  action, never mixed: send targets in a `msg.send` delegation, read chats
  in a `msg.read` delegation. Every delegation that contains `msg.send`
  and lists a group (`@g.us`) needs `--group` and a warning (OD16). An
  agent holds at most one read delegation: a new read grant re-issues the
  full set, and the owner status signed with it revokes the old one; a
  read set of more than 64 identifiers is refused. Reads without a chat
  (`list_chats`, unscoped search) return the allowlist intersected with
  `result.resources` of that read delegation.
- **Agreement binding** (G7, which may slip to M5.1). `agent grant
  --agreement <version>` is accepted only with `--send` (D5, send-only)
  and names one counterparty, the agreement's other party; the gateway
  embeds the agreement bundle it holds. The CLI says that amending or
  ending the agreement does not end the grant, and that revoking the
  grant does; the gateway does not judge whether a later version
  supersedes the bound one (point 5).
- **Arguments objects.** For example `{"salt": <16 random bytes, b64url>,
  "text": …}` for a send and `{"chat": …}` for `get_messages`; the
  profile defines one per tool, and lists the parameters it leaves
  unbound (paging fields and search queries, which can be private;
  RFC-0007 §7). Message text never enters a request or a record, only its
  salted digest. The gateway verifies each bundle without the arguments
  object (`args: "undisclosed"`), rebuilds the object from the tool's
  arguments and the salt, checks its digest against `p.args` itself
  (`E_REQ_ARGS`, RFC-0007 §11.3), and keeps the salt apart, encrypted.
- **Transport.** The request envelope travels as plain JSON in
  `params._meta["dev.warded/request"]` (at most 8 KiB) and the salt in
  `params._meta["dev.warded/args-salt"]`; the decision returns in
  `_meta["dev.warded/decision"]`.
- **Keys and custody.** The owner's `did:key` lives in its own keychain
  item `{seed, revoked_ids, log_head}`, loaded only by owner-signing CLI
  commands, never by `serve`, the relay or any MCP path (import-graph and
  runtime tests), with a signing log written before release and mirrored
  off the host. DID-only mode (`owner init --did`, `agent enroll`, `status
  add`, `owner kel import`; in M5, part of G4) accepts delegations,
  statuses and key events signed elsewhere, including by a `did:warded`
  owner; `agent enroll` and `status add` refuse an object signed by a key
  that the stored key events show superseded or declared compromised
  (RFC-0007 §11.1). Each agent has its own `did:key` item. The gateway's
  identifier G is the `did:key` of a sub-key of its master key; it is
  named in `servers` and in `request.server` and signs nothing in M5 (it
  is reserved for receipts).
- **Relay.** `warded agent run <name>` is launched by the MCP client in
  place of `serve`; it strips client-supplied `dev.warded/*` metadata,
  builds the arguments object, picks an enrolled, unexpired leaf that
  covers the call, the most recently issued if several do (the closest
  one otherwise, so that the refusal is informative), signs a request
  with `issued_at = now` and `expires_at = now + 300` s, and attaches it.
  On a result that asks for input (MCP multi-round-trip) it caches the
  request and its salt under the returned RequestState, and re-attaches
  them, unchanged, when the client comes back with that RequestState.
  Native signers (the scripted demo agents, future SDKs) sign requests
  directly.
- **Enforcement flow.** One gate in the four handlers, before any WhatsApp
  I/O: a missing request (`E_REQ_MISSING`) or an undecodable one
  (`E_REQ_DECODE`) is refused; the gateway assembles the request bundle
  from a snapshot of its MAC-bound store (the request, without the
  arguments object; the chain resolved from enrolled delegations only;
  the owner's statuses that RFC-0007 §11.1 requires, which never leave
  out a revoking one (clarification 29); the owner's key events; and for
  a bound leaf the agreement bundle it holds); it runs VerifyRequest at
  its clock and refuses anything but VALID with the verifier's code;
  then it checks the owner against the pinned owner (`E_REQ_OWNER`), the
  server against G (`E_REQ_SERVER`), that the agent is enrolled and
  enabled (`E_REQ_AGENT`), that action and resource match the tool and its
  arguments, a send naming a resource (`E_REQ_TOOL`), that the arguments
  object it rebuilds has the digest `p.args` (`E_REQ_ARGS`), and that
  `request_id` is neither consumed nor pending (`E_REQ_REPLAY`, with the
  one exception below); an internal error fails closed
  (`E_REQ_INTERNAL`). No other path executes an operation: CheckLink, a
  fallback or an error never does (MD2).
- **Sends and confirmations.** A send then runs the existing checks
  (allowlist, limits, decline guard), takes the send lock, and checks the
  request's remaining lifetime: with less than 60 seconds left it refuses
  without a prompt (RFC-0007 §11.5). The confirmation shows trusted fields
  (agent, grant expiry, agreement title) and the time left. With the MCP
  multi-round-trip protocol, the first presentation records `request_id`
  as pending, bound to its RequestState and draft hash; that pending id
  passes the replay check exactly once, when the same request comes back
  with that RequestState, and any other presentation of a pending or
  consumed id is `E_REQ_REPLAY` (RFC-0007 §11.4). After approval the gate
  runs again at the gateway's clock, VerifyRequest included (point 3),
  and the gateway inserts `request_id` into `request_seen` as consumed in
  the same transaction as the approval record, before it sends. An
  expiry during the confirmation ends NOT SENT and never counts as a
  decline; a declined confirmation consumes the `request_id`.
- **Refusals.** A refusal by the gate is a tool error: "NOT ALLOWED
  (<code>): <plain reason>. Nothing was sent and no confirmation was
  shown. Only the user can change this, from a terminal. Do not retry and
  do not run warded commands." It asks no human and is not counted as a
  decline. The reason is written for the user and never names a command,
  for `E_REVOCATION_STALE` and `E_REQ_RECIPIENT` included: the commands
  that fix them (`warded owner renew`, `agent grant --refresh`) appear
  only on the user's channels (`warded status`, the CLI's standard error,
  an OS notification). An agent that can run shell commands as the user
  could otherwise renew freshness itself.
- **Single use.** The table `request_seen` (`request_id` unique,
  `expires_at`, pending or consumed) allows one pending entry per request
  and is pruned after `expires_at + 60` s. A durable low-water mark, the
  greatest `expires_at` pruned and never lowered, refuses every request
  that expires at or before it (RFC-0007 §11.4). Every gateway instance
  acting as G, the read-only fallback instance included, uses the same
  database. The table is deliberately not MAC-bound. Stated exposures: a
  rollback of the database or of a snapshot of the host, and a copy of
  the gateway's home restored on a second host while the first still
  runs, let a captured request that is still within its lifetime run once
  more; both end with the request's lifetime (RFC-0007 §13). Tests cover
  the low-water mark after a clock step back, and two instances sharing
  one store.
- **Freshness and renewal.** Resource delegations use `check: "status"`;
  windows at most 7 days for send grants and 30 days for read grants,
  lowerable; `max_age` per point 2 (applied: equal to the grant's window,
  D4 as carried, so the status signed with a grant keeps it fresh until
  its window ends); consent delegations made by the CLI keep a 7-day
  default `max_age`; the demo uses 1 hour. `warded owner renew` signs one
  status whose `active` list holds exactly the unrevoked, unexpired ids of
  the signing log; it runs at the end of every owner-key command and
  refuses to sign when the database log is behind the keychain head. A
  stale status fails closed (`E_REVOCATION_STALE`); the tool error names
  no command, and `warded status` says to run `warded owner renew`.
  `agent grant` prints the date by which a renewal is due, if any, and
  `warded status` shows it for every agent.
- **Single revoke.** `warded agent revoke <name>` signs one owner status
  `{active: [], revoked: [every id issued to the agent]}`, stores it (the
  next call is refused, and a pending confirmation ends NOT SENT), writes
  it to `--status-out` for relying parties, disables the agent and deletes
  its key. It prints what it cannot reach: relying parties holding older
  bundles (bounded by `max_age`) and DID-only owners, who sign with their
  own tool.
- **Evidence.** A decision record (`warded-mcp.decision`, version 1)
  holds the gateway's time, `request_id`, the SHA-256 of the exact request
  bundle bytes it verified (stored, without the arguments object, so that
  they verify with `args: "undisclosed"`), the tool, the mode, the
  verifier's verdict and code, the gateway code and the outcome; the
  time, the gateway code and the outcome are the gateway's declarations
  (AN-007), which no verifier checks. `warded evidence export` writes each
  record with its bundle; `--disclose-args <record>` adds that record's
  arguments object, with which the bundle verifies with `args:
  "verified"` and an otherwise identical result (RFC-0007 §11.8).
  `warded evidence verify` re-runs VerifyRequest on each bundle at its
  `at` and compares `owner` with the pinned owner and `server` with G
  (RFC-0007 §11.9). `warded-verify verify-request --at <at> [--owner
  <id>] [--server <id>] <file>` and `node interop/ts-verifier/src/cli.ts
  verify-request` with the same options must print identical results, and
  label a result that was not compared with an owner as such. Exports
  warn that they contain contact identifiers.
- **Demonstration.** "An assistant that can message Bob, and nobody
  else, until Alice says stop, and two independent programs agree on
  what the signed evidence established." A sandbox (fake transport, real
  keys from fixed seeds, fixed clock, golden transcript in CI) and a
  live recording follow six scenes: setup of two agents (`assistant` may
  send to and read Bob for one hour; `reader` may read the group Work);
  normal work; a prompt-injected send to Carol refused before any prompt
  (`E_SCOPE`), although Carol is allowlisted; a revoke while the
  confirmation is open, then NOT SENT (`E_REVOKED`); the same status
  making INVALID `E_REVOKED`, in both verifiers, both the agreement with
  Bob to which the assistant consented for Alice and the request bundle
  of its earlier send (MVP steps 12 and 13, revocation shown as
  retroactive); and an evidence pack that two implementations re-check,
  pinned to Alice and G, where one flipped byte in a signed object or a
  digest is detected, while the outcome and the time are shown as the
  gateway's declarations. Replay, expiry, staleness, an agreement-bound
  grant, a `did:warded` owner (DID-only mode) and the preview mode are
  documented beats. The copy says "least authority per agent, expiry,
  revocation that wins mid-prompt, refusal before any prompt, decisions
  two independent verifiers re-check", and never "isolation" or "proof
  that the gateway enforced"; the README and the demo copy follow the
  explicit statements below.

## Explicit statements

- **Not UCAN-compatible.** Warded accepts no external capability token,
  and claims no wire compatibility with UCAN, Biscuit, ZCAP-LD or OAuth.
  ADR-0005's conceptual mapping to UCAN stays documentation only.
- **The same-user boundary.** An agent is a key. Any process running as
  the user can start any relay, and a relay signs whatever the model asks
  within the agent's grants. Resource delegations give least authority per
  agent, expiry, revocation that wins at the next verification (including
  mid-prompt), refusal before any prompt, and decisions that independent
  verifiers re-check; they do not isolate an agent from software running
  as the same user (RFC-0007 §12.5). The profile's sentence is: "An agent
  is a key: any program running as the same user can act within that
  agent's grants. Warded gives each agent least authority, expiry and
  revocation, not isolation from other software of the same user." This
  repository's README, the gateway's README and threat model, and the
  demo carry it with the implementation (W6, G10).
- **A VALID result names its owner; it does not choose one.** Anyone can
  issue a root to an agent it controls, and the request is then VALID with
  that actor as `owner`. Such a result says nothing about Alice's account
  until `owner` is compared with the owner that the gateway pins
  (`E_REQ_OWNER`), or that whoever re-checks a record expects (RFC-0007
  §11.9).
- **Freshness has a cost for consent delegations.** Resource delegations
  stay fresh for their whole window (point 2, option B applied), but the
  consent delegations that the CLI makes keep a 7-day `max_age`: an
  agent's delegated consents stop counting (`E_REVOCATION_STALE` in the
  agreement results) unless the owner runs `warded owner renew` or
  another owner-key command at least every 7 days, and no scheduled
  renewer exists in M5. Under option A of point 2, every grant longer
  than 7 days would stop in the same way, every agent at once. `agent
  grant` and `warded status` show when a renewal is due.
- **Replay is not verifier-checkable.** VerifyRequest cannot know whether
  a request was executed; single use rests on the server, its tests and
  the 300-second lifetime (RFC-0007 §12.3).
- **Revocation is retroactive.** A status that revokes a link makes every
  request made through it INVALID `E_REVOKED`, including requests already
  executed (RFC-0007 §12.4). Records keep the bytes as held at `at`.
- **A `did:key` owner cannot rotate.** A stolen owner key signs resource
  and consent authority, and statuses, for both kinds, and nothing detects
  it; the way out is a new owner, or a `did:warded` owner (DID-only mode
  in M5, CLI in M5.1). Withheld key events stay unbounded until witness
  checkpoints (M2b.1). *Note (`warded/0.8`, M6): ADR-0012 bounds them for
  an owner that designates witnesses.*
- **A binding is not the counterparty's consent to an operation.** It
  shows that a VALID agreement version, which the server does not
  interpret, has the owner and the counterparty as participants, nothing
  about the content of any message, and nothing that relates a resource
  identifier to the counterparty: only the profile does that. A later
  version or a resolution of the agreement does not end the binding;
  revoking the grant does (point 5).
- **Records are not proof of enforcement.** A record shows what the bytes
  held at `at` established; the time, the outcome and completeness are the
  gateway's declarations, and changing them is not detected by any
  verifier.

## Clarifications made while specifying

Each resolves an ambiguity of the design conservatively; none changes the
decisions above. Clarifications 30 and 31 were made while implementing
(W3–W5).

1. **Status and sources.** Accepted, because MD1–MD4 and the
   specification-level decisions are final. The maintainer's record of
   MD1 takes the normative objects from the spec-extension design and the
   rest (relay, custody, enforcement flow, revoke, evidence, demo, caps)
   from the second-round synthesis, which was written for the
   profile-only design (`warded/0.6` grants with `rs.` actions, profile
   `warded-rs/1`). The spec-extension design restates those parts for
   `warded/0.7`; this ADR follows it where the objects force a change,
   and the synthesis elsewhere. Differences forced by the objects: a
   request names one leaf (`authority`), so the relay picks it instead of
   the gateway taking the union of an agent's grants (hence one read
   delegation per agent); resources replace chat identifiers inside
   actions; and both verifiers, not the Go reference alone, re-check
   records. Where the restatement dropped or changed a part of the
   synthesis without a reason in the objects, the synthesis is kept: the
   replay exception of the multi-round-trip confirmation, the refusal
   text that names no command, and records that hold no arguments
   (clarification 24). Three points are settled here or left to the
   maintainer: the statuses a server includes (clarification 29), the
   `max_age` of grants (point 2, where two of the maintainer's own
   statements conflict) and the request's lifetime during a confirmation
   (point 3).
2. **`servers` and `server` are checked for syntax only**, like
   `counterparties`: a server never signs in `warded/0.7`, and its
   identifier is only compared as a string. A `did:warded` server matches
   only the same identifier.
3. **The `agreement` namespace.** The design forbids "`agreement.*`
   actions" in resource delegations and requests. Actions have no globs
   (RFC-0003 §7.1), so the rule is read as covering every action whose
   first segment is `agreement`: `agreement`, `agreement.consent` and any
   `agreement.x`.
4. **Pairing of `agreements` and `counterparties`** on resource
   delegations: both or neither, with exactly one counterparty (point 1).
5. **Root rule per kind.** RFC-0003's root rule (`agreements` or
   `counterparties` on every root) applies to consent roots; a resource
   root is bounded by `servers` and `resources`, which it always has, so
   no root of either kind is open-ended.
6. **The `roles` clause of C12** reads "if P has `roles`: C has `roles`
   and `C.roles ⊆ P.roles`", and C12 gains the kind clause and the subset
   clauses for `servers` and `resources`. A consent chain therefore
   behaves exactly as under `warded/0.6`, and the group C12 has one
   outcome whatever the order in which its clauses are evaluated.
7. **Resource delegations in RFC-0004 bundles** are validated by the same
   D1–D9, can be revoked by the same statuses, and never make a consent
   count (C13). They are not `E_SCHEMA` there: one store and one status
   serve both kinds, and an agreement bundle that happens to carry one is
   not poisoned by it.
8. **`delegations` in a request bundle holds 0–8 elements** (the design
   wrote 1–8). An empty array, as for an unknown leaf, gives INDETERMINATE
   `E_AUTHORITY_MISSING` at C10, as the enforcement flow expects ("an
   unknown leaf leaves the chain empty"), rather than `E_SCHEMA`: a
   missing delegation is absent evidence, not a defect of the bytes. 8 is
   the chain bound of RFC-0003.
9. **Step names and order.** P1, QB1–QB2, Q1–Q5, K1–K9, D1–D9, S1–S8,
   `RevokedSet`, C10, C11, C12, QS, C14, QA, QT. C10, C12 and C14 keep
   their RFC-0003 names; the design's request shape step (C11') is named
   C11 in RFC-0007, since it takes the place of RFC-0003 C11 without its
   participant clause. The signer checks (Q2: key validity, then signer
   equality) come before the algorithm check (Q3), as D2 and D5 come
   before D6; an unsupported `alg` on the request is a note and the run
   continues, as for a delegation.
10. **An unresolved chain ends the evaluation.** On a C10 note or a link
    unusable at D6, C11 to QT are skipped: the result is at best
    INDETERMINATE, with `owner`, `resources`, `authority` and `agreement`
    null. This follows RFC-0003 §10.4 (a defect above a missing or
    unusable link is not reported) and keeps QA from running on an
    unknown chain.
11. **An embedded agreement that the request does not name is
    `E_SCHEMA`** (Q5), as is a disclosed arguments object with no digest:
    bytes that no signature names are refused rather than carried along
    unseen, as RFC-0005 refuses an unreferenced embedded agreement.
12. **Order inside QA.** Every failing condition (the embedded run
    INVALID, another version, the owner or the counterparty not a
    participant) is decided before any note that depends on `at` (an
    INDETERMINATE embedded run, a window other than WITHIN_VALIDITY), so
    `E_AGREEMENT` depends only on the bytes, as every INVALID code must
    (RFC-0004 §9.1). A missing embedded bundle, or one halted at RFC-0004
    B1, is a note (`E_AGREEMENT_UNCONFIRMED`): absent or unsupported
    evidence, not a defect. Participants are read from the embedded
    agreement bytes, which passed RFC-0004 A1–A5 whenever the run is
    neither INVALID nor halted at B1.
13. **The embedded run is independent**, as RFC-0005 step O4: it runs on
    `JCS(bundle.agreement)` at the same `at`, with its own key events; its
    notes are not the request's, and its `key_revocation` and identity
    reports are not merged. The result's `agreement` summary carries its
    verdict, error, `version_id` and `window` only. *Note (M6): and, since
    `warded/0.8`, its `key_snapshots` (ADR-0013, clarification 22).*
14. **The 60-second allowance applies to `issued_at` only.** A request is
    within its lifetime while `issued_at − 60 s ≤ at < expires_at`, so it
    is usable for at most 360 seconds of the server's time; the server
    keeps single-use records until `expires_at + 60` s, which also covers
    adjustments of its own clock.
15. **QT runs both parts.** The request lifetime (QT1), then C15 on the
    chain (QT2), each noting at most once, so that `authority` and
    `delegation_revocation` are reported even for an expired request.
16. **Result population** follows RFC-0007 §9.2: the request fields are
    set unless the run is INVALID or halted; `owner` and `resources` when
    the chain was resolved; `authority` and `delegation_revocation` when
    it was counted (`delegation_revocation` has no value `"none"`, since a
    request always has a chain); `agreement` when QA ran.
17. **`key_revocation` relies on the owner only**, and only when the
    chain was counted: the agent and the issuers of non-root links are
    delegates (RFC-0002 §9.4). RFC-0002 §9.4 gains this case.
18. **Codes.** Five codes are new: `E_REQUEST_ARGS` and `E_AGREEMENT`
    (INVALID), `E_AGREEMENT_UNCONFIRMED`, `E_REQUEST_NOT_YET_VALID` and
    `E_REQUEST_EXPIRED` (INDETERMINATE). The design's "about 6" counted a
    replay code, which is a server code (`E_REQ_REPLAY`) since the verifier
    cannot detect replay. RFC-0007 §10 defines them; RFC-0004 §11 points
    to it and never produces them.
19. **Arguments objects** are any JSON objects that `warded-json-v1`
    accepts, bounded only by P1. They are data, not protocol objects: the
    schema rules (closed objects, no `null`, uniqueness) do not apply
    inside them, so `null` values, empty objects and repeated array
    elements are accepted and only hashed (RFC-0007 §3, with vectors). A
    digest without a disclosed object is reported `"undisclosed"` and
    checked by the server (RFC-0007 §11.3).
20. **Depth.** In a schema-conforming request bundle, key events reach
    depth 6, delegations and statuses 5, the request 3 and an embedded
    agreement bundle 7; `args`, key events of a reserved type and a
    non-conforming embedded bundle are bounded only by P1 (RFC-0007 §5.3).
21. **Where the profile lives.** The warded-mcp profile is summarized in
    this ADR. The short informative document the design planned,
    `spec/profiles/warded-mcp-1.md` (actions, the `wa:` resource syntax,
    arguments objects, `_meta` keys, gateway codes, caps), is left to the
    documentation item of the implementation (W6 of the design's ship
    plan, see Consequences), once the gateway's profile is frozen. The
    warded-mcp repository is authoritative for the profile; this ADR's
    summary is an informative snapshot dated 2026-12-09, and the
    gateway's documentation, or that profile document, wins wherever they
    differ. `LICENSING.md` already places all of `spec/` under CC-BY-4.0,
    so the explicit `spec/profiles/` line that W6 plans changes no
    license.
22. **Vector names** are left to the implementation step (W4, see
    Consequences); `testvectors/README.md` states the required coverage
    only.
23. **DID-only `did:warded` owners.** Under OD8 (option A, validated),
    accepting `did:warded` owners in DID-only mode, `owner kel import`
    included, is in M5: it is part of G4 and of the done-when criteria
    (Consequences). Only creating and rotating such owners from the CLI is
    M5.1 (MD4). The second-round synthesis had put `owner kel import` on
    the gateway's slip list (a list of the synthesis, not of D2); OD8
    supersedes that.
24. **A server requires the arguments it defines.** The digest `args` is
    optional in the request, since a verifier knows no profile. RFC-0007
    §11.3 therefore makes it a server obligation: a server whose profile
    defines an arguments object for an operation MUST refuse a request
    for that operation without `args`, and executes only the operation
    whose rebuilt object has that digest. Otherwise a request without a
    digest would authorize any arguments. A server MAY disclose the object
    in the bundle (`"verified"`); one whose records must not hold the
    arguments, such as warded-mcp, verifies without them
    (`"undisclosed"`), checks the digest itself and records exactly the
    bytes it verified, so that a record re-verifies to the same result;
    disclosing the object later only turns `"undisclosed"` into
    `"verified"` (RFC-0007 §11.3, §11.8, §14). The spec-extension design
    put the object in the bundle and kept the salt out of records; this
    resolves that contradiction.
25. **The single revoke in the specification.** MD3 is a gateway command;
    its protocol side is a SHOULD in RFC-0003 §5.3: an issuer that stops
    an agent revokes, in one status, every delegation it issued to that
    agent's key, of both kinds, and sends that status to every relying
    party, resource servers included. RFC-0003 §8 adds that revoking roots
    stops both kinds only if every root issued to the agent is listed. No
    step or code is added.
26. **Result details.** `resources` copies the leaf's array in the order
    of its bytes (the schema requires unique elements, not an order). The
    `agreement` summary has exactly four keys, all `null` when QA ended at
    its step 1 (no embedded bundle), so that its key set never depends on
    the path taken. *Note (M6): five since `warded/0.8`, with
    `key_snapshots` (ADR-0013, clarification 22).*
27. **The agent is a `did:key`.** The design restricts the request
    `issuer` to a `did:key` ("issuer: did:key only"). This follows from
    C11: a delegation's `audience` is always a `did:key` (RFC-0003 §4.1),
    and C11 requires the issuer to be the leaf's audience. A `did:warded`
    issuer is therefore refused at Q1 (`E_SCHEMA`), and Q2–Q4 verify the
    request with the issuer's own key, with no key events. An owner
    delegates to a key that the agent holds; `did:warded` agents would
    need their own decision and a new `spec` value.
28. **Vectors outside the re-mint, and sealed rotations.** `canonical/`
    vectors carry no `spec`, and key events are spec-free, so neither
    category is re-minted. The `keys/` vectors whose input carries a
    `spec` member are `E_SCHEMA` whatever its value and keep
    `"warded/0.6"`, with unchanged results. Inside `agreement/` and
    `negotiation/` vectors, key events keep their format and inceptions
    and `did:warded` identifiers do not change, but a seal covers one
    version's payload, `spec` included (RFC-0002 §5.8): a rotation that
    seals a re-minted statement is rebuilt with the new seal, so its
    `event_id`, the later rotations chained to it and the `tip` reported
    in `identities` change in the nine vectors that carry seals, with the
    same verdict and code (RFC-0004 §14.2, `testvectors/README.md`). In a
    request bundle the embedded agreement bundle sits at depth 2, so the
    depth vector's oversized `warded/0.8` element is of depth 32, one more
    than in RFC-0005 (RFC-0007 §5.3; `testvectors/README.md`).
29. **Which statuses a server includes.** The spec-extension design has
    the server include every stored status of the chain's issuers. A
    bundle carries at most 32 statuses, and an owner whose every command
    signs a status passes that number within months, after which every
    request bundle would be `E_SCHEMA`. RFC-0007 §11.1 therefore requires
    every held status that revokes a link of the chain, so that a
    revocation the server holds always applies; recommends, for each link,
    the status listing it as active with the greatest `issued_at` not
    later than `at` (as the synthesis's rule had it: a status dated in the
    future never gives freshness and would displace one that does);
    allows the others; and makes an overflow of the required statuses a
    refusal, as the synthesis's fail-closed selection rule did. A status
    left out revokes no link of the chain, so leaving it out can only
    cost freshness, which fails closed. The gateway's tests include a
    status dated after the gateway's clock.
30. **The standalone check of the `agreement` summary.** An INVALID
    result has `agreement: null` (RFC-0007 §9.2), `E_AGREEMENT` at QA
    steps 3 and 5 included, so a test suite can compare with the
    standalone RFC-0004 result of the embedded bundle only a summary
    whose `verdict` is not `null`. `testvectors/README.md` requires the
    check for exactly those vectors; the `E_AGREEMENT` vectors are
    checked through their expected code.
31. **The comparison made by the command-line tools** (RFC-0007 §11.9,
    point 4, W3, W5). `warded-verify verify-request` and `cli.ts
    verify-request` share one contract, which their READMEs state and
    `interop/conformance.mjs` checks. `--owner` and `--server` are each
    optional, given at most once and checked for syntax only (RFC-0002
    §3.3); a value that fails those rules, a missing or repeated value,
    or either option on another command is a usage error (exit 64). The
    result printed is VerifyRequest's, whatever the options. One line on
    standard error per field says whether it matches, differs (naming
    both values) or was not compared (no expected value given, or no
    value in the result). The exit code is 3 for a VALID result that
    names another owner or server, so that a mismatch never exits 0, and
    otherwise that of the verdict. The contract belongs to the tools, not
    to VerifyRequest: RFC-0007 is unchanged.

## Maintainer confirmations (2026-12-10)

Points 1 and 3 settle questions that the decisions above leave open;
point 2 settles a conflict between two of the maintainer's own
statements; points 4 and 5 answer review findings whose complete fix
would change a decided rule (the inputs and result of VerifyRequest, and
the meaning of later agreement versions, which RFC-0004 leaves to
lifecycle work). On 2026-12-10 the maintainer confirmed the option
marked "applied" of each point: 1 (A), 2 (B: `max_age` equals the
grant's window, as D4 was carried), 3 (A), 4 (A) and 5 (A). The text of
each point is kept below as it was put to the maintainer.

1. **`agreements` and `counterparties` on resource delegations.** The
   design says a resource delegation "may carry `counterparties` only
   together with `agreements`, and then exactly one counterparty", which
   does not say whether `agreements` may appear alone.
   - (A) Both or neither, with exactly one counterparty (applied). A
     binding always names the counterparty that QA requires among the
     participants.
   - (B) `agreements` may appear alone; QA then checks the version, the
     window and the owner's participation only, so any agreement the owner
     is party to, with anyone, binds the grant.
   Recommendation: A. The counterparty pin is the fix the first-round
   challengers asked for ("one contact, one counterparty"), and D5 as
   carried names a counterparty. Allowing B later widens the schema and
   needs a new `spec` value; so would narrowing to A after release.
2. **`max_age` of resource delegations in the warded-mcp profile: D4 as
   carried, or option A of OD7.** The maintainer's record carries D4 as
   "caps (send 7d, read 30d, request 300s; grant max_age = window)", and
   also validates option A of OD7: "check status, max_age 7 d by default
   (lowerable, demo 1 h); windows ≤ 7 d send and ≤ 30 d read, as a
   gateway profile; weekly `owner renew` covers both layers". The two
   agree for send grants (their windows are at most 7 days, so both give
   a `max_age` equal to the window) and for the demo (1 hour); they
   conflict for read grants longer than 7 days.
   - (A) Option A of OD7, literally: `max_age` at most 7 days, the window
     if shorter, lowerable. An undelivered revocation, or a rollback of a
     store that missed it, is bounded by 7 days instead of the window. But
     every read grant longer than 7 days stops (`E_REVOCATION_STALE`, fail
     closed, for every such agent at once) unless the owner runs an
     owner-key command at least weekly, no scheduled renewer exists in M5,
     and it departs from D4 as carried and from D4's own reason
     ("aligning max_age with the cap removes the stale-status trap").
   - (B) D4 as carried: a grant's `max_age` equals its window (applied).
     The status signed with the grant keeps it fresh until its window
     ends, so no grant needs renewing; the gateway applies a revocation it
     holds at the next call whatever `max_age` is (RFC-0007 §11.1), and
     the window, at most 30 days, bounds the rest. Consent delegations
     made by the CLI keep the 7-day default of OD7, renewed by every
     owner-key command.
   Recommendation: B. It is the maintainer's carried text and D4's own
   reason, it removes the weekly-renewal failure for read-only agents (the
   design's own risk: "users may switch authority off"), and it costs only
   the difference between 7 days and the window for revocations that a
   relying party does not hold. Owners can still lower `max_age` per
   grant. This is a profile parameter: either answer changes no RFC.
3. **The request's lifetime during a human confirmation.** The
   spec-extension design runs VerifyRequest again after approval, so that
   an expiry during the prompt gives NOT SENT; the second-round synthesis
   checked the call's own time only when it was first presented, and
   everything else again after approval.
   - (A) Verify in full immediately before executing, the request's
     lifetime included (applied, RFC-0007 §11.5). A confirmation must end
     within the request's remaining lifetime, under 300 seconds when the
     relay signs `expires_at = now + 300`; otherwise the operation is not
     executed, and the agent asks again with a new request and a new
     confirmation. Every executed operation has a VALID result at the
     time it was executed, and its record shows it.
   - (B) Exempt the request's own time from the verification after a
     confirmation: long confirmations succeed, but the server executes on
     a result that is not VALID (QT1 notes `E_REQUEST_EXPIRED`), which
     needs an exception in RFC-0007 §11.2 and §11.5 and a way to tell
     that note from the others (a result reports only the first), and a
     request stays usable for as long as a prompt stays open.
   Recommendation: A. It keeps "execute only on VALID" without exception
   and the 360-second bound on a request, and the gateway can show the
   time left in the confirmation. B can be adopted later by amending
   RFC-0007 §11, with no change to VerifyRequest.
4. **The owner and the server a relying party expects: inputs of
   VerifyRequest?** VerifyRequest reports `owner` and `server`, and a
   chain rooted at any key is VALID, naming that key as `owner`. An
   evidence pack built by someone else can therefore show VALID requests
   that the real owner never authorized, until the owner is compared.
   - (A) Keep VerifyRequest a pure function of the bytes and `at` (OD5),
     with the result object as validated. Servers compare `owner` and
     `server` (RFC-0007 §11.2), and so must every other relying party
     (§11.9); the command-line tools take `--owner` and `--server`, and
     label a result that was not compared with any owner (applied).
   - (B) Add optional inputs `expected_owner` and `expected_server` to
     VerifyRequest, with a step after C11 that fails on a mismatch (new
     codes, for example `E_OWNER` and `E_SERVER`) or a `relying_party`
     field in the result, and vectors for both.
   Recommendation: A. The comparison is string equality on two fields
   that the result already reports, so it cannot diverge between
   implementations; B changes the algorithm's inputs, its result and the
   vector format, adds codes, and still depends on the caller supplying
   the right expectation. B can be added later under a new `spec` value.
5. **Supersession and termination of a bound agreement.** QA accepts the
   bound version while it is VALID and within its validity period at
   `at`, whatever later versions or resolutions exist (`supersession` is
   unchecked, RFC-0004 §10.2). An owner who binds sends to "my agreement
   with Bob" may expect the authority to end when that agreement is
   amended or terminated; it ends only when the grant is revoked or
   expires.
   - (A) State the limit. A server MAY refuse a bound request when it
     holds a VALID later version whose lineage contains the bound one, or
     a VALID agreement whose `resolves` names it (RFC-0007 §11.2); the
     profile and the CLI say that revoking the grant ends it (applied).
   - (B) Make that refusal a SHOULD for servers, with a matching gateway
     check. A later version or a resolution then means "ends the earlier
     one" at servers, a meaning that RFC-0004 leaves to lifecycle work
     (EPIC 5).
   - (C) Decide currency inside VerifyRequest: needs the lifecycle
     semantics of EPIC 5 and a new `spec` value.
   Recommendation: A for M5, with B or C reconsidered with lifecycle
   (EPIC 5). Under A no server gives versions a meaning that the
   specification declines to define, and the gateway's binding flows
   (G7) may slip to M5.1 anyway.

## Editorial choices recorded

- RFC-0003 is renamed "Delegation and Verifiable Revocation (M2, M5)"; its
  file name is unchanged. Its §1 drops the sentence that sent resource
  capabilities to an external system, and its new §7.8 holds the kind
  rule and the caveats `servers` and `resources`.
- RFC-0004 §14.1 and RFC-0005 §21.1 are new; the former RFC-0004
  §14.1–§14.5 are now §14.2–§14.6 and the former RFC-0005 §21.1–§21.3 are
  now §21.2–§21.4. References in `spec/README.md`, ADR-0005, ADR-0007,
  ADR-0008 and `testvectors/README.md` are updated; historical text,
  including the editorial notes of ADR-0009, keeps its wording.
- RFC-0005 §18 and §19 (step 13) point to RFC-0007 for the blocking of
  operations after revocation; RFC-0004 §1, §9.2 and §11 point to it.
- ADR-0002, ADR-0005 and ADR-0009 carry a note pointing here; ADR-0006
  carries an amendment section.
- `docs/PROJECT_HANDOFF.md` (§18, question 5) and the warded-mcp threat
  model are not changed by this ADR; the maintainer updates them.
- `protocol/README.md` and `interop/ts-verifier/README.md` still describe
  `warded/0.6` and cite section numbers from before this change. This ADR
  does not touch `protocol/` or `interop/`; they are updated with the M5
  implementation (Consequences).
- `spec/README.md` keeps RFC-0005's status line ("normative for M3, M4
  and M2b"): in `warded/0.7` RFC-0005 changes only its `spec` value and
  two pointers to RFC-0007, and VerifyRequest does not use it.

## Deferred items

| Item | Milestone or condition |
|---|---|
| External capability formats (UCAN, Biscuit), as adapters or as accepted input | Later, each with its own ADR and vectors; not planned |
| Prospective (non-retroactive) revocation for requests, and durable evidence of past operations | Time evidence (EPIC 5); the open question of ADR-0005 and ADR-0007 |
| Gateway-signed, hash-chained receipts; G's key is reserved for them | EPIC 5 (evidence RFC) |
| A policy language or content limits in delegations: length bounds, globs, regular expressions, rate limits, counters | Later, if ever; only exact-match caveats exist in `warded/0.7` |
| Wildcard or "every allowlisted chat" resources | Not planned; grants list resources explicitly (at most 64) |
| Agent sub-delegation at the gateway (chains longer than one link) | Later; the specification already allows 8 links |
| Creating and rotating `did:warded` owners from the gateway CLI (rotation-key ceremony) | M5.1 |
| Witness checkpoints, bounding withheld key events | M2b.1; *answered by ADR-0012 (`warded/0.8`): a request counts only while the key state of a witnessed owner is fresh (RFC-0007 QT.2); support in warded-mcp follows its move to `warded/0.8`* |
| A scheduled status renewer (launchd, systemd) | A product decision: it creates persistent system configuration |
| The owner key in hardware or a wallet, or in a keychain item that is not backed up | Later; DID-only mode is the bridge |
| Keyed digests of resource identifiers, keeping phone numbers out of evidence packs | Later, with selective disclosure |
| Group sends with member consent | Later; M5 allows group send grants only with `--group` and a warning |
| New tools and media sends | New actions of the warded-mcp profile; no spec change |
| HTTP transport and the OAuth 2.1 resource-server role; an MCP proposal standardizing the `dev.warded/request` key | Later |
| Remote revocation and status delivery; a network registry | EPIC 7 |
| Authority that waives human confirmation | Its own ADR and threat analysis |
| Delegated negotiation events; a standalone result for consent authority | M3.1; ADR-0005 |
| The separate informative profile `spec/profiles/warded-mcp-1.md`, and an explicit `spec/profiles/` line in `LICENSING.md` | The M5 implementation, documentation item (W6 of the design's ship plan) |
| Compaction of key event logs | Required before 1.0 (shared with ADR-0009); *done by ADR-0013 (`warded/0.8`): a server supplies the owner's key event logs, or a key snapshot that it made from them, beside the request bundle (RFC-0007 §8.1); support in warded-mcp follows its move to `warded/0.8`* |

## Debt recorded

- **A capability format with no ecosystem.** ADR-0006's objection to
  "native for both" stands as a cost: Warded maintains resource
  delegations and requests alone. The mitigation is size: two members,
  one object, exact matching, no policy language, steps shared with
  consent verification, and every change under a new `spec` value.
- **Continuity across versions** (ADR-0008, decision D4). Every agreement,
  delegation, status and vector is re-minted again for `warded/0.7`, and
  owners re-grant after the bump. Key events keep their format and
  `did:warded` identifiers survive, but a rotation that seals a statement
  no longer seals its re-minted version, which needs a new seal in a later
  rotation to survive a declared compromise. The debt remains due before
  1.0. *Note (`warded/0.8`, M6): discharged by ADR-0011. A `warded/0.7`
  agreement keeps its `agreement_id` through a carry-forward under
  `warded/0.8`; delegations, statuses and requests are re-issued, never
  re-minted, and owners re-grant after the bump as before.*
- **Renewal friction.** Consent delegations made by the CLI need an
  owner-key command at least every 7 days, and so would every grant
  longer than 7 days under option A of point 2. No scheduled renewer
  exists (deferred), so a missed renewal stops the affected agents, fail
  closed, until the owner acts; `agent grant` and `warded status` show
  the due date.
- **Single use is outside conformance.** It rests on each server's tests
  and on the 300-second lifetime; vectors cannot test it.
- **Durability.** A VALID decision on a past operation can become INVALID
  `E_REVOKED` when a later status is added; only time evidence can fix
  that.
- **Privacy of resource identifiers.** Resource delegations and request
  bundles carry contact identifiers in clear; keyed digests are deferred.

## Consequences

- `warded/0.7` supersedes `warded/0.6` without compatibility for every
  object that carries `spec`. For existing inputs re-minted under
  `warded/0.7`, every verdict and code is unchanged: a `warded/0.6`
  delegation is a consent delegation and meets every new clause. Key
  events keep their format and `did:warded` identifiers do not change; a
  rotation that seals a re-minted statement does (clarification 28).
- New: the delegation members `servers` and `resources` and the kind rule
  (RFC-0003 §4.1, §7.8; D1, C12, C13); RFC-0007 with the objects
  `warded.request` and `warded.request-bundle`, VerifyRequest and its
  result; the tags `warded/v1/request-id`, `warded/v1/request-args` (hash)
  and `warded/v1/request` (signature); the codes `E_REQUEST_ARGS`,
  `E_AGREEMENT` (INVALID), `E_AGREEMENT_UNCONFIRMED`,
  `E_REQUEST_NOT_YET_VALID` and `E_REQUEST_EXPIRED` (INDETERMINATE).
- ADR-0006 section 2 is superseded and section 3 amended (its amendment
  section); "two revocation paths" becomes one mechanism. ADR-0005's
  deferred resource caveats are reinstated in the narrower form above;
  the standalone result for consent authority stays deferred. ADR-0002's
  dropped `capability/` package stays dropped: requests live in a
  `request/` package and VerifyRequest in `verifier/`. ADR-0009's row
  "capabilities after rotation" is answered.
- Vectors (`testvectors/README.md`): every `agreement/` and
  `negotiation/` vector is re-minted under `warded/0.7`, with unchanged
  verdicts and codes; their other expected fields change only in
  identifiers, in the order of arrays sorted by them, and, in the nine
  vectors that carry seals, in the `tip` that names a rebuilt rotation;
  the vectors that used `warded/0.7` as the unsupported next `spec` use
  `warded/0.8`; new `agreement/` vectors cover the kind rule and the new
  C12 and C13 clauses; a new `request/` category covers VerifyRequest;
  `canonical/` and `keys/` vectors are unchanged.
- Implementation (next step), in this repository, following the design's
  ship plan (W1 and W2 are this ADR and the specification changes):
  - W3, Go: `servers` and `resources` in `protocol/authority` (builders
    and the D1 kind rule), the new clauses of C12 and C13 in
    `protocol/verifier`, a `protocol/request` package (`RequestID`,
    `ArgsDigest`, `SignRequest`), VerifyRequest in `protocol/verifier`,
    the experimental `CheckLink` helper if the gateway still needs it
    (MD2, with its differential test), and `warded-verify verify-request
    --at`, with `--owner` and `--server` (RFC-0007 §11.9, point 4);
  - W4, the vector generator: the re-mint and the new vectors;
    `index.json` gains the `request` category;
  - W5, TypeScript: a clean-room `request.ts` and `cli.ts verify-request`
    (with the same options), written by a separate effort from RFC-0007
    and the W4 vectors only, and the conformance runner over `request/`;
  - W6, documentation: `protocol/README.md` and
    `interop/ts-verifier/README.md` brought to `warded/0.7` (versions and
    the renumbered RFC-0004 §14 and RFC-0005 §21 references), the root
    README's implementation status, vector counts and same-user sentence
    (Explicit statements), and the profile document (clarification 21).
- Gateway (wardedhq/warded-mcp, on a branch merged through a PR; new
  checks off by default): G1 keys and signing log, G2 store and MAC, G3
  policy modes, G4 CLI (DID-only mode and `owner kel import` included,
  OD8), G5 the gate in the MCP server with its RequestState matrix, G6
  relay, G7 agreement binding flows (may slip to M5.1), G8 evidence, G9
  demo, G10 docs and live recording. M5 is done when W1–W6, G1–G6 and
  G8–G10 are merged, both verifiers agree on every vector, govulncheck
  is clean, and the gateway takes no new runtime module apart from the
  protocol module.
