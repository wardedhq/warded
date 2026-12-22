# Warded

**An open protocol for sovereign digital cooperation between humans,
organizations, applications and AI agents.**

> Warded does not decide whom you should trust. Warded gives you the means to
> decide what you can trust, verify what others claim, and cooperate without
> surrendering your sovereignty.

Warded is a common, verifiable language for cooperation. With it, independent
actors can identify themselves, delegate bounded authority, negotiate, agree,
and revoke, and anyone can check the result. No common Warded server is
needed, and no provider owns the protocol.

> **Status: early, pre-release.** The specification is a draft
> (`warded/0.8`, which supersedes `warded/0.7`, `warded/0.6`,
> `warded/0.5`, `warded/0.4`, `warded/0.3`, `warded/0.2` and
> `warded/0.1`; an older bundle is reported as `E_UNSUPPORTED_SPEC`, see
> [RFC-0004 §14](spec/RFC-0004-agreements.md)). Milestones M1 (signed
> multi-party agreements), M2 (delegated consent and verifiable
> revocation), M3 (autonomous negotiation,
> [RFC-0005](spec/RFC-0005-negotiation.md)), M4 (dependencies,
> conflicts and amendments), M2b (identity rotation and recovery,
> [RFC-0002](spec/RFC-0002-identity.md), added by `warded/0.6`) and the
> protocol part of M5 (resource delegations and requests,
> [RFC-0007](spec/RFC-0007-resource-requests.md), added by `warded/0.7`)
> are implemented by two independent verifiers that agree on every shared
> test vector, re-minted under `warded/0.8`; M5 is complete when
> warded-mcp checks every operation with them. M6 is in progress on a
> release branch: its first two parts, agreement continuity across
> protocol versions and witness checkpoints that bound how long a withheld
> key rotation or compromise declaration can go unnoticed (both added by
> `warded/0.8`), are specified and implemented by both verifiers. So is
> its third part, key snapshots and key history that a verifier supplies
> beside a bundle (`warded/0.8` too). The M2, M3, M4, M2b, M5 and M6
> designs
> ([ADR-0005](spec/adr/ADR-0005-delegation-and-revocation.md),
> [ADR-0007](spec/adr/ADR-0007-negotiation-event-graph.md),
> [ADR-0008](spec/adr/ADR-0008-amendments-dependencies-conflicts.md),
> [ADR-0009](spec/adr/ADR-0009-identity-rotation-and-recovery.md),
> [ADR-0010](spec/adr/ADR-0010-m5-resource-requests.md),
> [ADR-0011](spec/adr/ADR-0011-agreement-continuity.md),
> [ADR-0012](spec/adr/ADR-0012-witness-checkpoints.md),
> [ADR-0013](spec/adr/ADR-0013-key-snapshots-and-supplied-key-history.md)) are
> *Accepted*. Nothing here is ready for production signatures yet; see
> [Roadmap](#roadmap) and [Open decisions](#open-decisions).

---

## Why

Today, digital cooperation relies on centralized platforms, proprietary
identity systems, isolated permission models and implicit trust. This matters
more as AI agents act for people and organizations. When an agent acts, it
should be possible to check:

- **who** agreed to **what**, in which role, on which exact text;
- **whose authority** the agent used, and whether that authority was real,
  bounded and still unrevoked;
- all of the above **without asking a central service**, and with the same
  answer whoever does the checking.

The most important rule of the project:

**An actor may request authority. It must never assume authority.**

## Core ideas

- **The agreement is the unit of cooperation.** An agreement is a structured,
  signed expression of cooperation between two or more actors: participants,
  roles, intent, commitments, validity. It is not automatically a legal
  contract.
- **Agreements are created by their participants' signatures, not by a
  server.** An agreement version is accepted at the moment the last required
  consent exists. Every verifier computes the same identifier and the same
  result from the same bytes.
- **Everything is verifiable offline.** A verifier takes a bundle, a
  verification time and, if it has one, the key history that it holds
  itself (since `warded/0.8`), and nothing else: no clock, no network, no
  registry.
- **Three verdicts, never two.**
  - `VALID`: established from the evidence.
  - `INVALID`: something is wrong, permanently.
  - `INDETERMINATE`: nothing wrong was found, but the evidence is not enough.

  Anything other than `VALID` means "not established".
- **A signature is not authority.** A key signing something proves that the
  key signed it. Acting for someone else requires an explicit, verifiable
  delegation, and delegation can never amplify authority (milestone M2).
- **Revocation freshness is explicit.** Every result says what revocation
  evidence it relied on: `key_revocation` (identity-key revocation:
  `"unsupported"` when a relied-on actor is a `did:key`; `"unchecked"` when
  every one is a rotatable `did:warded`, since `warded/0.6`; `"fresh"` when
  every one also designates witnesses that vouched for its key events
  recently enough, since `warded/0.8`) and `delegation_revocation`
  (`"none"`, `"fresh"` or `"unchecked"`), with the time of the witness
  checkpoints or of the status relied on for each identity and each
  delegation link.
- **The resource owner still decides.** A valid agreement is an input to an
  access-control decision, never a replacement for it. The system that
  controls a resource keeps enforcing its own rules.
- **Independence by default.** A new agreement inherits nothing from the
  agreements it came from. Changing an agreement creates a new immutable
  version, and existing agreements are never modified silently.

### What Warded is not

It is not a platform, an identity provider, an authorization service, a
blockchain, a DAO or a token. Some of these may become optional components
later (for example a shared revocation registry). The protocol must work
without them.

## Principles

These principles constrain every technical decision. They are described in
full in [docs/PROJECT_HANDOFF.md](docs/PROJECT_HANDOFF.md) §3:

- Sovereignty
- Explicit consent
- Least authority
- Revocability
- Verifiability
- Privacy by design
- Pluralism
- Interoperability
- Open infrastructure
- Neutral governance
- Constitutional integrity
- Negotiated cooperation

## What works today (M1 to M4, M2b, M5 requests, M6)

- **Strict canonical JSON** ([RFC-0006](spec/RFC-0006-canonical-json-and-signatures.md)).
  RFC 8785 (JCS) with a strict input profile: UTF-8 only, duplicate keys
  rejected, safe integers only, no Unicode normalization, size and depth
  limits, and a deterministic error code for every rejection.
- **Strict Ed25519 signatures** with domain separation. Non-canonical and
  small-order encodings are rejected, and the edge cases where libraries
  disagree are pinned by test vectors.
- **Self-certifying identities** ([RFC-0002](spec/RFC-0002-identity.md)):
  - `did:key` Ed25519, resolved without any network;
  - rotatable `did:warded` identities (M2b): a hash of an inception whose
    key event log travels with the evidence; a hot op key signs
    statements, and a threshold of cold rotation keys, committed in
    advance, signs each rotation; a hard rotation declares a stolen key
    compromised while seals keep its genuine statements counting; every
    judgement is made offline, relative to the key events presented, and
    a key event log can be verified on its own.
- **Agreements and consents** ([RFC-0004](spec/RFC-0004-agreements.md)):
  - content-derived identifiers;
  - consents bound to one exact version and one exact role;
  - a fully specified validation algorithm and result object.
- **Delegated consent and verifiable revocation**
  ([RFC-0003](spec/RFC-0003-delegation-and-revocation.md)):
  - an agent consents for a participant only through a signed delegation
    chain (at most 8 links) that can never amplify authority (actions,
    roles, agreements, counterparties, commitments, validity);
  - revocation statuses signed by the delegator: a revoked link makes the
    consent INVALID, and a link with `check: "status"` needs a status
    listing it as active within `max_age` of the verification time;
  - the chain check (VerifyChain) is a named procedure, reusable by any
    system that needs to check consent authority.
- **Autonomous negotiation** ([RFC-0005](spec/RFC-0005-negotiation.md)):
  - a negotiation is an append-only graph of signed events (`join`,
    `propose`, `invite`, `reject`, `withdraw`), and its state is a pure
    function of the events held, whatever their order;
  - admission is open but consent-based: a newcomer needs an invitation
    from a member and its own signed `join`;
  - only the participants' own consents (RFC-0004, possibly delegated)
    create an agreement; each outcome is an independent agreement that
    stays verifiable without the negotiation, and existing agreements
    are never modified;
  - an authentic event that breaks a negotiation rule is recorded as
    inert, so no member can poison the shared record;
  - each proposed agreement is reported per candidate (ACCEPTED,
    UNATTRIBUTED, WITHDRAWN, REJECTED, PENDING): a VALID negotiation does
    not mean an accepted agreement, a complete record or the absence of
    conflicts.
- **Amendments, dependencies and declared conflicts** (M4,
  [RFC-0004](spec/RFC-0004-agreements.md),
  [RFC-0005](spec/RFC-0005-negotiation.md)): agreement versions 2 and
  later carry a hash-linked lineage and keep every earlier actor;
  dependencies are declared and reported; a conflict declared by a member
  is reported resolved only through an agreement that every affected actor
  consented to.
- **Resource delegations and requests** (M5,
  [RFC-0007](spec/RFC-0007-resource-requests.md)):
  - an owner grants an agent named actions on named resources at named
    resource servers, for a bounded time, through a resource delegation
    that attenuates along a chain like consent authority and may be bound
    to an agreement with one counterparty;
  - each operation is a short-lived request (at most 300 seconds) signed
    by the agent; any server or auditor verifies it offline with
    VerifyRequest, from the request bundle and a verification time, and
    one revocation status stops an agent's consent and resource authority
    together;
  - a VALID result names the owner whose authority it establishes,
    whoever that actor is: the relying party compares it with the owner
    and the server it expects, and enforces single use itself.

  An agent is a key: any program running as the same user can act within
  that agent's grants. Warded gives each agent least authority, expiry and
  revocation, not isolation from other software of the same user.
- **Agreement continuity across protocol versions** (M6, `warded/0.8`,
  [RFC-0004 §4.1](spec/RFC-0004-agreements.md),
  [ADR-0011](spec/adr/ADR-0011-agreement-continuity.md)): an agreement
  made under `warded/0.7` keeps its `agreement_id` when its participants
  carry it forward with an amendment consented under the new rules, whose
  lineage holds the old agreement objects byte for byte; a stability rule
  binds every later version, so the next bump does not orphan agreements
  again. Consents, delegations, statuses, negotiations and requests are
  re-issued under each version, never re-minted. Implemented in both
  verifiers.
- **Witness checkpoints** (M6, `warded/0.8`,
  [RFC-0002 §5.10–§5.11 and §9.3](spec/RFC-0002-identity.md),
  [ADR-0012](spec/adr/ADR-0012-witness-checkpoints.md)): a `did:warded`
  identity can designate witnesses and a maximum age in its own key
  events. A witness signs checkpoints that name the latest key event it
  accepted; they travel in the bundle and are verified offline like
  everything else. The consents and delegations of such an identity count
  only with recent checkpoints from enough of its witnesses, and stop
  counting as soon as one of them names a key event that the bundle
  leaves out: the result is INDETERMINATE, never INVALID, and
  revocations always count. An identity without witnesses is judged as
  before. Implemented in both verifiers.
- **Key snapshots and supplied key history** (M6, `warded/0.8`,
  [RFC-0002 §5.12, §6.6 and §8.1–§8.2](spec/RFC-0002-identity.md),
  [ADR-0013](spec/adr/ADR-0013-key-snapshots-and-supplied-key-history.md)):
  the history of a `did:warded` identity need not fit in every bundle. A
  verifier may supply, beside the bundle, the key event logs that it
  holds, which prove themselves, and key snapshots, summaries of older key
  events that it made itself and vouches for. A bundle can neither carry
  nor name a key snapshot, and a result lists those it relied on. One that
  key events contradict gives INDETERMINATE, never INVALID. Implemented in
  both verifiers.
- **Two independent verifiers.**
  - Go: [`protocol/`](protocol/), standard library only.
  - TypeScript: [`interop/ts-verifier/`](interop/ts-verifier/), written from
    the specification alone, without reading the Go code.
- **Shared test vectors** ([`testvectors/`](testvectors/)): 1616
  positive, negative and adversarial cases under `warded/0.8` (117
  canonicalization; 737 agreement, amendment, delegation, revocation, key
  rotation, continuity, witnesses and key history; 274 negotiation and
  declared conflicts; 153 key event logs; 259 resource requests; 76 key
  snapshots), and 5 frozen `warded/0.7` agreement objects that continuity
  vectors carry forward. CI runs both implementations on every vector on
  every protocol change and fails unless they agree with each other and
  with the expected results.

### Try it

```sh
# Go verifier
cd protocol
go run ./cmd/warded-verify verify --at 2026-12-08T12:00:00Z \
  ../testvectors/agreement/002-valid-mvp-four-actors/bundle.json

# TypeScript verifier (Node.js 24+, no dependencies)
cd ../interop/ts-verifier
node src/cli.ts verify --at 2026-12-08T12:00:00Z \
  ../../testvectors/agreement/002-valid-mvp-four-actors/bundle.json
```

Both print the same result and exit with 0 (VALID), 1 (INVALID) or 2
(INDETERMINATE):

```json
{"verdict":"VALID","error":null,"agreement_id":"sha256:10a63c75…","version_id":"sha256:10a63c75…","lineage":[],"depends_on":[],"state":"ACCEPTED","missing_consents":[],"window":"WITHIN_VALIDITY","key_revocation":"unsupported","identities":[],"key_basis":[],"key_freshness":[],"key_snapshots":[],"delegation_revocation":"none","authority":[],"dependency_check":"unsupported","supersession":"unchecked"}
```

A negotiation bundle (RFC-0005) is verified with `verify-negotiation`, which
takes the same arguments and exit codes:

```sh
node src/cli.ts verify-negotiation --at 2026-12-08T12:00:00Z \
  ../../testvectors/negotiation/001-mvp-resolved-self-signed/negotiation.json
```

A key event log of a `did:warded` identity (RFC-0002 §8) is verified on its
own with `keys`, which takes no verification time and exits with the same
codes:

```sh
node src/cli.ts keys ../../testvectors/keys/005-life-cycle/key-event-log.json
```

```json
{"verdict":"VALID","error":null,"identities":[{"identity":"did:warded:b29cede5…","tip":"sha256:a02ea978…","sequence":3,"terminal":true,"fork":null,"compromised":["did:key:z6MkjSDm…"]}]}
```

A request bundle (RFC-0007) is verified with `verify-request`, which
takes the same arguments and exit codes and, optionally, the owner and the
server that the relying party expects; it exits with 3 when a VALID result
names another owner or server:

```sh
node src/cli.ts verify-request --at 2026-12-10T09:03:00Z \
  --owner did:key:z6MkgMZscj5zZd6sK6PxA6fyPnbdha8ngs5gajiPsqKhCLS7 \
  --server did:key:z6Mkgqkihigo2vWRRhsikHiyWwwSGdZfKfNNuNy87qB99tWS \
  ../../testvectors/request/001-valid-send/request-bundle.json
```

A verifier gives the key history that it holds beside the bundle, with
`--key-events` (a key event log) and `--key-snapshot` (a key snapshot),
which `verify`, `verify-negotiation` and `verify-request` take any number
of times (RFC-0002 §6.6). This bundle names a `did:warded` identity and
carries none of its key events:

```sh
cd ../../protocol
go run ./cmd/warded-verify verify --at 2026-12-08T12:00:00Z \
  --key-snapshot ../testvectors/agreement/663-kel-history-snapshot-only/snapshot-1.json \
  ../testvectors/agreement/663-kel-history-snapshot-only/bundle.json
```

`keys snapshot` makes a key snapshot from a key event log, and `keys
check-snapshot` checks the format of one. Never take a key snapshot from
the party that sends the bundle: a log proves itself, a snapshot does not.

The Go command also has `keys merge`, assembler tooling (not a
verification step) that adds an actor's latest key events and witness
checkpoints to a bundle, merged by `event_id` and by `checkpoint_id`. A
second Go command, `warded-witness`, is a minimal offline witness: it
signs checkpoints of the key event logs that it is given (see
[`protocol/README.md`](protocol/README.md) for all of them).

To run the whole cross-implementation check:

```sh
(cd protocol && go build -o /tmp/warded-verify ./cmd/warded-verify)
node interop/conformance.mjs /tmp/warded-verify
```

## Roadmap

The order is deliberate: verify locally first, network last.

| Milestone | Content | Status |
|---|---|---|
| **M1** | Canonical JSON, signature profile, identities, signed multi-party agreements, two independent verifiers, shared vectors | Done |
| **M2** | Delegated authority: an agent consents for someone only through a verifiable, attenuating delegation chain; verifiable revocation with explicit freshness ([RFC-0003](spec/RFC-0003-delegation-and-revocation.md)) | Done: specified and implemented in both verifiers; design ([ADR-0005](spec/adr/ADR-0005-delegation-and-revocation.md)) Accepted |
| M2b | Identity key rotation and recovery: rotatable `did:warded` identities whose self-certifying key event logs travel with the evidence, cold m-of-n rotation keys, declared compromise with sealed survivors; `did:key` unchanged ([RFC-0002](spec/RFC-0002-identity.md)) | Done: specified (`warded/0.6`) and implemented in both verifiers; design ([ADR-0009](spec/adr/ADR-0009-identity-rotation-and-recovery.md)) Accepted |
| **M3** | Negotiation as an append-only signed event graph with deterministic state; open but consent-based admission; independent new agreements ([RFC-0005](spec/RFC-0005-negotiation.md)) | Done: specified (`warded/0.4`) and implemented in both verifiers; design ([ADR-0007](spec/adr/ADR-0007-negotiation-event-graph.md)) Accepted |
| **M4** | Explicit dependencies and conflicts; resolution only with the consent of affected actors; amendments (agreement versions 2 and later) | Done: specified (`warded/0.5`) and implemented in both verifiers; design ([ADR-0008](spec/adr/ADR-0008-amendments-dependencies-conflicts.md)) Accepted |
| M3.1 | Agents in negotiations: a negotiation-scoped delegation caveat, so an agent can sign negotiation events for its principal | Planned |
| M2b.1 | Witness checkpoints for identity key state: a maximum age for the key events a result relies on, bounding withheld rotations and compromise declarations (`key_revocation: "fresh"`, [ADR-0009](spec/adr/ADR-0009-identity-rotation-and-recovery.md) decision D4) | In the M6 `warded/0.8` bump: specified and implemented in both verifiers; design ([ADR-0012](spec/adr/ADR-0012-witness-checkpoints.md)) Accepted |
| **M5** | warded-mcp ([wardedhq/warded-mcp](https://github.com/wardedhq/warded-mcp)) as reference resource server: before acting, it checks the request signed by the agent for each operation against the owner's resource delegation (which agent, which chats, which actions, until when; optionally bound to an agreement with the recipient) and its revocation, on top of its local policy and human confirmation ([RFC-0007](spec/RFC-0007-resource-requests.md)) | In progress: specified (`warded/0.7`) and implemented in both verifiers (resource delegations, VerifyRequest, `request/` vectors); design ([ADR-0010](spec/adr/ADR-0010-m5-resource-requests.md)) Accepted, Warded-native with no external capability format, amending [ADR-0006](spec/adr/ADR-0006-warded-ucan-boundary.md); enforcement merged in warded-mcp |
| **M6** | One `warded/0.8` bump: agreement continuity across protocol versions (carry-forward amendments that keep `agreement_id`), then witness checkpoints (M2b.1) and compaction of key event logs (key snapshots, key history that a verifier supplies) | In progress on a release branch: specified and implemented in both verifiers; designs ([ADR-0011](spec/adr/ADR-0011-agreement-continuity.md), [ADR-0012](spec/adr/ADR-0012-witness-checkpoints.md), [ADR-0013](spec/adr/ADR-0013-key-snapshots-and-supplied-key-history.md)) Accepted |
| Later | Evidence and lifecycle events, HTTP and MCP adapters, full SDKs, then an optional shared registry | Not started |

The end goal of the first MVP: two independent implementations verify a
complete scenario without any central server. In that scenario, Alice, her
agent and Bob agree; Charlie is invited and accepts a new independent
agreement; a conflict is declared and resolved with the consent of the
affected parties; Alice revokes a capability and the operations that needed
it stop.

## Repository layout

| Path | What | License |
|---|---|---|
| [`spec/`](spec/) | Normative specifications (RFCs) and architecture decisions (ADRs) | CC-BY-4.0 |
| [`protocol/`](protocol/) | Go reference implementation, independent module `github.com/wardedhq/warded/protocol` with no dependencies | Apache-2.0 |
| [`interop/`](interop/) | Independent TypeScript verifier and cross-implementation conformance runner | Apache-2.0 |
| [`testvectors/`](testvectors/) | Shared conformance vectors | CC0-1.0 |
| [`docs/`](docs/) | Project handoff (vision, invariants, backlog) | CC-BY-4.0 |
| [`site/`](site/) | Project website | Apache-2.0 |

Each component has its own license file; [LICENSING.md](LICENSING.md)
explains why. Everything here is permissively licensed: implementers can use
the protocol code, the specifications and the vectors freely.

## warded-mcp: Warded's first resource server

**[warded-mcp](https://github.com/wardedhq/warded-mcp)** is the secure MCP
server for WhatsApp: it lets an AI assistant read the chats you choose and
send messages only after you approve each one. It lives in its own repository
([wardedhq/warded-mcp](https://github.com/wardedhq/warded-mcp), GPL-3.0-or-later
because it links libsignal) and is the first concrete *resource server* for
Warded:

- the model never sees or changes the policy;
- every send is confirmed by a human;
- storage is encrypted;
- an audit log records sends and policy changes.

Milestone M5 (specified in `warded/0.7` and implemented in both
verifiers; enforcement merged in warded-mcp, off by default) lets
warded-mcp check, before acting, the request signed by the agent for each
operation against the owner's Warded resource delegation and its
revocation ([RFC-0007](spec/RFC-0007-resource-requests.md)): which agent
may do what, on which chats, and until when, signed by the owner and
revocable with one command. M5 uses Warded's own objects rather than an
external capability format;
[ADR-0010](spec/adr/ADR-0010-m5-resource-requests.md) amends
[ADR-0006](spec/adr/ADR-0006-warded-ucan-boundary.md) accordingly.

> The gateway uses an unofficial WhatsApp protocol implementation and may put
> the account at risk. warded is an independent open-source project, not
> affiliated with, endorsed by or sponsored by Meta Platforms, Inc. or
> WhatsApp LLC.

## Open decisions

The handoff (§18) asks for foundational questions to be decided explicitly
rather than silently. Among the open ones (full list in
[spec/README.md](spec/README.md#open-questions-carried-forward)):

- **Signature, hash and identifier profile**
  ([ADR-0004](spec/adr/ADR-0004-signature-profile.md), *Proposed*), notably
  the domain-separation prefix and `did:key` as the key and signer
  identifier (the only actor identity type up to `warded/0.5`;
  `warded/0.6` adds `did:warded`,
  [ADR-0009](spec/adr/ADR-0009-identity-rotation-and-recovery.md)).
- **Durable delegated consent**: delegated consents stay retroactively
  revocable until Warded can prove time (for example a countersigned
  consent receipt); deferred to the evidence work
  ([ADR-0005](spec/adr/ADR-0005-delegation-and-revocation.md),
  [ADR-0007](spec/adr/ADR-0007-negotiation-event-graph.md), both
  *Accepted*).
- **Agents in negotiations**: in M3 agents act only through delegated
  consent; signing negotiation events for a principal needs a
  negotiation-scoped delegation caveat (M3.1)
  ([ADR-0007](spec/adr/ADR-0007-negotiation-event-graph.md), decision D5).
- **Resource authority for M5**: decided by
  [ADR-0010](spec/adr/ADR-0010-m5-resource-requests.md) (*Accepted*),
  which amends [ADR-0006](spec/adr/ADR-0006-warded-ucan-boundary.md): no
  UCAN or Biscuit; `warded/0.7` adds Warded-native resource delegations
  (RFC-0003 delegations naming servers and resources) and a request
  signed by the agent for each operation
  ([RFC-0007](spec/RFC-0007-resource-requests.md)), checked by both
  verifiers; single use is the server's duty; one revocation status stops
  an agent's consent and resource authority together. Maintainer confirmations
  1–5 of ADR-0010 are recorded. Still open: durable
  evidence of past operations, since revocation is retroactive.
- **Identity rotation, recovery and key compromise** (M2b): decided by
  [ADR-0009](spec/adr/ADR-0009-identity-rotation-and-recovery.md)
  (*Accepted*, with maintainer confirmations 1–12): rotatable
  `did:warded` identities whose self-certifying key event logs travel
  with the evidence, cold m-of-n rotation keys, and declared compromise
  with sealed survivors; a `did:key` stays static, so existing agreements
  are not protected. Since `warded/0.8` an identity may designate
  witnesses that bound withheld key events (M2b.1,
  [ADR-0012](spec/adr/ADR-0012-witness-checkpoints.md), *Accepted*,
  2026-12-10); a result that relies on a `did:warded` without witnesses
  still says `"key_revocation": "unchecked"`. The compaction of key event
  logs that 1.0 requires is decided by
  [ADR-0013](spec/adr/ADR-0013-key-snapshots-and-supplied-key-history.md)
  (*Accepted*, 2026-12-10). Still open: third-party time evidence against
  backdating and repudiation, `did:warded` delegation audiences and
  several op keys per key state (threshold-signed statements), and a
  provenance link from a `did:key` (EPIC 5).
- **After M4:** M4's rules for amendments, dependencies and conflicts are
  decided in [ADR-0008](spec/adr/ADR-0008-amendments-dependencies-conflicts.md)
  (*Accepted*). Still open: dependency evaluation and supersession (which
  version of an agreement is in force), deferred to the lifecycle work
  (EPIC 5), since M4 only declares and reports them
  (`"dependency_check": "unsupported"`, `"supersession": "unchecked"`);
  and conflict detection beyond member declarations. The cross-spec
  continuity mechanism for agreement identities (ADR-0008, decision D4)
  is decided by ADR-0011 (next item).
- **Agreement continuity** (M6): decided by
  [ADR-0011](spec/adr/ADR-0011-agreement-continuity.md) (*Accepted*,
  2026-12-10): one `warded/0.8` bump on a release branch; an agreement
  crosses a bump by a carry-forward amendment over a continuity set of
  `spec` values (`warded/0.7` and `warded/0.8`), keeping its
  `agreement_id`; statements are re-issued, never re-minted; earlier
  results are reproduced with the earlier version's tagged verifier.
- **Later:** closure and finality of negotiations, leave and expiry,
  evidence privacy, and the legal interpretation of agreement types. Partial agreements and
  negotiation concurrency are decided for M3 by
  [ADR-0007](spec/adr/ADR-0007-negotiation-event-graph.md).

## Contributing and security

- Contributions are welcome; see [CONTRIBUTING.md](CONTRIBUTING.md).
  Protocol changes start with the specification and its test vectors, then
  both implementations.
- Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).
  For the protocol, any input that makes a conforming verifier return `VALID`
  when it should not is a security issue.
