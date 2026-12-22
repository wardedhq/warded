# RFC-0005 — Autonomous Negotiation (M3, M4, M2b)

| | |
|---|---|
| Status | Draft (normative for milestones M3, M4, M2b, M2b.1 and M6) |
| Protocol version | `warded/0.8` (pre-release; see §21 for changes from `warded/0.7`, `warded/0.6`, `warded/0.5` and `warded/0.4`, the first version of this document) |
| License | CC-BY-4.0 (see `spec/LICENSE`) |
| Related | RFC-0004 (agreements, amendments, validation algorithm, result object), RFC-0006 (canonical JSON, signatures, domain tags), RFC-0002 (identity, key events, witness checkpoints, key snapshots), RFC-0003 (delegation, revocation), RFC-0007 (resource requests), ADR-0007 (negotiation design and maintainer decisions), ADR-0008 (amendments, dependencies, conflicts), ADR-0009 (identity rotation and recovery), ADR-0010 (resource delegations and requests), ADR-0011 (agreement continuity), ADR-0012 (witness checkpoints), ADR-0013 (key snapshots and supplied key history), `testvectors/README.md` |

Key words as in RFC 2119 / RFC 8174.

## 1. Scope

This document defines how independent actors record a negotiation as a
**signed event graph**, and how any party, with no server and no network,
derives from that record which proposed agreements came out of it.

In scope: the negotiation genesis object, the signed negotiation event and
its six kinds (`join`, `propose`, `invite`, `reject`, `withdraw`,
`declare-conflict`), the negotiation bundle, identifier derivation, the
validation algorithm `VerifyNegotiation`, the admission policy
`member-invite`, the candidate object and its status, the negotiation
state, **declared conflicts between agreement versions and their
resolution** (M4, §10.4), the result object and error codes.

A negotiation never creates, modifies or vetoes an agreement. The only act
that binds anyone is an RFC-0004 consent, self-signed or delegated through
RFC-0003. Each proposed agreement travels as an RFC-0004 bundle embedded in
the negotiation bundle and is verified by the unchanged RFC-0004 algorithm.
The negotiation adds provenance, admission evidence, attribution,
recorded disagreement and declared conflicts, nothing else (ADR-0007,
decision D2; ADR-0008). A conflict declaration and its resolution never
change any embedded result, any candidate status or the negotiation
state, and never change the verdict. A declaration whose subject content
is absent or fails RFC-0004 A1–A5 adds no note: that subject is reported
with `agreement_id: null`, its conflict with `affected: null`, and the
conflict can never be RESOLVED (O5, §10.4). Conflicts are reported beside
the candidates (§10.4).

Amendments (agreement versions 2 and later) and declared dependencies are
RFC-0004 objects (RFC-0004 §10.2, §10.3); an amendment is proposed and
verified here like any other agreement version.

Since `warded/0.6` (M2b) an actor may be a rotatable `did:warded` identity
(RFC-0002). The negotiation bundle carries the key events of the actors of
its events in its own `key_events` (§7.1), validated in steps K1–K9, and
step V9 judges the key that signed each event of a `did:warded` actor
(RFC-0002 §7): an event whose key is not judged ok is **unestablished**,
takes part in resolution but is never admitted (§8). Each embedded
RFC-0004 bundle carries its own key events; the outer key events never
apply to it (§7.2). Since `warded/0.8` (M2b.1) an embedded bundle also
carries the witness checkpoints of its witnessed participants (RFC-0004
§7), which bound the withholding of their key events. The outer record
carries none and judges no freshness, because none of its rules reads a
verification time (§9.1).

Also since `warded/0.8`, a verifier may supply key history that it holds
beside the negotiation bundle: key event logs and key snapshots (RFC-0002
§6.6). It is one input for the whole call: it counts for the events of the
record and for every embedded bundle (§9.1).

Out of scope (§18 lists each item with its milestone): detection of
conflicts, evaluation of dependencies, supersession, delegated negotiation
events, closure and terminal states, leaving and expiry, other admission
policies, consent receipts and time evidence, lifecycle events, and the
blocking of operations after revocation, which RFC-0007 defines for
resource servers (M5). A negotiation, and an agreement that comes out of
it, grants no authority over any resource (RFC-0004 §9.2).

A clean-room verifier needs this document, RFC-0004 (which it calls for each
embedded bundle), RFC-0003 (called by RFC-0004), RFC-0006 and RFC-0002.

## 2. Concepts

- **Negotiation**: a process identified by `negotiation_id`, the hash of
  its genesis object (§5).
- **Genesis**: the unsigned, content-addressed object that founds a
  negotiation: title, intent, founders, admission policy, provenance.
- **Event**: a signed statement by one actor in one negotiation (§6). Every
  event names its causal parents (`prev`) by identifier, so the events of a
  negotiation form a directed acyclic graph.
- **Founder**: an actor listed in `genesis.founders`. A founder may join
  without an invitation. Being listed is neither membership nor consent.
- **Member**: an actor with an admitted `join` event (§8, §9.7).
- **Proposal**: an admitted `propose` event. It names exactly one RFC-0004
  agreement version by its `version_id`.
- **Candidate**: one agreement version named by at least one proposal
  (§10.1). Candidates are keyed by `version_id`, never by event.
- **Inert event**: an authentic event that breaks a negotiation rule. It is
  listed with a code, contributes nothing to the derived state, and does not
  change the verdict (ADR-0007, decision D1).
- **Unestablished event**: an event of a `did:warded` actor whose signing
  key is not judged ok against the key events (V9). Its authorship is not
  established, which is noted (INDETERMINATE). It takes part in
  resolution, contributes nothing to the derived state, and is not listed
  as inert (§8).
- **Negotiation bundle**: the genesis, the events, the key events of their
  `did:warded` actors and the embedded RFC-0004 bundles, the unit given to
  a verifier (§7).
- **Conflict declaration**: an admitted `declare-conflict` event. It names
  two or more agreement versions (its **subjects**) that its actor declares
  incompatible. It is a non-binding label: it creates, modifies and vetoes
  nothing (§10.4).
- **Conflict**: the set of admitted declarations that name exactly the same
  sorted list of versions, its **key** (§10.4).
- **Resolution**: a candidate whose agreement carries `resolves` (RFC-0004
  §10.4) with `versions` equal to a conflict's key. It is effective when
  every affected actor consented to it and it is in force (§10.4).

## 3. Design principles

These principles shape every rule below and explain what the rules do not
contain.

- **P-a. Consent is the only binding act.** No event kind accepts,
  creates, modifies or vetoes an agreement. An agreement exists when its own
  RFC-0004 bundle is VALID (handoff Decision A, AN-001, NEG-001, NEG-002).
- **P-b. Every rule is positive and causal.** Each admission rule has the
  form "X must exist among the admitted ancestors of e". No rule has the
  form "X must not have happened before e". Authors choose their own `prev`,
  so they could evade any negative rule by citing old parents; positive
  rules give them nothing to evade. Consequently there are no per-author
  sequence numbers, no leave, conclude or seal events, and no "latest
  response" semantics.
- **P-c. INVALID is for defective bytes.** Parse errors, schema errors, bad
  signatures, duplicates, foreign events and embedded agreements that no
  event names are INVALID. An authentic event that breaks a negotiation rule is inert
  (decision D1). A schema violation is a defect of the bytes even when the
  event carries its actor's valid signature (for example unsorted `prev`
  or a member of another kind, §6.2): any signer, member or not, can
  therefore produce an INVALID bundle, as in RFC-0004 §13 bundle poisoning,
  and assemblers drop such events (§7.2, §17).
- **P-d. Inner results never become the outer verdict.** The RFC-0004
  result of each embedded agreement is reported per candidate. A candidate
  that becomes INVALID, for example after a retroactive delegation
  revocation (RFC-0003 §11.3), does not change the negotiation verdict, the
  other candidates or the history (NEG-008). Conversely, the negotiation
  changes no inner result: each one equals the standalone result of the
  same bundle with the same `at` and the same supplied key history (§9.8).
- **P-e. Ordering by identifier is for presentation only.** Lists in the
  result are sorted so that two verifiers produce identical bytes. No
  tie-break ever decides which event or consent counts.

## 4. General rules

- Every object follows RFC-0004 §3: parsed under `warded-json-v1`, closed
  (a member not listed for that object is `E_SCHEMA`), no `null` value,
  string lengths in UTF-8 bytes after escape decoding, "unique" arrays
  compared exactly, patterns per RFC-0006 §4.0, formats `b64url`,
  `hashref` and `timestamp` per RFC-0006 §4.1, actor identifiers per
  RFC-0002 §3.3 (a `did:key` or a `did:warded`; `signature.key` is always a
  `did:key`). Key events follow RFC-0002 §5 and carry no `spec` member.
- The `spec` value of every object defined here is exactly `"warded/0.8"`.
  RFC-0004 bundles embedded in a negotiation bundle carry their own `spec`,
  which RFC-0004 step B1 checks independently (§9.8). An embedded agreement
  read by `Structure` (§9.8.1) may carry any value of the RFC-0004
  continuity set (RFC-0004 §4.1); its inner run still accepts the current
  value only.
- A member listed for one event kind is not allowed in another kind
  (`E_SCHEMA`). There is no extension mechanism for events: any new kind or
  member is introduced under a new `spec` value, on which a verifier of this
  specification halts at B1 (`E_UNSUPPORTED_SPEC`). A new admission policy
  MAY appear as a new `admission.policy` value under `warded/0.8`; a
  verifier that does not support it halts at N5
  (`E_UNSUPPORTED_ADMISSION_POLICY`).
- "Sorted" means ascending order of the UTF-8 bytes of the strings, without
  duplicates. Every sorted list in this document holds `hashref` values or
  actor identifiers, which are ASCII, so byte order equals code-point order.
  Lists of lists of strings (conflict keys, §10.4) are sorted
  **element-wise**: two keys are compared by their first differing
  element, in the byte order above, and a key that is a proper prefix of
  another sorts first. Keys are never compared by concatenating their
  elements.
- Timestamps in genesis and events are **declarations** (AN-007). No rule
  of this document reads them.

## 5. Negotiation genesis

### 5.1 Object

```json
{
  "type": "warded.negotiation",
  "spec": "warded/0.8",
  "nonce": "q83vEjRWeJq8vN7wEjRWeA",
  "created_at": "2026-12-08T10:10:00Z",
  "title": "Calendar coordination with Charlie",
  "intent": "Extend the calendar coordination to Charlie's organization.",
  "founders": ["did:key:z6Mk...alice", "did:key:z6Mk...bob"],
  "admission": { "policy": "member-invite" },
  "origin": ["sha256:…AGR-001…"]
}
```

| Member | Req. | Type / rule |
|---|---|---|
| `type` | yes | exactly `"warded.negotiation"` |
| `spec` | yes | exactly `"warded/0.8"` |
| `nonce` | yes | `b64url` decoding to 16–64 bytes, chosen at random (≥ 128 bits of entropy), so that two negotiations with otherwise identical genesis content get distinct identifiers |
| `created_at` | yes | `timestamp`. A declaration, not verified. |
| `title` | yes | string, 1–256 bytes |
| `intent` | no | string, 1–4096 bytes. Human-readable purpose. |
| `founders` | yes | array of 1–32 actor identifiers (RFC-0002 §3.3, either form). Uniqueness is checked in step N2, key validity (of `did:key` founders) in N3. |
| `admission` | yes | object with exactly one member `policy`: string matching `^[a-z][a-z0-9-]{0,62}$`. Only `"member-invite"` is supported. The pattern is checked in step N1, the supported value in step N5. |
| `origin` | no | array of 1–16 unique `hashref`: `agreement_id` values of agreements this negotiation starts from, or `version_id` values of exact versions, **for provenance only**. Verifiers never resolve them. They have two effects: a proposal whose `agreement` (a `version_id`) is listed here is inert (`E_ORIGIN_PROPOSED`, §9.7), and a candidate that amends an agreement listed here is flagged `amends_origin` (§10.1, §12.4). |

### 5.2 Identifier

```
negotiation_id = hashref("warded/v1/negotiation-id", genesis)    (RFC-0006 §5)
```

`genesis` is the parsed genesis object, canonicalized with `warded-jcs-v1`.

### 5.3 Founders and the unsigned genesis

The genesis is not signed. Anyone can write a genesis listing any actors as
founders, so **being listed as a founder grants nothing and implies
nothing** (NEG-002). A founder's own `join` event names `negotiation_id`
and therefore commits by hash to the whole genesis: title, intent,
founders, admission policy and origin. Applications MUST display the
genesis (including `origin` and the policy) to a founder before it signs a
`join`, as they display an agreement before a consent (RFC-0004 §13, human
display). Until at least one founder has joined, no event of the
negotiation can be admitted.

## 6. Negotiation event

### 6.1 Common payload

```json
{
  "type": "warded.negotiation-event",
  "spec": "warded/0.8",
  "negotiation_id": "sha256:…",
  "actor": "did:key:z6Mk...alice",
  "kind": "invite",
  "prev": ["sha256:…e3…"],
  "signed_at": "2026-12-08T10:20:00Z",
  "invitee": "did:key:z6Mk...charlie",
  "proposal": "sha256:…e3…"
}
```

| Member | Req. | Rule |
|---|---|---|
| `type` | yes | exactly `"warded.negotiation-event"` |
| `spec` | yes | exactly `"warded/0.8"` |
| `negotiation_id` | yes | `hashref`; must equal the bundle's `negotiation_id` (step V2) |
| `actor` | yes | actor identifier (either form). The actor making the statement; in `warded/0.8` also the signer, directly for a `did:key` and through one of its op keys for a `did:warded` (§6.3). |
| `kind` | yes | exactly one of `"join"`, `"propose"`, `"invite"`, `"reject"`, `"withdraw"`, `"declare-conflict"` |
| `prev` | yes | array of 0–16 `hashref` values (`event_id`s of causal parents), **strictly ascending** in byte order (hence unique) |
| `signed_at` | yes | `timestamp`. A declaration by the signer, not verified (AN-007). |

Sorting `prev` gives every logical event exactly one encoding, hence one
`event_id`.

### 6.2 Kinds

Each kind adds the members below to the common payload, and no others.
"Event reference" means a `hashref` naming an `event_id`; whether it names
an admitted event of the right kind is checked in step G2, not here.

| Kind | Member | Req. | Rule |
|---|---|---|---|
| `join` | `invite` | no | event reference to an `invite`. MUST be absent when `actor` is a founder and present otherwise (checked in G2). |
| `propose` | `agreement` | yes | `hashref`: the `version_id` (RFC-0004 §5) of the proposed agreement version |
| `propose` | `counters` | no | event reference to the proposal this one answers. Provenance only. |
| `invite` | `invitee` | yes | actor identifier (either form); an `invite` whose `invitee` equals its `actor` is schema-valid but inert `E_SELF_INVITE` (G2, decision D1) |
| `invite` | `proposal` | yes | event reference to the proposal the invitee is invited to consider |
| `reject` | `proposal` | yes | event reference to the rejected proposal |
| `reject` | `reason` | no | string, 1–1024 bytes, not interpreted (NEG-011). It SHOULD be a `hashref` of private text, or short neutral text (AN-008). |
| `withdraw` | `proposal` | yes | event reference to the withdrawn proposal |
| `declare-conflict` | `versions` | yes | array of 2–16 `hashref` values, **strictly ascending** in byte order: the `version_id`s of the agreement versions declared in conflict (the conflict key, §10.4) |
| `declare-conflict` | `reason` | no | string, 1–1024 bytes, not interpreted. It SHOULD be a `hashref` of private text, or short neutral text (AN-008). |

Notes:

- There is no `accept` kind. A participant accepts an agreement only by an
  RFC-0004 consent to its exact version (decision D2).
- An invite carries no role. The invitee's role and commitments are
  whatever the proposed agreement bytes say, bound by hash through
  `invite.proposal` → proposal → `version_id` → agreement (handoff Decision
  B item 3, NEG-009).
- A `reject` is a recorded disagreement. It never prevents a consent, and
  it affects only the candidate's reported status (§10.2).
- A `withdraw` withdraws a proposal, not a consent. RFC-0004 consents are
  irrevocable; a `warded/0.8` mechanism to withdraw consent does not exist.
- A `declare-conflict` is a **unilateral, non-binding label**: its actor
  states that the listed versions are incompatible. It has no body event
  reference, needs no agreement of anyone, binds no one, and changes no
  embedded result, candidate status, state or verdict (§10.4). If it names
  a version whose element is absent, or whose agreement fails RFC-0004
  A1–A5, that subject is reported with `agreement_id: null` and the
  conflict with `affected: null`, so the conflict can never be RESOLVED
  (O5, §10.4.2); no note is added. It cannot be withdrawn; a
  second declaration of the same versions merges into the same conflict.
  Its `versions` name agreement versions, never negotiations or events,
  and may name versions that are not candidates of this negotiation (for
  example an origin agreement).

### 6.3 Envelope and signature

An event is a signed envelope with exactly the members `payload` and
`signature`, with the syntax of RFC-0004 §6.2: `signature` has exactly
`alg` (`^[A-Za-z0-9-]{1,32}$`, only `"Ed25519"` supported), `key` (a
`did:key`; a `did:warded` is `E_SCHEMA`) and `value`
(`^[A-Za-z0-9_-]{1,128}$`).

The signature is computed over `M("warded/v1/negotiation-event", payload)`
(RFC-0006 §6.2). In `warded/0.8`, for a `did:key` actor, `signature.key`
MUST equal `payload.actor` (V5); for a `did:warded` actor, `signature.key`
is a key of the actor, and the event is established only if that key is
judged ok against the presented key events (V5, V9, RFC-0002 §7); otherwise
it is unestablished (§8). There is no `authority` member: an agent cannot
sign negotiation events on behalf of a principal (decision D5). Agents act
for principals only through RFC-0004 delegated consent.

### 6.4 Identifier

```
event_id = hashref("warded/v1/negotiation-event-id", payload)    (RFC-0006 §5)
```

The identifier covers the payload, not the signature. Because an
`event_id` commits to `prev`, the graph cannot contain a cycle (that would
require a SHA-256 preimage). No cycle check is specified.

### 6.5 Reserved kind name

`warded/0.4` reserved the kind names `declare-conflict` and `resolve` for
the conflict work of M4. `warded/0.5` gave `declare-conflict` its meaning
(§6.2). The kind name `resolve` stays **reserved and unused**: a resolution
is an ordinary proposed agreement carrying `resolves` (RFC-0004 §10.4), and
its approval is an RFC-0004 consent, so no separate approval event exists
(ADR-0008, decision D3). Under `warded/0.8`, `resolve` is an unknown kind
(`E_SCHEMA` at V1), like any other value outside the list of §6.1. A later
specification MUST NOT give it a meaning other than conflict resolution.

## 7. Negotiation bundle

### 7.1 Object

```json
{
  "type": "warded.negotiation-bundle",
  "spec": "warded/0.8",
  "negotiation": { …genesis… },
  "events": [ …signed event envelopes… ],
  "agreements": [ …RFC-0004 bundles… ],
  "key_events": [ …signed key event envelopes (RFC-0002 §5)… ]
}
```

| Member | Req. | Rule |
|---|---|---|
| `type` | yes | exactly `"warded.negotiation-bundle"` |
| `spec` | yes | string; see step B1 |
| `negotiation` | yes | object (validated in steps N1–N5) |
| `events` | yes | array of 0–256 values (each validated in steps V1–V8, then judged at V9) |
| `agreements` | no | array of 0–16 values (each checked in steps O1–O3; RFC-0004 bundles of proposed agreements and of the subjects of conflict declarations). Absent is equivalent to `[]`. |
| `key_events` | no | array of 0–256 values: key events of any `did:warded` identities, in any order (each validated in steps K1–K9, RFC-0002 §6). Absent is equivalent to `[]`. They are used only for the events of this bundle (V9), never for the embedded bundles, which carry their own (RFC-0004 §7): a compromise declared only here affects no candidate (§7.2). Key history that the verifier supplies reaches both (§9.1). |

A negotiation bundle has no `witness_checkpoints` member: one is
`E_SCHEMA` (B2). Witness checkpoints (RFC-0002 §5.11) travel in the
embedded RFC-0004 bundles only, each for its own run (RFC-0004 §7).

A negotiation bundle is a transport container: it is not signed and has no
identifier. The order of `events`, `agreements` and `key_events` affects
only which error or note is reported first; it never changes any other
field of the result (§13).

A draft agreement travels as an RFC-0004 bundle with `consents: []`. As
consents arrive they are added to that bundle; its `version_id` does not
change. A draft amendment (a version n ≥ 2) travels with its `lineage`
(RFC-0004 §7), which fixes its `agreement_id`.

### 7.2 Assembly

Assembly is outside the validation algorithm. Assemblers:

- MUST NOT include two events with the same `event_id` (V4). Because
  `event_id` covers the payload and not the signature (§6.4), copies of one
  event can differ in their signature bytes (a mangled `alg` or `value`,
  from a malicious signer another valid signature, or, for a `did:warded`
  actor, a signature re-made with another op key, RFC-0002 §9.1). When
  deduplicating, an assembler MUST keep a copy whose signature verifies
  under Ed25519 and, for a `did:warded` actor, whose key counts against the
  key events it includes (RFC-0002 §7.1), if it holds one, and MUST NOT
  discard an `event_id` because one of its copies is defective;
- MUST NOT include two elements of `agreements` with the same `version_id`
  (O2). When combining bundles for one version, they follow RFC-0004 §7 (at
  most one consent per participant, statuses deduplicated by `status_id`,
  key events by `event_id`, witness checkpoints by `checkpoint_id`);
- follow RFC-0002 §5.9 for `key_events`: deduplicate them by `event_id`
  (K3), and SHOULD make available, for every `did:warded` actor of an
  included event, its key events from its inception to the latest one they
  know, closed under `prev`: in `key_events`, in logs delivered beside the
  bundle, or by relying on the key history that the verifier is known to
  hold. The outer key events never apply to embedded bundles. A verifier
  that supplies a compromise declaration as key history (§9.1) applies it
  to the record and to every embedded bundle; an assembler that applies one
  to a candidate MUST add it, with the events it needs under `prev`, to
  that candidate's embedded bundle, and SHOULD add it to every other
  embedded bundle that judges the identity (RFC-0002 §5.9);
- SHOULD include in each embedded bundle the witness checkpoints that
  RFC-0004 §7 asks for: a candidate with a witnessed participant that is
  not fresh at `at` is not ACCEPTED (§10.2), and no other part of the
  negotiation bundle can carry them;
- SHOULD include only events whose signature they have verified, and only
  events closed under `prev` (every ancestor present);
- SHOULD include an embedded bundle for every candidate and for every
  subject of an admitted `declare-conflict`, each with its full `lineage`
  when it is a version n ≥ 2, and SHOULD NOT include an embedded bundle
  that no admitted `propose` or admitted `declare-conflict` names. A
  subject's bundle MAY have `consents: []`: subjects are never verified
  (§9.8).

Clients that sign events:

- MUST NOT cite an unverified, unresolved, inert or unestablished event in
  `prev`;
- MUST cite in `prev` (directly or through ancestors) every event their
  body references (`invite`, `counters`, `proposal`). Otherwise their own
  event is inert (G2); body references never affect resolution or
  `E_EVENT_MISSING`;
- MUST NOT cite in `prev`, or reference in their body, an event that is,
  or has among its ancestors, an admitted `propose` whose embedded bundle
  (an element `a` with `vid(a)` equal to its `agreement`) they do not hold.
  A proposal whose content was never published therefore has no honest
  descendants (§17, withholding agreement content).

No client rule applies to declarations: a declaration whose subject
content is missing never changes the verdict (O5), so clients may build on
it (§17, declaration poisoning).

### 7.3 Nesting depth

The schemas of RFC-0004, RFC-0003 and RFC-0002 are closed, so a VALID or
schema-conforming `warded/0.8` RFC-0004 bundle has depth at most 6 (bundle
→ `key_events` → envelope → `payload` → `next` → `digests`, or `witnesses`
→ `keys`), and at most 5 without key events (bundle → `delegations` →
envelope → payload → `validity`, `actions` or another inner array or
object; likewise for `revocations` and `consents`; and bundle → `lineage`
→ agreement → `participants`, `depends_on` or `resolves` → participant,
dependency object or `versions`). Embedded in `agreements`, it reaches
depth at most 8 in the negotiation bundle. Events reach depth 5 (bundle →
`events` → envelope → `payload` → `prev`), the negotiation bundle's own
key events depth 6 (bundle → `key_events` → envelope → `payload` → `next`
→ `digests`) and the genesis depth 3. A key event of a reserved type
(RFC-0002 §6.1) is noted, not failed, and only P1 bounds its depth:
embedded, it can make the negotiation bundle `E_DEPTH` as the `warded/0.9`
element below does. Every legal negotiation bundle is therefore far below
the 32 levels of RFC-0006 §2.1, and the embedded bundle, re-serialized
alone, is verified with the same limits as a standalone bundle. An element
of `agreements` whose own depth exceeds 30 makes the negotiation bundle
INVALID (`E_DEPTH`, P1), even if, verified alone, it would be
INDETERMINATE: for example a bundle with another `spec`, which RFC-0004
halts at B1 without inspecting its other members. Every schema-conforming
`warded/0.8` bundle has depth at most 6 and is unaffected; so is every
lineage element labelled `"warded/0.7"`, which has the same schema
(RFC-0004 §4.1). Vectors check the deepest legal embedded bundle, with and
without a `lineage` and with key events, and an embedded `warded/0.9`
element of depth 31 (§20).

## 8. Event predicates

The algorithm classifies each element of `events` with exactly five
predicates:

| Predicate | Definition | Set at | Used by |
|---|---|---|---|
| **well-formed** | passed V1–V5 | V5 | O3 |
| **usable** | well-formed, and its signature verified | V8 | G1 |
| **established** | usable, and, for a `did:warded` actor, its key judged ok against the key events (RFC-0002 §7.1); every usable event of a `did:key` actor is established | V9 | G2, §11.3 |
| **resolved** | usable, and every `prev` entry is the `event_id` of a resolved event | G1 | G1, G2, Z1 |
| **admitted** | resolved, established, and passes the admission checks of its kind | G2 | G2, O4, O5, Z1–Z5 |

A resolved and established event that is not admitted is **inert**, with
the code of the first admission check it fails.

If the algorithm reaches G1, every element passed V1–V5 (a failure there is
INVALID and stops the algorithm), so every element is well-formed, and
each is either usable or was noted at V6 (`E_UNSUPPORTED_ALG`). The
elements then fall into exactly one of five classes: **unusable** (noted
at V6), **unresolved** (usable, not resolved), **unestablished**
(resolved, noted at V9), **admitted**, **inert**. An event noted at V9 is
unestablished, not inert: its authorship by its actor is not established,
which is a matter of evidence (INDETERMINATE), not of negotiation rules.
It still takes part in resolution, so its descendants are resolved and
judged on their own; it is never admitted, and is not listed in `inert`.

`Anc(e)`, for a resolved event `e`, is the set of events reachable from `e`
by following `prev` one or more times. It excludes `e` itself, and every
event in it is resolved. `Anc(e)` is computed over `prev` regardless of
admission: events reachable only through an inert or unestablished event
are still in `Anc(e)`. "An admitted X in `Anc(e)`" means an event of kind
X in `Anc(e)` that is admitted; an inert or unestablished event itself
never satisfies it.

`Member(a, e)` holds if and only if an admitted `join` with `actor = a` is
in `Anc(e)`.

## 9. Validation algorithm

### 9.1 Inputs, outputs and terms

`VerifyNegotiation(bytes, at, history)` takes the negotiation bundle as raw
bytes, a verification time `at`, a string, and optionally a **supplied key
history** (RFC-0002 §6.6); an absent one is empty. The usage rules of
RFC-0004 §8.1 apply unchanged: if `at` is not a valid `timestamp`, or if
the supplied key history does not pass H1–H6, the verifier MUST NOT run the
algorithm and MUST NOT produce a result object. A verifier MUST NOT read a
clock, a network or any state other than these inputs. Every embedded
RFC-0004 run receives the same `at` and the same supplied key history (O4);
H1–H6 run once per call.

"**Fail X**", "**Note X**" and "**Halt X**" have the meaning of RFC-0004
§8.1: fail sets `invalid = X` and stops; note appends `X` to
`indeterminate` and continues; halt appends `X` and stops. "**Inert X**"
marks one event inert with code `X`; it is not a note, has no effect on the
verdict, and the algorithm continues.

The steps run in this order: P1, B1–B2, N1–N5, K1–K9 (RFC-0002 §6), V1–V8
for each event, V9, G1, G2, O1–O3 for each embedded bundle, O4, O5, Z1–Z5.

Only step O4 reads `at`, and only through the embedded RFC-0004 runs
(RFC-0004 steps C9b, C15 and R4, and its result member `key_freshness`);
the key steps (K1–K9, V9) never do. The outer `key_revocation`,
`identities`, `key_basis` and `key_snapshots` depend only on the bytes and
the supplied key history: the outer record reads no `at` and carries no
checkpoints, so V9 judges the key that signed an event, never the freshness
of its actor (RFC-0002 §7.6). Therefore the outer verdict, `error`,
`negotiation_id`, `members`, `heads`, `inert`, `ignored_agreements`,
`key_revocation`, `identities`, `key_basis`, `key_snapshots`, every
candidate member except `status` and `result`, and every member of each
conflict except `resolutions[].missing_instruments`,
`resolutions[].effective` and `status` depend only on the bytes and the
supplied key history. `state` depends on `at` through the statuses, and
those three conflict members through the inner results (§10.4, InForce).

### 9.2 Parsing

- **P1.** Apply the `warded-json-v1` checks (RFC-0006 §2.1) to the whole
  input. On failure, fail with the reported code (`E_SIZE`, `E_UTF8`,
  `E_JSON`, `E_STRING`, `E_NUMBER`, `E_DUPLICATE_KEY` or `E_DEPTH`).

### 9.3 Bundle

- **B1.** The value is an object with a member `spec` whose value is a
  string; otherwise fail `E_SCHEMA`. If `spec` is not `"warded/0.8"`, halt
  `E_UNSUPPORTED_SPEC`.
- **B2.** The bundle satisfies §7.1: exactly the listed members (so no
  `witness_checkpoints`), with every required member present; `type` is
  `"warded.negotiation-bundle"`; `negotiation` is an object; `events` is
  an array of at most 256 elements; `agreements`, if present, is an array
  of at most 16 elements; `key_events`, if present, is an array of at most
  256 elements. Otherwise fail `E_SCHEMA`. The elements are checked in K1,
  V1 and O1.

### 9.4 Genesis and key events

- **N1.** The genesis satisfies every rule of §5.1 except founder
  uniqueness (N2), founder key validity (N3) and the supported policy value
  (N5). The syntax rules of RFC-0002 §3.3 apply to `founders` (a `did:key`
  satisfying rules 1–4, or a `did:warded` satisfying W1). Otherwise fail
  `E_SCHEMA`.
- **N2.** The `founders` values are unique; otherwise fail
  `E_DUPLICATE_PARTICIPANT`.
- **N3.** For each founder in array order that is a `did:key`, its key
  satisfies RFC-0002 §3.1 rules 5–6; otherwise fail `E_KEY`.
- **N4.** Compute `negotiation_id` (§5.2).
- **N5.** If `admission.policy` is not `"member-invite"`, halt
  `E_UNSUPPORTED_ADMISSION_POLICY`. (The policy decides which events are
  admitted; a verifier that does not know it cannot evaluate anything, so it
  halts rather than notes, unlike RFC-0004 A8.)
- **K1–K9. Key events.** Run steps K1–K9 of RFC-0002 §6 on the presented
  key events: the elements of the bundle's `key_events` (`[]` if absent),
  then those of the supplied key history (§9.1), with the codes and the
  rules of RFC-0004 §8.4: K1 `E_SCHEMA`, or the pending note
  `E_UNSUPPORTED_KEY_EVENT` for a reserved type; K2 `E_KEY`; K3
  `E_DUPLICATE_KEY_EVENT` for an element of `key_events`; K4 the pending
  note `E_UNSUPPORTED_ALG`; K5 `E_SIGNATURE_ENCODING`; K6 `E_SIGNATURE`; K7
  and K9 `E_KEL` or `E_KEL_AUTHORITY`. The pending notes are appended once
  K1–K7 have run for every element, those of K1 first (RFC-0002 §6.1). A
  defect that KC or K9 finds against a supplied key snapshot fails nothing:
  it puts the identities concerned in conflict (RFC-0002 §6.3), which V9
  notes. The derived state (RFC-0002 §6.4) is used by V9 only. The key
  events of embedded bundles are not read here: each embedded run validates
  its own, with the same supplied key history (RFC-0004 §8.4).

### 9.5 Events

For each element `e` of `events`, in array order:

- **V1.** `e` satisfies §6.3 (envelope, including the syntax of `alg`,
  `key` and `value`, and rules 1–4 of RFC-0002 §3.1 for `signature.key`,
  which must be a `did:key`), and its `payload` satisfies §6.1 and, for its
  `kind`, §6.2: `type`, `spec` equal to `"warded/0.8"`, `negotiation_id` a
  `hashref`, `actor` (syntax rules of RFC-0002 §3.3, either form), `kind`
  one of the six values, `prev` an
  array of at most 16 `hashref` values in strictly ascending byte order,
  `signed_at` a `timestamp`, exactly the members of its kind with their
  types and lengths (for `declare-conflict`, `versions` an array of 2 to
  16 `hashref` values in strictly ascending byte order), `invitee`
  satisfying the syntax rules (either form), no other member. Otherwise
  fail `E_SCHEMA`. An unknown or reserved kind (`resolve`, §6.5) is
  `E_SCHEMA`.
- **V2.** `payload.negotiation_id` equals `negotiation_id`; otherwise fail
  `E_WRONG_NEGOTIATION`.
- **V3.** `payload.actor`, then `payload.invitee` if present, each if it
  is a `did:key`, satisfy RFC-0002 §3.1 rules 5–6; otherwise fail
  `E_KEY`.
- **V4.** Compute `event_id` (§6.4). If an earlier element of `events` has
  the same `event_id`, fail `E_DUPLICATE_EVENT`. Because the steps run per
  element in array order, a copy with defective signature bytes that comes
  first fails with its own code (V5, V7 or V8) before V4 reaches the later
  copy; one that comes after an earlier copy fails at V4. A first copy that
  is only noted at V6 does not stop the run, so the later copy fails at V4.
- **V5.** Signer:
  - if `payload.actor` is a `did:key`: `signature.key` equals
    `payload.actor`; otherwise fail `E_SIGNER_MISMATCH`;
  - if `payload.actor` is a `did:warded`: `signature.key` satisfies
    RFC-0002 §3.1 rules 5–6; otherwise fail `E_KEY`.

  `e` is now well-formed.
- **V6.** If `signature.alg` is not `"Ed25519"`, note `E_UNSUPPORTED_ALG`,
  mark `e` unusable, and continue with the next element (V7–V8 are skipped).
- **V7.** `signature.value` passes RFC-0006 §6.4 steps 1–4; otherwise fail
  `E_SIGNATURE_ENCODING`.
- **V8.** The signature verifies (RFC-0006 §6.4 step 5) under the key
  `signature.key` (validated in V3 or V5) over
  `M("warded/v1/negotiation-event", payload)`; otherwise fail
  `E_SIGNATURE`. On success, mark `e` usable.

Then, once V1–V8 have run for every element:

- **V9.** For each usable element `e` whose `payload.actor` is a
  `did:warded`, in ascending `event_id` order: compute
  `KeyState(payload.actor, signature.key,
  seal("warded/v1/negotiation-event", payload))` (RFC-0002 §7.1). On a
  note X, note X and mark `e` **unestablished**: it stays usable and takes
  part in resolution (G1), so its descendants are resolved and judged on
  their own, but G2 never admits it (§8). On ok, `e` is established, as is
  every usable event of a `did:key` actor. V9 runs in `event_id` order,
  not array order, because its notes can carry different codes: the first
  note then does not depend on the order of `events` (§13).

### 9.6 Resolution (G1)

- **G1.** Compute the set of resolved events: the smallest set R such that
  a usable event `e` is in R whenever every entry of `e.prev` is the
  `event_id` of an event in R. (An event with `prev = []` is resolved if it
  is usable.) The result does not depend on the order of `events`.

  Then, for each usable event that is not resolved, in array order: if at
  least one entry of its `prev` equals the `event_id` of no element of
  `events`, note `E_EVENT_MISSING` (once for that event, however many
  entries are missing). An event that is unresolved only because an
  ancestor is unusable or itself unresolved gets no note: the unusable
  ancestor was noted at V6, and the event with the missing parent is noted
  itself (as RFC-0004 C10 does for unusable links). An event noted at V9
  takes part in resolution like any usable event.

### 9.7 Admission (G2)

- **G2.** For each resolved event `e`, decide whether it is admitted. If
  `e` is not established (V9 noted it), it is **unestablished**: it is
  neither admitted nor inert, and no check runs. Otherwise, by the first
  failing check below for its kind: a check that fails makes `e` inert
  with the code shown. If no check fails, `e` is admitted.

  `join`:

  1. If `actor` is a founder: `invite` is absent. Otherwise inert
     `E_NOT_INVITED`.
  2. If `actor` is not a founder: `invite` is present and names an
     admitted `invite` event in `Anc(e)` whose `invitee` equals `actor`.
     Otherwise inert `E_NOT_INVITED`.

  `propose`, `invite`, `reject`, `withdraw`:

  1. `Member(actor, e)`; otherwise inert `E_NOT_MEMBER`.
  2. Each event reference in the body (`propose.counters` if present,
     `invite.proposal`, `reject.proposal`, `withdraw.proposal`) names an
     admitted `propose` event in `Anc(e)`; otherwise inert `E_CAUSALITY`.
  3. `invite` only: `invitee` differs from `actor`; otherwise inert
     `E_SELF_INVITE`.
  4. `withdraw` only: `actor` equals the `actor` of the referenced
     proposal; otherwise inert `E_NOT_PROPOSER`.
  5. `propose` only: `agreement` is not listed in `genesis.origin`;
     otherwise inert `E_ORIGIN_PROPOSED` (§12.4). This compares two
     hashes; it never reads agreement content.

  `declare-conflict`:

  1. `Member(actor, e)`; otherwise inert `E_NOT_MEMBER`.

  There is no other check. A declaration has no body event reference, and
  its admission does not depend on its `versions`: whether those versions
  exist, are candidates, or involve the declarer is never a condition.
  Whether the declarer is a participant of a subject is visible in the
  result (`declared_by` and `affected`, §10.4), never gated on. Admission
  therefore stays a function of hashes. Limit: an actor that is not a
  member cannot declare a conflict in this negotiation, so members
  gatekeep declarations in their negotiation; such an actor can open its
  own negotiation and declare there (§17).

  Each check depends only on `e` and on the admission of events in
  `Anc(e)`. The recursion is well-founded over the acyclic graph, and any
  order that processes parents before children (for example Kahn's
  algorithm over resolved events) gives the same result.

  This is the whole `member-invite` policy: any member may propose,
  invite, reject and declare conflicts; a proposer may withdraw its own
  proposal; an actor who
  is not a founder becomes a member only through its own signed `join`
  citing an invitation addressed to it. Duplicate joins by the same actor
  are admitted and have no further effect.

  An inert event has no effect on its descendants unless they reference it
  in their body (decision D1), and an unestablished event has exactly the
  same effect: it never satisfies "an admitted X in `Anc(e)`", so an
  `invite`, `counters` or `proposal` that names it fails its check, and an
  unestablished `join` makes no member. `Anc(e)` is computed over `prev`
  regardless of admission (§8): events reachable only through an inert or
  unestablished event are still in `Anc(e)`. For example, if `J` is
  Charlie's admitted `join`, `X` an inert
  `propose` by an outsider with `prev = [J]`, and `P` a `propose` by
  Charlie with `prev = [X]`, then `J` is in `Anc(P)`, `Member(charlie, P)`
  holds and `P` is admitted.

### 9.8 Embedded agreements

For each element `a` of `agreements`, in array order:

- **O1.** `a` is an object with a member `agreement` whose value is an
  object; otherwise fail `E_SCHEMA`. Compute `vid(a) =
  hashref("warded/v1/agreement-version", a.agreement)` (RFC-0004 §5). This
  is computed on the value as it is, whether or not RFC-0004 would accept
  it.
- **O2.** No earlier element has the same `vid`; otherwise fail
  `E_DUPLICATE_AGREEMENT`.
- **O3.** `vid(a)` equals the `agreement` member of at least one
  well-formed `propose` element of `events`, or a member of the `versions`
  of at least one well-formed `declare-conflict` element of `events`
  (admitted, inert, unestablished, unresolved or unusable); otherwise fail
  `E_UNREFERENCED_AGREEMENT`.

Then:

- **O4.** The **candidates** are the distinct `version_id` values `V` named
  by the `agreement` member of at least one **admitted** `propose`, in
  ascending order. For each candidate `V`:
  - if an element `a` with `vid(a) = V` exists: `result(V) =` the RFC-0004
    result object of `Verify(JCS(a), at, history)`, that is, the RFC-0004
    §8 algorithm run on the canonical bytes of `a` (RFC-0006 §3) at the
    same `at` and with the same supplied key history (§9.1);
  - otherwise: note `E_PROPOSAL_CONTENT_MISSING`, and `result(V) = null`.
- **O5.** The **subjects** are the distinct `version_id` values named in
  the `versions` of at least one **admitted** `declare-conflict`, in
  ascending order. For each subject `S`, `Structure(S)` is computed
  (§9.8.1). O5 never fails and adds no note: if no element `a` has
  `vid(a) = S`, or `Structure(a).participants` is `null`, the subject is
  reported with `agreement_id: null` and its conflicts with `affected:
  null`, so they can never be RESOLVED (§10.4.2). If
  `Structure(a).participants` is set but `Structure(a).agreement_id` is
  `null` (the agreement passes A1–A5, but RFC-0004 A7.1–A7.5 do not pass
  on it and its `lineage`, for example a version n ≥ 2 embedded without
  its `lineage`), only the subject's `agreement_id` is `null`: `affected`
  is computed from `participants`, and its conflicts can be RESOLVED
  (§10.4.2). Subjects are **never** run through RFC-0004 (a subject that
  is also a candidate is run once, as a candidate, in O4): whether a
  subject agreement is accepted is the business of its own bundle, and a
  declaration needs only its structure.

An element whose `vid` is neither a candidate nor a subject (it is named
only by proposes and declarations that are not admitted) passed O1–O3 and
is **ignored**: it is not verified, and its `vid` is listed in
`ignored_agreements` (Z1), so that bytes riding along in the record are
visible (§17, consent smuggling). Admission is fixed by hashes (G2), so
adding events never moves a `vid` from the candidates or subjects to
`ignored_agreements`; it can only move one the other way.

`JCS(a)` yields the same parsed value as `a`, and its length does not
exceed the length of `a`'s original bytes, so the embedded run gives
exactly the result that verifying `a`'s original bytes alone, with the same
`at` and the same supplied key history, would give. Implementations MAY run
RFC-0004 on the original substring instead, or on the parsed value,
provided the result is identical. The embedded run is independent: its
notes and failures are not outer notes or failures, and it reads, beside
the supplied key history, the key events and witness checkpoints of its own
bundle only.

#### 9.8.1 Structure of an embedded agreement

`Structure(a)` is defined for an element `a` of `agreements` that passed
O1. It depends only on the bytes of `a.agreement` and of `a.lineage` (if
`a` has that member), never on the bundle's `spec`, its consents,
delegations or statuses, any status or result, or `at`. It returns four
values:

- `participants`: if `a.agreement` passes RFC-0004 steps A1–A5 (checked on
  `a.agreement` alone, with A1 in continuity mode, RFC-0004 §4.1: its
  `spec` may be any value of the continuity set), the
  `participants[].actor` values of `a.agreement`, in agreement order;
  otherwise `null`.
- `version`: `a.agreement.version` if `participants` is not `null`;
  otherwise `null`.
- `lineage` and `agreement_id`: if `participants` is not `null`, and
  `a.lineage` is absent or an array of at most 31 elements, and RFC-0004
  steps A7.1 to A7.5 run on `a.agreement` and `a.lineage` (absent counting
  as `[]`) with no fail and no halt: the `lineage_ids` and `agreement_id`
  computed by A7.5. Otherwise both are `null`. A7.2 includes its order
  rule, so a `warded/0.7` agreement over a `warded/0.8` lineage element has
  `participants` and `version` but a `null` `agreement_id`.

Here and wherever this specification says that an embedded agreement
passes or fails RFC-0004 A1–A5 outside the inner run (O5, §10.1, §10.4,
§17), A1 is in continuity mode. A candidate or subject whose agreement
carries an earlier value of the continuity set therefore has a structure,
although its own bundle halts at B1. Such an agreement contributes
structure only (RFC-0004 §4.1): the self-dependency check of RFC-0004 A7.5
does not read its `depends_on` member, and its `resolves` member is read
only when its `spec` is `"warded/0.8"` (§10.4.2).

Since every lineage that passes A7 is fixed by the hash chain of `base`
links (RFC-0004 §5), a non-null `agreement_id` and `lineage` are functions
of `vid(a)`: two holders that hold any valid lineage for the same version
derive the same values. When the inner result of a candidate is VALID,
`Structure` gives exactly its `agreement_id` and `lineage`.

`Structure` is used for the candidate members `participants`, `version`,
`agreement_id` and `amends_origin` (§10.1), for the subjects of conflicts,
and for `later_versions`, `affected`, `missing_affected` and the instrument
checks of resolutions (§10.4). `Structure(V)` for a `version_id` `V` means
`Structure(a)` for the element `a` with `vid(a) = V`, and all four values
are `null` if there is no such element.

### 9.9 Summary

These steps never fail and add no notes.

- **Z1.** `members`: the actors of admitted `join` events, sorted.
  `heads`: the `event_id`s of resolved events that no resolved event cites
  in `prev`, sorted. `inert`: one object `{"event": event_id, "code":
  code}` per inert event, sorted by `event_id`. `ignored_agreements`: the
  `vid`s of the elements of `agreements` that are neither candidates nor
  subjects (§9.8), sorted.
- **Z2.** One candidate object per candidate, sorted by `version_id`
  (§10.1).
- **Z3.** The `status` of each candidate (§10.2).
- **Z4.** The negotiation `state` (§10.3).
- **Z5.** One conflict object per distinct conflict key, sorted by key
  (§4, element-wise), with its subjects, declarations, affected actors,
  resolutions and status (§10.4).

### 9.10 Verdict

- If `invalid` is set: verdict **INVALID**.
- Else if `indeterminate` is non-empty: verdict **INDETERMINATE**. The
  possible reasons are `E_UNSUPPORTED_SPEC` (B1, halt),
  `E_UNSUPPORTED_ADMISSION_POLICY` (N5, halt), `E_UNSUPPORTED_KEY_EVENT`
  (K1), `E_UNSUPPORTED_ALG` (K4, V6), `E_KEL_MISSING`, `E_KEY_UNKNOWN`,
  `E_KEY_COMPROMISED`, `E_KEL_DUPLICITY` and `E_KEY_SNAPSHOT_CONFLICT` (V9),
  `E_EVENT_MISSING` (G1) and `E_PROPOSAL_CONTENT_MISSING` (O4).
- Else: verdict **VALID**.

Inert events, the embedded results and conflicts never affect the
verdict: a declaration, its subjects (present or not), the conflict
objects, their resolutions and their statuses never add a note.

## 10. Candidates and negotiation state

### 10.1 Candidate object

```json
{
  "version_id": "sha256:…V2…",
  "version": 1,
  "agreement_id": "sha256:…V2…",
  "amends_origin": false,
  "proposals": ["sha256:…e3…"],
  "proposers": ["did:key:z6Mk...bob"],
  "counters": [],
  "participants": ["did:key:z6Mk...alice", "did:key:z6Mk...bob", "did:key:z6Mk...charlie"],
  "unadmitted": [],
  "rejected_by": [],
  "withdrawn": false,
  "status": "ACCEPTED",
  "result": { …RFC-0004 §9.3 result object… }
}
```

For a candidate `V`, let `P(V)` be the admitted `propose` events whose
`agreement` is `V`.

| Member | Value |
|---|---|
| `version_id` | `V` |
| `version` | `Structure(V).version` (§9.8.1): the agreement's `version`, or `null` |
| `agreement_id` | `Structure(V).agreement_id` (§9.8.1). It is `null` unless the agreement passes RFC-0004 A1–A5 and A7.1–A7.5 pass on it and its `lineage` with no fail and no halt, as §9.8.1 runs them: A1 in continuity mode, A7.2 with its order rule, and the self-dependency check of A7.5 for an agreement labelled `"warded/0.8"` (so also `null` for an absent content, a missing, extra or defective lineage element, including any lineage element of a version 1, labels whose rank decreases along the lineage or from its last element to the agreement, a `lineage` that is not an array of at most 31 elements, or a self-dependent `depends_on` of an agreement labelled `"warded/0.8"`). When it is not `null`, it is `V` for a version 1 and, for a version n ≥ 2, the `version_id` of its version 1, derived from its lineage. It is read from the bytes of the agreement and its `lineage`, not from `result`, so it does not depend on the inner verdict. |
| `amends_origin` | `true` if `Structure(V).agreement_id` is not `null` and at least one element of `Structure(V).lineage` ∪ {`Structure(V).agreement_id`} is listed in `genesis.origin`; otherwise `false` (§12.4) |
| `proposals` | the `event_id`s of `P(V)`, sorted (never empty) |
| `proposers` | the `actor`s of `P(V)`, sorted |
| `counters` | the `counters` values present in `P(V)`, sorted (each names an admitted proposal, G2) |
| `participants` | `Structure(V).participants`: if an element `a` with `vid(a) = V` exists and `a.agreement` passes RFC-0004 steps A1–A5 (checked on `a.agreement` alone, A1 in continuity mode): the `participants[].actor` values of `a.agreement`, in agreement order. Otherwise `null`. |
| `unadmitted` | if `participants` is not `null`: the participants that are not in `members`, in agreement order (possibly `[]`). Otherwise `null`. |
| `rejected_by` | the `actor`s of admitted `reject` events whose `proposal` is in `proposals`, sorted |
| `withdrawn` | `true` if every event in `P(V)` is the `proposal` of at least one admitted `withdraw`; otherwise `false` |
| `status` | §10.2 |
| `result` | the RFC-0004 result object of §9.8 (exactly the keys of RFC-0004 §9.3; an implementation MAY include `detail`, which conformance ignores), or `null` |

Steps A1–A5 check the agreement object only (its schema, including `spec`,
a value of the RFC-0004 continuity set (RFC-0004 §4.1), unique
participants, the keys of `did:key` participants, commitment authors,
validity order). They depend only on the
bytes of `a.agreement`, which `V` fixes by hash (O1), and not on the
bundle `spec`, the consents,
the delegations, the statuses or `at`. `participants` is therefore
independent of the inner verdict: a candidate whose bundle is INVALID (for
example after a retroactive revocation, or because someone added a junk
consent, RFC-0004 §13) or halted at B1 or A7.1 still reports the
participants of its agreement, so a participant's recorded rejection is
never hidden (§10.2 rule 4). For the same reason `version`,
`agreement_id` and `amends_origin` come from `Structure` (§9.8.1), never
from `result`. `Structure` reads only `agreement` and `lineage`, so
poisoning any other part of a candidate's bundle (a junk consent,
delegation or status, or another bundle `spec`) cannot hide which
agreement it belongs to, or that it amends an origin agreement. The
`lineage` is different: `V` fixes `a.agreement` only, so a holder can
withhold the `lineage`, or add, drop or modify one of its elements, and
`agreement_id` is then `null` and `amends_origin` `false` (`version` and
`participants` are unchanged). The inner run then fails or halts as well,
at B2 or A7 if not earlier, so `result.verdict` is not `"VALID"` and the
candidate is neither ACCEPTED nor UNATTRIBUTED (§17, lineage poisoning).
A non-null `agreement_id` cannot be forged: every lineage that passes A7
gives the same value (§9.8.1). `participants` is `null` only when the content
is absent or the agreement object itself fails A1–A5, in which case the
inner result cannot be VALID either. Whenever `result.verdict` is `"VALID"`, A1–A5
passed, so `participants` is not `null`. A candidate whose agreement is
labelled `"warded/0.7"` reports `participants`, `version` and
`agreement_id`, but its inner run halts at B1 (its own `warded/0.7`
bundle) or fails at A1 (a `warded/0.8` bundle), so it is never ACCEPTED or
UNATTRIBUTED; it can be REJECTED, so a recorded rejection is never hidden.

Several members proposing the same version is honest concurrency, not an
error: they form one candidate with several `proposers`. A member that
proposes someone else's draft only adds itself to `proposers`. A candidate is
withdrawn only when every one of its proposals is withdrawn by its own
proposer.

### 10.2 Candidate status

The first matching rule wins:

1. **ACCEPTED**: `result.verdict` is `"VALID"` and `unadmitted` is `[]`.
2. **UNATTRIBUTED**: `result.verdict` is `"VALID"` and `unadmitted` is not
   `[]`. The agreement exists on its own (Decision A, RFC-0004 §2), but not
   every participant was admitted to this negotiation, so it is not an
   outcome of it.
3. **WITHDRAWN**: `withdrawn` is `true`.
4. **REJECTED**: `participants` is not `null` and at least one actor in
   `rejected_by` is in `participants`. A rejection by a member that is not a
   participant is recorded in `rejected_by` but never makes a candidate
   REJECTED (NEG-007).
5. **PENDING**: otherwise.

When `result.verdict` is `"VALID"`, `participants` and `unadmitted` are not
null, so rules 1 and 2 are decidable. Exactly one status applies to every
candidate, because rule 5 has no condition. Conflict declarations and
resolutions (§10.4) never enter these rules: a candidate named in a
declared conflict keeps its status.

**ACCEPTED dominates rejections and withdrawals.** Consents, not events,
create agreements, and RFC-0004 consents are irrevocable. Negotiation
events never order, filter or retract consents: if every participant
consented, the agreement exists, whatever was rejected or withdrawn
concurrently. Therefore:

- a proposer that may want to withdraw SHOULD give its own consent last,
  since a withdrawal cannot undo the agreement once every consent exists;
- a participant that rejects a proposal SHOULD NOT consent to it;
- a candidate whose `result` becomes INVALID or INDETERMINATE (for example
  after a delegation revocation, RFC-0003 §11.3, after a key event
  declaring a participant's signing key compromised is added to its bundle
  or supplied by the verifier, RFC-0002 §9, or at a later `at`, once the
  witness checkpoints of a witnessed participant are older than its maximum
  age, RFC-0002 §7.6) leaves ACCEPTED and becomes WITHDRAWN, REJECTED or
  PENDING by the rules above. Because `participants` is read from the
  agreement bytes (§10.1), whether a participant's rejection makes the
  candidate REJECTED never depends on the consents, delegations or statuses
  of its bundle.

### 10.3 Negotiation state

The state is computed over the events and agreements of this bundle only.
"Open-like" means PENDING or UNATTRIBUTED. Let `C` be the candidates, `A`
"at least one candidate is ACCEPTED" and `O` "at least one candidate is
open-like".

| State | Condition |
|---|---|
| **OPEN** | `C` is empty |
| **UNDER_DISCUSSION** | `C` is not empty, `O`, not `A` |
| **PARTIALLY_RESOLVED** | `C` is not empty, `A` and `O` |
| **RESOLVED** | `C` is not empty, `A`, not `O` |
| **NO_AGREEMENT** | `C` is not empty, neither `A` nor `O` (every candidate is REJECTED or WITHDRAWN) |

**The five states are exhaustive and mutually exclusive.** If `C` is empty,
only OPEN applies (the other four require `C` non-empty). If `C` is not
empty, OPEN does not apply, and the pair (`A`, `O`) takes exactly one of
four values, each of which selects exactly one of the other four rows. In
the row (not `A`, not `O`), every candidate has a status (§10.2) that is
neither ACCEPTED nor open-like, hence REJECTED or WITHDRAWN.

RESOLVED may include REJECTED or WITHDRAWN candidates (for example a new
agreement among Alice and Bob together with a recorded disagreement with
Charlie, handoff §7.4). None of these states is terminal: more events or
consents can move the state in any direction (decision D6). A state is a
statement about this event set, not about the negotiation as a whole
(§17, withholding). Conflicts (§10.4) never change the state: RESOLVED
describes candidates, not conflicts.

### 10.4 Conflicts

Handoff Decision C requires that conflicts between agreements be
represented explicitly, that no conflict be resolved by unilateral
modification, and that a resolution have the explicit consent of the
actors whose rights or obligations are affected. Since `warded/0.5` the
protocol meets it with three existing mechanisms and one event kind added
by `warded/0.5` (ADR-0008, decision D3):

- a member **declares** a conflict with a `declare-conflict` event naming
  the conflicting versions (§6.2);
- any member **proposes a resolution** as an ordinary candidate agreement
  whose `resolves.versions` is the conflict key (RFC-0004 §10.4);
- the affected actors **approve** it by their RFC-0004 consents
  (self-signed, or delegated through a chain whose root, signed by the
  principal, has an `agreements` caveat listing the resolution's exact
  `version_id`, RFC-0003 §7.3), and may **reject** it with the existing
  `reject` event.

Nothing is detected. A conflict exists in the result only because a member
declared it, and nothing semantic is checked: the verifier never
interprets commitments, and never decides whether the declared
incompatibility is real or has gone.

#### 10.4.1 Definitions

- The **key** of a declaration is its `versions` array (sorted, §6.2). A
  **conflict** is identified by a key `K`; it exists in the result if at
  least one admitted `declare-conflict` has `versions` equal to `K`.
  Declarations with equal keys merge into one conflict, whoever made them
  and with whatever `reason`. Keys that differ in any element (including a
  key that is a subset or a superset of another) are different conflicts.
- `InForce(V)`, for a `version_id` `V`, holds if and only if `V` is a
  candidate, its `result` is not `null`, `result.verdict` is `"VALID"`
  and `result.window` is `"WITHIN_VALIDITY"`. It reads only this
  negotiation's candidates and their RFC-0004 results at `at`.
- `participants(V)` is `Structure(V).participants` (§9.8.1).

#### 10.4.2 Conflict object

```json
{
  "versions": ["sha256:…V1…", "sha256:…V2…"],
  "subjects": [
    { "version_id": "sha256:…V1…", "agreement_id": "sha256:…V1…", "later_versions": [] },
    { "version_id": "sha256:…V2…", "agreement_id": "sha256:…V2…", "later_versions": [] }
  ],
  "declarations": ["sha256:…e6…"],
  "declared_by": ["did:key:z6Mk...bob"],
  "affected": ["did:key:z6Mk...agent", "did:key:z6Mk...alice", "did:key:z6Mk...bob", "did:key:z6Mk...charlie"],
  "resolutions": [
    { "version_id": "sha256:…Vres…", "outcome": "exception",
      "missing_affected": [], "missing_instruments": [], "effective": true }
  ],
  "status": "RESOLVED"
}
```

For a conflict with key `K`:

| Member | Value |
|---|---|
| `versions` | `K` |
| `subjects` | one object per element `S` of `K`, in the order of `K`, with exactly the keys `version_id` (`S`), `agreement_id` (`Structure(S).agreement_id`, possibly `null`) and `later_versions`: the `version_id`s `W`, sorted, of the candidates and subjects whose `Structure(W).lineage` is not `null` and contains `S` |
| `declarations` | the `event_id`s of the admitted `declare-conflict` events whose `versions` equal `K`, sorted (never empty) |
| `declared_by` | the `actor`s of those events, sorted |
| `affected` | the union of `participants(S)` over every `S` in `K`, sorted; `null` if `participants(S)` is `null` for at least one `S` |
| `resolutions` | one resolution object per candidate `R` such that `participants(R)` is not `null`, the agreement of `R` has `spec` `"warded/0.8"`, and it has a `resolves` member whose `versions` equal `K`, sorted by `version_id` (§10.4.3) |
| `status` | `"RESOLVED"` if at least one element of `resolutions` has `effective: true`; otherwise `"UNRESOLVED"` |

`affected` is the structural approximation of "the actors whose rights or
obligations are affected" (AN-004): every participant of every conflicting
version. It is read from hash-bound bytes, never from commitment text, and
the declarer cannot narrow it. It over-approximates: an actor whose
commitments are untouched by the conflict is still affected.

`later_versions` makes stale keys visible: a declaration names exact
versions, and if a subject has later versions (amendments) among the
material of this negotiation, they are listed there. A conflict between
`V1` and `V2` says nothing about a later version of `V1`, which needs its
own declaration and its own resolution.

Subjects may carry an earlier value of the continuity set (§9.8.1): a
conflict over `warded/0.7` versions has an `affected` set and can be
RESOLVED by an ACCEPTED `warded/0.8` resolution; for the outcome
`"amendment"`, an instrument whose lineage contains a subject is a
carry-forward of it (RFC-0004 §10.2), and `later_versions` lists the
carry-forwards present in the material. A candidate labelled with an
earlier value is never a resolution: its `resolves` is not read
(RFC-0004 §4.1), and it could never be ACCEPTED anyway.

#### 10.4.3 Resolution object

For a resolution candidate `R` of the conflict with key `K`, with
`resolves` read from the agreement bytes of `R`:

| Member | Value |
|---|---|
| `version_id` | `R` |
| `outcome` | `resolves.outcome` |
| `missing_affected` | the actors of `affected` that are not in `participants(R)`, sorted; `null` if `affected` is `null` |
| `missing_instruments` | the elements `I` of `resolves.instruments` (`[]` if absent), in their (ascending) order, for which `InForce(I)` does not hold, or `resolves.outcome` is `"amendment"` and no element of `K` is in `Structure(I).lineage` (a `null` lineage contains nothing) |
| `effective` | `true` if and only if `affected` is not `null`, `missing_affected` is `[]`, `missing_instruments` is `[]` and `InForce(R)` |

A resolution is **effective** when:

- every affected actor is a participant of `R`, so that, `R` being VALID,
  every affected actor consented to `R` (unanimous rule, RFC-0004 R2),
  directly or through a delegate whose whole chain is scoped to the exact
  version of `R` (RFC-0003 §7.3);
- `R` is VALID and within its validity window at `at` (an expired or
  not-yet-valid resolution does not count);
- every instrument it relies on is a candidate that is VALID and within
  its window here, and, for the outcome `"amendment"`, every instrument is
  a later version of one of the conflicting versions.

The `outcome` is a label consented by every affected actor; it is checked
only through `instruments`. `instruments` is optional for every outcome,
so a resolution with the outcome `"amendment"` or `"replacement"` and no
`instruments` is effective on the conditions above alone (the resolution
agreement may itself be the amendment, as a later version of a subject,
or carry the replacement in its own commitments). Consumers that need the
amendment or replacement agreement itself MUST look for it in
`instruments`, not infer it from the label.

An instrument is an ordinary agreement: its own consents follow the
ordinary RFC-0003 rules, so an instrument that is a version 1 without
`resolves` (for example a replacement agreement) can be consented by a
delegate under a `counterparties`-only chain. What binds the affected
actors to the instrument is their exact-version consent to `R`, which
names each instrument by `version_id` (RFC-0003 §12).

Joining the negotiation is **not** required: an RFC-0004 consent is what
Decision C requires. The candidate status of `R` (ACCEPTED or
UNATTRIBUTED) still shows whether every participant of `R` was admitted
here. A resolution whose agreement does not include every affected actor
is reported with a non-empty `missing_affected` and is never effective,
whoever consented to it: no conflict can be resolved unilaterally.

A participant of `R` rejects the resolution with the existing `reject`
event on a proposal of `R`. `R` is then REJECTED (§10.2) unless every
participant consented anyway (ACCEPTED dominates). Effectiveness reads
consents, never rejections: if every participant of `R` consented, the
resolution is effective whatever was rejected concurrently, and a
participant that rejects a resolution SHOULD NOT consent to it. A
rejection by an actor that is not a participant of `R` has no effect
(NEG-007).

#### 10.4.4 What RESOLVED means

`"RESOLVED"` means exactly: every actor of every conflicting version
consented to an agreement that declares this resolution of exactly these
versions, that agreement is within its validity window at `at`, and its
instruments are in force here. It never means that the incompatibility is
semantically gone. The outcomes `"suspension"` and `"termination"` are
consented labels that nothing enforces; the results, windows and statuses
of the subject agreements never change. `"UNRESOLVED"` is a valid, stable
outcome (NEG-011), and a declaration has no veto over any agreement:
consumers MUST NOT treat UNRESOLVED as a reason to consider a subject
agreement not established. (A declaration whose subject content is
missing keeps its conflict UNRESOLVED, with `affected: null`, in every
bundle that lacks that content, O5; it never changes the verdict or the
result or status of any agreement.)

The conflicts reported are **relative to the material held** (§17):

- a conflict absent from `conflicts` is not evidence that no conflict
  exists; only declared conflicts are reported (`conflict_check:
  "declared"`);
- declarations, resolutions, instruments and later versions can be
  withheld like any event or embedded bundle; `status`, `later_versions`
  and `missing_instruments` describe this bundle only;
- RESOLVED applies to the exact `version_id`s named in the key only.
  Consumers MUST NOT read it as resolving a conflict between the
  agreements (`subjects[].agreement_id`) as a whole: a later version of a
  subject, for example one that adds a participant, is covered by neither
  `affected` nor the resolution, and needs its own declaration and
  resolution. `subjects[].later_versions` shows the later versions
  present in the material; others can be withheld.

`conflicts` is the list of conflict objects, sorted by key (element-wise,
§4), `[]` if no `declare-conflict` is admitted.

## 11. Verification result

### 11.1 Definitions

**VALID**: the negotiation bundle is well-formed; every event is
authenticated by its actor's own key over its exact canonical payload (for
a `did:warded` actor, a key judged ok against the presented key events,
RFC-0002 §7); every event's ancestry is present (the event set is closed
under `prev`); every candidate's agreement bundle is present and was
verified by RFC-0004 (its result, whatever it is, is reported in the
candidate); the subjects of admitted conflict declarations were read for
their structure only (a subject whose agreement is absent or fails RFC-0004
A1–A5 is reported with `agreement_id: null`, and its conflict with
`affected: null`); every other embedded bundle is listed in
`ignored_agreements` and was not verified; nothing outside the embedded
bundles was unsupported. *VALID establishes, from the bundle and the
supplied key history alone, that the recorded events were made by the
stated actors, with the stated causal links, and that the derived members,
candidates, statuses and conflicts are as reported.*

**INVALID**: the bundle bytes are defective: malformed or
non-canonicalizable input, a schema violation (including one in a signed
event), a duplicate founder, event, key event or embedded agreement, an
event of another negotiation, a bad key or signature, a key event that is
unauthorized or breaks its identity's chain (K7, K9), or an embedded
agreement that no event proposes or names as a conflict subject. INVALID
depends only on the bytes and on the supplied key event logs, which act as
if their events were in `key_events` (RFC-0002 §5.12, E1), and is permanent
for these inputs: no other `at` changes it, and no supplied key snapshot
causes or prevents it. Adding or removing events or agreements yields a
different bundle, which may be VALID (for example, adding a `propose`
naming an unreferenced agreement, or dropping a badly signed event). As in
RFC-0004 §9.1, INVALID is a judgement on the bundle, not on the
negotiation.

**INDETERMINATE**: no defect was found in what could be checked, but the
record cannot be fully evaluated: an unsupported `spec`, admission policy
or signature algorithm (in an event or a key event), a key event of a
reserved type (RFC-0002 §6.1), an unestablished event (its signing key is
not established for its `did:warded` actor by the presented key events, or
its actor is in conflict with a supplied key snapshot, V9), an event whose
parent is absent, or a candidate whose agreement bundle is absent. A bundle
with more events, key events or agreements, or a verifier with more key
history, may reach VALID. A halt stops checking early, so INDETERMINATE
does not assert the absence of defects.

Consumers MUST treat any verdict other than VALID as "record not
established", and MUST read `candidates[].status` to learn whether any
agreement came out of the negotiation.

### 11.2 What VALID does not mean

- It does **not** mean any agreement was accepted. That is the
  per-candidate `status` (and, inside it, the RFC-0004 `result`). A VALID
  record may have only PENDING candidates or none.
- It does **not** mean the record is complete. Withheld events are
  undetectable offline; `heads` lets two holders compare their sets (§13).
- It does **not** mean the outcomes are free of conflicts with other
  agreements or restrictions. Only declared conflicts are reported; every
  result carries `"conflict_check": "declared"`, and a conflict absent from
  `conflicts` is not evidence that none exists (§10.4.4).
- It does **not** mean a RESOLVED conflict's incompatibility is gone, nor
  that any agreement is current, nor that any dependency holds (RFC-0004
  §9.2): those are consented declarations and labels, never evaluated.
- It does **not** grant authority (NEG-001). Admission gives a voice in the
  record, not the power to commit anyone. A resource server still applies
  its own access control.
- It does **not** verify any time. `created_at` and `signed_at` are
  declarations; every result carries `"time": "declared"` (AN-007). Only
  the embedded RFC-0004 runs use `at`.
- It does **not** mean no identity key was compromised (NEG-010). The
  compromise of a `did:key` cannot be expressed (`"key_revocation":
  "unsupported"`); for `did:warded` actors only the compromise declarations
  that the bundle or the supplied key history holds were applied
  (`"unchecked"`), and `identities` reports the key state each judgement
  used (RFC-0002 §9). Each candidate `result` says the same for its own
  bundle, from its own key events and the supplied key history: a candidate
  stays ACCEPTED while the outer `identities` shows a compromise
  declaration that only the outer `key_events` hold. A consumer that holds
  key events of an identity judged by a candidate's `result`, newer than
  that result's `identities`, MUST supply them as key history (§9.1), or
  add them to the candidate's embedded bundle, and verify again before
  relying on its ACCEPTED status (RFC-0002 §5.9). The outer
  `key_revocation` is never `"fresh"`, even when every actor is witnessed:
  the withholding of key events from the outer record is not bounded. A
  candidate `result` can be `"fresh"`, from the witness checkpoints of its
  own bundle, and the bound of RFC-0002 §9.3 then holds for the consents it
  counted.

### 11.3 Result object

```json
{
  "verdict": "VALID | INVALID | INDETERMINATE",
  "error": "E_… or null",
  "negotiation_id": "sha256:… or null",
  "state": "OPEN | UNDER_DISCUSSION | PARTIALLY_RESOLVED | RESOLVED | NO_AGREEMENT | null",
  "members": ["did:key:…"],
  "heads": ["sha256:…"],
  "inert": [ { "event": "sha256:…", "code": "E_NOT_MEMBER" } ],
  "ignored_agreements": ["sha256:…"],
  "candidates": [ { …candidate object (§10.1)… } ],
  "conflicts": [ { …conflict object (§10.4.2)… } ],
  "key_revocation": "unsupported | unchecked",
  "identities": [ { …identity report (RFC-0002 §7.5)… } ],
  "key_basis": [ { "actor": "did:warded:…", "key": "did:key:…", "basis": "superseded" } ],
  "key_snapshots": ["sha256:…"],
  "conflict_check": "declared",
  "time": "declared"
}
```

A run is **halted** if it stopped at B1 (`E_UNSUPPORTED_SPEC`) or N5
(`E_UNSUPPORTED_ADMISSION_POLICY`).

| Field | VALID | INVALID | INDETERMINATE, halted | INDETERMINATE, not halted |
|---|---|---|---|---|
| `error` | `null` | the failing code | the halt code | the **first** note |
| `negotiation_id` | set | `null` | set if N4 was reached (N5 halt), else `null` (B1 halt) | set |
| `state` | computed | `null` | `null` | computed |
| `members`, `heads`, `inert`, `ignored_agreements`, `candidates`, `conflicts` | computed (possibly `[]`) | `null` | `null` | computed (possibly `[]`) |
| `key_revocation` | computed | `"unsupported"` | `"unsupported"` | computed |
| `identities`, `key_basis`, `key_snapshots` | computed (possibly `[]`) | `null` | `null` | computed (possibly `[]`) |
| `conflict_check` | `"declared"` | `"declared"` | `"declared"` | `"declared"` |
| `time` | `"declared"` | `"declared"` | `"declared"` | `"declared"` |

A non-halted INDETERMINATE run computes every field, over the resolved
events and the agreements present, except `key_revocation`, `identities`,
`key_basis` and `key_snapshots`, which are computed from V9 and so also
take into account the usable events that are not resolved (below).

`key_revocation`, when computed, considers the actors the result relies on
(RFC-0002 §9.4): the actors of the established events (§8). It is
`"unchecked"` if there is at least one established event and every such
actor is a `did:warded`, witnessed or not, and `"unsupported"` otherwise.
It is never `"fresh"`, since the outer record reads no `at` (§9.1).
`identities` holds one identity report (RFC-0002 §7.5) for each
`did:warded` actor on which V9 called KeyState, sorted by identifier,
`key_basis` the entries of RFC-0002 §7.5 for those calls, and
`key_snapshots` the `snapshot_id` of each supplied key snapshot whose
`identity` has such a report, in byte order (RFC-0002 §7.5). These four
members describe the events of the outer record only; each candidate
`result` carries its own, and `key_freshness`, computed by RFC-0004 from
the key events and witness checkpoints of its embedded bundle. The outer
result has no `key_freshness` member.

**Order of notes.** Notes are appended in step order: K1 notes, then K4
notes, each in the order of the presented key events (RFC-0002 §6.1), then
V6 notes in `events` array order, then V9 notes in `event_id` order, then
G1 notes in `events` array order, then O4 notes in candidate (`version_id`)
order. `error` is the first. Halts occur before any note can exist. O5 adds
no notes.

An implementation MAY add a non-normative human-readable `detail` string to
the result object and to each non-null candidate `result`. Conformance
compares the parsed result with exactly the key set above (plus the
optional top-level `detail`, which is ignored), every field exactly, arrays
in order. Each `inert` element has exactly the keys `event` and `code`;
each `identities` and `key_basis` element exactly the keys of RFC-0002
§7.5.
Each candidate object has exactly the keys of §10.1 (no `detail`). Each
conflict object has exactly the keys of §10.4.2, each subject object
exactly `version_id`, `agreement_id` and `later_versions`, and each
resolution object exactly the keys of §10.4.3 (no `detail` in any of
them). Each
non-null `result` has exactly the keys of RFC-0004 §9.3, plus an optional
`detail` that conformance ignores. When a test suite compares a candidate
`result` with the standalone RFC-0004 result of the same bundle (§9.8,
§20), it ignores `detail` on both sides.

## 12. Outcomes and agreements

### 12.1 How an outcome links to an agreement

A candidate is exactly one RFC-0004 agreement version whose `version_id` is
named by an admitted proposal. Whether that agreement exists is decided only
by its own RFC-0004 bundle at `at`, and that bundle stays verifiable without
the negotiation, with the same result (Decision A, AN-001, NEG-004). The
negotiation adds five things:

- **provenance**: who proposed, countered, invited, rejected and withdrew;
- **admission evidence**: each participant's own `join`, bound to an
  invite, which is bound to a proposal and through it to the exact agreement
  bytes;
- **attribution**: ACCEPTED (every participant admitted here) versus
  UNATTRIBUTED;
- **disagreement records**: `rejected_by`, REJECTED and NO_AGREEMENT
  (NEG-011);
- **declared conflicts** and the state of their resolution (§10.4).

The link runs from the negotiation to the agreement only. The agreement
carries no reference to the negotiation, so the agreement's identifier,
consents and lifecycle are unaffected by it. An agreement MAY list
agreements in `origin` (RFC-0004 §10.1), with no effect on verification.

### 12.2 Partial and multiple outcomes

Only unanimous RFC-0004 consent to a proposed version binds (decision D2).
A **partial agreement** is an independent agreement among a subset of the
members, produced by its own proposal: for example AGR-002 among Alice, Bob
and Charlie, and AGR-003 among Alice and Bob only, in the same negotiation.
Several candidates can be ACCEPTED at once (multiple agreements), and some
can be ACCEPTED while others are REJECTED. "X only if Y" between two
agreements is declared in X's `depends_on` (RFC-0004 §10.3): consented by
X's participants and reported in X's result, never evaluated, so a
consumer MUST verify Y itself.

### 12.3 Mapping to the handoff model

| Handoff (§7.4, §8) | `warded/0.8` |
|---|---|
| Outcome AUTONOMOUS_COOPERATION, MULTI_AGREEMENT | one or several ACCEPTED candidates |
| Outcome PARTIAL_AGREEMENT | an ACCEPTED candidate whose participants are a subset of the members (§12.2) |
| Outcome NO_AGREEMENT | state NO_AGREEMENT |
| Outcome DISAGREEMENT_RECORDED | admitted `reject` events (`rejected_by`, REJECTED) |
| Outcome AGREEMENT_AMENDMENT | a candidate with `version` ≥ 2 and an inner VALID result (RFC-0004 §10.2); `amends_origin: true` when it amends an agreement listed in `genesis.origin` (§12.4) |
| Conflict outcomes (Decision C): limited exception, amendment, new replacement agreement, suspension, termination, unresolved conflict | `conflicts[].status`, plus the `outcome` of the effective resolution or resolutions (§10.4); UNRESOLVED for an unresolved conflict |
| Outcomes OPERATIONAL_DECISION, TEMPORARY_COMPROMISE, COOPERATION_SUSPENSION / EXIT / TERMINATION | deferred (lifecycle, §18); a resolution's `"suspension"` or `"termination"` outcome is a label only |
| Response ACCEPT | an RFC-0004 consent (no event) |
| Responses REJECT, COUNTER_PROPOSE, WITHDRAW | `reject`; `propose` with `counters`; `withdraw` |
| Negotiation states OPEN; PROPOSAL_SUBMITTED, UNDER_DISCUSSION, COUNTER_PROPOSAL, OUTCOME_PROPOSED, CONSENT_PENDING; PARTIALLY_RESOLVED; RESOLVED; NO_AGREEMENT | OPEN; UNDER_DISCUSSION; PARTIALLY_RESOLVED; RESOLVED; NO_AGREEMENT |
| Negotiation states WITHDRAWN, EXPIRED | none (ADR-0007, decision D6) |
| Agreement states DRAFT, PROPOSED | candidate PENDING with inner `state: "PROPOSED"` |
| Agreement state ACCEPTED | inner verdict VALID (status ACCEPTED or UNATTRIBUTED) |
| Agreement states ACTIVE, SUSPENDED, TERMINATED, EXPIRED | inner `window` reports the declared validity only; lifecycle events are deferred |

### 12.4 Origin agreements and amendments ("AGR-001 unchanged")

The handoff §12 MVP requires that the agreement the negotiation starts from
(`AGR-001`) is unchanged. `warded/0.5` amended the rule `warded/0.4` wrote
for this case (ADR-0008, decision D5). In `warded/0.8`:

1. No event kind can modify an existing agreement version. A `propose`
   only names a `version_id`; a `declare-conflict` only labels versions;
   there is no amend, revoke, supersede or replace event.
2. **The origin check of G2 compares hashes.** A `propose` whose
   `agreement` (a `version_id`) is listed in `genesis.origin` is inert
   (`E_ORIGIN_PROPOSED`). Since the `agreement_id` of a version 1 equals
   its `version_id`, version 1 of an origin agreement (`AGR-001` itself)
   can never become a candidate, hence never ACCEPTED, in a negotiation
   that declares it as origin. The check never reads agreement content, so
   admission stays a function of hashes (§9.7).
   `warded/0.4` required that M4 compare the candidate's `agreement_id`,
   derived from the agreement bytes, with `origin` instead. **That
   requirement is withdrawn**: it would make admission depend on embedded
   bytes, and would make the amendment of an origin agreement impossible
   in the very negotiation where its parties meet (ADR-0008, decision D5).
3. **An amendment of an origin agreement is a candidate, and is flagged.**
   A version n ≥ 2 of `AGR-001` has its own `version_id`, which is not in
   `origin`, so its proposal is admitted. The candidate reports `version`
   n, `agreement_id` equal to `AGR-001`'s, and `amends_origin: true`. It
   becomes ACCEPTED only if every one of its participants consented and
   joined; since an amendment keeps every actor of every earlier version
   (RFC-0004 A7.4), every participant of `AGR-001` must have consented to
   it. An amendment is a new version: `AGR-001`'s own version and bundle
   are untouched.
4. **A genesis MAY list exact versions.** An entry of `origin` may be a
   `version_id` of a later version. A proposal of exactly that version is
   then inert (`E_ORIGIN_PROPOSED`). A genesis that wants no amendment of
   an origin agreement to be negotiated cannot express it; consumers read
   `amends_origin`. Limit: `amends_origin` compares the candidate's
   `agreement_id` and lineage with `origin`, so it flags later versions of
   a listed version, not earlier ones. If `origin` lists only the
   `version_id` of a version n ≥ 2, the earlier versions of that agreement,
   version 1 included, can be proposed, are admitted, and are reported
   with `amends_origin: false`. A genesis that lists any version of an
   agreement SHOULD therefore also list its `agreement_id` (which blocks
   version 1 and flags every later version), and the `version_id` of every
   other version that must not be proposed. Verifiers cannot check this
   rule: they never read origin content.
5. Content addressing cannot prove that a version is new. Any VALID bundle
   the negotiation does not declare as origin can be proposed and, if every
   participant joined, attributed as ACCEPTED. **Attribution means
   "proposed and admitted here", not "first created here"** (ADR-0007,
   decision D4). This includes an existing VALID amendment proposed again.
6. `AGR-001`'s own bundle, verified alone at the same `at`, gives the same
   result before and after the negotiation, and before and after any
   amendment of it or any conflict declaration naming it; required vectors
   check this (§20).
7. An origin agreement made under an earlier value of the RFC-0004
   continuity set can be amended in a `warded/0.8` negotiation. The
   amendment, a carry-forward (RFC-0004 §10.2), reports the origin's
   `agreement_id` and `amends_origin: true`.

## 13. Concurrency

There is no total order, sequencer or lock (handoff Q7). The result is a
pure function of the **set** of events, key events and agreements, and of
`at` and the supplied key history: permuting `events`, `key_events`,
`agreements`, or the supplied logs or key snapshots, changes at most
`error`, and only when an INVALID bundle has several defects and the first
one in array order is reported. Notes cannot cause such a change: they are
ordered by step (§11.3); the notes of K1 and K4 are appended only after
every key event was checked, all those of K1 (`E_UNSUPPORTED_KEY_EVENT`)
before all those of K4 (RFC-0002 §6.1); all notes of K4, V6, G1 and O4
carry one code per step (`E_UNSUPPORTED_ALG`, `E_UNSUPPORTED_ALG`,
`E_EVENT_MISSING`, `E_PROPOSAL_CONTENT_MISSING`); and V9, whose notes can
carry different codes, runs in `event_id` order. Key state is derived from
the set of key events (RFC-0002 §6.2). So the first note's code does not
depend on array order. Permutation twins (§20) check this.

- Concurrent proposals coexist as distinct candidates. The same version
  proposed twice is one candidate.
- Concurrent declarations of the same conflict (the same key, by the same
  or different members, with any `reason`) form one conflict with several
  `declarations`. Concurrent resolutions of one conflict are reported side
  by side; the conflict is RESOLVED if any of them is effective.
- Equivocation (contradictory events by one member, such as a `reject`
  and a consent, or two proposals on concurrent branches) is recorded, not
  punished. With no negative or "latest" rules, an event has no effect
  beyond what it says.
- A subset of events closed under `prev`, together with exactly the
  embedded bundles named by a `propose` or a `declare-conflict` in that
  subset, verifies on its own. Removing an ancestor yields INDETERMINATE
  (`E_EVENT_MISSING`) provided every embedded bundle kept is still named by
  a remaining `propose` or `declare-conflict`; otherwise O3 fails
  (`E_UNREFERENCED_AGREEMENT`).
- Two holders compare `heads` (and the candidate `result`s) to check whether
  they hold the same record.

## 14. Admission (handoff Decision B)

| Decision B requirement | Mechanism |
|---|---|
| 1. Verifiable identity under the applicable profile | `did:key` actor and invitee identifiers, rules 1–6 (V1, V3); `did:warded` identities, whose signing keys are judged against the presented key events (K1–K9, V9, RFC-0002) |
| 2. Explicit invitation | an admitted `invite` from a member, naming the invitee (G2) |
| 3. Understand the proposed role and commitments | the invite names a proposal, which commits by hash to the exact agreement bytes, including the invitee's role and commitments; the invitee's own consent to that exact version proves acceptance of them (NEG-009) |
| 4. Accept participation explicitly | the invitee's own self-signed `join`, with the invite in its causal past (G2) |
| 5. Satisfy the applicable admission policy | `member-invite` (G2), with unsupported policies halting (N5) |

Founders need their own `join` too. Admission is per negotiation, not per
candidate: an actor invited for one proposal is a member for all of them,
and a candidate counts every participant with an admitted `join` anywhere
in the set (decision D4). The invite shows how an actor entered the
negotiation; what it accepted is shown by its RFC-0004 consent to an exact
version. A stricter per-version binding remains deferred (§18).

Admission gives voice, never authority (NEG-001), and no veto outside one's
own agreements (NEG-007).

## 15. Error codes

Verdict codes (`error`):

| Code | Class | Step |
|---|---|---|
| `E_SIZE`, `E_UTF8`, `E_JSON`, `E_STRING`, `E_NUMBER`, `E_DUPLICATE_KEY`, `E_DEPTH` | INVALID | P1 |
| `E_SCHEMA` | INVALID | B1, B2, N1, K1, V1, O1 |
| `E_DUPLICATE_PARTICIPANT` | INVALID | N2 |
| `E_KEY` | INVALID | N3, K2, V3, V5 |
| `E_DUPLICATE_KEY_EVENT` | INVALID | K3 |
| `E_KEL` | INVALID | K7, K9 |
| `E_KEL_AUTHORITY` | INVALID | K7, K9 |
| `E_WRONG_NEGOTIATION` | INVALID | V2 |
| `E_DUPLICATE_EVENT` | INVALID | V4 |
| `E_SIGNER_MISMATCH` | INVALID | V5 (`did:key` actors only) |
| `E_SIGNATURE_ENCODING` | INVALID | K5, V7 |
| `E_SIGNATURE` | INVALID | K6, V8 |
| `E_DUPLICATE_AGREEMENT` | INVALID | O2 |
| `E_UNREFERENCED_AGREEMENT` | INVALID | O3 |
| `E_UNSUPPORTED_SPEC` | INDETERMINATE (halt) | B1 |
| `E_UNSUPPORTED_ADMISSION_POLICY` | INDETERMINATE (halt) | N5 |
| `E_UNSUPPORTED_KEY_EVENT` | INDETERMINATE | K1 |
| `E_UNSUPPORTED_ALG` | INDETERMINATE | K4, V6 |
| `E_KEL_MISSING`, `E_KEY_UNKNOWN`, `E_KEY_COMPROMISED`, `E_KEL_DUPLICITY`, `E_KEY_SNAPSHOT_CONFLICT` | INDETERMINATE | V9 |
| `E_EVENT_MISSING` | INDETERMINATE | G1 |
| `E_PROPOSAL_CONTENT_MISSING` | INDETERMINATE | O4 |

Inert codes (`inert[].code`, never `error`):

| Code | Kind | Meaning |
|---|---|---|
| `E_NOT_INVITED` | `join` | a founder's join carries an invite, or a non-founder's join does not cite an admitted invite addressed to it in its causal past |
| `E_NOT_MEMBER` | `propose`, `invite`, `reject`, `withdraw`, `declare-conflict` | the actor has no admitted join in the event's causal past |
| `E_CAUSALITY` | `propose`, `invite`, `reject`, `withdraw` | a body reference does not name an admitted proposal in the event's causal past |
| `E_SELF_INVITE` | `invite` | the invitee is the actor itself |
| `E_NOT_PROPOSER` | `withdraw` | the actor did not make the withdrawn proposal |
| `E_ORIGIN_PROPOSED` | `propose` | the proposed agreement is listed in `genesis.origin` |

`E_DUPLICATE_PARTICIPANT` is reused at N2 for a duplicate entry of
`genesis.founders`, although founders are not participants (§5.3); in
RFC-0004 §11 it names a duplicate `participants[].actor` (A2). The outer
code always refers to founders, an inner one always to participants.

A conflict subject whose content is absent or fails RFC-0004 A1–A5 has no
verdict code, unlike a candidate without content
(`E_PROPOSAL_CONTENT_MISSING`, ADR-0007 decision R3): declarations never
change the verdict, and the subject is reported per conflict instead
(`subjects[].agreement_id: null`, `affected: null`, never RESOLVED;
ADR-0008).

Codes inside `candidates[].result` are RFC-0004 §11 codes and belong to that
embedded result only. `E_KEY_STATE_STALE`, `E_KEY_STATE_CONFLICT` and
`E_DUPLICATE_CHECKPOINT` appear only there: the outer record has no
witness checkpoints. New codes are unprefixed, in the style of RFC-0004.

## 16. Invariants covered

| Invariant | How it is enforced | Where |
|---|---|---|
| AN-001 independence | A candidate is an RFC-0004 agreement verified standalone, unchanged by the negotiation; `origin` is provenance only; the agreement carries no back-reference | §9.8, §12.1 |
| AN-002 explicit dependencies | Nothing creates an implicit dependency: no inheritance from origin, from earlier versions or from the negotiation. Dependencies are declared in the agreement's `depends_on` (RFC-0004 §10.3), consented and reported, never evaluated | §12.1, §12.2 |
| AN-003 new participants consent | A newcomer becomes a member only by its own `join`; it is bound only by its own RFC-0004 consent (RFC-0004 R2) | G2, §14 |
| AN-004 affected actors consent | Every participant of a candidate must consent (RFC-0004 unanimous rule); an amendment keeps every earlier actor (RFC-0004 A7.4); a resolution is effective only if every actor of every conflicting version is among its participants, hence consented; no event can change an existing agreement | §10.4, §12.4 |
| AN-005 conflicts need explicit resolution | Conflicts are declared by events; a conflict is RESOLVED only by an effective resolution agreement; nothing resolves itself or is inferred; `conflict_check: "declared"` | §10.4 |
| AN-006 immutable versions | Proposals name a `version_id`; events are content-addressed, signed over canonical payloads, `prev` sorted | §6, V4 |
| AN-007 declarations vs facts | `created_at`, `signed_at` are never read; `time: "declared"` in every result | §4, §11.2 |
| AN-008 privacy | Reasons SHOULD be digests; an agreement is provable without the transcript; the record is visible to every holder | §6.2, §17 |
| NEG-001 negotiation grants no authority | Events carry no authority; admission is voice only; outer VALID is not acceptance | §11.2, §14 |
| NEG-002 participation is not consent | Listing as founder, invite and join are never consent; only RFC-0004 consents count | §5.3, §6.2 |
| NEG-003 no commitment without authority | Unchanged RFC-0004 C6–C15 (with C9a, C9b and C14a) inside each candidate; no delegated events (D5) | §6.3, §9.8 |
| NEG-004 own lifecycle | The embedded result equals the standalone result; the negotiation never changes it | §9.8, §12.1 |
| NEG-005 delegation cannot amplify | Unchanged RFC-0003 inside each candidate | §9.8 |
| NEG-006 no silent modification | No kind targets an existing agreement; version 1 of an origin agreement cannot be proposed (`E_ORIGIN_PROPOSED`); an amendment is a new version, flagged `amends_origin`, that needs every earlier actor's consent; AGR-001 invariance vectors | §12.4 |
| NEG-007 no automatic veto for the unaffected | Only a participant's rejection makes a candidate REJECTED, and a rejection never blocks consent (ACCEPTED dominates); a conflict declaration changes no candidate status, no agreement result and no verdict | §10.2, §10.4 |
| NEG-008 refusal does not invalidate unrelated agreements | Per-candidate results and statuses; inert events, inner results, dependencies and conflict declarations never change the verdict, other candidates or any subject agreement | §3 P-d, §9.10, §10.4 |
| NEG-009 signatures bound to exact versions | Event signatures over canonical payloads with a domain tag; join → invite → proposal → `version_id` hash chain | §6, §14 |
| NEG-010 explicit revocation freshness | `key_revocation` (`"unsupported"` or `"unchecked"`, never `"fresh"`), `identities` and `key_snapshots` in the outer result; each candidate `result` carries RFC-0004 `key_revocation` (which can be `"fresh"`), `identities`, `key_freshness`, `delegation_revocation` and `authority` | §11.3 |
| NEG-011 disagreement is a valid outcome | `reject` events, REJECTED, NO_AGREEMENT, UNRESOLVED conflicts, all in a VALID record | §10 |
| NEG-012 verifiable evidence provenance | Every event signed by its actor (for a `did:warded`, by a key its key events establish); causal links by hash; `heads` | §6, §9.5, §9.9 |
| Security rule (§9): no circumvention through a new negotiation | A negotiation grants nothing; delegation scopes still apply inside each candidate, matched on exact versions; declared conflicts are reported, undeclared ones are not detected (`conflict_check: "declared"`) | §17 |

## 17. Security considerations

| Threat | Mitigation or explicit limit |
|---|---|
| **Withholding events** (presenting a subset to look RESOLVED or OPEN) | Not detectable offline. Every state is relative to the event set; `heads` lets holders compare sets; closure is deferred (decision D6). A withheld ancestor of a presented event yields INDETERMINATE (`E_EVENT_MISSING`), provided the embedded bundles kept are still named by a remaining `propose` or `declare-conflict` (§13). |
| **Withholding agreement content** | A candidate without its bundle yields INDETERMINATE (`E_PROPOSAL_CONTENT_MISSING`); a bundle without some consents yields a PENDING candidate. Limit: any member can sign an admitted `propose` naming a `version_id` whose content it never publishes (or that has no preimage), and every bundle containing that proposal stays INDETERMINATE. Because clients never build on a proposal whose content they do not hold (§7.2), such a proposal has no honest descendants: an assembler restores a verifiable record by dropping it together with its descendants, all of which its author or other rule-breaking clients signed. Holders compare `heads`. |
| **Replay across negotiations** | An event names `negotiation_id`, which commits to the genesis nonce; a foreign event is INVALID (`E_WRONG_NEGOTIATION`). Distinct domain tags stop reuse of a signature as a consent, delegation or status. |
| **Replay within a negotiation** | A copied event has the same `event_id`: INVALID (`E_DUPLICATE_EVENT`) if inserted twice; assemblers deduplicate, keeping a copy whose signature verifies (§7.2). A duplicate join is idempotent. |
| **Forks and equivocation** | Recorded, not punished: no per-author chains, no negative rules, so contradictory events by one member have no effect beyond their content. An honest multi-device author cannot poison the record. |
| **Evading causal gates by choosing `prev`** | Every rule is positive (§3 P-b): citing fewer parents can only make one's own event inert or unresolved. The price: M3 cannot express "after X" or unanimous approval of admissions (deferred). |
| **Consent smuggling** (an agreement riding along unproposed) | O1–O3: every embedded element's `version_id` must be named by a well-formed `propose` or `declare-conflict`, checked before and independently of any inner run, so an element that no event names is INVALID (`E_UNREFERENCED_AGREEMENT`) even when its inner run would halt (other `spec`, a version 2 without lineage). Limit: a `propose` or `declare-conflict` that is not admitted is enough for O3, so anyone, for example an outsider that is a `did:key` actor with a fresh key and signs an inert event, can make arbitrary bytes (another `spec`, a version 2 without lineage, forged consents) ride along in a VALID record, within the 16-element and 1 MiB limits. Such elements are never verified and are neither candidates nor subjects; their `vid`s are listed in `ignored_agreements`, so they are visible. Only candidate bundles carry acceptance: consumers MUST NOT extract or rely on an embedded bundle whose `vid` is not a candidate. A subject's bundle is used for its structure only (§9.8.1) and is never verified. |
| **Consent filtering or fabrication by the negotiation** | Impossible by construction: consents are never carried in events or selected by events; each candidate's own RFC-0004 bundle decides. The negotiation state can never contradict a standalone verification. |
| **Outsider spam** | Outsider events that verify are inert (`E_NOT_MEMBER`, or `E_NOT_INVITED` for a join) and the record stays VALID; at most 256 events; assemblers SHOULD drop such events. The event of a `did:warded` outsider is judged at V9 before admission: unless the presented key events establish its key, it is noted (INDETERMINATE) and never admitted, and assemblers drop it like any outsider event. Outsider events that do not verify are covered by the next row. |
| **Poisoning with unverifiable or defective events** | Anyone, member or not, can make the record INDETERMINATE by adding an event with an unsupported `alg` (V6; no key is needed, so the event can name any actor, including a member) or an authentic event with a dangling `prev` (G1), and INVALID by adding an event with a bad signature or a signed event that violates the schema (§3 P-c). Never a false VALID. The only mitigation is assembler hygiene, as for RFC-0004 bundle poisoning: verify signatures, include only events closed under `prev`, and drop such elements (§7.2). Honest clients never cite them, so dropping them orphans no honest event. |
| **Member griefing with rule-breaking events** | Authentic, schema-conforming events that break a negotiation rule are inert per event (decision D1); descendants are affected only if their body references the inert event. A member can still produce INVALID with a signed event that violates the schema (row above). |
| **Bundle poisoning with defective bytes** | INVALID, as in RFC-0004 §13. Never a false VALID. An assembler can drop the defective element without orphaning honest events, because clients never cite unverified or inert events (§7.2). A mangled copy of an honest event (same `event_id`, defective signature) is dropped as a copy: the assembler keeps a verifying copy (§7.2), so the honest event survives. An embedded bundle can be poisoned in the same way (a junk consent, delegation, status, key event or witness checkpoint, a different bundle `spec`, or a defective `lineage`, next row): its candidate `result` becomes INVALID or halted and an ACCEPTED candidate falls to PENDING, while the outer verdict stays VALID. "Never a false VALID" therefore holds for the outer verdict and for each inner result, not for every status. `participants` is read from the agreement bytes (§10.1), so poisoning never hides a recorded rejection. An inner INVALID with a code other than `E_REVOKED` signals a defective bundle to rebuild, not a failed agreement. |
| **Lineage poisoning** (withholding or altering the `lineage` of an embedded bundle) | The `lineage` member is not covered by the element's `vid` (RFC-0004 §5, §7), so any holder can drop it, or add, remove or modify an element, and O1 still names the same version. `Structure` then has `agreement_id` and `lineage` `null` (§9.8.1): a candidate is reported with `agreement_id: null` and `amends_origin: false`, a subject with `agreement_id: null`, and the version is no longer listed in the `later_versions` of its earlier versions (§10.4.2). Never a false VALID, ACCEPTED or RESOLVED: the inner run of a candidate fails or halts on the same `lineage` (B2 or A7), so its `result` is not VALID, it is neither ACCEPTED nor UNATTRIBUTED, and as an instrument it is not in force (§10.4.3). `version` and `participants` are read from the agreement bytes alone, so the version number and a recorded rejection stay visible. A non-null `agreement_id` cannot be forged: every lineage that passes A7 yields the same values (§9.8.1). Consequently `agreement_id: null` and `amends_origin: false` on a candidate whose `result` is not VALID do not show that it is a new agreement or that it leaves the origin agreements untouched; an assembler restores them by embedding the full `lineage` (§7.2). |
| **Proposal hijacking** (front-running someone's draft) | Candidates are keyed by `version_id`: a hijacker only adds itself to `proposers`, cannot withdraw others' proposals (`E_NOT_PROPOSER`), and cannot make the record INVALID. It can, however, block the withdrawal of the candidate: a candidate is WITHDRAWN only when every proposal of it is withdrawn by its own proposer (next row). |
| **State pinning by members** | Members can keep the state from reaching RESOLVED or NO_AGREEMENT with events that follow the rules: (a) a VALID candidate with a participant who never joins stays UNATTRIBUTED, which is open-like and takes precedence over WITHDRAWN and REJECTED (§10.2); (b) a co-proposal of someone else's version keeps it from WITHDRAWN while the co-proposal stands; (c) a member can propose a draft whose other participants never join or reject, which only it can withdraw. Limit, by design: states are derived, relative to the event set and never terminal (decision D6). Consumers MUST base decisions on the per-candidate `status` and inner `result`, not on `state`. |
| **Clock games** | No rule reads `created_at` or `signed_at`; `time: "declared"`. Only embedded runs read `at`, exactly as standalone. |
| **Retroactive revocation** (handoff §12 step 12, §19) | Affects only the candidate whose bundle contains the revoking status: its `result` becomes INVALID (`E_REVOKED`) and its status leaves ACCEPTED (its `participants` and any participant's rejection are kept, §10.1). The verdict, the history and other candidates are unchanged (NEG-008). Self-signed consents are not revocable (RFC-0004 §9.2); those of a `did:warded` participant stop counting only if its signing key is declared compromised and the consent is neither sealed nor re-signed (key compromise row). |
| **Relabelling AGR-001 as an outcome** | A proposal of a version listed in `genesis.origin` is inert (`E_ORIGIN_PROPOSED`), so version 1 of an origin agreement is never a candidate. An amendment of it can be a candidate; it is flagged `amends_origin`, and it needs the consent of every actor of the origin agreement (RFC-0004 A7.4) (§12.4). Limits: an older VALID agreement not declared in origin can be re-proposed and attributed, including an existing VALID amendment; attribution means "proposed and admitted here" (§12.4). If `origin` lists only a later `version_id` of an agreement, its earlier versions, version 1 included, can be proposed and are reported with `amends_origin: false`; a genesis SHOULD also list the `agreement_id` (§12.4 item 4). |
| **Circumventing a restriction through a new negotiation** (handoff §9) | A negotiation grants no authority: every delegated consent inside a candidate is checked by RFC-0003 against the delegation's own caveats (for example a delegation scoped `agreements: [AGR-001]` used for AGR-002, or for a version 2 of AGR-001, is `E_SCOPE`). Restrictions that are not delegation caveats (conflicting agreements, policies) are not detected; a member can declare a conflict, and only declared conflicts are reported (`conflict_check: "declared"`, §10.4). |
| **Delegation over-grant** | Once a draft exists, its `version_id` is known, so a principal SHOULD scope a delegated consent to `agreements: [V]` rather than to `counterparties`, which is wider than least authority. For an amendment or a resolution agreement this exact scope is required on the root of the chain, which the principal signs, hence on every link (RFC-0003 §7.3): a delegate under a `counterparties`-only root, even one that re-delegates to a child listing the version, or under a root scoped to an earlier version, cannot consent to it (`E_SCOPE`). The instruments of a resolution are ordinary agreements and need no exact scope (§10.4.3, RFC-0003 §12). A negotiation-scoped caveat comes with delegated events (ADR-0007, decision D5). |
| **Amendment forks** | Two amendments on the same `base` can both be candidates and both be VALID; nothing reports which is current (RFC-0004 §10.2, `supersession: "unchecked"`). Each needs every earlier actor's consent, so a fork cannot exclude anyone. Consumers MUST NOT infer currency from a negotiation result. |
| **Declaration spam and label griefing** | Any member can declare a conflict between any versions, with any reason, as often as it likes (each declaration with the same key merges into one conflict). A declaration has no veto over any agreement: it changes no embedded result, candidate status or state, and consumers MUST NOT gate any decision on UNRESOLVED. It never changes the verdict, even when its subject content is missing (next row). A declaration cannot be withdrawn (§18). At most 256 events bound the work. |
| **Declaration poisoning** (naming content that is not published) | A member can declare a conflict naming a `version_id` whose content it never publishes, or whose agreement fails RFC-0004 A1–A5. The verdict is unaffected (no note, O5): the subject is reported with `agreement_id: null`, the conflict with `affected: null`, and no resolution of the conflict is effective (§10.4.3): it stays UNRESOLVED until the content is embedded, or for good if that content fails A1–A5. The conflict stays visibly unresolvable rather than blocking the record, and consumers MUST NOT gate any decision on UNRESOLVED (row above). An honest declarer naming a private agreement need not disclose it for the record to be VALID, but its conflict is never RESOLVED until the subject is embedded (privacy row). |
| **Members gatekeep declarations** | Only a member can declare a conflict in a negotiation (§9.7); an actor affected by an agreement made elsewhere cannot declare in that negotiation. Remedy: the actor opens its own negotiation and declares there. Standalone declarations and conflicts outside negotiations are deferred (§18). |
| **Stale-version keying** | A conflict names exact versions, and `affected` is computed from those versions only. Once a subject has a later version (for example one that adds a participant), a resolution of the old key says nothing about it and needs no consent from the actors the later version added: the conflict can be RESOLVED while `subjects[].later_versions` lists that version. Consumers MUST NOT read RESOLVED as resolving the conflict between the agreements as a whole (§10.4.4); the later version needs its own declaration and resolution. `later_versions` lists only the later versions present in the material, each with a lineage that passes A7 (lineage poisoning row). |
| **Unilateral resolution** | A resolution among a subset of the affected actors is reported with a non-empty `missing_affected` and is never effective (§10.4.3). Approval is an RFC-0004 consent; a delegated approval needs exact-version scope. |
| **Withholding declarations, resolutions or instruments** | Not detectable offline, as for any event: a holder can present a record without a declaration (no conflict reported) or without an effective resolution (UNRESOLVED). `conflicts` is relative to the material (§10.4.4). |
| **Large affected sets and large keys** | A conflict whose `affected` set has more than 32 actors cannot be resolved, because an agreement has at most 32 participants (RFC-0004 §4). Narrower, commitment-level affected sets are deferred (§18). A key may name up to 16 versions (§6.2, RFC-0004 §4), but a negotiation bundle embeds at most 16 elements (§7.1), and an effective resolution needs an element for every subject (otherwise `affected` is `null`), one for the resolution agreement, and one for each instrument that is not itself a subject. The largest key that can be RESOLVED in one bundle therefore has 15 − m versions, where m is the number of such instruments; a key of 16 versions can be declared, in a VALID record, but it is never RESOLVED. |
| **No exit through amendment** | An amendment cannot remove a participant (RFC-0004 A7.4). Until lifecycle work (EPIC 5), a new replacement agreement among the remaining actors, listing the old one in `origin`, is the workaround; it does not end the old one. |
| **Unsigned genesis** | Listing as founder grants nothing (§5.3); a founder's `join` commits to the whole genesis; applications MUST display it first. |
| **Privacy** (AN-008) | The genesis, every event, every embedded agreement (including lineages and the agreements named as conflict subjects), delegation and status are visible to every holder of the bundle: embedding the subjects of a conflict, which an effective resolution needs, discloses them to every holder; a declaration whose subjects are not embedded discloses only their `version_id`s and stays UNRESOLVED. Agreements remain provable without the transcript (extract the RFC-0004 bundle of a candidate; elements listed in `ignored_agreements` carry no meaning). Reject and conflict reasons SHOULD be digests. Selective disclosure is future work. |
| **Human display** | `title`, `intent` and `reason` are signed or hashed verbatim; applications SHOULD flag invisible, bidirectional and confusable characters (RFC-0004 §13). |
| **Denial of service** | 1 MiB input, at most 256 events with 16 parents each (at most 4096 edges; G1 is linear in them, and G2, which needs ancestor sets, is polynomial and small, at most about 256 × 4096 steps with a naive closure), at most 256 key events of at most 9 signatures each in the negotiation bundle and in each embedded bundle (at most 2304 signature verifications and 37 239 `nextdigest` computations each, RFC-0002 §6.4, §10), a supplied key history checked once per call (at most 6912 signature verifications and 1 094 784 `nextdigest` computations), which raises the bound of each run to 1 590 784 `nextdigest` computations, of which the rotations of its bundle cost at most 496 000 (RFC-0002 §6.4), at most 256 witness checkpoints of one signature each in each embedded bundle (RFC-0002 §6.5), 16 embedded bundles each bounded by RFC-0004 (`Structure` runs A1–A5 and A7 at most once per element), at most 256 declarations of 16 versions each (up to about 4000 subjects, most of them without an element; only the at most 16 elements have a non-null lineage, so `later_versions` can be computed from one index of those lineages instead of a scan of every candidate and subject per subject, §10.4.2), depth ≤ 8 for legal content (§7.3). |
| **Earlier-labelled candidates and subjects** (agreements labelled `"warded/0.7"`) | `Structure` reads them in continuity mode (§9.8.1): their participants, version and `agreement_id` are reported, a recorded rejection is kept, and a conflict over them has an `affected` set and can be RESOLVED by a `warded/0.8` resolution. Their own inner run halts at B1, or fails at A1 if their bundle is labelled `"warded/0.8"` (§10.1), so they are never ACCEPTED or UNATTRIBUTED, and their `resolves` is never read (§10.4.2), so an earlier-labelled agreement is never a resolution. Never a false VALID, ACCEPTED or RESOLVED. A value below the continuity set (`"warded/0.6"` and earlier) gives no structure: such a subject keeps `affected: null`. |
| **Label regression in a lineage** | A lineage whose `spec` ranks decrease, or whose last element outranks the agreement (a `warded/0.7` agreement over a `warded/0.8` lineage element), fails RFC-0004 A7.2: `Structure` gives `agreement_id: null`, as for lineage poisoning. |
| **Unsupported features** | Fail safe: another `spec` (B1), another admission policy (N5), another `alg` (K4, V6) or a key event of a reserved type (K1, RFC-0002 §6.1) yields INDETERMINATE; any unknown kind, member or shape is `E_SCHEMA`, including a key event whose `type` is neither defined by RFC-0002 (`"warded.key-event"`, `"warded.key-event.witnessed"`) nor reserved. Nothing unknown ever yields VALID or ACCEPTED. |
| **Misreading VALID** | VALID describes the record, not acceptance; `status` per candidate and the markers `conflict_check` (`"declared"`), `time`, `key_revocation` are in every result, and each candidate `result` carries `dependency_check` and `supersession` (§11.2). |
| **Key compromise** | For a `did:key` actor, undetectable; `key_revocation: "unsupported"`. For a `did:warded` actor, a compromise declared in the presented key events makes the events that key signed unestablished (`E_KEY_COMPROMISED`, V9) unless sealed or re-signed: they are never admitted but still take part in resolution, so the events of other members that build on them stay admitted unless their admission needs one of them (a body reference, or the actor's `join` for `Member`). Counterparties SHOULD obtain, in a rotation they hold, seals of the events of a `did:warded` actor that they build on (RFC-0002 §10). Declared in an embedded bundle's key events, it makes the consents and delegations that key signed stop counting there, and its statuses stop giving freshness (their `revoked` lists keep counting only for the delegations that key signed, RFC-0002 §7.4), so an ACCEPTED candidate falls to PENDING (or WITHDRAWN or REJECTED) when the declaration is added, with its `participants` and recorded rejections kept (§10.2). Until a declaration is presented, a stolen op key signs events and consents that count; only declarations that the bundle or the supplied key history holds apply (`"unchecked"`, RFC-0002 §9.3). In an embedded bundle, the consents and delegations of a witnessed participant count only while its witnesses vouch for the key events presented (RFC-0004 C9b, C15), so withholding a declaration there stops helping the participant's maximum age after enough of them accepted it (RFC-0002 §9.3); events of the outer record have no such bound. A declaration present only in the outer `key_events` affects no candidate (§7.2, §11.2); one that the verifier supplies as key history affects the record and every candidate (§9.1). |
| **Withholding key events** | An assembler can omit an actor's later rotations, compromise declarations or fork branches, from the negotiation bundle or from an embedded bundle: the events and consents of a stolen key then count. A withheld key event in the middle of a chain yields INDETERMINATE (`E_KEL_MISSING`), and a withheld state that introduces a key yields `E_KEY_UNKNOWN`; absence never makes a key event or an event defective, and never makes the outer verdict INVALID. In an embedded bundle, withholding or adding authentic key events can still flip a candidate `result` between VALID (or INDETERMINATE) and INVALID (`E_REVOKED`), in both directions: once the declaration, fork branch or dangling rotation that kept a revocation status's key from being judged ok is withheld, or a rotation that seals that status or introduces its key is added, that status revokes every delegation of its issuer, and the reverse narrows it again (RFC-0002 §7.4, §9.3; accepted by design, ADR-0009, confirmation 12). `identities`, in the outer result and in each candidate `result`, reports the key state used, so holders compare tips as they compare `heads` (RFC-0002 §9.3). For a witnessed participant, the witness checkpoints of an embedded bundle bound the withholding (inner `E_KEY_STATE_STALE`) or show it at once (inner `E_KEY_STATE_CONFLICT`), and the candidate is then not ACCEPTED; they change no `E_REVOKED` outcome. In the outer record nothing bounds it: that record reads no `at` and carries no checkpoints (§9.1). At both levels, key events that the verifier holds and supplies cannot be withheld from it (RFC-0002 §6.6, §9.3). |
| **Key event poisoning** | Anyone can add key events. One with an unsupported `alg` or of a reserved type yields INDETERMINATE (K4, K1); a rotation whose parent is absent and that names an identity judged at V9 yields INDETERMINATE (`E_KEL_MISSING`) and makes that actor's events unestablished; an authentic rotation chained to a real key event without its parent's authority yields INVALID (K9), or, if only a supplied key snapshot summarizes that event, INDETERMINATE (`E_KEY_SNAPSHOT_CONFLICT`). Never a false VALID. Assemblers drop such key events (RFC-0002 §5.9). |
| **Trusted key snapshots** | A key snapshot that a verifier supplies decides which keys are op keys of its identity, for the record and for every candidate: a false one can establish forged events and consents for that verifier. It supplies only those that it made itself, or that come from a source it trusts for everything about the identity (RFC-0002 §5.12), never one that came with the bundle. `key_snapshots` names those that the result rests on. |
| **Repudiation** | The rotation keys of a `did:warded` actor can declare its genuine op key compromised, and so can a thief of m rotation keys of any of its states: its unsealed events become unestablished (never admitted; the events of other members stay admitted unless their admission needs one of them) and its unsealed consents stop counting. The declaration is visible in `identities[].compromised` but cannot be prevented until time evidence exists (RFC-0002 §9.2, ADR-0009); counterparties SHOULD obtain seals of the events they build on (RFC-0002 §10). |

## 18. Deferred items

Each needs a later `spec` value or its own ADR. ADR-0008 records why each
M4 item below was deferred.

| Item | Milestone |
|---|---|
| Dependency evaluation and invalidation propagation (handoff Q8): what happens to a dependent agreement when a target fails, ends or is superseded; `dependency_check` stays `"unsupported"` | Evidence and lifecycle (EPIC 5) |
| Conflict detection of any kind (forks, exclusions, constraint vocabularies, exclusivity tokens; handoff Q9): `warded/0.8` reports declared conflicts only (`conflict_check: "declared"`) | Later, with its own ADR |
| Ending edges (`replaces`, `terminates`), supersession and currency ("which version is in force"), and set-relative current or effective flags | Evidence and lifecycle (EPIC 5) |
| Enforcement of the resolution outcomes `"suspension"` and `"termination"` (labels only in `warded/0.8`) | Evidence and lifecycle (EPIC 5) |
| Removal or exit of a participant through an amendment (forbidden by RFC-0004 A7.4) | Evidence and lifecycle (EPIC 5) |
| Withdrawing a conflict declaration | Later, if needed |
| Standalone conflict declarations, conflicts outside negotiations, an agreement-set container and its entry point (ADR-0008, decision D3 option B) | Later, with its own ADR |
| The `resolve` event kind (reserved and unused, §6.5) | Not planned |
| A delegation caveat covering every future version of an agreement (lineage-wide scope), complementing exact-version scope (RFC-0003 §7.3) | Later, with its own ADR |
| Threshold or k-of-n rules for amendments and resolutions | Later, if needed |
| Narrower, commitment-level affected sets; resolving conflicts whose affected set exceeds 32 actors | Later |
| Delegated negotiation events: an `authority` member on events and a negotiation-scoped caveat in RFC-0003, with its own ADR (ADR-0007, decision D5) | M3.1 |
| Closure, terminal states, a re-sealable attestation over `heads`, anchoring or registries for completeness (ADR-0007, decision D6) | Later (out of M4 scope) |
| Leave, exit, expulsion, withdrawing an invite, rejoining; expiry of proposals, invites and negotiations; admission policies other than `member-invite` (unanimous invite, quorum, credential-gated), each a new `policy` value on which this verifier halts; per-version invite binding (ADR-0007, decision D4, option B) | Later (out of M4 scope) |
| Lifecycle events (suspension, termination, exit) and the outcome types OPERATIONAL_DECISION, TEMPORARY_COMPROMISE, COOPERATION_* | Evidence and lifecycle (EPIC 5) |
| Time evidence and countersigned consent receipts, which would make delegated consents durable and expiry enforceable (Q11, Q12, ADR-0005) | Evidence work |
| Selective disclosure of agreements, subjects and negotiations (AN-008) | Later |
| Per-author chains as explicit proof of equivocation (not needed without negative rules) | Later, if needed |
| Freshness of the identities whose events form the outer record. Witness checkpoints and the `key_revocation` value `"fresh"` (ADR-0009, decision D4; ADR-0012) are done for agreements and requests (M2b.1, RFC-0002 §7.6); outer records are unchanged, since they read no verification time (§9.1) | Later, if needed |
| Other identity work deferred by ADR-0009: third-party time evidence as a seal source, `did:warded` delegation audiences and delegated signers, several op keys per state, organisation-delegated identities, a link from a `did:key`, new key types | Later, each with its own ADR |
| Key snapshots that are signed, or accepted on the word of witnesses; key snapshots of more than 1024 records (ADR-0013). Key snapshots and the supplied key history (RFC-0002 §5.12, §6.6) discharge the compaction of key event logs that ADR-0009 required before 1.0 | Later, if needed, with its own ADR |
| Operations blocked after revocation (handoff §12 step 13): requests to resource servers under resource delegations | M5: RFC-0007 (ADR-0010) |
| Transport, gossip, mailboxes, gateway integration | Not in the protocol |

## 19. MVP walkthrough (handoff §12)

Actors: Alice, Agent A, Bob, Charlie; step 11 adds Dave, a member who is
not a party, and Agent C, an agent of Charlie that is a party to nothing.
All objects carry `spec: "warded/0.8"`. Every actor of the walkthrough is
a `did:key`, so no key events are carried, and every result, outer and
inner, reports `key_revocation: "unsupported"`, `identities: []` and
`key_basis: []` (and, inner, `key_freshness: []`). Steps 1–9 are those of
`warded/0.4`, re-minted: every identifier differs from its `warded/0.4`,
`warded/0.5`, `warded/0.6` and `warded/0.7` counterparts, and every rule
and verdict is the same. Candidate objects gain `version` and
`amends_origin`, and the candidate `agreement_id` is read from the
agreement bytes (§10.1): in the step-9 twin whose inner result is INVALID
(`E_SCOPE`), and in step 12 (`E_REVOKED`), it is now `V2` where
`warded/0.4` reported `null`.

1. **AGR-001.** Alice, Agent A and Bob each sign a self-signed consent to a
   version-1 agreement `V1`. Its RFC-0004 bundle is VALID and
   `agreement_id(AGR-001) = V1`. (Agent A is a participant, so it cannot
   consent for Alice in AGR-001, RFC-0003 §7.7.)
2. **Alice and Bob open a negotiation.** Genesis: `founders: [Alice, Bob]`,
   `origin: [V1]`, `admission: {policy: "member-invite"}`, a fresh nonce
   and a title. Then `e1 = join(Alice, prev=[])` and `e2 = join(Bob,
   prev=[])`. Both are admitted: founders, no invite. Each join commits to
   the genesis by hash.
3. **They propose a new cooperation.** Bob drafts AGR-002, version 1, with
   participants Alice, Bob and Charlie, their roles and commitments, a
   fresh nonce and `origin: [V1]`; its `version_id` is `V2`. `e3 =
   propose(Bob, agreement=V2, prev=[e1, e2])` (`prev` sorted) is admitted:
   Bob is a member and `V2` is not in `genesis.origin`. The draft travels
   as an embedded bundle with `consents: []`. Candidate `V2` is PENDING
   (inner INDETERMINATE `E_CONSENT_MISSING`, `unadmitted: [Charlie]`); the
   state is UNDER_DISCUSSION.
4. **Charlie is invited.** `e4 = invite(Alice, invitee=Charlie,
   proposal=e3, prev=[e3])` is admitted: Alice is a member, `e3` is an
   admitted proposal in its causal past.
5. **Charlie verifies the proposal and accepts participation.** `e5 =
   join(Charlie, invite=e4, prev=[e4])` is admitted: the invite is in its
   causal past and names Charlie. Through `e5 → e4 → e3 → V2`, Charlie's
   signature commits to the exact agreement bytes, including his role and
   commitments (Decision B items 1–4). The join is not consent (NEG-002).
6. **Alice, Bob and Charlie sign the new agreement.** Bob and Charlie sign
   self-signed consents to `V2`. Alice either (a) signs herself, or (b) lets
   Agent A consent for her through a delegation issued after the draft
   exists, scoped `agreements: [V2]`, `actions: ["agreement.consent"]`,
   `roles: [Alice's role]`; this is allowed because Agent A is not a
   participant of AGR-002. The consents (and the delegation and its fresh
   status) go into the embedded bundle of `V2`.
7. **AGR-002 exists.** O4 runs RFC-0004 on the embedded bundle: VALID,
   `state: "ACCEPTED"`. `unadmitted` is `[]` (Alice, Bob and Charlie all
   joined), so candidate `V2` is ACCEPTED and the negotiation state is
   RESOLVED. The consents created AGR-002 (`agreement_id = V2`); the
   negotiation created nothing (Decision A).
8. **Independent verification.** The Go and TypeScript verifiers produce
   identical results from the vector alone. Extracting the `V2` bundle and
   verifying it with RFC-0004 gives a result identical to the candidate's
   `result`. A twin vector with shuffled `events` gives the same result.
9. **AGR-001 unchanged.** AGR-001's bundle, verified alone at the same `at`,
   gives the same result as before; no event kind can target it.
   Adversarial twins: a member's `propose(agreement=V1)` is inert
   `E_ORIGIN_PROPOSED` and `V1` never becomes a candidate; embedding
   AGR-001's bundle with no `propose` naming it is INVALID
   `E_UNREFERENCED_AGREEMENT`; a delegation scoped `agreements: [V1]` used
   to consent to `V2` makes the inner result INVALID (`E_SCOPE`), candidate
   `V2` PENDING, the outer verdict VALID.
10. **A conflict with another agreement is declared.** Bob considers that
    AGR-002 conflicts with AGR-001. He signs `e6 = declare-conflict(Bob,
    versions=[V1, V2] (sorted), reason=<hashref of a private note>,
    prev=heads)`. It is admitted: Bob is a member (§9.7). The assembler
    embeds AGR-001's bundle (as it is, or with `consents: []`), so O3
    passes through `e6`; `V1` is not a candidate (a `propose` of `V1` would
    be inert `E_ORIGIN_PROPOSED`), so it is a subject only and is not
    verified. The result gains one conflict: `versions: [V1, V2]`,
    `subjects` `V1` and `V2`, each with its own `agreement_id` and
    `later_versions: []`, `declarations: [e6]`, `declared_by: [Bob]`,
    `affected` the sorted set {Agent A, Alice, Bob, Charlie}, `resolutions:
    []`, `status: "UNRESOLVED"`. Candidate `V2` stays ACCEPTED and the
    state stays RESOLVED: a declaration changes no status or state. The
    standalone results of `V1` and `V2` are identical to those of steps 9
    and 7 (NEG-006, NEG-008).
11. **The affected actors approve or reject its resolution.** Alice drafts
    a resolution agreement `Vres`, version 1, with participants Alice,
    Agent A, Bob and Charlie, commitments describing a limited exception,
    `resolves: {versions: [V1, V2], outcome: "exception"}` and `origin:
    [V1, V2]`. `e7 = propose(Alice, Vres)`, `e8 = invite(Alice,
    invitee=Agent A, proposal=e7)`, `e9 = join(Agent A, invite=e8)`.
    - **Approval.** Alice, Agent A and Bob sign self-signed consents to
      `Vres`. Agent A signs for itself: it is a participant of `Vres`, so
      it cannot also act as Alice's delegate there (RFC-0003 §7.7).
      Charlie signs himself, or lets Agent C consent for him under a
      delegation whose root, issued by Charlie, is scoped `agreements:
      [Vres]` (Agent A could not: it is a participant of `Vres`, RFC-0003
      §7.7); because `Vres` carries `resolves`, a chain whose root lacks
      that exact scope is `E_SCOPE`, even if Agent C re-delegates to a
      child listing `Vres` (RFC-0003 §7.3). `Vres` is VALID and within its window, so it is in
      force; `missing_affected` is `[]`, `missing_instruments` is `[]`,
      `effective` is `true`, and the conflict is RESOLVED. Candidate `Vres`
      is ACCEPTED (every participant joined).
    - **Rejection.** Agent A signs `reject(proposal=e7)` and does not
      consent. `Vres` is REJECTED (inner INDETERMINATE
      `E_CONSENT_MISSING`), its resolution entry has `effective: false`,
      and the conflict stays UNRESOLVED: an explicit unresolved-conflict
      outcome (NEG-011). `V1`, `V2` and the rest of the record are
      unchanged.
    - **Twins.** Agent A rejects and later consents anyway: `Vres` is
      ACCEPTED and the conflict RESOLVED (ACCEPTED dominates). Dave,
      invited and joined but not a participant of `Vres`, rejects it: he
      is listed in `rejected_by`, and the status of `Vres` and the
      conflict are unchanged (NEG-007).
      A resolution `Vab` among Alice and Bob only, fully consented: `Vab`
      is ACCEPTED as an agreement, but its resolution entry has
      `missing_affected: [Agent A, Charlie]` (in sorted order) and
      `effective: false`; the conflict stays UNRESOLVED (no unilateral
      resolution).
    - **Amendment variant.** Instead of an exception, the parties of
      AGR-001 amend it: `V1b` is version 2 of AGR-001 (`base: V1`,
      `lineage: [V1]`, the same participants, Bob's commitment narrowed).
      Its proposal is admitted (`V1b` is not in `origin`); candidate `V1b`
      reports `version: 2`, `agreement_id: V1` and `amends_origin: true`,
      and becomes ACCEPTED only with the consents of Alice, Agent A and
      Bob. A resolution with `outcome: "amendment"` and `instruments:
      [V1b]` is effective only once `V1b` is in force; until then `V1b` is
      listed in `missing_instruments`. AGR-001's own bundle verifies
      exactly as before, and the conflict's subject `V1` shows
      `later_versions: [V1b]`.
12. **Alice revokes a capability.** In variant (b), Alice revokes Agent A's
    delegation and her signed status is added to the `V2` bundle. The inner
    result becomes INVALID (`E_REVOKED`, RFC-0004 C14) and candidate `V2`
    becomes PENDING; the negotiation verdict stays VALID and the history
    and any other candidate (for example a self-signed AGR-003) are
    unchanged (NEG-008). In variant (a), AGR-002 is unaffected, which
    illustrates the RFC-0004 §9.2 durability guidance.
13. **Operations requiring that capability are blocked** (M5, RFC-0007).
    If the status of step 12 also lists, in `revoked`, the resource
    delegations Alice issued to Agent A (RFC-0003 §5.3), every request
    Agent A makes under them is INVALID `E_REVOKED` (RFC-0007 step C14),
    and a resource server does not execute it (RFC-0007 §11.2), including
    a request that was waiting for a human confirmation, which is verified
    again first (RFC-0007 §11.5). The negotiation, its candidates and
    AGR-002's own result are unaffected by resource delegations.

## 20. Test vectors

Vectors live in the `negotiation/` category described in
`testvectors/README.md`, which lists the required coverage. In summary, the
vector set MUST include:

- the MVP sequence of §19 steps 2–7 (RESOLVED, `V2` ACCEPTED) with Alice's
  self-signed consent and with Agent A's delegated consent scoped
  `agreements: [V2]`, and its intermediate snapshots (OPEN,
  UNDER_DISCUSSION, PENDING after `e5` without consents), each closed under
  `prev`;
- the AGR-001 invariance check, the adversarial relabel twins of §19 step
  9, and the retroactive revocation of step 12 with an unaffected
  self-signed second candidate;
- the conflict steps 10 and 11 of §19: the step-10 snapshot (UNRESOLVED,
  `V2` still ACCEPTED, standalone results of `V1` and `V2` unchanged), the
  approval (RESOLVED), the rejection (UNRESOLVED), each twin of step 11,
  the amendment variant, and an effective resolution whose candidate is
  UNATTRIBUTED (no join needed);
- conflict edge cases: an outsider's declaration (inert `E_NOT_MEMBER`, no
  conflict entry), a missing subject and a subject failing RFC-0004 A1–A5
  (verdict VALID, subject `agreement_id: null`, `affected: null`, never
  RESOLVED), a subject named only by an inert declaration
  (`ignored_agreements`), redeclaration merging,
  overlapping keys as separate conflicts with exact-key matching, a
  resolution outside its window, each `missing_instruments` case, a
  stale key with `later_versions`, and a subject with two later versions
  (sorted by `version_id`);
- amendment candidates: `version`, `agreement_id` and `amends_origin`
  read from the bytes, an origin listing an amendment's `version_id`, a
  candidate whose lineage is missing, a poisoned amendment bundle, and
  candidates whose lineage is poisoned (an extra element on a version 2,
  and any element on a version 1);
- standalone versus embedded equivalence for every embedded candidate
  bundle, including the deepest legal `warded/0.8` bundle with and without
  a `lineage` and with key events, and an embedded `warded/0.9` element of
  depth 31 that makes the negotiation bundle `E_DEPTH` (§7.3);
- continuity (M6): a candidate whose agreement is a frozen `warded/0.7`
  agreement in its original bundle (PENDING, inner halt at B1, structure
  set), and the same rejected by a participant (REJECTED); a carry-forward
  amending a `warded/0.7` origin agreement (`amends_origin: true`);
  conflicts over `warded/0.7` subjects, unresolved, resolved by an
  exception and resolved by an amendment whose instrument is a
  carry-forward (`later_versions`); a `warded/0.7` agreement whose
  `resolves` is not read; a `warded/0.7` candidate over a `warded/0.8`
  lineage element (`agreement_id: null`); a subject below the continuity
  set (`affected: null`); `warded/0.7` events and records, which
  continuity does not cover; and a `warded/0.7` candidate and subject
  whose `depends_on` names its own `agreement_id` or pins an element of
  its lineage, which keeps its `agreement_id` (the self-dependency check
  of RFC-0004 A7.5 does not read it);
- identity (M2b): events of `did:warded` actors with current, superseded
  and sealed keys (`key_basis`), a declared compromise making an event
  unestablished (neither admitted nor inert) while its descendants are
  resolved and judged on their own, each V9 code, V9 notes in `event_id`
  order with permutation twins, K1 and K4 notes with permutation twins, a
  `did:warded` invitee, outer `key_revocation` values, embedded key events
  independent of the outer ones, a compromise declared only in the outer
  key events that leaves a candidate ACCEPTED, and a candidate that falls
  from ACCEPTED to PENDING when a compromise declaration is added to its
  bundle;
- witnessed identities (M2b.1): events of witnessed actors with a
  candidate whose witnessed participants are fresh from the checkpoints of
  its embedded bundle (ACCEPTED, inner `key_revocation` `"fresh"`, outer
  `"unchecked"`); the same without checkpoints (PENDING, inner
  `E_KEY_STATE_STALE`, outer verdict unchanged); and a
  `witness_checkpoints` member in the negotiation bundle (`E_SCHEMA`);
- supplied key history (M6): events and consents of `did:warded` actors
  whose history is supplied as a log or as a key snapshot, for the record
  and for the embedded bundles; outer key events that still reach no
  candidate; a declaration that is supplied and makes an ACCEPTED candidate
  PENDING; a V9 conflict with a key snapshot; a defect that only a bundle
  and a supplied log together have, in the outer run and in one embedded
  run; and a history that is a usage error;
- both together (M6): a V9 conflict with a key snapshot in the outer record
  beside a conflict with a witness checkpoint, which only the embedded run
  sees and notes first (§9.8); and one record with one supplied history at
  two verification times, the candidate ACCEPTED at the last second at
  which the checkpoints of a participant are fresh and PENDING one second
  later, while no outer member but `state` and `candidates` changes (§9.1);
- one vector per verdict code and per inert code of §15, every candidate
  status, every negotiation state, both conflict statuses, the concurrency
  and status-precedence cases of §10.2 and §13, graph shapes (diamond,
  out-of-order array, dangling `prev`, unusable ancestor, honest
  descendant of an inert event, a member's event whose only parent is an
  inert outsider event on top of the member's join (§9.7), body reference
  to an inert event), an element listed in `ignored_agreements`, a
  participant's rejection kept REJECTED when its bundle is poisoned
  (§10.1), and every limit with one item past it;
- permutation twins: at least six of the vectors above repeated with
  shuffled `events` and `agreements` and identical expected results (§13),
  including twins of vectors with several notes, which pin the order of
  notes (§11.3), and at least six more among the M4 vectors, including
  ones with several conflicts and one with a missing subject, which pin
  the order of conflicts, `affected`, `declared_by` and `resolutions`.

## 21. Version history

### 21.1 Changes from `warded/0.7` to `warded/0.8`

`warded/0.7` (milestone M5) is superseded: a `warded/0.8` verifier halts on
a `warded/0.7`, `warded/0.6`, `warded/0.5` or `warded/0.4` negotiation
bundle with `E_UNSUPPORTED_SPEC` (B1). The change records the maintainer
decisions of 2026-12-10 on ADR-0011 (agreement continuity), ADR-0012
(witness checkpoints, M2b.1) and ADR-0013 (key snapshots and supplied key
history), taken with milestone M6, introduced together with the
`warded/0.8` bump of RFC-0002, RFC-0003, RFC-0004, RFC-0006 and RFC-0007
(RFC-0004 §14.1).

- `spec` is `"warded/0.8"` in the genesis, every event and the bundle, and
  embedded RFC-0004 bundles are `warded/0.8` bundles (RFC-0004 §14.1),
  whose lineage elements may carry `"warded/0.7"`. Negotiations,
  geneses and events made under `warded/0.7` are re-issued under
  `warded/0.8`, never re-minted: continuity covers agreement objects only
  (RFC-0004 §4.1, ADR-0011).
- §4 and §9.8.1: `Structure` checks A1 in continuity mode, so an
  embedded agreement labelled `"warded/0.7"` has `participants`,
  `version`, `lineage` and `agreement_id`; a new sentence states that
  continuity mode applies wherever this document says that an embedded
  agreement passes or fails A1–A5 outside the inner run. The inner run is
  unchanged and accepts the current value only, so such a candidate is
  never ACCEPTED or UNATTRIBUTED (§10.1). The self-dependency check of
  RFC-0004 A7.5 does not read the `depends_on` of such an agreement
  (RFC-0004 §4.1), and the `agreement_id` row of §10.1 refers to §9.8.1
  for the modes and the order rule.
- §10.4.2: a candidate is listed in `resolutions` only if its agreement
  carries `"warded/0.8"`; an earlier-labelled agreement contributes
  structure only and its `resolves` is not read. Conflicts over
  `warded/0.7` subjects have an `affected` set and can be RESOLVED.
- §12.4 gains item 7 (amending an origin agreement made under
  `warded/0.7`); §7.3 and §20 cite `warded/0.9` as the unsupported value
  of the depth vector; §17 gains two rows; §18 drops the cross-spec
  continuity row, now done.
- Witness checkpoints (RFC-0002 §5.11, ADR-0012) concern the embedded
  RFC-0004 bundles only: they carry their own, and the RFC-0004 result of
  a candidate gains `key_freshness` and may report `key_revocation`
  `"fresh"`. The outer bundle has no such member (§7.1), the outer
  `key_revocation` is never `"fresh"` (§11.3), and no outer step reads
  `at` (§9.1). V9 accepts witnessed key events (RFC-0002 §5.10) like any
  others and judges keys, not freshness. §7.2, §10.2, §11.2, §15 and §17
  say so; §18 replaces the M2b.1 row by the freshness of outer records.
- Supplied key history (RFC-0002 §6.6, ADR-0013): a new optional input of
  VerifyNegotiation (§9.1), one per call, which the outer run and every
  embedded run receive (O4). The key steps read the events of the supplied
  logs after the bundle's own, V9 may note `E_KEY_SNAPSHOT_CONFLICT`, and
  the outer result and each candidate `result` gain `key_snapshots`. The
  outer key events still never apply to an embedded bundle. §3 (P-d), §7.2,
  §9.4, §9.8, §11, §13, §15 and §17 say so; §18 drops the compaction row,
  now done.
- Objects, steps, result object and error codes of this document are
  otherwise unchanged. Key events of type `"warded.key-event"`: unchanged
  in format; a rotation that seals a re-issued event or statement lists
  the new seal, so its `event_id` changes, and so does every later
  rotation chained to it (RFC-0004 §14.1).
- Changed outcomes for existing inputs, with no supplied key history: none,
  apart from `spec`, the identifiers derived from it (including such
  rotations' `event_id` and the `identities[].tip` that names them), the
  order of arrays sorted by such identifiers, and the new keys:
  `key_snapshots`, `[]` or `null`, at both levels, and `key_freshness` in
  each non-null candidate `result`, `[]` or `null` for every bundle without
  a witnessed key event. An embedded agreement whose `spec` is
  `"warded/0.7"`, whose structure was `null` under every earlier version,
  now has one; one whose `spec` is `"warded/0.6"` or below still has none.
  As in the previous re-mint, vectors with V9 notes of more than one code
  keep the same first code (`testvectors/README.md`).
- Section numbers: §21.1 is new; the former §21.1–§21.4 are now
  §21.2–§21.5.
- Every `negotiation/` vector is re-minted under `warded/0.8`; vectors
  that used `warded/0.8` as an unsupported `spec` value now use
  `warded/0.9`; new vectors cover continuity, witnessed identities and the
  supplied key history (§20, `testvectors/README.md`).

### 21.2 Changes from `warded/0.6` to `warded/0.7`

`warded/0.6` (milestone M2b) was superseded, without compatibility: a
`warded/0.7` verifier halted on a `warded/0.6`, `warded/0.5` or
`warded/0.4` negotiation bundle with `E_UNSUPPORTED_SPEC` (B1); for the
current rule, see §21.1. The change recorded the maintainer decisions of
2026-12-09 on ADR-0010 (milestone M5, resource delegations and requests),
introduced together with the `warded/0.7` bump of RFC-0002, RFC-0003,
RFC-0004 and RFC-0006 and the new RFC-0007 (RFC-0004 §14.2).

- `spec` is `"warded/0.7"` in the genesis, every event and the bundle, and
  embedded RFC-0004 bundles are `warded/0.7` bundles (RFC-0004 §14.2), in
  which a delegation may be a resource delegation; it is validated like
  any delegation and never makes a consent count (RFC-0003 §7.8).
- Objects, steps, result object and error codes of this document:
  unchanged.
- §1, §18 and §19 step 13 point to RFC-0007 for the blocking of
  operations after revocation, which is no longer deferred.
- Nesting depth (§7.3): unchanged; the depth vector's oversized element
  is a `warded/0.8` bundle.
- Key events: unchanged in format, and inceptions, hence `did:warded`
  identifiers, do not change; a rotation that seals a re-minted event or
  statement lists the new seal, so its `event_id` changes, and so does
  every later rotation chained to it (RFC-0004 §14.2).
- Changed outcomes for existing inputs: none, apart from `spec`, the
  identifiers derived from it (including such rotations' `event_id` and
  the `identities[].tip` that names them) and the order of arrays sorted
  by such identifiers, such as the candidates of O4. Step V9 runs in
  ascending `event_id` order and its notes can carry different codes, so
  the re-mint keeps the same first code in every vector with V9 notes of
  more than one code (`testvectors/README.md`).
- Section numbers: §21.1 is new; the former §21.1–§21.3 are now
  §21.2–§21.4.
- Every `negotiation/` vector is re-minted under `warded/0.7`; vectors
  that used `warded/0.7` as an unsupported `spec` value now use
  `warded/0.8` (`testvectors/README.md`).

### 21.3 Changes from `warded/0.5` to `warded/0.6`

`warded/0.5` (milestone M4) was superseded, without compatibility: a
`warded/0.6` verifier halted on a `warded/0.5` or `warded/0.4` negotiation
bundle with `E_UNSUPPORTED_SPEC` (B1); for the current rule, see §21.1.
The change recorded the maintainer
decisions D1–D6 of 2026-12-09 on ADR-0009 (milestone M2b, identity
rotation and recovery), introduced together with the `warded/0.6` bump of
RFC-0002 (rewritten), RFC-0003, RFC-0004 and RFC-0006 (RFC-0004 §14.3).

- `spec` is `"warded/0.6"` in the genesis, every event and the bundle, and
  embedded RFC-0004 bundles are `warded/0.6` bundles (RFC-0004 §14.3).
- `founders` entries, event `actor` and `invitee` may be `did:warded`
  identities (RFC-0002); `signature.key` remains a `did:key`.
- Bundle (§7.1): new optional member `key_events`, 0–256 key event
  envelopes, used only for the events of this bundle; embedded bundles
  carry their own (RFC-0004 §7).
- Steps (§9): K1–K9 run after N5 (§9.4, renamed "Genesis and key
  events"); N1 and V1 accept either identifier form; N3 and V3 check rules
  5–6 for `did:key` values only; V5 depends on the form of the actor (for
  a `did:warded`, rules 5–6 on `signature.key`, else `E_KEY`); V8 verifies
  under `signature.key`; new step V9 judges the key of each usable event
  of a `did:warded` actor, in `event_id` order, and makes the event
  unestablished on a note: it takes part in resolution but is never
  admitted, and is not inert (§8, new predicate **established** and class
  **unestablished**; G1 and G2 adjusted, O3 counts unestablished events).
  The order is P1, B1–B2, N1–N5, K1–K9, V1–V8, V9, G1, G2, O1–O3, O4, O5,
  Z1–Z5.
- Result object (§11.3): `key_revocation` is computed (`"unsupported"` or
  `"unchecked"`, over the actors of the established events; `"fresh"` is
  reserved for M2b.1); new keys `identities` and `key_basis`. Notes are
  ordered K1, K4, V6, V9, G1, O4.
- Error codes (§15): new `E_DUPLICATE_KEY_EVENT`, `E_KEL` and
  `E_KEL_AUTHORITY` (INVALID), and `E_UNSUPPORTED_KEY_EVENT` at K1 and
  `E_KEL_MISSING`, `E_KEY_UNKNOWN`, `E_KEY_COMPROMISED` and
  `E_KEL_DUPLICITY` at V9 (INDETERMINATE). `E_SCHEMA`, `E_KEY`,
  `E_UNSUPPORTED_ALG`, `E_SIGNATURE_ENCODING` and `E_SIGNATURE` gain K
  steps, and `E_KEY` also V5. `E_SIGNER_MISMATCH` is reported for
  `did:key` actors only.
- Nesting depth (§7.3): a legal embedded bundle reaches depth 8, and the
  negotiation bundle's own key events depth 6; the depth vector's
  oversized element is a `warded/0.7` bundle.
- §7.2, §10.2, §11.2 and §17: a compromise declaration added to an
  embedded bundle can move a candidate out of ACCEPTED, and one present
  only in the outer key events affects no candidate; §17 gains rows for
  the withholding and poisoning of key events and for repudiation, and
  rewrites the key compromise, outsider spam and consent smuggling rows;
  §18 replaces the M2b row by M2b.1 and the items ADR-0009 deferred.
- Changed outcomes for existing inputs: none, apart from `spec` and the
  identifiers. For a bundle whose actors are all `did:key` and that has no
  `key_events`, at every level, every result is the same as under
  `warded/0.5` apart from the new keys (`identities: []` and
  `key_basis: []`, `null` when INVALID or halted).
- Section numbers: §21.1 is new; the former §21.1 and §21.2 are now §21.2
  and §21.3; §9.4 is renamed.
- Every `negotiation/` vector is re-minted under `warded/0.6`; vectors
  that used `warded/0.6` as an unsupported `spec` value now use
  `warded/0.7` (`testvectors/README.md`).

### 21.4 Changes from `warded/0.4` to `warded/0.5`

`warded/0.4` (milestone M3, the first version of this document) was
superseded, without compatibility: a `warded/0.5` verifier halted on a
`warded/0.4` negotiation bundle with `E_UNSUPPORTED_SPEC` (B1); for the
current rule, see §21.1. The change recorded the maintainer decisions D1–D6
of 2026-12-08 on ADR-0008 (milestone M4), introduced together with the
`warded/0.5` bump of RFC-0002, RFC-0003, RFC-0004 and RFC-0006 (RFC-0004
§14.4).

- `spec` is `"warded/0.5"` in the genesis, every event and the bundle, and
  embedded RFC-0004 bundles are `warded/0.5` bundles (agreement versions 1
  to 32, `lineage`, `depends_on`, `resolves`; RFC-0004 §14.4).
- New event kind `declare-conflict` (§6.2), admitted for any member
  (§9.7); `resolve` stays reserved and unused (§6.5).
- O3 also accepts an element named by a well-formed `declare-conflict`;
  new step O5 (subjects, no note); new function
  `Structure` (§9.8.1); new step Z5 (conflicts). The order is P1, B1–B2,
  N1–N5, V1–V8, G1, G2, O1–O3, O4, O5, Z1–Z5.
- Candidate object (§10.1): new members `version` and `amends_origin`;
  `agreement_id` is now read from the agreement bytes through `Structure`
  instead of being copied from `result`, so it is set whenever
  `Structure` derives it (the agreement passes RFC-0004 A1–A5 and A7),
  whatever the inner verdict: a candidate whose inner result is INVALID,
  or halted at B1, now reports it where `warded/0.4` reported `null`. It is
  still `null` when the content is absent or A1–A5 or A7 (including
  `E_DEPENDENCY`) fails. For a version 1 it equals `version_id` as
  before.
- `ignored_agreements` lists the elements that are neither candidates nor
  subjects.
- Result object (§11.3): new key `conflicts` (§10.4); `conflict_check` is
  `"declared"` instead of `"unsupported"`.
- No new verdict code: a conflict subject whose content is absent or fails
  RFC-0004 A1–A5 adds no note (O5) and is reported with `agreement_id:
  null`, its conflict with `affected: null` (never RESOLVED); declarations
  never change the verdict. `E_NOT_MEMBER` also applies to
  `declare-conflict`.
- Origin check (§12.4, ADR-0008 decision D5): G2 still compares the
  proposed `version_id` with `genesis.origin`; the `warded/0.4`
  requirement that M4 compare the candidate's `agreement_id` instead is
  withdrawn. `origin` may list `version_id`s; amendments of an origin
  agreement are flagged `amends_origin`; a genesis that lists any version
  of an agreement SHOULD also list its `agreement_id` (§12.4 item 4).
- Consumer rules (§10.4.4): consumers MUST NOT treat UNRESOLVED as a
  reason to consider a subject agreement not established, and MUST NOT
  read RESOLVED as resolving the subject agreements as a whole; §17 gains
  the M4 rows (amendment forks, lineage poisoning, declarations, stale
  keys, large keys, instruments).
- Delegated consent inside a candidate is matched on exact versions, and
  requires exact-version scope, on the root of the chain and hence on
  every link, for amendments and resolutions (RFC-0003 §7.3).
- Assembly and clients (§7.2): assemblers SHOULD include an embedded
  bundle for every subject of an admitted `declare-conflict`, and the full
  `lineage` of every embedded version n ≥ 2; a subject's bundle MAY have
  `consents: []`. No client rule applies to declarations.
- Nesting depth (§7.3): the depth bound now covers the path through a
  `lineage`; the depth vector's oversized element is a `warded/0.6`
  bundle (it was `warded/0.5` under `warded/0.4`).
- §6.5 is renamed "Reserved kind name": `declare-conflict` is now defined,
  `resolve` stays reserved and is `E_SCHEMA` at V1 like any unknown kind,
  and a later specification MUST NOT give it a meaning other than
  conflict resolution.
- Section numbers: §9.8.1, §10.4 and §21.1 are new; the former §21 is now
  §21.2; §6.5 is renamed; §12.4 is rewritten.
- Every `negotiation/` vector is re-minted under `warded/0.5`.

### 21.5 `warded/0.4`

`warded/0.4` was the first version of this document. It was introduced
together with the `warded/0.4` bump of RFC-0002, RFC-0003, RFC-0004 and
RFC-0006, whose schemas were unchanged apart from `spec` (RFC-0004 §14.5,
ADR-0007 decision D3).
