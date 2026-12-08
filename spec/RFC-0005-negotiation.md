# RFC-0005 — Autonomous Negotiation (M3)

| | |
|---|---|
| Status | Draft (normative for milestone M3) |
| Protocol version | `warded/0.4` (pre-release; first version of this document) |
| License | CC-BY-4.0 (see `spec/LICENSE`) |
| Related | RFC-0004 (agreements, validation algorithm, result object), RFC-0006 (canonical JSON, signatures, domain tags), RFC-0002 (identity), RFC-0003 (delegation, revocation), ADR-0007 (design and maintainer decisions), `testvectors/README.md` |

Key words as in RFC 2119 / RFC 8174.

## 1. Scope

This document defines how independent actors record a negotiation as a
**signed event graph**, and how any party, with no server and no network,
derives from that record which proposed agreements came out of it.

In scope: the negotiation genesis object, the signed negotiation event and
its five kinds (`join`, `propose`, `invite`, `reject`, `withdraw`), the
negotiation bundle, identifier derivation, the validation algorithm
`VerifyNegotiation`, the admission policy `member-invite`, the candidate
object and its status, the negotiation state, the result object and error
codes.

A negotiation never creates, modifies or vetoes an agreement. The only act
that binds anyone is an RFC-0004 consent, self-signed or delegated through
RFC-0003. Each proposed agreement travels as an RFC-0004 bundle embedded in
the negotiation bundle and is verified by the unchanged RFC-0004 algorithm.
The negotiation adds provenance, admission evidence, attribution and
recorded disagreement, nothing else (ADR-0007, decision D2).

Out of scope (§18 lists each item with its milestone): conflicts and
dependencies (M4), amendments, delegated negotiation events, closure and
terminal states, leaving and expiry, other admission policies, consent
receipts and time evidence, lifecycle events, and the blocking of
operations after revocation (M5).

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
- **Negotiation bundle**: the genesis, the events and the embedded RFC-0004
  bundles, the unit given to a verifier (§7).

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
  revocation (RFC-0003 §11.3), does not change the negotiation verdict,
  the other candidates or the history (NEG-008).
- **P-e. Ordering by identifier is for presentation only.** Lists in the
  result are sorted so that two verifiers produce identical bytes. No
  tie-break ever decides which event or consent counts.

## 4. General rules

- Every object follows RFC-0004 §3: parsed under `warded-json-v1`, closed
  (a member not listed for that object is `E_SCHEMA`), no `null` value,
  string lengths in UTF-8 bytes after escape decoding, "unique" arrays
  compared exactly, patterns per RFC-0006 §4.0, formats `b64url`,
  `hashref` and `timestamp` per RFC-0006 §4.1, actor identifiers per
  RFC-0002 §3.
- The `spec` value of every object defined here is exactly `"warded/0.4"`.
  RFC-0004 bundles embedded in a negotiation bundle carry their own `spec`,
  which RFC-0004 step B1 checks independently (§9.8).
- A member listed for one event kind is not allowed in another kind
  (`E_SCHEMA`). There is no extension mechanism for events: any new kind or
  member is introduced under a new `spec` value, on which a verifier of this
  specification halts at B1 (`E_UNSUPPORTED_SPEC`). A new admission policy
  MAY appear as a new `admission.policy` value under `warded/0.4`; a
  verifier that does not support it halts at N5
  (`E_UNSUPPORTED_ADMISSION_POLICY`).
- "Sorted" means ascending order of the UTF-8 bytes of the strings, without
  duplicates. Every sorted list in this document holds `hashref` values or
  actor identifiers, which are ASCII, so byte order equals code-point order.
- Timestamps in genesis and events are **declarations** (AN-007). No rule
  of this document reads them.

## 5. Negotiation genesis

### 5.1 Object

```json
{
  "type": "warded.negotiation",
  "spec": "warded/0.4",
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
| `spec` | yes | exactly `"warded/0.4"` |
| `nonce` | yes | `b64url` decoding to 16–64 bytes, chosen at random (≥ 128 bits of entropy), so that two negotiations with otherwise identical genesis content get distinct identifiers |
| `created_at` | yes | `timestamp`. A declaration, not verified. |
| `title` | yes | string, 1–256 bytes |
| `intent` | no | string, 1–4096 bytes. Human-readable purpose. |
| `founders` | yes | array of 1–32 actor identifiers (RFC-0002). Uniqueness is checked in step N2, key validity in N3. |
| `admission` | yes | object with exactly one member `policy`: string matching `^[a-z][a-z0-9-]{0,62}$`. Only `"member-invite"` is supported. The pattern is checked in step N1, the supported value in step N5. |
| `origin` | no | array of 1–16 unique `hashref`: `agreement_id` values of agreements this negotiation starts from, **for provenance only**. Verifiers never resolve them. They have one effect: a proposal of an agreement listed here is inert (`E_ORIGIN_PROPOSED`, §9.7). |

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
  "spec": "warded/0.4",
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
| `spec` | yes | exactly `"warded/0.4"` |
| `negotiation_id` | yes | `hashref`; must equal the bundle's `negotiation_id` (step V2) |
| `actor` | yes | actor identifier. The actor making the statement; in `warded/0.4` also the signer (§6.3). |
| `kind` | yes | exactly one of `"join"`, `"propose"`, `"invite"`, `"reject"`, `"withdraw"` |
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
| `invite` | `invitee` | yes | actor identifier; an `invite` whose `invitee` equals its `actor` is schema-valid but inert `E_SELF_INVITE` (G2, decision D1) |
| `invite` | `proposal` | yes | event reference to the proposal the invitee is invited to consider |
| `reject` | `proposal` | yes | event reference to the rejected proposal |
| `reject` | `reason` | no | string, 1–1024 bytes, not interpreted (NEG-011). It SHOULD be a `hashref` of private text, or short neutral text (AN-008). |
| `withdraw` | `proposal` | yes | event reference to the withdrawn proposal |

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
  irrevocable; a `warded/0.4` mechanism to withdraw consent does not exist.

### 6.3 Envelope and signature

An event is a signed envelope with exactly the members `payload` and
`signature`, with the syntax of RFC-0004 §6.2: `signature` has exactly
`alg` (`^[A-Za-z0-9-]{1,32}$`, only `"Ed25519"` supported), `key` (actor
identifier) and `value` (`^[A-Za-z0-9_-]{1,128}$`).

The signature is computed over `M("warded/v1/negotiation-event", payload)`
(RFC-0006 §6.2). In `warded/0.4`, `signature.key` MUST equal
`payload.actor`. There is no `authority` member: an agent cannot sign
negotiation events on behalf of a principal (decision D5). Agents act for
principals only through RFC-0004 delegated consent.

### 6.4 Identifier

```
event_id = hashref("warded/v1/negotiation-event-id", payload)    (RFC-0006 §5)
```

The identifier covers the payload, not the signature. Because an
`event_id` commits to `prev`, the graph cannot contain a cycle (that would
require a SHA-256 preimage). No cycle check is specified.

### 6.5 Reserved kind names

The kind names `declare-conflict` and `resolve` are reserved for the
conflict work of M4. Under `warded/0.4` they are unknown kinds (`E_SCHEMA`
at V1), like any other value outside the list of §6.1. A later
specification MUST NOT give them another meaning.

## 7. Negotiation bundle

### 7.1 Object

```json
{
  "type": "warded.negotiation-bundle",
  "spec": "warded/0.4",
  "negotiation": { …genesis… },
  "events": [ …signed event envelopes… ],
  "agreements": [ …RFC-0004 bundles… ]
}
```

| Member | Req. | Rule |
|---|---|---|
| `type` | yes | exactly `"warded.negotiation-bundle"` |
| `spec` | yes | string; see step B1 |
| `negotiation` | yes | object (validated in steps N1–N5) |
| `events` | yes | array of 0–256 values (each validated in steps V1–V8) |
| `agreements` | no | array of 0–16 values (each checked in steps O1–O3; RFC-0004 bundles). Absent is equivalent to `[]`. |

A negotiation bundle is a transport container: it is not signed and has no
identifier. The order of `events` and `agreements` affects only which error
or note is reported first; it never changes any other field of the result
(§13).

A draft agreement travels as an RFC-0004 bundle with `consents: []`. As
consents arrive they are added to that bundle; its `version_id` does not
change.

### 7.2 Assembly

Assembly is outside the validation algorithm. Assemblers:

- MUST NOT include two events with the same `event_id` (V4). Because
  `event_id` covers the payload and not the signature (§6.4), copies of one
  event can differ in their signature bytes (a mangled `alg` or `value`, or,
  from a malicious signer, another valid signature). When deduplicating, an
  assembler MUST keep a copy whose signature verifies under Ed25519 if it
  holds one, and MUST NOT discard an `event_id` because one of its copies
  is defective;
- MUST NOT include two elements of `agreements` with the same `version_id`
  (O2). When combining bundles for one version, they follow RFC-0004 §7 (at
  most one consent per participant, statuses deduplicated by `status_id`);
- SHOULD include only events whose signature they have verified, and only
  events closed under `prev` (every ancestor present);
- SHOULD include an embedded bundle for every candidate, and SHOULD NOT
  include an embedded bundle that no admitted `propose` names.

Clients that sign events:

- MUST NOT cite an unverified, unresolved or inert event in `prev`;
- MUST cite in `prev` (directly or through ancestors) every event their
  body references (`invite`, `counters`, `proposal`). Otherwise their own
  event is inert (G2); body references never affect resolution or
  `E_EVENT_MISSING`;
- MUST NOT cite in `prev`, or reference in their body, an event that is,
  or has among its ancestors, an admitted `propose` whose embedded bundle
  (an element `a` with `vid(a)` equal to its `agreement`) they do not hold.
  A proposal whose content was never published therefore has no honest
  descendants (§17, withholding agreement content).

### 7.3 Nesting depth

The schemas of RFC-0004 and RFC-0003 are closed, so a VALID or
schema-conforming `warded/0.4` RFC-0004 bundle has depth at most 5
(bundle → `delegations` → envelope → payload → `validity`, `actions` or
another inner array or object; likewise for `revocations` and `consents`).
Embedded in `agreements`, it reaches depth at most 7 in the negotiation
bundle. Events reach depth 5 (bundle → `events` → envelope → `payload` →
`prev`) and the genesis depth 3. Every legal negotiation bundle is
therefore far below the 32 levels of RFC-0006 §2.1, and the embedded bundle,
re-serialized alone, is verified with the same limits as a standalone
bundle. An element of `agreements` whose own depth exceeds 30 makes the
negotiation bundle INVALID (`E_DEPTH`, P1), even if, verified alone, it
would be INDETERMINATE: for example a bundle with another `spec`, which
RFC-0004 halts at B1 without inspecting its other members. Every
schema-conforming `warded/0.4` bundle has depth at most 5 and is
unaffected. Vectors check the deepest legal embedded bundle and an embedded
`warded/0.5` element of depth 31 (§20).

## 8. Event predicates

The algorithm classifies each element of `events` with exactly four
predicates, each building on the previous one:

| Predicate | Definition | Set at | Used by |
|---|---|---|---|
| **well-formed** | passed V1–V5 | V5 | O3 |
| **usable** | well-formed, and its signature verified | V8 | G1 |
| **resolved** | usable, and every `prev` entry is the `event_id` of a resolved event | G1 | G1, G2, Z1 |
| **admitted** | resolved, and passes the admission checks of its kind | G2 | G2, O4, Z1–Z4 |

A resolved event that is not admitted is **inert**, with the code of the
first admission check it fails.

If the algorithm reaches G1, every element passed V1–V5 (a failure there is
INVALID and stops the algorithm), so every element is well-formed, and
each is either usable or was noted `E_UNSUPPORTED_ALG` at V6. The elements
then fall into exactly one of four classes: **unusable** (noted at V6),
**unresolved** (usable, not resolved), **admitted**, **inert**.

`Anc(e)`, for a resolved event `e`, is the set of events reachable from `e`
by following `prev` one or more times. It excludes `e` itself, and every
event in it is resolved. `Anc(e)` is computed over `prev` regardless of
admission: events reachable only through an inert event are still in
`Anc(e)`. "An admitted X in `Anc(e)`" means an event of kind X in `Anc(e)`
that is admitted; an inert event itself never satisfies it.

`Member(a, e)` holds if and only if an admitted `join` with `actor = a` is
in `Anc(e)`.

## 9. Validation algorithm

### 9.1 Inputs, outputs and terms

`VerifyNegotiation(bytes, at)` takes the negotiation bundle as raw bytes
and a verification time `at`, a string. The usage rule of RFC-0004 §8.1
applies unchanged: if `at` is not a valid `timestamp`, the verifier MUST NOT
run the algorithm and MUST NOT produce a result object. A verifier MUST NOT
read a clock, a network or any state other than these inputs.

"**Fail X**", "**Note X**" and "**Halt X**" have the meaning of RFC-0004
§8.1: fail sets `invalid = X` and stops; note appends `X` to
`indeterminate` and continues; halt appends `X` and stops. "**Inert X**"
marks one event inert with code `X`; it is not a note, has no effect on the
verdict, and the algorithm continues.

The steps run in this order: P1, B1–B2, N1–N5, V1–V8 for each event, G1,
G2, O1–O3 for each embedded bundle, O4, Z1–Z4.

Only step O4 reads `at`, and only through the embedded RFC-0004 runs
(RFC-0004 steps C15 and R4). Therefore the outer verdict, `error`,
`negotiation_id`, `members`, `heads`, `inert`, `ignored_agreements`, and
every candidate member except `status` and `result` depend only on the
bytes. `state` depends on `at` through the statuses.

### 9.2 Parsing

- **P1.** Apply the `warded-json-v1` checks (RFC-0006 §2.1) to the whole
  input. On failure, fail with the reported code (`E_SIZE`, `E_UTF8`,
  `E_JSON`, `E_STRING`, `E_NUMBER`, `E_DUPLICATE_KEY` or `E_DEPTH`).

### 9.3 Bundle

- **B1.** The value is an object with a member `spec` whose value is a
  string; otherwise fail `E_SCHEMA`. If `spec` is not `"warded/0.4"`, halt
  `E_UNSUPPORTED_SPEC`.
- **B2.** The bundle satisfies §7.1: exactly the listed members, with every
  required member present; `type` is `"warded.negotiation-bundle"`;
  `negotiation` is an object; `events` is an array of at most 256 elements;
  `agreements`, if present, is an array of at most 16 elements. Otherwise
  fail `E_SCHEMA`. The elements are checked in V1 and O1.

### 9.4 Genesis

- **N1.** The genesis satisfies every rule of §5.1 except founder
  uniqueness (N2), founder key validity (N3) and the supported policy value
  (N5). Identifier rules 1–4 of RFC-0002 §3 apply to `founders`. Otherwise
  fail `E_SCHEMA`.
- **N2.** The `founders` values are unique; otherwise fail
  `E_DUPLICATE_PARTICIPANT`.
- **N3.** For each founder in array order, its key satisfies RFC-0002 §3
  rules 5–6; otherwise fail `E_KEY`.
- **N4.** Compute `negotiation_id` (§5.2).
- **N5.** If `admission.policy` is not `"member-invite"`, halt
  `E_UNSUPPORTED_ADMISSION_POLICY`. (The policy decides which events are
  admitted; a verifier that does not know it cannot evaluate anything, so it
  halts rather than notes, unlike RFC-0004 A8.)

### 9.5 Events

For each element `e` of `events`, in array order:

- **V1.** `e` satisfies §6.3 (envelope, including the syntax of `alg`,
  `key` and `value`, and identifier rules 1–4 of RFC-0002 §3 for
  `signature.key`), and its `payload` satisfies §6.1 and, for its `kind`,
  §6.2: `type`, `spec` equal to `"warded/0.4"`, `negotiation_id` a
  `hashref`, `actor` (rules 1–4), `kind` one of the five values, `prev` an
  array of at most 16 `hashref` values in strictly ascending byte order,
  `signed_at` a `timestamp`, exactly the members of its kind with their
  types and lengths, `invitee` satisfying rules 1–4, no other
  member. Otherwise fail `E_SCHEMA`. An unknown or reserved kind (§6.5) is
  `E_SCHEMA`.
- **V2.** `payload.negotiation_id` equals `negotiation_id`; otherwise fail
  `E_WRONG_NEGOTIATION`.
- **V3.** `payload.actor`, then `payload.invitee` if present, satisfy
  RFC-0002 §3 rules 5–6; otherwise fail `E_KEY`.
- **V4.** Compute `event_id` (§6.4). If an earlier element of `events` has
  the same `event_id`, fail `E_DUPLICATE_EVENT`. Because the steps run per
  element in array order, a copy with defective signature bytes that comes
  first fails with its own code (V5, V7 or V8) before V4 reaches the later
  copy; one that comes after an earlier copy fails at V4. A first copy that
  is only noted at V6 does not stop the run, so the later copy fails at V4.
- **V5.** `signature.key` equals `payload.actor`; otherwise fail
  `E_SIGNER_MISMATCH`. `e` is now well-formed.
- **V6.** If `signature.alg` is not `"Ed25519"`, note `E_UNSUPPORTED_ALG`,
  mark `e` unusable, and continue with the next element (V7–V8 are skipped).
- **V7.** `signature.value` passes RFC-0006 §6.4 steps 1–4; otherwise fail
  `E_SIGNATURE_ENCODING`.
- **V8.** The signature verifies (RFC-0006 §6.4 step 5) under the key of
  `payload.actor` (validated in V3) over `M("warded/v1/negotiation-event",
  payload)`; otherwise fail `E_SIGNATURE`. On success, mark `e` usable.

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
  itself (as RFC-0004 C10 does for unusable links).

### 9.7 Admission (G2)

- **G2.** For each resolved event `e`, decide whether it is admitted, by
  the first failing check below for its kind. A check that fails makes `e`
  inert with the code shown. If no check fails, `e` is admitted.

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
     otherwise inert `E_ORIGIN_PROPOSED` (§12.4).

  Each check depends only on `e` and on the admission of events in
  `Anc(e)`. The recursion is well-founded over the acyclic graph, and any
  order that processes parents before children (for example Kahn's
  algorithm over resolved events) gives the same result.

  This is the whole `member-invite` policy: any member may propose,
  invite, reject; a proposer may withdraw its own proposal; an actor who
  is not a founder becomes a member only through its own signed `join`
  citing an invitation addressed to it. Duplicate joins by the same actor
  are admitted and have no further effect.

  An inert event has no effect on its descendants unless they reference it
  in their body (decision D1). `Anc(e)` is computed over `prev` regardless
  of admission (§8): events reachable only through an inert event are still
  in `Anc(e)`, and an inert event itself never satisfies "an admitted X in
  `Anc(e)`". For example, if `J` is Charlie's admitted `join`, `X` an inert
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
  well-formed `propose` element of `events` (admitted, inert, unresolved
  or unusable); otherwise fail `E_UNREFERENCED_AGREEMENT`.

Then:

- **O4.** The **candidates** are the distinct `version_id` values `V` named
  by the `agreement` member of at least one **admitted** `propose`, in
  ascending order. For each candidate `V`:
  - if an element `a` with `vid(a) = V` exists: `result(V) =` the RFC-0004
    result object of `Verify(JCS(a), at)`, that is, the RFC-0004 §8
    algorithm run on the canonical bytes of `a` (RFC-0006 §3) at the same
    `at`;
  - otherwise: note `E_PROPOSAL_CONTENT_MISSING`, and `result(V) = null`.

  An element whose `vid` is not a candidate (it is named only by proposes
  that are not admitted) passed O1–O3 and is **ignored**: it is not
  verified, and its `vid` is listed in `ignored_agreements` (Z1), so that
  bytes riding along in the record are visible (§17, consent smuggling).
  Admission is fixed by hashes (G2), so adding events never moves a `vid`
  from the candidates to `ignored_agreements`; it can only move one the
  other way.

`JCS(a)` yields the same parsed value as `a`, and its length does not exceed
the length of `a`'s original bytes, so the embedded run gives exactly the
result that verifying `a`'s original bytes alone would give. Implementations
MAY run RFC-0004 on the original substring instead, or on the parsed value,
provided the result is identical. The embedded run is independent: its
notes and failures are not outer notes or failures.

### 9.9 Summary

These steps never fail and add no notes.

- **Z1.** `members`: the actors of admitted `join` events, sorted.
  `heads`: the `event_id`s of resolved events that no resolved event cites
  in `prev`, sorted. `inert`: one object `{"event": event_id, "code":
  code}` per inert event, sorted by `event_id`. `ignored_agreements`: the
  `vid`s of the elements of `agreements` that are not candidates (§9.8),
  sorted.
- **Z2.** One candidate object per candidate, sorted by `version_id`
  (§10.1).
- **Z3.** The `status` of each candidate (§10.2).
- **Z4.** The negotiation `state` (§10.3).

### 9.10 Verdict

- If `invalid` is set: verdict **INVALID**.
- Else if `indeterminate` is non-empty: verdict **INDETERMINATE**. The
  possible reasons are `E_UNSUPPORTED_SPEC` (B1, halt),
  `E_UNSUPPORTED_ADMISSION_POLICY` (N5, halt), `E_UNSUPPORTED_ALG` (V6),
  `E_EVENT_MISSING` (G1) and `E_PROPOSAL_CONTENT_MISSING` (O4).
- Else: verdict **VALID**.

Inert events and the embedded results never affect the verdict.

## 10. Candidates and negotiation state

### 10.1 Candidate object

```json
{
  "version_id": "sha256:…V2…",
  "agreement_id": "sha256:…V2…",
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
| `agreement_id` | `result.agreement_id` if `result` is not `null`, else `null`. (For a version-1 agreement it equals `V`; it is `null` whenever RFC-0004 did not compute it, for example on an INVALID or halted inner run.) |
| `proposals` | the `event_id`s of `P(V)`, sorted (never empty) |
| `proposers` | the `actor`s of `P(V)`, sorted |
| `counters` | the `counters` values present in `P(V)`, sorted (each names an admitted proposal, G2) |
| `participants` | if an element `a` with `vid(a) = V` exists and `a.agreement` passes RFC-0004 steps A1–A5 (checked on `a.agreement` alone): the `participants[].actor` values of `a.agreement`, in agreement order. Otherwise `null`. |
| `unadmitted` | if `participants` is not `null`: the participants that are not in `members`, in agreement order (possibly `[]`). Otherwise `null`. |
| `rejected_by` | the `actor`s of admitted `reject` events whose `proposal` is in `proposals`, sorted |
| `withdrawn` | `true` if every event in `P(V)` is the `proposal` of at least one admitted `withdraw`; otherwise `false` |
| `status` | §10.2 |
| `result` | the RFC-0004 result object of §9.8 (exactly the keys of RFC-0004 §9.3; an implementation MAY include `detail`, which conformance ignores), or `null` |

Steps A1–A5 check the agreement object only (its schema, including `spec`
equal to `"warded/0.4"`, unique participants, participant keys, commitment
authors, validity order). They depend only on the bytes of `a.agreement`,
which `V` fixes by hash (O1), and not on the bundle `spec`, the consents,
the delegations, the statuses or `at`. `participants` is therefore
independent of the inner verdict: a candidate whose bundle is INVALID (for
example after a retroactive revocation, or because someone added a junk
consent, RFC-0004 §13) or halted at B1 or A6 still reports the
participants of its agreement, so a participant's recorded rejection is
never hidden (§10.2 rule 4). `participants` is `null` only when the content
is absent or the agreement object itself fails A1–A5, in which case the
inner result cannot be VALID either. Whenever `result.verdict` is `"VALID"`, A1–A5
passed, so `participants` is not `null`.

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
candidate, because rule 5 has no condition.

**ACCEPTED dominates rejections and withdrawals.** Consents, not events,
create agreements, and RFC-0004 consents are irrevocable. Negotiation
events never order, filter or retract consents: if every participant
consented, the agreement exists, whatever was rejected or withdrawn
concurrently. Therefore:

- a proposer that may want to withdraw SHOULD give its own consent last,
  since a withdrawal cannot undo the agreement once every consent exists;
- a participant that rejects a proposal SHOULD NOT consent to it;
- a candidate whose `result` becomes INVALID or INDETERMINATE (for example
  after a delegation revocation, RFC-0003 §11.3) leaves ACCEPTED and becomes
  WITHDRAWN, REJECTED or PENDING by the rules above. Because `participants`
  is read from the agreement bytes (§10.1), whether a participant's
  rejection makes the candidate REJECTED never depends on the consents,
  delegations or statuses of its bundle.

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
(§17, withholding).

## 11. Verification result

### 11.1 Definitions

**VALID**: the negotiation bundle is well-formed; every event is
authenticated by its actor's own key over its exact canonical payload;
every event's ancestry is present (the event set is closed under `prev`);
every candidate's agreement bundle is present and was verified by RFC-0004
(its result, whatever it is, is reported in the candidate); every other
embedded bundle is listed in `ignored_agreements` and was not verified;
nothing outside the embedded bundles was unsupported. *VALID establishes,
from the bundle alone, that the recorded events were made by the stated
actors, with the stated causal links, and that the derived members,
candidates and statuses are as reported.*

**INVALID**: the bundle bytes are defective: malformed or
non-canonicalizable input, a schema violation (including one in a signed
event), a duplicate founder, event or embedded agreement, an event of
another negotiation, a bad key or signature, or an embedded agreement that
no event proposes. INVALID depends only on the bytes and is permanent for
these bytes: no other `at` changes it. Adding or removing events or
agreements yields a different bundle, which may be VALID (for example,
adding a `propose` naming an unreferenced agreement, or dropping a badly
signed event). As in RFC-0004 §9.1, INVALID is a judgement on the bundle,
not on the negotiation.

**INDETERMINATE**: no defect was found in what could be checked, but the
record cannot be fully evaluated: an unsupported `spec`, admission policy or
signature algorithm, an event whose parent is absent, or a candidate whose
agreement bundle is absent. A bundle with more events or agreements may
reach VALID. A halt stops checking early, so INDETERMINATE does not assert
the absence of defects.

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
  agreements or restrictions. Conflicts are M4; every result carries
  `"conflict_check": "unsupported"`.
- It does **not** grant authority (NEG-001). Admission gives a voice in the
  record, not the power to commit anyone. A resource server still applies
  its own access control.
- It does **not** verify any time. `created_at` and `signed_at` are
  declarations; every result carries `"time": "declared"` (AN-007). Only
  the embedded RFC-0004 runs use `at`.
- It does **not** mean no identity key was compromised:
  `"key_revocation": "unsupported"` (M2b, NEG-010).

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
  "key_revocation": "unsupported",
  "conflict_check": "unsupported",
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
| `members`, `heads`, `inert`, `ignored_agreements`, `candidates` | computed (possibly `[]`) | `null` | `null` | computed (possibly `[]`) |
| `key_revocation` | `"unsupported"` | `"unsupported"` | `"unsupported"` | `"unsupported"` |
| `conflict_check` | `"unsupported"` | `"unsupported"` | `"unsupported"` | `"unsupported"` |
| `time` | `"declared"` | `"declared"` | `"declared"` | `"declared"` |

A non-halted INDETERMINATE run computes every field, over the resolved
events and the agreements present.

**Order of notes.** Notes are appended in step order: V6 notes in `events`
array order, then G1 notes in `events` array order, then O4 notes in
candidate (`version_id`) order. `error` is the first. Halts occur before
any note can exist.

An implementation MAY add a non-normative human-readable `detail` string to
the result object and to each non-null candidate `result`. Conformance
compares the parsed result with exactly the key set above (plus the
optional top-level `detail`, which is ignored), every field exactly, arrays
in order. Each `inert` element has exactly the keys `event` and `code`.
Each candidate object has exactly the keys of §10.1 (no `detail`). Each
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
negotiation adds four things:

- **provenance**: who proposed, countered, invited, rejected and withdrew;
- **admission evidence**: each participant's own `join`, bound to an
  invite, which is bound to a proposal and through it to the exact agreement
  bytes;
- **attribution**: ACCEPTED (every participant admitted here) versus
  UNATTRIBUTED;
- **disagreement records**: `rejected_by`, REJECTED and NO_AGREEMENT
  (NEG-011).

The link runs from the negotiation to the agreement only. The agreement
carries no reference to the negotiation, so the agreement's identifier,
consents and lifecycle are unaffected by it. An agreement MAY list
agreements in `origin` (RFC-0004 §10), with no effect on verification.

### 12.2 Partial and multiple outcomes

Only unanimous RFC-0004 consent to a proposed version binds (decision D2).
A **partial agreement** is an independent agreement among a subset of the
members, produced by its own proposal: for example AGR-002 among Alice, Bob
and Charlie, and AGR-003 among Alice and Bob only, in the same negotiation.
Several candidates can be ACCEPTED at once (multiple agreements), and some
can be ACCEPTED while others are REJECTED. "X only if Y" between two
agreements needs explicit dependencies (M4).

### 12.3 Mapping to the handoff model

| Handoff (§7.4, §8) | `warded/0.4` |
|---|---|
| Outcome AUTONOMOUS_COOPERATION, MULTI_AGREEMENT | one or several ACCEPTED candidates |
| Outcome PARTIAL_AGREEMENT | an ACCEPTED candidate whose participants are a subset of the members (§12.2) |
| Outcome NO_AGREEMENT | state NO_AGREEMENT |
| Outcome DISAGREEMENT_RECORDED | admitted `reject` events (`rejected_by`, REJECTED) |
| Outcome AGREEMENT_AMENDMENT | deferred (M4, §18) |
| Outcomes OPERATIONAL_DECISION, TEMPORARY_COMPROMISE, COOPERATION_SUSPENSION / EXIT / TERMINATION | deferred (lifecycle, §18) |
| Response ACCEPT | an RFC-0004 consent (no event) |
| Responses REJECT, COUNTER_PROPOSE, WITHDRAW | `reject`; `propose` with `counters`; `withdraw` |
| Negotiation states OPEN; PROPOSAL_SUBMITTED, UNDER_DISCUSSION, COUNTER_PROPOSAL, OUTCOME_PROPOSED, CONSENT_PENDING; PARTIALLY_RESOLVED; RESOLVED; NO_AGREEMENT | OPEN; UNDER_DISCUSSION; PARTIALLY_RESOLVED; RESOLVED; NO_AGREEMENT |
| Negotiation states WITHDRAWN, EXPIRED | none in M3 (decision D6) |
| Agreement states DRAFT, PROPOSED | candidate PENDING with inner `state: "PROPOSED"` |
| Agreement state ACCEPTED | inner verdict VALID (status ACCEPTED or UNATTRIBUTED) |
| Agreement states ACTIVE, SUSPENDED, TERMINATED, EXPIRED | inner `window` reports the declared validity only; lifecycle events are deferred |

### 12.4 "AGR-001 unchanged"

The handoff §12 MVP requires that the agreement the negotiation starts from
(`AGR-001`) is unchanged. In `warded/0.4`:

1. No event kind can target an existing agreement. A `propose` only names a
   `version_id`; there is no amend, revoke, supersede or replace event.
2. A `propose` naming an agreement listed in `genesis.origin` is inert
   (`E_ORIGIN_PROPOSED`), so `AGR-001` can never become a candidate, hence
   never ACCEPTED, in a negotiation that declares it as origin. The check
   compares a `version_id` (the proposed `agreement`) with `agreement_id`
   values (`origin`). This is sound in `warded/0.4` only because the two are
   equal for version 1 and every other version halts at RFC-0004 A6 (item
   4). When amendments lift A6 (M4, §18), a version 2 of `AGR-001` has
   another `version_id` and would pass this check; M4 MUST therefore compare
   the candidate's `agreement_id`, derived from the agreement bytes, with
   `origin`.
3. Content addressing cannot prove that a version is new. Any VALID bundle
   the negotiation does not declare as origin can be proposed and, if every
   participant joined, attributed as ACCEPTED. **Attribution means
   "proposed and admitted here", not "first created here"** (decision D4).
4. A version 2 of `AGR-001` (an amendment) halts at RFC-0004 A6 inside its
   own candidate result: amendments do not exist in `warded/0.4`.
5. `AGR-001`'s own bundle, verified alone at the same `at`, gives the same
   result before and after the negotiation; a required vector checks this
   (§20).

## 13. Concurrency

There is no total order, sequencer or lock (handoff Q7). The result is a
pure function of the **set** of events and agreements: permuting `events`
or `agreements` changes at most `error`, and only when an INVALID bundle has
several defects and the first one in array order is reported. Notes cannot
cause such a change: they are ordered by step (§11.3), and all notes of one
step carry the same code (V6 `E_UNSUPPORTED_ALG`, G1 `E_EVENT_MISSING`, O4
`E_PROPOSAL_CONTENT_MISSING`), so the first note's code does not depend on
array order. Permutation twins (§20) check this.

- Concurrent proposals coexist as distinct candidates. The same version
  proposed twice is one candidate.
- Equivocation (contradictory events by one member, such as a `reject`
  and a consent, or two proposals on concurrent branches) is recorded, not
  punished. With no negative or "latest" rules, an event has no effect
  beyond what it says.
- A subset of events closed under `prev`, together with exactly the
  embedded bundles named by a `propose` in that subset, verifies on its
  own. Removing an ancestor yields INDETERMINATE (`E_EVENT_MISSING`)
  provided every embedded bundle kept is still named by a remaining
  `propose`; otherwise O3 fails (`E_UNREFERENCED_AGREEMENT`).
- Two holders compare `heads` (and the candidate `result`s) to check whether
  they hold the same record.

## 14. Admission (handoff Decision B)

| Decision B requirement | Mechanism |
|---|---|
| 1. Verifiable identity under the applicable profile | `did:key` actor and invitee identifiers, rules 1–6 (V1, V3) |
| 2. Explicit invitation | an admitted `invite` from a member, naming the invitee (G2) |
| 3. Understand the proposed role and commitments | the invite names a proposal, which commits by hash to the exact agreement bytes, including the invitee's role and commitments; the invitee's own consent to that exact version proves acceptance of them (NEG-009) |
| 4. Accept participation explicitly | the invitee's own self-signed `join`, with the invite in its causal past (G2) |
| 5. Satisfy the applicable admission policy | `member-invite` (G2), with unsupported policies halting (N5) |

Founders need their own `join` too. Admission is per negotiation, not per
candidate: an actor invited for one proposal is a member for all of them,
and a candidate counts every participant with an admitted `join` anywhere
in the set (decision D4). The invite shows how an actor entered the
negotiation; what it accepted is shown by its RFC-0004 consent to an exact
version. A stricter per-version binding is a candidate for M4 (ADR-0007).

Admission gives voice, never authority (NEG-001), and no veto outside one's
own agreements (NEG-007).

## 15. Error codes

Verdict codes (`error`):

| Code | Class | Step |
|---|---|---|
| `E_SIZE`, `E_UTF8`, `E_JSON`, `E_STRING`, `E_NUMBER`, `E_DUPLICATE_KEY`, `E_DEPTH` | INVALID | P1 |
| `E_SCHEMA` | INVALID | B1, B2, N1, V1, O1 |
| `E_DUPLICATE_PARTICIPANT` | INVALID | N2 |
| `E_KEY` | INVALID | N3, V3 |
| `E_WRONG_NEGOTIATION` | INVALID | V2 |
| `E_DUPLICATE_EVENT` | INVALID | V4 |
| `E_SIGNER_MISMATCH` | INVALID | V5 |
| `E_SIGNATURE_ENCODING` | INVALID | V7 |
| `E_SIGNATURE` | INVALID | V8 |
| `E_DUPLICATE_AGREEMENT` | INVALID | O2 |
| `E_UNREFERENCED_AGREEMENT` | INVALID | O3 |
| `E_UNSUPPORTED_SPEC` | INDETERMINATE (halt) | B1 |
| `E_UNSUPPORTED_ADMISSION_POLICY` | INDETERMINATE (halt) | N5 |
| `E_UNSUPPORTED_ALG` | INDETERMINATE | V6 |
| `E_EVENT_MISSING` | INDETERMINATE | G1 |
| `E_PROPOSAL_CONTENT_MISSING` | INDETERMINATE | O4 |

Inert codes (`inert[].code`, never `error`):

| Code | Kind | Meaning |
|---|---|---|
| `E_NOT_INVITED` | `join` | a founder's join carries an invite, or a non-founder's join does not cite an admitted invite addressed to it in its causal past |
| `E_NOT_MEMBER` | `propose`, `invite`, `reject`, `withdraw` | the actor has no admitted join in the event's causal past |
| `E_CAUSALITY` | `propose`, `invite`, `reject`, `withdraw` | a body reference does not name an admitted proposal in the event's causal past |
| `E_SELF_INVITE` | `invite` | the invitee is the actor itself |
| `E_NOT_PROPOSER` | `withdraw` | the actor did not make the withdrawn proposal |
| `E_ORIGIN_PROPOSED` | `propose` | the proposed agreement is listed in `genesis.origin` |

`E_DUPLICATE_PARTICIPANT` is reused at N2 for a duplicate entry of
`genesis.founders`, although founders are not participants (§5.3); in
RFC-0004 §11 it names a duplicate `participants[].actor` (A2). The outer
code always refers to founders, an inner one always to participants.

Codes inside `candidates[].result` are RFC-0004 §11 codes and belong to that
embedded result only. New codes are unprefixed, in the style of RFC-0004.

## 16. Invariants covered

| Invariant | How it is enforced | Where |
|---|---|---|
| AN-001 independence | A candidate is an RFC-0004 agreement verified standalone, unchanged by the negotiation; `origin` is provenance only; the agreement carries no back-reference | §9.8, §12.1 |
| AN-002 explicit dependencies | Nothing creates an implicit dependency: no inheritance from origin or from the negotiation. Declared dependencies are M4 | §12.1, §18 |
| AN-003 new participants consent | A newcomer becomes a member only by its own `join`; it is bound only by its own RFC-0004 consent (RFC-0004 R2) | G2, §14 |
| AN-004 affected actors consent | Every participant of a candidate must consent (RFC-0004 unanimous rule); no event can change an existing agreement | §12.4 |
| AN-005 conflicts need explicit resolution | Not decided in M3: no rule resolves anything; `conflict_check: "unsupported"` in every result | §11.2, §18 |
| AN-006 immutable versions | Proposals name a `version_id`; events are content-addressed, signed over canonical payloads, `prev` sorted | §6, V4 |
| AN-007 declarations vs facts | `created_at`, `signed_at` are never read; `time: "declared"` in every result | §4, §11.2 |
| AN-008 privacy | Reasons SHOULD be digests; an agreement is provable without the transcript; the record is visible to every holder | §6.2, §17 |
| NEG-001 negotiation grants no authority | Events carry no authority; admission is voice only; outer VALID is not acceptance | §11.2, §14 |
| NEG-002 participation is not consent | Listing as founder, invite and join are never consent; only RFC-0004 consents count | §5.3, §6.2 |
| NEG-003 no commitment without authority | Unchanged RFC-0004 C6–C15 inside each candidate; no delegated events (D5) | §6.3, §9.8 |
| NEG-004 own lifecycle | The embedded result equals the standalone result; the negotiation never changes it | §9.8, §12.1 |
| NEG-005 delegation cannot amplify | Unchanged RFC-0003 inside each candidate | §9.8 |
| NEG-006 no silent modification | No kind targets an existing agreement; origin agreements cannot be proposed (`E_ORIGIN_PROPOSED`); AGR-001 invariance vector | §12.4 |
| NEG-007 no automatic veto for the unaffected | Only a participant's rejection makes a candidate REJECTED, and a rejection never blocks consent (ACCEPTED dominates) | §10.2 |
| NEG-008 refusal does not invalidate unrelated agreements | Per-candidate results and statuses; inert events and inner results never change the verdict or other candidates | §3 P-d, §9.10 |
| NEG-009 signatures bound to exact versions | Event signatures over canonical payloads with a domain tag; join → invite → proposal → `version_id` hash chain | §6, §14 |
| NEG-010 explicit revocation freshness | `key_revocation: "unsupported"`; each candidate `result` carries RFC-0004 `delegation_revocation` and `authority` | §11.3 |
| NEG-011 disagreement is a valid outcome | `reject` events, REJECTED, NO_AGREEMENT, all in a VALID record | §10 |
| NEG-012 verifiable evidence provenance | Every event signed by its actor; causal links by hash; `heads` | §6, §9.9 |
| Security rule (§9): no circumvention through a new negotiation | A negotiation grants nothing; delegation scopes still apply inside each candidate; `conflict_check: "unsupported"` | §17 |

## 17. Security considerations

| Threat | Mitigation or explicit limit |
|---|---|
| **Withholding events** (presenting a subset to look RESOLVED or OPEN) | Not detectable offline. Every state is relative to the event set; `heads` lets holders compare sets; closure is deferred (decision D6). A withheld ancestor of a presented event yields INDETERMINATE (`E_EVENT_MISSING`), provided the embedded bundles kept are still named by a remaining `propose` (§13). |
| **Withholding agreement content** | A candidate without its bundle yields INDETERMINATE (`E_PROPOSAL_CONTENT_MISSING`); a bundle without some consents yields a PENDING candidate. Limit: any member can sign an admitted `propose` naming a `version_id` whose content it never publishes (or that has no preimage), and every bundle containing that proposal stays INDETERMINATE. Because clients never build on a proposal whose content they do not hold (§7.2), such a proposal has no honest descendants: an assembler restores a verifiable record by dropping it together with its descendants, all of which its author or other rule-breaking clients signed. Holders compare `heads`. |
| **Replay across negotiations** | An event names `negotiation_id`, which commits to the genesis nonce; a foreign event is INVALID (`E_WRONG_NEGOTIATION`). Distinct domain tags stop reuse of a signature as a consent, delegation or status. |
| **Replay within a negotiation** | A copied event has the same `event_id`: INVALID (`E_DUPLICATE_EVENT`) if inserted twice; assemblers deduplicate, keeping a copy whose signature verifies (§7.2). A duplicate join is idempotent. |
| **Forks and equivocation** | Recorded, not punished: no per-author chains, no negative rules, so contradictory events by one member have no effect beyond their content. An honest multi-device author cannot poison the record. |
| **Evading causal gates by choosing `prev`** | Every rule is positive (§3 P-b): citing fewer parents can only make one's own event inert or unresolved. The price: M3 cannot express "after X" or unanimous approval of admissions (deferred). |
| **Consent smuggling** (an agreement riding along unproposed) | O1–O3: every embedded element's `version_id` must be named by a well-formed `propose`, checked before and independently of any inner run, so an element that no event names is INVALID (`E_UNREFERENCED_AGREEMENT`) even when its inner run would halt (other `spec`, `version: 2`). Limit: a `propose` that is not admitted is enough for O3, so anyone, for example an outsider with a fresh key and an inert `propose`, can make arbitrary bytes (another `spec`, a version 2, forged consents) ride along in a VALID record, within the 16-element and 1 MiB limits. Such elements are never verified and never candidates; their `vid`s are listed in `ignored_agreements`, so they are visible. Only candidate bundles carry meaning: consumers MUST NOT extract or rely on an embedded bundle whose `vid` is not a candidate. |
| **Consent filtering or fabrication by the negotiation** | Impossible by construction: consents are never carried in events or selected by events; each candidate's own RFC-0004 bundle decides. The negotiation state can never contradict a standalone verification. |
| **Outsider spam** | Outsider events that verify are inert (`E_NOT_MEMBER`, or `E_NOT_INVITED` for a join) and the record stays VALID; at most 256 events; assemblers SHOULD drop such events. Outsider events that do not verify are covered by the next row. |
| **Poisoning with unverifiable or defective events** | Anyone, member or not, can make the record INDETERMINATE by adding an event with an unsupported `alg` (V6; no key is needed, so the event can name any actor, including a member) or an authentic event with a dangling `prev` (G1), and INVALID by adding an event with a bad signature or a signed event that violates the schema (§3 P-c). Never a false VALID. The only mitigation is assembler hygiene, as for RFC-0004 bundle poisoning: verify signatures, include only events closed under `prev`, and drop such elements (§7.2). Honest clients never cite them, so dropping them orphans no honest event. |
| **Member griefing with rule-breaking events** | Authentic, schema-conforming events that break a negotiation rule are inert per event (decision D1); descendants are affected only if their body references the inert event. A member can still produce INVALID with a signed event that violates the schema (row above). |
| **Bundle poisoning with defective bytes** | INVALID, as in RFC-0004 §13. Never a false VALID. An assembler can drop the defective element without orphaning honest events, because clients never cite unverified or inert events (§7.2). A mangled copy of an honest event (same `event_id`, defective signature) is dropped as a copy: the assembler keeps a verifying copy (§7.2), so the honest event survives. An embedded bundle can be poisoned in the same way (a junk consent, delegation or status, or a different bundle `spec`): its candidate `result` becomes INVALID or halted and an ACCEPTED candidate falls to PENDING, while the outer verdict stays VALID. "Never a false VALID" therefore holds for the outer verdict and for each inner result, not for every status. `participants` is read from the agreement bytes (§10.1), so poisoning never hides a recorded rejection. An inner INVALID with a code other than `E_REVOKED` signals a defective bundle to rebuild, not a failed agreement. |
| **Proposal hijacking** (front-running someone's draft) | Candidates are keyed by `version_id`: a hijacker only adds itself to `proposers`, cannot withdraw others' proposals (`E_NOT_PROPOSER`), and cannot make the record INVALID. It can, however, block the withdrawal of the candidate: a candidate is WITHDRAWN only when every proposal of it is withdrawn by its own proposer (next row). |
| **State pinning by members** | Members can keep the state from reaching RESOLVED or NO_AGREEMENT with events that follow the rules: (a) a VALID candidate with a participant who never joins stays UNATTRIBUTED, which is open-like and takes precedence over WITHDRAWN and REJECTED (§10.2); (b) a co-proposal of someone else's version keeps it from WITHDRAWN while the co-proposal stands; (c) a member can propose a draft whose other participants never join or reject, which only it can withdraw. Limit, by design: states are derived, relative to the event set and never terminal (decision D6). Consumers MUST base decisions on the per-candidate `status` and inner `result`, not on `state`. |
| **Clock games** | No rule reads `created_at` or `signed_at`; `time: "declared"`. Only embedded runs read `at`, exactly as standalone. |
| **Retroactive revocation** (handoff §12 step 12, §19) | Affects only the candidate whose bundle contains the revoking status: its `result` becomes INVALID (`E_REVOKED`) and its status leaves ACCEPTED (its `participants` and any participant's rejection are kept, §10.1). The verdict, the history and other candidates are unchanged (NEG-008). Self-signed consents are not revocable (RFC-0004 §9.2). |
| **Relabelling AGR-001 as an outcome** | A proposal of an agreement in `genesis.origin` is inert (`E_ORIGIN_PROPOSED`). Limits: an older VALID agreement not declared in origin can be re-proposed and attributed; attribution means "proposed and admitted here" (§12.4). The check compares `version_id` with `agreement_id` and must change when M4 introduces amendments (§12.4 item 2). |
| **Circumventing a restriction through a new negotiation** (handoff §9) | A negotiation grants no authority: every delegated consent inside a candidate is checked by RFC-0003 against the delegation's own caveats (for example a delegation scoped `agreements: [AGR-001]` used for AGR-002 is `E_SCOPE`). Restrictions that are not delegation caveats (conflicting agreements, policies) are not checked: `conflict_check: "unsupported"` (M4). |
| **Delegation over-grant** | Once a draft exists, its `agreement_id` (= `version_id`) is known, so a principal SHOULD scope a delegated consent to `agreements: [V]` rather than to `counterparties`, which is wider than least authority. A negotiation-scoped caveat comes with delegated events (decision D5). |
| **Unsigned genesis** | Listing as founder grants nothing (§5.3); a founder's `join` commits to the whole genesis; applications MUST display it first. |
| **Privacy** (AN-008) | The genesis, every event, every embedded agreement, delegation and status are visible to every holder of the bundle. Agreements remain provable without the transcript (extract the RFC-0004 bundle of a candidate; elements listed in `ignored_agreements` carry no meaning). Reject reasons SHOULD be digests. Selective disclosure is future work. |
| **Human display** | `title`, `intent` and `reason` are signed or hashed verbatim; applications SHOULD flag invisible, bidirectional and confusable characters (RFC-0004 §13). |
| **Denial of service** | 1 MiB input, at most 256 events with 16 parents each (at most 4096 edges; G1 is linear in them, and G2, which needs ancestor sets, is polynomial and small, at most about 256 × 4096 steps with a naive closure), 16 embedded bundles each bounded by RFC-0004, depth ≤ 7 for legal content (§7.3). |
| **Unsupported features** | Fail safe: another `spec` (B1), another admission policy (N5) or another `alg` (V6) yields INDETERMINATE; any unknown kind, member or shape is `E_SCHEMA`. Nothing unknown ever yields VALID or ACCEPTED. |
| **Misreading VALID** | VALID describes the record, not acceptance; `status` per candidate and the markers `conflict_check`, `time`, `key_revocation` are in every result (§11.2). |
| **Key compromise** | Undetectable (M2b); `key_revocation: "unsupported"`. |

## 18. Deferred items

Each needs a later `spec` value or its own ADR.

| Item | Milestone |
|---|---|
| Conflicts and dependencies (handoff EPIC 4, handoff §12 steps 10–11; Q8, Q9): kinds `declare-conflict` and `resolve` (names reserved, §6.5); `conflict_check` computed. The model is to be decided by the M4 ADR; candidate directions include a resolution modelled as a proposal whose agreement has the affected actors as participants, and declared dependencies as a new agreement member (such as `depends_on`) rather than a reuse of `origin` | M4 |
| Amendments (agreement `version` ≥ 2, AGREEMENT_AMENDMENT): lifting RFC-0004 A6 and adding a `base` link; the origin check of G2 then compares the candidate's `agreement_id` with `genesis.origin` instead of the proposed `version_id` (§12.4 item 2) | M4 |
| Delegated negotiation events: an `authority` member on events and a negotiation-scoped caveat in RFC-0003, with its own ADR (decision D5) | M3.1 / M4 |
| Closure, terminal states, a re-sealable attestation over `heads`, anchoring or registries for completeness (decision D6) | M4 or network phase |
| Leave, exit, expulsion, withdrawing an invite, rejoining; expiry of proposals, invites and negotiations; admission policies other than `member-invite` (unanimous invite, quorum, credential-gated), each a new `policy` value on which this verifier halts; per-version invite binding (decision D4, option B) | M4 |
| Lifecycle events (suspension, termination, exit) and the outcome types OPERATIONAL_DECISION, TEMPORARY_COMPROMISE, COOPERATION_* | Evidence and lifecycle (EPIC 5) |
| Time evidence and countersigned consent receipts, which would make delegated consents durable and expiry enforceable (Q11, Q12, ADR-0005) | Evidence work |
| Selective disclosure and private negotiations (AN-008) | Later |
| Per-author chains as explicit proof of equivocation (not needed without negative rules) | Later, if needed |
| Identity key rotation and recovery | M2b |
| Operations blocked after revocation (handoff §12 step 13): resource capabilities | M5 (ADR-0006) |
| Transport, gossip, mailboxes, gateway integration | Not in the protocol |

## 19. MVP walkthrough (handoff §12)

Actors: Alice, Agent A, Bob, Charlie. All objects carry `spec:
"warded/0.4"`.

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
10. **A conflict with another agreement is declared**: M4 (§18), through
    the reserved kinds.
11. **The affected actors approve or reject its resolution**: M4 (§18).
12. **Alice revokes a capability.** In variant (b), Alice revokes Agent A's
    delegation and her signed status is added to the `V2` bundle. The inner
    result becomes INVALID (`E_REVOKED`, RFC-0004 C14) and candidate `V2`
    becomes PENDING; the negotiation verdict stays VALID and the history
    and any other candidate (for example a self-signed AGR-003) are
    unchanged (NEG-008). In variant (a), AGR-002 is unaffected, which
    illustrates the RFC-0004 §9.2 durability guidance.
13. **Operations requiring that capability are blocked**: M5 (ADR-0006).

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
- standalone versus embedded equivalence for every embedded bundle,
  including the deepest legal `warded/0.4` bundle, and an embedded
  `warded/0.5` element of depth 31 that makes the negotiation bundle
  `E_DEPTH` (§7.3);
- one vector per verdict code and per inert code of §15, every candidate
  status, every negotiation state, the concurrency and status-precedence
  cases of §10.2 and §13, graph shapes (diamond, out-of-order array,
  dangling `prev`, unusable ancestor, honest descendant of an inert event,
  a member's event whose only parent is an inert outsider event on top of
  the member's join (§9.7), body reference to an inert event), an element
  listed in `ignored_agreements`, a participant's rejection kept REJECTED
  when its bundle is poisoned (§10.1), and every limit with one item past
  it;
- permutation twins: at least six of the vectors above repeated with
  shuffled `events` and `agreements` and identical expected results (§13),
  including twins of vectors with several notes, which pin the order of
  notes (§11.3).

## 21. Version history

`warded/0.4` is the first version of this document. It is introduced
together with the `warded/0.4` bump of RFC-0002, RFC-0003, RFC-0004 and
RFC-0006, whose schemas are unchanged apart from `spec` (RFC-0004 §14.1,
decision D3).
