# RFC-0004 — Agreements, Consent and Verification

| | |
|---|---|
| Status | Draft (normative for milestones M1 to M6, M2b and M2b.1; embedded unchanged by RFC-0005 and RFC-0007) |
| Protocol version | `warded/0.8` (pre-release; see §14 for changes from `warded/0.7`, `warded/0.6`, `warded/0.5`, `warded/0.4`, `warded/0.3`, `warded/0.2` and `warded/0.1`) |
| License | CC-BY-4.0 (see `spec/LICENSE`) |
| Related | RFC-0002 (identity, key events, witness checkpoints, key snapshots), RFC-0003 (delegation, revocation), RFC-0005 (negotiation, conflicts), RFC-0006 (canonical JSON, time, signatures), RFC-0007 (resource requests), ADR-0008 (amendments, dependencies, conflicts), ADR-0009 (identity rotation and recovery), ADR-0010 (resource requests), ADR-0011 (agreement continuity), ADR-0012 (witness checkpoints), ADR-0013 (key snapshots and supplied key history), `testvectors/README.md` |

Key words as in RFC 2119 / RFC 8174.

## 1. Scope

This document defines the smallest unit of verifiable cooperation: **one
version of an agreement between two or more actors, and the independent
consents of those actors to that exact version**, given either by the actor
itself or by a delegate holding verifiable, attenuated, revocable authority
from it. It defines how any party, with no server and no network, decides
whether such an agreement is accepted.

In scope: the agreement version object, the consent statement, the
verification bundle, identifier derivation, the validation algorithm, the
verification result (`VALID` / `INVALID` / `INDETERMINATE`) and error
codes. Since `warded/0.5` (M4) this includes **amendments**: versions 2 to
32 of an agreement, each naming its predecessor in `base` and carried with
the earlier versions in the bundle's `lineage`, so that every version of
one agreement shares one `agreement_id` (§5, §10.2); and two consented
declarations, **`depends_on`** (explicit functional dependencies, §10.3)
and **`resolves`** (the conflict an agreement declares it resolves, §10.4).
Since `warded/0.6` (M2b) an actor may be a rotatable **`did:warded`**
identity (RFC-0002): its key events travel in the bundle's `key_events`
(§7), are validated in steps K1–K9, and decide whether a signature made for
it counts (steps D9, S8 and C9a, RFC-0002 §7). The delegation and
revocation status objects carried in a bundle, and the VerifyChain
sub-procedure used by the algorithm, are defined in RFC-0003 (M2). Since
`warded/0.7` (M5) a delegation is either a consent delegation or a resource
delegation (RFC-0003 §4.1, §7.8). Both kinds are validated by the same
steps D1–D9 and can be revoked by the same statuses; only a consent
delegation can make a consent count (C13). Since `warded/0.8` (M6) an
agreement keeps its identity across a protocol version: a lineage element
may carry an earlier value of the **continuity set** (§4.1), so a version
made under the current version can amend one made under the previous one (a
**carry-forward**, §10.2) and keep its `agreement_id`. Also since
`warded/0.8` (M2b.1), a `did:warded` identity may designate witnesses in
its key events (RFC-0002 §5.10). A bundle carries their **witness
checkpoints** in `witness_checkpoints` (§7), validated in steps CP1–CP7,
and the consent of such a witnessed participant counts only while its key
state is fresh at the verification time (steps C9b and C15, RFC-0002 §7.6).
Also since `warded/0.8`, a verifier may supply key history that it holds
itself, key event logs and key snapshots (RFC-0002 §5.12, §6.6), beside the
bundle (§8.1). The key events of a participant then need not travel in
every bundle, and those that the verifier holds cannot be withheld from it.

Out of scope (later milestones): evaluation of dependencies, detection of
conflicts, supersession and currency ("which version is in force"), a
verifier input that requires an identity to be witnessed (deferred,
ADR-0012), standalone authority checks (deferred, ADR-0005), evidence,
withdrawal of consent, removal of a participant, suspension and
termination (lifecycle, EPIC 5).
Requests to resource servers (M5) are defined in RFC-0007, which reuses
steps K1–K9, CP1–CP7, D1–D9 and S1–S8 of this document and calls this
algorithm, unchanged, on the agreement bundle to which a resource
delegation is bound (RFC-0007 step QA).
Negotiation events, invitations, admission policies, conflict
declarations and the effectiveness of resolutions are defined in RFC-0005
(M3, M4), which embeds bundles of this document and verifies each one
with this algorithm, unchanged; nothing in a negotiation changes the
result of a bundle.

## 2. Concepts

- **Actor**: identified by an actor identifier (RFC-0002 §3.3): a
  `did:key`, which is its own key, or a `did:warded` identity, whose op
  keys are established by key events.
- **Key events**: the signed inceptions and rotations of `did:warded`
  identities (RFC-0002 §5), carried in the bundle's `key_events`.
- **Witness checkpoints**: signed, dated statements by the witnesses that
  a `did:warded` identity designates in its key events, each naming the
  latest key event of the identity that the witness had accepted
  (RFC-0002 §5.11), carried in the bundle's `witness_checkpoints`. A
  `did:warded` identity whose latest presented key event designates
  witnesses is **witnessed** (RFC-0002 §6.4).
- **Supplied key history**: key event logs, and key snapshots that
  summarize the key events of one identity each, that the verifier holds
  and gives to the algorithm beside the bundle (§8.1, RFC-0002 §6.6). It is
  never read from a bundle.
- **Agreement version**: an immutable JSON object (§4). Its identifier is
  derived from its content (§5). Changing any byte of its canonical form
  produces a different version.
- **Agreement**: the versions that share one `agreement_id`: a version 1,
  and every version n ≥ 2 whose `base` chain leads back to it (§5).
- **Amendment**: a version n ≥ 2. It names its immediate predecessor in
  `base` and travels with its **lineage**, the agreement objects of
  versions 1 to n − 1, without their consents (§7, §8.4 step A7).
- **Consent**: a statement accepting one exact agreement version in one exact
  role on behalf of one participant (§6). It is **self-signed** when the
  participant's own key signs it (for a `did:warded` participant, a key
  that counts for it in the presented key events), and **delegated** when
  another key signs it under authority proved by a delegation chain
  (RFC-0003).
- **Delegation**, **revocation status**: signed objects defined in RFC-0003.
- **Bundle**: an agreement version plus consents, delegations, revocation
  statuses, key events and witness checkpoints, the unit given to a
  verifier (§7).
- **Accepted**: every consent required by the version's consent rule is
  present and valid.

Agreements are **created by their participants' consents**, not by any
service. An agreement version becomes accepted the moment the last required
consent exists; any verifier holding the bundle computes the same identifier
and the same result.

## 3. General rules for protocol objects

- Every object is a JSON object parsed under `warded-json-v1` (RFC-0006 §2).
- Objects are **closed**: a member not listed **for that object** (in this
  document for the bundle, agreement and consent objects, in RFC-0003 for the
  delegation and revocation status objects, in RFC-0002 for key events,
  witness checkpoints and key snapshots) is an error (`E_SCHEMA`). A
  member listed for one object is not thereby allowed in another (for
  example, `issued_at` is listed for a revocation status and is `E_SCHEMA`
  in a delegation). There is no extension mechanism. Any new member,
  any consent rule that needs parameters, and any signature algorithm whose
  key or signature does not fit the §6.2 syntax MUST be introduced under a new
  bundle `spec` value, on which a verifier of this specification halts at
  step B1 (`E_UNSUPPORTED_SPEC`). Within `warded/0.8`, steps A8, K4, CP5,
  D6, S5 and C7 apply only to values that otherwise fit the schema exactly;
  the only values outside the schema that are noted rather than failed are
  key events of a reserved type (RFC-0002 §6.1, K1).
- The protocol is **pre-release**. `warded/0.8` replaces `warded/0.7`
  (which replaced `warded/0.6`, `warded/0.5`, `warded/0.4`, `warded/0.3`,
  `warded/0.2` and `warded/0.1`); a `warded/0.8` verifier supports exactly
  the bundle `spec` value `"warded/0.8"` and no other (§14). The bundle,
  the agreement of a bundle and every consent, delegation and revocation
  status it accepts carry `spec` `"warded/0.8"`.
- **Lineage elements are the first exception to the `spec` rule.** A
  lineage element carries a value of the continuity set (§4.1):
  `"warded/0.7"` or `"warded/0.8"`. Nothing else in a bundle may carry an
  earlier value.
- **Key events and witness checkpoints are the second exception to the
  `spec` rule.** They carry no `spec` member: their format is fixed by
  their `type` and their domain tags, and later versions accept them
  unchanged (RFC-0002 §5.8). Every verifier of `warded/0.6` or of a later
  version accepts key events of type `"warded.key-event"`, and every
  verifier of `warded/0.8` or of a later version also accepts key events of
  type `"warded.key-event.witnessed"` and witness checkpoints. Key
  snapshots (RFC-0002 §5.12) carry no `spec` member either, and are in no
  bundle. A key event that does not fit RFC-0002 §5 exactly is `E_SCHEMA`
  (K1), unless its `type` is a reserved key event type
  (`warded.key-event.*`, apart from the witnessed type), which K1 notes
  `E_UNSUPPORTED_KEY_EVENT`. A witness checkpoint that does not fit
  RFC-0002 §5.11 exactly is `E_SCHEMA` (CP1).
- Patterns follow RFC-0006 §4.0 (full-string match, ASCII classes).
- "Required" members MUST be present; "optional" members MAY be absent but,
  when present, MUST satisfy their rule. `null` is never a valid value in a
  protocol object.
- Lengths of strings marked "bytes" are counted in UTF-8 bytes after escape
  decoding.
- "Unique" for an array means no two elements are equal (strings compared
  exactly).
- "Strictly ascending" for an array of strings means that each element is
  greater than the previous one in the byte order of their UTF-8 encodings
  (hence unique). For an array of objects it applies to the named member.
  Every value so ordered in this document or in RFC-0002 is a `hashref` or
  an identifier, which is ASCII, so byte order equals code-point order.

## 4. Agreement version object

```json
{
  "type": "warded.agreement",
  "spec": "warded/0.8",
  "version": 1,
  "nonce": "3q2-7wAAAAAAAAAAAAAAAA",
  "created_at": "2026-12-08T10:00:00Z",
  "title": "Calendar coordination",
  "intent": "Agent A schedules meetings between Alice and Bob.",
  "participants": [
    { "actor": "did:key:z6Mk...alice", "role": "resource-owner" },
    { "actor": "did:key:z6Mk...agent", "role": "agent" },
    { "actor": "did:key:z6Mk...bob",   "role": "counterparty" }
  ],
  "commitments": [
    { "id": "c1", "by": "did:key:z6Mk...bob", "text": "Bob answers scheduling requests within 2 business days." }
  ],
  "consent": { "rule": "unanimous" },
  "validity": { "not_before": "2026-12-08T00:00:00Z", "not_after": "2027-12-08T00:00:00Z" },
  "origin": [ "sha256:…" ]
}
```

| Member | Req. | Type / rule |
|---|---|---|
| `type` | yes | exactly `"warded.agreement"` |
| `spec` | yes | exactly `"warded/0.8"` for the agreement of a bundle (step A1 in current mode); a value of the continuity set (§4.1) for a lineage element and for an agreement read by RFC-0005 `Structure` (step A1 in continuity mode) |
| `version` | yes | integer from 1 to 32 (checked in step A1). Version 1 starts an agreement; a version n ≥ 2 is an amendment (§10.2). |
| `base` | iff `version` ≥ 2 | `hashref`: the `version_id` of the immediate predecessor (version n − 1). Required when `version` ≥ 2 and forbidden when `version` is 1 (step A1); its value is checked against the `lineage` in step A7. |
| `nonce` | yes | `b64url` decoding to 16–64 bytes. Chosen at random (≥ 128 bits of entropy) by the creator, so that two agreements with otherwise identical content get distinct identifiers. |
| `created_at` | yes | `timestamp`. A **declaration** by the creator, not a verified fact. |
| `title` | yes | string, 1–256 bytes |
| `intent` | no | string, 1–4096 bytes. Human-readable purpose. |
| `participants` | yes | array of 2–32 participant objects |
| `participants[].actor` | yes | actor identifier (RFC-0002 §3.3): a `did:key` or a `did:warded` |
| `participants[].role` | yes | string matching `^[a-z][a-z0-9-]{0,62}$` |
| `commitments` | yes | array of 0–64 commitment objects (may be empty) |
| `commitments[].id` | yes | string matching `^[a-z0-9][a-z0-9-]{0,62}$`; unique within the array |
| `commitments[].by` | yes | actor identifier; MUST be a participant (step A4) |
| `commitments[].text` | yes | string, 1–4096 bytes. Human-readable obligation; not interpreted. |
| `consent` | yes | object with exactly one member `rule`: string matching `^[a-z][a-z0-9-]{0,62}$`. Only `"unanimous"` is supported. The pattern is checked in step A1, the supported value in step A8. |
| `validity` | no | object with members `not_before` and/or `not_after` (at least one), each a `timestamp`. `not_before` is inclusive, `not_after` exclusive. |
| `origin` | no | array of 1–16 unique `hashref`. Agreement identifiers or version identifiers this agreement was derived from, **for provenance only** (§10.1). |
| `depends_on` | no | array of 1–16 dependency objects, **strictly ascending** by `agreement` (hence at most one entry per target agreement). Explicit functional dependencies, declared and consented, never evaluated (§10.3). |
| `depends_on[].agreement` | yes | `hashref`: the `agreement_id` of the agreement depended on |
| `depends_on[].version` | no | `hashref`: a `version_id` of that agreement, pinning the exact version relied on |
| `resolves` | no | resolution object: the conflict this agreement declares it resolves (§10.4). Its effect is defined by RFC-0005 §10.4 only. |
| `resolves.versions` | yes | array of 2–16 `hashref`, strictly ascending: the `version_id`s of the agreement versions in conflict (the conflict key) |
| `resolves.outcome` | yes | exactly one of `"exception"`, `"amendment"`, `"replacement"`, `"suspension"`, `"termination"` (handoff Decision C). Any other value is `E_SCHEMA`. |
| `resolves.instruments` | no | array of 1–16 `hashref`, strictly ascending: `version_id`s of other agreement versions through which the resolution is carried out (for example the amendment it relies on) |

A dependency object has exactly the members `agreement` and, optionally,
`version`; a resolution object has exactly `versions`, `outcome` and,
optionally, `instruments` (§3, closed objects).

The order of `participants` is significant only for reporting
(`missing_consents` and `authority` are listed in this order). It is part of
the hashed content.

### 4.1 Continuity set and modes (ADR-0011)

The **continuity set** is a constant of each protocol version: the `spec`
values that an agreement object may carry where this specification reads
it in continuity mode. For `warded/0.8`:

```
CONTINUITY = ["warded/0.7", "warded/0.8"]
```

Its last member is always the version's own value. **Membership** is exact
string equality (RFC-0002 §4): `"warded/0.70"`, `"warded/0.07"`,
`"Warded/0.7"`, `"warded/0.7 "`, `"warded/0.6"`, `"warded/0.9"`, `""` and
any value that is not a string are not members. The **rank** of a member,
`rank(s)`, is its 0-based index in `CONTINUITY`
(`rank("warded/0.7") = 0`, `rank("warded/0.8") = 1`); it is defined for
members only. `"warded/0.7"` is the floor: it covers every agreement that
released Warded software could have stored.

Step A1 runs in one of two modes:

- **Current mode**: `spec` is exactly `"warded/0.8"`. It applies to the
  agreement of a bundle, and wherever a specification says "A1–A5" without
  naming a mode and without stating otherwise (RFC-0007 step QA reads the
  agreement of the embedded bundle, which passed A1 in current mode).
- **Continuity mode**: `spec` is a member of `CONTINUITY`. Every other rule
  of A1, and steps A2–A5, are unchanged: the object is closed under the
  **current** schema whatever its label. Continuity mode applies to the
  elements of a lineage (A7.2) and to the agreements that RFC-0005 reads
  outside the inner run (`Structure`, RFC-0005 §9.8.1).

Continuity mode accepts a superset of current mode, so every agreement
object that passes A1–A5 in current mode also passes them in continuity
mode.

**The label is a declaration**, like `created_at`. The `spec` of a lineage
element does not show that the element was made, consented to or verified
under that version: lineage elements carry no consents (§7, ADR-0008 D1).
It has exactly two effects: membership (A1 in continuity mode) and order
(A7.2). **An earlier-labelled object contributes structure only**: from an
agreement object whose `spec` is not `"warded/0.8"`, a verifier reads only
`type`, `spec` (membership and rank), `version`, `base` and
`participants[].actor`, and uses its bytes for its `vid`; its other members
are checked by A1–A5 and have no other effect (A7, whose self-dependency
check, A7.5, does not read the `depends_on` of such an object; RFC-0005
§9.8.1 and §10.4.2 apply the same rule to `resolves`).

Statements are not in the continuity set's scope: consents, delegations
and revocation statuses (C1, D1, S1), negotiation geneses and events
(RFC-0005) and requests (RFC-0007) carry exactly `"warded/0.8"`. They are
re-issued under each version, never re-minted, so no signature or seal
made under an earlier version ever counts under the current rules.

#### 4.1.1 Stability rule (binding on every later version)

- **S1 Append-only.** The continuity set of a later version is the set of
  the version it replaces, followed by the later version's own value. No
  value is ever removed or reordered, and none is inserted except at the
  end. (Removing a value would orphan every agreement whose version 1
  carries it: `agreement_id = vid(L[0])` depends on that label forever.)
- **S2 Monotone acceptance.** A later version accepts, within the bundle
  limits of P1 and B2: every agreement object that this version accepts in
  continuity mode (A1–A5); and every lineage that this version accepts at
  A7.2–A7.4, followed by any agreement of the later version that links to
  its last element (A7.3) and keeps its actors (A7.4). A later version MAY
  accept more, for example by checking objects labelled with an earlier
  value against fewer rules than its own objects. It MUST NOT accept less:
  a later version that narrows the agreement schema narrows it for objects
  carrying its own value only.
- **S3 Frozen identity and structure.** The following never change for
  agreement objects: `warded-json-v1` parsing and `warded-jcs-v1`
  canonicalization (RFC-0006 §2–§3); `H` and `hashref` with the tag
  `warded/v1/agreement-version` (RFC-0006 §5); `vid` and the
  `agreement_id` derivation (§5, A7.5); and the meaning of `type`,
  `version`, `base` and `participants[].actor`, including the actor
  identifier forms of RFC-0002 §3.3. A `did:key` or `did:warded` form is
  never withdrawn from lineage elements, even if a later version stops
  accepting signatures by its key type.
- **S4 Escape.** A change that cannot meet S1–S3 defines, by ADR, a new
  agreement object `type`. It reuses an existing tag where it uses the same
  construction, because `type` is inside every hashed and signed payload,
  and defines a new tag only where a construction changes (decision M6-2,
  ADR-0011 and ADR-0012; RFC-0002 §5.8 states the same rule for key
  events). A new type starts new identities and does not continue those of
  `warded.agreement`; it arrives with a new bundle `spec`, on which older
  verifiers halt at B1.
- **S5 Fixtures.** The conformance vectors keep frozen agreement objects
  carrying every earlier value of the set, byte for byte, and verify
  carry-forwards over them (`testvectors/README.md`, "Continuity
  fixtures"). This is a conformance obligation, not a verifier rule.

## 5. Identifiers

```
version_id   = hashref("warded/v1/agreement-version", agreement)    (RFC-0006 §5)
agreement_id = version_id                    when version = 1
agreement_id = vid(lineage[0])               when version ≥ 2
vid(x)       = hashref("warded/v1/agreement-version", x)
```

`agreement` here is the parsed agreement version object, canonicalized with
`warded-jcs-v1`; `lineage` is the bundle member of §7. The identifier of an
agreement is the identifier of its first version. For version 1 both
identifiers are equal. For a version n ≥ 2, `agreement_id` is derived only
after step A7 has checked that `lineage` holds versions 1 to n − 1, each
linked to the next by `base` (§8.4). Because every `base` is a hash, the
lineage that passes A7 is fixed by the agreement bytes: the `agreement_id`
of a version is a function of its `version_id`, whoever assembled the
bundle. The `agreement_id` is never written inside an agreement object.

Delegation and revocation status identifiers are defined in RFC-0003 §6.

## 6. Consent statement

### 6.1 Payload

```json
{
  "type": "warded.consent",
  "spec": "warded/0.8",
  "agreement_id": "sha256:…",
  "version_id": "sha256:…",
  "participant": "did:key:z6Mk...alice",
  "role": "resource-owner",
  "decision": "accept",
  "signed_at": "2026-12-08T10:05:00Z",
  "authority": "sha256:…"
}
```

| Member | Req. | Rule |
|---|---|---|
| `type` | yes | exactly `"warded.consent"` |
| `spec` | yes | exactly `"warded/0.8"` |
| `agreement_id` | yes | `hashref`: the `agreement_id` of the version consented to (§5). For a version ≥ 2 it is the `version_id` of version 1, not of the version consented to. |
| `version_id` | yes | `hashref`: the `version_id` of the exact version consented to. A consent to one version never counts for another version of the same agreement (C2). |
| `participant` | yes | actor identifier (either form). The participant on whose behalf the consent is given. |
| `role` | yes | role syntax (§4). Repeating the role makes the consent explicit about *what position* is accepted (handoff Decision B, item 3). |
| `decision` | yes | exactly `"accept"`. Refusals are RFC-0005 `reject` events, which never affect the result of a bundle. |
| `signed_at` | yes | `timestamp`. A declaration by the signer, not verified. |
| `authority` | no | `hashref`: the `delegation_id` of the leaf of the delegation chain under which a delegate signs (RFC-0003). Absent on a self-signed consent. |

### 6.2 Signed envelope

```json
{
  "payload": { …consent payload… },
  "signature": {
    "alg": "Ed25519",
    "key": "did:key:z6Mk...agent",
    "value": "<86 b64url characters>"
  }
}
```

| Member | Req. | Rule |
|---|---|---|
| `payload` | yes | consent payload (§6.1) |
| `signature` | yes | object with exactly `alg`, `key`, `value` |
| `signature.alg` | yes | string matching `^[A-Za-z0-9-]{1,32}$`. Only `"Ed25519"` is supported. |
| `signature.key` | yes | a `did:key` (RFC-0002 §2.1): the key that signed. A `did:warded` value is `E_SCHEMA` (C1). |
| `signature.value` | yes | string matching `^[A-Za-z0-9_-]{1,128}$`; its decoding is checked in step C8 |

The signature is computed over `M("warded/v1/consent", payload)` (RFC-0006
§6.2). The signer rule (steps C6 and C9a):

- **without `authority`**, the signer MUST be the participant itself: for
  a `did:key` participant, `signature.key` equal to `payload.participant`;
  for a `did:warded` participant, a key of the participant, which counts
  only if it is judged ok against the presented key events (C9a, RFC-0002
  §7);
- **with `authority`**, the signer MUST NOT be the participant, and counts
  only if a delegation chain rooted in the participant (its root signed by
  the participant's key, or, for a `did:warded` participant, by a key of
  the participant judged ok at D9) and ending at the signer's key is
  present, valid, in scope, not revoked, within its validity window and
  fresh (steps C10–C15, with C14a; RFC-0003 §10).

**No actor can consent for another without an explicit, verifiable
delegation.** Authority is never inferred from roles, from participation, or
from any other relationship.

## 7. Bundle

```json
{
  "type": "warded.bundle",
  "spec": "warded/0.8",
  "agreement": { …agreement version… },
  "lineage": [ …agreement versions 1 … n−1, without consents… ],
  "consents": [ …signed consent envelopes… ],
  "delegations": [ …signed delegation envelopes… ],
  "revocations": [ …signed revocation status envelopes… ],
  "key_events": [ …signed key event envelopes (RFC-0002 §5)… ],
  "witness_checkpoints": [ …signed witness checkpoint envelopes (RFC-0002 §5.11)… ]
}
```

| Member | Req. | Rule |
|---|---|---|
| `type` | yes | exactly `"warded.bundle"` |
| `spec` | yes | string; see step B1 |
| `agreement` | yes | object (validated in steps A1–A8) |
| `lineage` | no | array of 0–31 values: the agreement objects of versions 1 to n − 1 of the same agreement, in **ascending version order** (`lineage[k]` is version k + 1), where n is `agreement.version` (each validated in step A7). Each element carries a value of the continuity set (§4.1), in non-decreasing rank (A7.2). Absent is equivalent to `[]`. |
| `consents` | yes | array of 0–32 values (each validated in steps C1–C15, with C9a, C9b and C14a) |
| `delegations` | no | array of 0–32 values (each validated in steps D1–D9). Absent is equivalent to `[]`. |
| `revocations` | no | array of 0–32 values (each validated in steps S1–S8). Absent is equivalent to `[]`. |
| `key_events` | no | array of 0–256 values: key events of any `did:warded` identities, in any order (each validated in steps K1–K9, RFC-0002 §6). Absent is equivalent to `[]`. |
| `witness_checkpoints` | no | array of 0–256 values: witness checkpoints of any `did:warded` identities, in any order (each validated in steps CP1–CP7, §8.4a and RFC-0002 §6.5). Absent is equivalent to `[]`. |

A bundle is a transport container. It is **not** signed and has no
identifier; its formatting is irrelevant because every hash and signature is
computed over the canonical form of the agreement and of each payload. The
order of elements in `delegations`, `revocations`, `key_events` and
`witness_checkpoints` affects only which error or note is reported first;
it never changes whether a consent counts. The order of `lineage` is fixed
(ascending versions); any other order is `E_LINEAGE`.

No member of a bundle holds or names a supplied key history (§8.1, RFC-0002
§6.6). A verifier supplies its own; it never takes one from a bundle, and a
bundle does not say that it relies on one. A key event that neither has is
missing, which fails safe (`E_KEL_MISSING`, RFC-0002 §7.1).

The `lineage` carries agreement objects only: no consents, delegations or
statuses of earlier versions. The consents of version n alone decide whether
version n is accepted (§10.2). An earlier version's own bundle, with its own
consents, stays a separate object, unchanged by the existence of later
versions.

Bundle assembly is outside the validation algorithm, but assemblers SHOULD
include at most one consent per participant, SHOULD include only consents,
delegations, statuses, key events and witness checkpoints they have checked
individually against the agreement, MUST deduplicate statuses by
`status_id` (RFC-0003 §5.3), key events by `event_id` and witness
checkpoints by `checkpoint_id` (RFC-0002 §5.9), and, for a version n ≥ 2,
MUST include exactly versions 1 to n − 1 in `lineage` (the chain of `base`
links fixes which objects they are). For every `did:warded` actor whose
signature is in the bundle, assemblers SHOULD make available its key events
from its inception to the latest one they know, closed under `prev`: in
`key_events`, in key event logs delivered beside the bundle, or by relying
on the key history that the verifier is known to hold (RFC-0002 §5.9). If
that latest one designates witnesses, they SHOULD include in
`witness_checkpoints` the newest checkpoint they hold from each of them. An
assembler that holds a checkpoint whose `head` it lacks SHOULD obtain and
include the missing key events rather than drop the checkpoint, which would
hide from it the evidence that a key event is withheld (RFC-0002 §5.9). A
statement **re-signed** with another key keeps its payload and identifier
(RFC-0002 §9.1), so both copies cannot be in one bundle (C5, D4, S3):
assemblers MUST keep only the copy whose key counts. Because validation
stops at the first error, one defective or extra element makes the whole
bundle INVALID, even when the other elements alone would yield VALID (§13,
bundle poisoning). A relying party SHOULD supply the key events that it
holds as key history (§8.1), which needs no change to the bundle. It MAY
add revocation statuses, key events and witness checkpoints to a bundle it
received; it MUST merge key events by `event_id` and checkpoints by
`checkpoint_id` (RFC-0002 §5.9), since a second copy of either makes the
bundle INVALID (K3, CP3). A checkpoint counts for at most the maximum age
that its identity chose (RFC-0002 §7.6), so a relying party that verifies a
bundle with a witnessed participant again at a later `at` adds newer
checkpoints, and SHOULD obtain them itself, as it does key events (RFC-0002
§9.3).

## 8. Validation algorithm

### 8.1 Inputs and outputs

Inputs:

- the bundle, as raw bytes;
- a verification time `at`, a string;
- optionally, a **supplied key history** (RFC-0002 §6.6): key event logs
  and key snapshots that the verifier holds, each as raw bytes. An absent
  history is an empty one.

Before P1 the verifier MUST check that `at` is a valid `timestamp`
(RFC-0006 §4.1), then that the supplied key history passes steps H1–H6 of
RFC-0002 §6.6. If either check fails, the verifier MUST NOT run the
algorithm and MUST NOT produce a result object; it reports a usage error to
its caller. These checks do not depend on the bundle. A verifier MUST NOT
read a clock, a network or any state other than these inputs: identical
inputs MUST produce identical results.

The algorithm maintains:

- `invalid`: the first INVALID error code (once set, the algorithm stops);
- `indeterminate`: the list of INDETERMINATE reason codes, in order;
- `version_id` (A6), and `agreement_id` and `lineage_ids` (A7);
- the key state derived by K1–K9 (RFC-0002 §6) from the presented key
  events, which are those of `key_events` and of the supplied logs, and
  from the supplied key snapshots: the resolved key events and, for each
  identity, the terms of RFC-0002 §6.4, `Conflict` and `Witnesses`
  included;
- the usable witness checkpoints (CP1–CP7, §8.4a), which only KeyFresh
  (RFC-0002 §7.6) reads;
- `judged`: the `did:warded` actors on which KeyState (RFC-0002 §7.1) was
  called, and `basis_entries`: the triples `(actor, key, basis)` of its
  ok(superseded) and ok(sealed) judgements;
- `valid_consents`: the set of participants with a counted consent;
- `authority_entries`: the authority entries of counted delegated consents
  (RFC-0003 §10.3);
- for each delegation: its `delegation_id`, a usable flag and, for a
  delegation unusable at D9, the key-state code that C10 notes if a chain
  reaches it;
- for each revocation status: its `status_id`, a usable flag, and whether
  its `revoked` list counts, for the delegations signed by its own key,
  although it is unusable (S8);
- `RevokedSet` (RFC-0003 §8).

The steps below run in order: P1, B1–B2, A1–A8 (A7 in sub-steps A7.1 to
A7.5), K1–K9 (RFC-0002 §6), CP1–CP7 for each witness checkpoint (§8.4a),
D1–D9 for each delegation, S1–S8 for each status, construction of
`RevokedSet`, C1–C15 for each consent (with C9a, then C9b, after C9 for a
self-signed consent of a `did:warded` participant, and C14a after C14 for
a delegated consent), R1–R4.
"**Fail X**" means: set `invalid = X` and stop. "**Note X**" means:
append `X` to `indeterminate` and continue. "**Halt X**" means: append `X` to
`indeterminate` and stop.

Only steps C9b, C15 and R4 read `at`, and none of them fails: C9b and C15
note, and R4 computes the window. The key steps (K1–K9, D9, S8, C9a) and
the checkpoint steps (CP1–CP7) never read it. H1–H6 read only the supplied
key history. Every step that can fail reads only the bundle bytes and the
supplied key history. Therefore whether the verdict is INVALID, and which
INVALID code is reported, depend only on the bundle bytes and the supplied
key history (§9.1). The result member `key_freshness` (§9.3) also depends
on `at`, through KeyFresh, and changes no verdict.

### 8.2 Parsing

- **P1.** Apply the `warded-json-v1` checks (RFC-0006 §2.1). On failure,
  fail with the reported code (`E_SIZE`, `E_UTF8`, `E_JSON`, `E_STRING`,
  `E_NUMBER`, `E_DUPLICATE_KEY` or `E_DEPTH`).

### 8.3 Bundle

- **B1.** The value is an object with a member `spec` whose value is a
  string; otherwise fail `E_SCHEMA`. If `spec` is not `"warded/0.8"`, halt
  `E_UNSUPPORTED_SPEC`.
- **B2.** The bundle satisfies §7: exactly the listed members, with every
  required member present; `type` is `"warded.bundle"`; `agreement` is an
  object; `lineage`, if present, is an array of at most 31 elements;
  `consents` is an array of at most 32 elements; `delegations`, if
  present, is an array of at most 32 elements; `revocations`, if present, is
  an array of at most 32 elements; `key_events`, if present, is an array of
  at most 256 elements; `witness_checkpoints`, if present, is an array of
  at most 256 elements. Otherwise fail `E_SCHEMA`. The elements
  themselves are checked in A7, K1, CP1, D1, S1 and C1.

### 8.4 Agreement and key events

- **A1.** The agreement satisfies every rule of §4 except the ones checked in
  later steps (participant uniqueness, A2; key validity, A3; commitment
  authors, A4; validity order, A5; the value of `base` and of the
  `depends_on` targets against the lineage, A7; `consent.rule` equal to
  `"unanimous"`, A8). Checked here: `spec` being `"warded/0.8"` (A1 in
  **current mode**) or a value of the continuity set (A1 in **continuity
  mode**, §4.1; for lineage elements, A7.2); `version` being an integer
  from 1 to 32; `base` present if and only if `version`
  ≥ 2; `consent.rule` matching its pattern; `depends_on` and `resolves`
  having exactly their members, their lengths, their value sets and their
  strict ascending order. The syntax rules of RFC-0002 §3.3 apply to
  `participants[].actor` and `commitments[].by` (a `did:key` satisfying
  rules 1–4, or a `did:warded` satisfying W1). Otherwise fail `E_SCHEMA`.
  A1 runs in current mode on the agreement of the bundle; every rule other
  than the `spec` value is the same in both modes.
- **A2.** The `participants[].actor` values are unique; otherwise fail
  `E_DUPLICATE_PARTICIPANT`.
- **A3.** For each participant in array order whose actor is a
  `did:key`, its key satisfies RFC-0002 §3.1 rules 5–6; otherwise fail
  `E_KEY`. A `did:warded` participant has no key to check here: the keys
  that sign for it are checked at C6, D5 or S4 and judged at C9a, D9 or
  S8.
- **A4.** For each commitment in array order, `by` is a participant actor;
  otherwise fail `E_UNKNOWN_PARTICIPANT`.
- **A5.** If both `validity.not_before` and `validity.not_after` are present,
  `not_before < not_after`; otherwise fail `E_VALIDITY`.
- **A6.** Compute `version_id = vid(agreement)` (§5).
- **A7. Lineage and agreement identifier.** Let `n = agreement.version`,
  `L` the bundle's `lineage` (`[]` if absent) and `|L|` its length.
  - **A7.1 Count.** If `|L| > n − 1` (in particular, any element in the
    lineage of a version 1), fail `E_LINEAGE`. If `|L| < n − 1`, halt
    `E_LINEAGE_MISSING`.
  - **A7.2 Elements.** For k = 0 … n − 2, in order, `L[k]` is checked
    completely before `L[k + 1]`:
    1. `L[k]` passes steps A1 to A5 as an agreement object of its own, A1
       in continuity mode (§4.1), with the same codes (`E_SCHEMA`,
       `E_DUPLICATE_PARTICIPANT`, `E_KEY`, `E_UNKNOWN_PARTICIPANT`,
       `E_VALIDITY`);
    2. `L[k].version` equals k + 1; otherwise fail `E_LINEAGE`;
    3. if k ≥ 1, `rank(L[k − 1].spec) ≤ rank(L[k].spec)`; otherwise fail
       `E_LINEAGE`.

    Then, if n ≥ 2, `rank(L[n − 2].spec) ≤ rank(agreement.spec)`;
    otherwise fail `E_LINEAGE`. (When A7 runs on a bundle, the agreement
    passed A1 in current mode and has the highest rank, so this check
    cannot fail; RFC-0005 `Structure` also runs A7, on agreements read in
    continuity mode, and there it can fail.)
  - **A7.3 Hash links.** For k = 1 … n − 2, `L[k].base` equals
    `vid(L[k − 1])`; and, if n ≥ 2, `agreement.base` equals
    `vid(L[n − 2])`. Otherwise fail `E_LINEAGE`. (`L[0]` is a version 1 and
    has no `base`, by A1.)
  - **A7.4 No removal.** With `actors(x)` the set of `participants[].actor`
    values of `x`: for k = 0 … n − 3, `actors(L[k]) ⊆ actors(L[k + 1])`,
    and, if n ≥ 2, `actors(L[n − 2]) ⊆ actors(agreement)`. Otherwise fail
    `E_PARTICIPANT_DROPPED`. Roles, commitments, `validity`, `title`,
    `intent`, `origin`, `depends_on` and `resolves` may change from one
    version to the next; participants may be added, never removed.
  - **A7.5 Identifier.** Set `agreement_id = version_id` if n = 1, else
    `agreement_id = vid(L[0])`; set `lineage_ids = [vid(L[0]), …,
    vid(L[n − 2])]` (`[]` if n = 1). If `agreement.spec` is
    `"warded/0.8"`, and an entry of `agreement.depends_on` has `agreement`
    equal to `agreement_id` or has `version` in `lineage_ids`, fail
    `E_DEPENDENCY`. (When A7 runs on a bundle, the agreement passed A1 in
    current mode, so the check always applies; RFC-0005 `Structure` also
    runs A7 on agreements read in continuity mode, and the `depends_on` of
    an earlier-labelled one has no effect, §4.1.)

  For n = 1, A7.1 has checked that `L` is empty, the ranges of A7.2–A7.4
  are empty and their "if n ≥ 2" clauses do not apply, so A7.2–A7.4 check
  nothing; no step indexes `L` outside `0 … n − 2`.

  A7 reads only the bytes of `agreement` and `lineage`. Lineage elements
  are checked by A1–A5 only, A1 in continuity mode, and by the order rule
  of A7.2: A8 does not apply to them, and self-dependency is checked for
  the agreement being verified only. The `spec` of a lineage element is a
  declaration (§4.1); its `depends_on`, `resolves`, `origin` and `consent`
  members have no other effect.
- **A8.** If `consent.rule` is not `"unanimous"`, note
  `E_UNSUPPORTED_CONSENT_RULE`.
- **K1–K9. Key events.** Run steps K1–K9 of RFC-0002 §6 on the presented
  key events: the elements of `key_events` (`[]` if absent), then those of
  the supplied key history (§8.1). Every element is validated, in this
  order, whether or not any statement of the bundle is signed for its
  identity. Codes: K1 `E_SCHEMA`, or the pending note
  `E_UNSUPPORTED_KEY_EVENT` for an element of a reserved type (the element
  is unusable); K2 `E_KEY`; K3 `E_DUPLICATE_KEY_EVENT` for an element of
  `key_events`, while a supplied copy of an event that the run already has
  is merged without a code; K4 the pending note `E_UNSUPPORTED_ALG` (the
  element is unusable); K5 `E_SIGNATURE_ENCODING`; K6 `E_SIGNATURE`; K7 and
  K9 `E_KEL` or `E_KEL_AUTHORITY`. The pending notes are appended once
  K1–K7 have run for every element, those of K1 first (RFC-0002 §6.1). K8
  resolves the usable elements, and K8a the records of the supplied key
  snapshots; they never fail. KC compares each record with the element that
  covers it, and K9 checks each rotation whose chain goes through a record;
  a defect that they find against a record is not a failure but a conflict
  of the identities concerned (RFC-0002 §6.3), noted
  `E_KEY_SNAPSHOT_CONFLICT` where one of them is judged. The derived state
  of RFC-0002 §6.4 is then fixed for the rest of the run; KeyState and
  InChain (RFC-0002 §7) use it at D9, S8 and C9a, KeyFresh (RFC-0002 §7.6)
  at C9b and C15, and `OpKeys` is used at C14a.

### 8.4a Witness checkpoints

- **CP1–CP7. Witness checkpoints.** Run steps CP1–CP7 of RFC-0002 §6.5 on
  `witness_checkpoints` (`[]` if absent). Every element is validated, in
  array order, whether or not a statement of the bundle is signed for its
  identity, and CP1–CP7 run for one element before the next element is
  examined. Codes: CP1 `E_SCHEMA`; CP2 `E_KEY`; CP3
  `E_DUPLICATE_CHECKPOINT`; CP4 `E_SIGNER_MISMATCH`; CP5 the note
  `E_UNSUPPORTED_ALG`, appended at once as at D6 and S5 (the element is
  unusable); CP6 `E_SIGNATURE_ENCODING`; CP7 `E_SIGNATURE`. No CP step
  reads `at` or the key state: a checkpoint for an identity that the bundle
  does not judge, by a key that no key event designates, for a `head` that
  the run lacks, or dated after `at` is not an error. The usable
  checkpoints are then fixed for the rest of the run; KeyFresh (RFC-0002
  §7.6) reads them at C9b and C15 and for `key_freshness` (§9.3).

### 8.5 Delegations

Every element of `delegations` is fully validated, in array order, whether
or not any consent uses it. For each element `d`:

- **D1.** `d` satisfies RFC-0003 §4.2 (envelope, with `signature.key` a
  `did:key`) and its `payload` satisfies RFC-0003 §4.1, all of: `type` is
  `"warded.delegation"` and `spec` is `"warded/0.8"`; `issuer` satisfies
  the syntax rules of RFC-0002 §3.3 (either form); `audience` is a
  `did:key` satisfying RFC-0002 §3.1 rules 1–4 (a `did:warded` audience is
  `E_SCHEMA`); `issuer != audience`; `nonce` decodes to 16–64 bytes;
  `actions` is 1–16 unique strings matching its pattern; `roles`, if
  present, is 1–16 unique strings matching its pattern; `servers`, if
  present, is 1–8 unique strings satisfying the syntax rules of RFC-0002
  §3.3 (either form); `resources`, if present, is 1–64 unique strings
  matching the resource pattern (RFC-0007 §4.1); `agreements`, if present,
  is 1–16 unique `hashref`;
  `counterparties`, if present, is 1–16 unique strings satisfying the
  syntax rules of RFC-0002 §3.3 (either form);
  `commitments`, if present, is `"none"`; `delegate` is an integer from 0 to
  7; `parent`, if present, is a `hashref`; `validity` has exactly
  `not_before` and `not_after`, both timestamps; `revocation` is exactly
  `{"check":"none"}` or `{"check":"status","max_age":N}` with N an integer
  from 60 to 31536000; the kind rule of RFC-0003 §4.1 holds: either
  (consent delegation) `servers` and `resources` are both absent and
  `roles` is present, or (resource delegation) `servers` and `resources`
  are both present, `roles` and `commitments` are absent, no action has
  `agreement` as its first segment (the part before the first `.`, or the
  whole action if it has none), and `agreements` and `counterparties`
  are both absent or both present with exactly one counterparty; for a
  consent delegation, if `parent` is absent, at least one of `agreements`
  and `counterparties` is present (and therefore non-empty, by the rules
  above); no other member. Otherwise fail
  `E_SCHEMA`.
- **D2.** `payload.issuer` if it is a `did:key`, then `payload.audience`,
  satisfy RFC-0002 §3.1 rules 5–6; otherwise fail `E_KEY`. The audience key
  is checked here even
  though it never signs this delegation, so that a delegation naming an
  unusable key is INVALID whether or not any consent or child link uses it;
  C6 checks the consent signer key again.
- **D3.** `validity.not_before < validity.not_after`, and, if
  `revocation.check` is `"none"`, `secs(validity.not_after) -
  secs(validity.not_before) <= 86400` (RFC-0006 §4.2); otherwise fail
  `E_VALIDITY`.
- **D4.** Compute `delegation_id = hashref("warded/v1/delegation-id",
  payload)` (RFC-0003 §6). If an earlier element of `delegations` has the
  same `delegation_id`, fail `E_DUPLICATE_DELEGATION`.
- **D5.** Signer:
  - if `payload.issuer` is a `did:key`: `signature.key` equals
    `payload.issuer`; otherwise fail `E_SIGNER_MISMATCH`;
  - if `payload.issuer` is a `did:warded`: `signature.key` satisfies
    RFC-0002 §3.1 rules 5–6; otherwise fail `E_KEY`.
- **D6.** If `signature.alg` is not `"Ed25519"`, note `E_UNSUPPORTED_ALG`,
  mark `d` unusable, and continue with the next element (D7–D9 are skipped).
- **D7.** `signature.value` passes RFC-0006 §6.4 steps 1–4; otherwise fail
  `E_SIGNATURE_ENCODING`.
- **D8.** The signature verifies (RFC-0006 §6.4 step 5) under the key
  `signature.key` (validated in D2 or D5) over `M("warded/v1/delegation",
  payload)`; otherwise fail `E_SIGNATURE`. On success, mark `d` usable.
- **D9.** If `payload.issuer` is a `did:warded`: compute
  `KeyState(payload.issuer, signature.key, seal("warded/v1/delegation",
  payload))` (RFC-0002 §7.1). On a note X, mark `d` unusable and record X
  with it, without noting it here: C10 notes X when a chain reaches `d`
  (RFC-0003 §10.1), so a delegation that no consent uses makes no result
  INDETERMINATE. On ok, `d` stays usable.

### 8.6 Revocation statuses

Every element of `revocations` is fully validated, in array order, whether
or not it concerns any chain. For each element `r`:

- **S1.** `r` satisfies RFC-0003 §5.2 (envelope, with `signature.key` a
  `did:key`) and its `payload` satisfies RFC-0003 §5.1, all of: `type` is
  `"warded.revocation-status"` and `spec` is `"warded/0.8"`; `issuer`
  satisfies the syntax rules of RFC-0002 §3.3 (either form); `issued_at`
  is a timestamp; `active` and `revoked` are each arrays of 0–256 unique
  `hashref`; no `hashref` is in both `active` and `revoked`; no other member.
  Otherwise fail `E_SCHEMA`.
- **S2.** If `payload.issuer` is a `did:key`, it satisfies RFC-0002 §3.1
  rules 5–6; otherwise fail `E_KEY`.
- **S3.** Compute `status_id = hashref("warded/v1/revocation-status-id",
  payload)` (RFC-0003 §6). If an earlier element of `revocations` has the
  same `status_id`, fail `E_DUPLICATE_REVOCATION`.
- **S4.** Signer:
  - if `payload.issuer` is a `did:key`: `signature.key` equals
    `payload.issuer`; otherwise fail `E_SIGNER_MISMATCH`;
  - if `payload.issuer` is a `did:warded`: `signature.key` satisfies
    RFC-0002 §3.1 rules 5–6; otherwise fail `E_KEY`.
- **S5.** If `signature.alg` is not `"Ed25519"`, note `E_UNSUPPORTED_ALG`,
  mark `r` unusable, and continue with the next element (S6–S8 are skipped).
- **S6.** `signature.value` passes RFC-0006 §6.4 steps 1–4; otherwise fail
  `E_SIGNATURE_ENCODING`.
- **S7.** The signature verifies under the key `signature.key` (validated
  in S2 or S4) over `M("warded/v1/revocation-status", payload)`;
  otherwise fail `E_SIGNATURE`. On success, mark `r` usable.
- **S8.** If `payload.issuer` is a `did:warded`: compute
  `KeyState(payload.issuer, signature.key,
  seal("warded/v1/revocation-status", payload))` (RFC-0002 §7.1). On ok,
  `r` stays usable. On a note X:
  - if `InChain(payload.issuer, signature.key)` holds (RFC-0002 §7.3):
    mark `r` unusable and its `revoked` list as counting for its own key
    (RFC-0002 §7.4, polarity), without a note: it revokes only the
    delegations whose `signature.key` equals the status's
    `signature.key`. The status does not count for freshness, and a
    `check=status` link that needs it is noted at C15
    (`E_REVOCATION_STALE`);
  - otherwise: note X and mark `r` unusable. X is then `E_KEL_MISSING`,
    `E_KEY_UNKNOWN` or, if the issuer is in conflict with a supplied key
    snapshot (KS0), `E_KEY_SNAPSHOT_CONFLICT`: the status cannot be
    attributed to its issuer, and a revocation it might carry is not
    applied.

Then build `RevokedSet` (RFC-0003 §8): for every status S and every
`id ∈ S.revoked`, add `(S.issuer, id)` if S is usable, or if S is unusable
at S8 with its `revoked` list counting for its own key and `delegations`
holds an element whose `delegation_id` is `id` and whose `signature.key`
equals `S.signature.key`. Unusable statuses never count for freshness; a
status unusable at S5, or at S8 with a key outside its issuer's presented
chain, takes no part in revocation either.

### 8.7 Consents

For each element `e` of `consents`, in array order:

- **C1.** `e` satisfies §6.2 and its `payload` satisfies §6.1 (members,
  types, syntax including `spec` equal to `"warded/0.8"` and the optional
  `authority` `hashref`; the syntax rules of RFC-0002 §3.3 for
  `participant`, either form; rules 1–4 for `signature.key`, which must be
  a `did:key`); otherwise fail `E_SCHEMA`.
- **C2.** `payload.agreement_id` equals `agreement_id` and
  `payload.version_id` equals `version_id`, both as derived in A6 and A7;
  otherwise fail `E_WRONG_AGREEMENT`. (For a version ≥ 2, a consent that
  carries the `version_id` as its `agreement_id` fails here.)
- **C3.** `payload.participant` is a participant actor; otherwise fail
  `E_NOT_PARTICIPANT`.
- **C4.** `payload.role` equals that participant's role; otherwise fail
  `E_ROLE_MISMATCH`.
- **C5.** No earlier element of `consents` has the same
  `payload.participant` (whether self-signed or delegated); otherwise fail
  `E_DUPLICATE_CONSENT`.
- **C6.** Signer rule:
  - if `payload` has no `authority` and `payload.participant` is a
    `did:key`: `signature.key` equals `payload.participant`; otherwise fail
    `E_SIGNER_MISMATCH`;
  - if `payload` has no `authority` and `payload.participant` is a
    `did:warded`: `signature.key` satisfies RFC-0002 §3.1 rules 5–6;
    otherwise fail `E_KEY`. Whether the key counts for the participant is
    judged at C9a;
  - if `payload` has `authority`: `signature.key` differs from
    `payload.participant`, otherwise fail `E_SIGNER_MISMATCH`; then
    `signature.key` satisfies RFC-0002 §3.1 rules 5–6, otherwise fail `E_KEY`.
    C6 compares the signer only with this consent's own `payload.participant`.
    A signer that is another participant of the agreement passes C6; the
    consent then fails `E_SCOPE` at C13, because the leaf audience equals the
    signer (C11) and is a participant (RFC-0003 §7.7), or fails earlier in
    VerifyChain if the chain does not reach C13. A signer that is in
    `OpKeys(p)` (RFC-0002 §6.4) for a `did:warded` participant `p`,
    including the participant's own op key, passes C6 and C13 too; the
    consent is then noted `E_PARTY_KEY` at C14a, unless VerifyChain stops
    earlier: a `did:warded` participant signs for itself without
    `authority` (C9a).
- **C7.** If `signature.alg` is not `"Ed25519"`, note `E_UNSUPPORTED_ALG` and
  continue with the next element (this consent is not counted; C8–C15 are
  skipped).
- **C8.** `signature.value` passes RFC-0006 §6.4 steps 1–4; otherwise fail
  `E_SIGNATURE_ENCODING`.
- **C9.** The signature verifies (RFC-0006 §6.4 step 5) under the key of
  `signature.key` over `M("warded/v1/consent", payload)`; otherwise fail
  `E_SIGNATURE`. (The key was validated in A3 for a self-signed consent of
  a `did:key` participant, since C3 and C6 make it a participant key, and
  in C6 otherwise.) On success:
  - if `payload` has no `authority` and the participant is a `did:key`:
    add `payload.participant` to `valid_consents` and continue with the
    next element;
  - if `payload` has no `authority` and the participant is a `did:warded`:
    run C9a;
  - if `payload` has `authority`: run C10–C15.
- **C9a.** Compute `KeyState(payload.participant, signature.key,
  seal("warded/v1/consent", payload))` (RFC-0002 §7.1). On a note X, note
  X and continue with the next element (this consent is not counted). On
  ok, run C9b.
- **C9b.** Compute `KeyFresh(payload.participant, at)` (RFC-0002 §7.6). If
  it is stale, note `E_KEY_STATE_STALE`; if it is conflict, note
  `E_KEY_STATE_CONFLICT`; in both cases continue with the next element
  (this consent is not counted). Otherwise (unwitnessed or fresh), add
  `payload.participant` to `valid_consents` and continue with the next
  element.
- **C10–C15. VerifyChain.** Run `VerifyChain(payload.participant,
  signature.key, context, delegations, statuses, checkpoints, at)` as
  specified in RFC-0003 §10, with `context` made of `payload.authority`,
  `payload.role`, `version_id`, whether the agreement has a `base` or a
  `resolves` member, the participant actors, the commitments, and the op
  keys of the `did:warded` participants (`OpKeys`, RFC-0002 §6.4), and
  with `checkpoints` the usable witness checkpoints (§8.4a). Its
  steps and codes are:
  - **C10.** Resolve the chain from `authority` to the root, at most 8
    links: a missing link → note `E_AUTHORITY_MISSING`; a link unusable at
    D6 → not counted, no note; a link unusable at D9 → note the key-state
    code recorded at D9; an 8th link that still has a `parent` → fail
    `E_AUTHORITY_CHAIN`.
  - **C11.** Shape (root issuer is the participant, each issuer is the
    previous audience, leaf audience is the signer) → fail
    `E_AUTHORITY_CHAIN`.
  - **C12.** Attenuation between every parent and child, the kind of the
    chain included (a child has `servers` if and only if its parent has,
    RFC-0003 §7.8) → fail `E_AMPLIFICATION`.
  - **C13.** Leaf scope against this consent and agreement (the leaf is a
    consent delegation, RFC-0003 §7.8; a leaf
    `agreements` caveat is matched against `version_id`, and an agreement
    with `base` or `resolves` requires an `agreements` caveat on the root,
    hence on every link, listing its `version_id`, RFC-0003 §7.3), and no
    link audience is a participant actor (RFC-0003 §7.7) → fail `E_SCOPE`.
  - **C14.** A link revoked by its own issuer (`RevokedSet`) → fail
    `E_REVOKED`.
  - **C14a.** No link audience is in `OpKeys(p)` for a `did:warded`
    participant actor `p` (RFC-0002 §6.4, RFC-0003 §7.7) → note
    `E_PARTY_KEY`.
  - **C15.** At `at`: leaf not yet valid → note `E_AUTHORITY_NOT_YET_VALID`;
    else leaf expired → note `E_AUTHORITY_EXPIRED`; else root key state
    stale or in conflict → note `E_KEY_STATE_STALE` or
    `E_KEY_STATE_CONFLICT`; else a `check=status` link not fresh → note
    `E_REVOCATION_STALE`. At most one note.

  Outcome handling: on `fail X`, fail `X`. On `note X`, note `X` and continue
  with the next element (not counted). On `uncounted`, continue with the
  next element. On `counted(entry)`, add `payload.participant` to
  `valid_consents`, add `entry` to `authority_entries`, and continue with
  the next element.

### 8.8 Acceptance

- **R1.** If `E_UNSUPPORTED_CONSENT_RULE` was noted, `state` is unknown;
  skip R2–R3.
- **R2.** Rule `unanimous`: the required set is every participant.
  `missing_consents` = participants (in `participants` order) not in
  `valid_consents`.
- **R3.** If `missing_consents` is empty, `state = ACCEPTED`; otherwise
  `state = PROPOSED` and note `E_CONSENT_MISSING`.
- **R4.** If `state = ACCEPTED` **and `indeterminate` is empty**, compute
  `window` from `at` and the agreement's `validity`: `BEFORE_VALIDITY` if `not_before` is present and
  `at < not_before`; `AFTER_VALIDITY` if `not_after` is present and `at ≥
  not_after`; otherwise `WITHIN_VALIDITY`. Otherwise `window` is `null`.

`state = ACCEPTED` does not imply that `indeterminate` is empty. Under
`warded/0.8` a note can coexist with every required consent being counted:
for example an `E_UNSUPPORTED_KEY_EVENT` or `E_UNSUPPORTED_ALG` noted at
K1, K4, CP5, D6 or S5 for a key event, witness checkpoint, delegation or
status that no counted consent depends on, or a key-state note at S8 for a
status whose key is outside its issuer's presented chain and whose
`revoked` list might have revoked a counted link. R3 then sets
`state = ACCEPTED` with
`missing_consents = []`, R4 leaves `window = null`, and the verdict is
INDETERMINATE (§8.9).

The "`indeterminate` is empty" condition of R4 and the `window` row of the
§9.3 table state the same rule twice: a verifier that computes `window`
whenever `state = ACCEPTED` and then applies §9.3 produces identical results.
Both formulations are conforming; the result object, not the internal order,
is what conformance checks.

### 8.9 Result

- If `invalid` is set: verdict **INVALID**.
- Else if `indeterminate` is non-empty: verdict **INDETERMINATE**.
- Else: verdict **VALID**. Then R1 did not skip R3 (A8 noted nothing) and R3
  noted nothing, so `state = ACCEPTED` and `window` is set. The converse does
  not hold: `state = ACCEPTED` with a non-empty `indeterminate` is
  INDETERMINATE (§8.8).

## 9. Verification result

### 9.1 Definitions

**VALID** — the bundle is well-formed; every required participant has
consented to this exact agreement version in their declared role, either by
signing with their own key (for a `did:key` participant, the key that is
its identifier; for a `did:warded` participant, a key that counts for it in
the presented key events, RFC-0002 §7), or through a delegate whose
authority is proved by a chain satisfying RFC-0003 §10 at `at`; the key
state of every participant that is a witnessed `did:warded` identity is
fresh at `at` (C9b, C15, RFC-0002 §7.6); for a version n ≥ 2, the lineage
holds versions 1 to n − 1, hash-linked by `base`, and no actor of an
earlier version was removed; every check of §8 passed; nothing in the
bundle was unsupported. *VALID establishes, from the bundle, `at` and the
supplied key history alone, that the agreement version is accepted by all
its participants*, and, for a version n ≥ 2, that it belongs to the
agreement `agreement_id` and that every actor of every earlier version is
among those participants (§10.2). A result whose `key_snapshots` is not
empty also rests on those key snapshots, for which the verifier vouches
(RFC-0002 §9.2). RFC-0003 §11 states what this does and does not establish
for delegated consents, and RFC-0002 §9 what a judgement of a `did:warded`
key, and the freshness of a witnessed identity, do and do not establish.

**INVALID** — the bundle contains something that is wrong: malformed or
non-canonicalizable input, a schema violation, an inconsistent agreement, a
lineage that does not match the agreement (wrong elements, order or links,
a removed participant, or a dependency on itself), a consent bound to
another version, signed by someone else, duplicated, or carrying a bad
signature; a malformed, duplicated or badly signed delegation or status; a
malformed, duplicated, badly signed or unauthorized key event, or one that
breaks its identity's chain (K1–K9); a malformed, duplicated or badly
signed witness checkpoint (CP1–CP7); a delegation chain that is malformed,
amplifies authority, is out of scope for the consent, or contains a link
revoked by its issuer. INVALID **depends only on the bundle bytes and the
supplied key history**, never on `at`, and is **permanent under
`warded/0.8`** for these inputs: no other `at` can make this bundle valid
for a `warded/0.8` verifier that supplies the same key history, and adding
or fixing data yields a different bundle. A supplied key event log acts
exactly as if its key events were in the bundle (RFC-0002 §5.12, E1). A
supplied key snapshot never makes a key step fail: a defect found only
against one is INDETERMINATE (`E_KEY_SNAPSHOT_CONFLICT`, RFC-0002 §6.3). A
defect of the supplied key history alone is a usage error, never a result
(§8.1). A signer key that is merely not established for its `did:warded`
actor (missing, unknown, declared compromised or introduced after a fork)
never makes a bundle INVALID (RFC-0002 §9.5), with one exception by design:
the `revoked` list of a status signed by a key in its issuer's presented
chain counts for the delegations that the same key signed even when that
key is declared compromised or otherwise not established, so it can still
make a chain `E_REVOKED` (C14, RFC-0002 §7.4). Because which delegations
such a status revokes follows the key events presented or summarized,
withholding, adding or supplying authentic key events, or supplying a key
snapshot, can turn a VALID or INDETERMINATE result into INVALID
`E_REVOKED`, or back (RFC-0002 §9.3; ADR-0009, confirmation 12): the result
is a judgement on those inputs. They have one other effect of this kind, as
any missing element has: once they establish the key that signed a
delegation, C10 no longer stops there, and C11–C14 can fail a chain that
was left unexamined. A witnessed identity that is not fresh at `at` never
makes a bundle INVALID either: freshness gates grants only, and the
revocations of a stale identity keep counting (RFC-0002 §7.4), so which
delegations are revoked never depends on `at`. Adding key events or witness
checkpoints to a bundle without merging them by `event_id` or
`checkpoint_id` can also turn an INDETERMINATE bundle into an INVALID one
(K3, CP3, RFC-0002 §5.9). Because objects are closed (§3), an object
written for a later specification is INVALID here unless its bundle `spec`
differs (B1) or it is a key event of a reserved type (RFC-0002 §6.1). An
INVALID result is a judgement on the bundle, not on the agreement version:
a bundle rebuilt from correctly verified elements may be VALID (§13).

**INDETERMINATE** — no defect was found in what could be checked, but the
verifier cannot conclude that the agreement is accepted: required consents
are missing; a delegated consent's chain refers to a delegation absent from
the bundle; a delegated consent's authority is not yet valid or has expired
at `at`; a `check=status` link has no fresh status at `at`; a participant
that signed, or whose delegate signed, is a witnessed `did:warded` identity
that is not fresh at `at`, because too few of its designated witnesses
vouch recently enough for the key events presented (`E_KEY_STATE_STALE`),
or because one of them vouches for a key event that the run lacks
(`E_KEY_STATE_CONFLICT`) (C9b, C15, RFC-0002 §7.6); the lineage of a
version n ≥ 2 has fewer than n − 1 elements, so its `agreement_id` cannot
be derived; the key that signed a consent, or a delegation that a consent's
chain reaches, for a `did:warded` actor is not established for that actor
by the presented key events (no inception, a missing event, an unknown key,
a key declared compromised whose statement is not sealed, or a key
introduced after a fork: RFC-0002 §7.1), or a revocation status is signed
by a key outside its `did:warded` issuer's presented chain; a key event
contradicts, or is not authorized by, a key snapshot that the verifier
supplied for an actor whose key is judged (`E_KEY_SNAPSHOT_CONFLICT`,
RFC-0002 §6.3 and KS0); a delegation audience is an op key of a
`did:warded` participant (`E_PARTY_KEY`, C14a); or the bundle declares a
protocol version (`spec`) the verifier does not support, carries a key
event of a reserved type (RFC-0002 §6.1), or uses, in an object that
otherwise fits the schema (a key event or a witness checkpoint included), a
consent rule or signature algorithm the verifier does not support (§3).
Another verifier, the same verifier with more consents, delegations,
statuses, key events, witness checkpoints, lineage elements or key history,
or the same bundle at another `at`, may reach VALID. INDETERMINATE does
**not** assert the absence of defects (a halt stops checking early, and C10
stops at the first missing link).

Consumers MUST treat anything other than VALID as "not established".

### 9.2 What VALID does not mean

- It does **not** mean the agreement is active, in force, legally binding or
  fulfilled. `window` reports only the declared validity period relative to
  `at`; suspension, termination and expiry events do not exist.
- It does **not** grant authority. A resource server MUST still apply its own
  access control (handoff §10); an agreement is an input to that decision,
  never a replacement for it. Authority over a resource comes only from a
  resource delegation, used through a request (RFC-0007); a VALID
  agreement grants none, to its participants or to their agents. A
  resource delegation bound to an agreement (RFC-0003 §7.3, RFC-0007 step
  QA) is narrowed by it, never widened.
- It does **not** mean no identity key was compromised (NEG-010). The
  compromise of a `did:key` cannot be expressed at all. For a `did:warded`
  actor, only the compromise declarations that the bundle or the supplied
  key history holds were applied; VALID does not show that those key events
  are the latest, that a key never declared compromised was not stolen,
  when a statement was signed, or that a declared compromise is true
  (RFC-0002 §9.2, §9.3). For a witnessed participant, VALID bounds how long
  a key event accepted by its witnesses can be withheld (RFC-0002 §9.3); it
  does not show that the witnesses are honest, nor that they were given
  every key event. `key_revocation` says which case applies
  (`"unsupported"`, `"unchecked"` or `"fresh"`), `identities` reports the
  key state each judgement used, for comparison with newer key events, and
  `key_freshness` the freshness of each witnessed identity (§9.3).
- For delegated consents, it does **not** mean the consent was signed while
  the authority was valid, that no revocation exists outside the bundle, or
  that the consent will remain established: revocation of a link is
  retroactive (RFC-0003 §11). A relying party that needs durable acceptance
  SHOULD require self-signed consents.
- Timestamps (`created_at`, `signed_at`, `issued_at`) are declarations by
  their authors and are not verified (AN-007). So is the `spec` of a
  lineage element: VALID does not mean that a lineage element was made,
  consented to or verified under the version its `spec` names (§4.1).
- It does **not** mean the version is **current**. A VALID version n does
  not show that no version n + 1 exists, nor that it is the only version
  built on its `base`: two different VALID versions on the same `base`
  (a **fork**) are possible and are not detected. Supersession is not
  evaluated; every result carries `"supersession": "unchecked"` to say so.
  Earlier versions stay VALID on their own bundles (§10.2).
- It does **not** mean the agreement's dependencies are satisfied.
  `depends_on` is reported verbatim (§9.3) and never evaluated; every
  result carries `"dependency_check": "unsupported"` (§10.3). An agreement
  with a non-empty `depends_on` is conditional, whatever its verdict.
- It does **not** mean a conflict declared resolved by `resolves` is
  resolved. Whether a resolution is effective is decided by RFC-0005
  §10.4, against the material of a negotiation, never by this algorithm.

### 9.3 Result object

A verifier reports:

```json
{
  "verdict": "VALID | INVALID | INDETERMINATE",
  "error": "E_… or null",
  "agreement_id": "sha256:… or null",
  "version_id": "sha256:… or null",
  "lineage": ["sha256:…version 1…", "…"],
  "depends_on": [ { "agreement": "sha256:…", "version": "sha256:…" } ],
  "state": "ACCEPTED | PROPOSED | null",
  "missing_consents": ["did:key:…"],
  "window": "BEFORE_VALIDITY | WITHIN_VALIDITY | AFTER_VALIDITY | null",
  "key_revocation": "unsupported | unchecked | fresh",
  "identities": [
    { "identity": "did:warded:…", "tip": "sha256:…", "sequence": 2,
      "terminal": false, "fork": null, "compromised": ["did:key:…"] }
  ],
  "key_basis": [
    { "actor": "did:warded:…", "key": "did:key:…", "basis": "superseded" }
  ],
  "key_freshness": [
    { "identity": "did:warded:…", "freshness": "fresh | stale | conflict",
      "witnessed_at": "2026-12-09T13:00:00Z or null" }
  ],
  "key_snapshots": ["sha256:…"],
  "delegation_revocation": "none | fresh | unchecked | null",
  "authority": [
    { "participant": "did:key:…", "signer": "did:key:…",
      "chain": ["sha256:root…", "…", "sha256:leaf…"],
      "status_times": ["2026-12-08T09:00:00Z", null] }
  ],
  "dependency_check": "unsupported",
  "supersession": "unchecked"
}
```

A run is **halted** if it stopped at B1 (`E_UNSUPPORTED_SPEC`) or A7.1
(`E_LINEAGE_MISSING`).

| Field | VALID | INVALID | INDETERMINATE |
|---|---|---|---|
| `error` | `null` | the failing code | the **first** noted reason |
| `version_id` | set | `null` | `null` if halted at B1, else set (A6) |
| `agreement_id` | set | `null` | `null` if halted, else set (A7.5) |
| `lineage` | set | `null` | `null` if halted, else set |
| `depends_on` | set | `null` | `null` if halted, else set |
| `state` | `ACCEPTED` | `null` | the value set by R3 (`ACCEPTED` or `PROPOSED`) if R3 ran, else `null` |
| `missing_consents` | `[]` | `null` | the list computed by R2 (possibly `[]`) if R2 ran, else `null` |
| `window` | set | `null` | always `null` (R4 computes `window` only when `indeterminate` is empty) |
| `key_revocation` | computed (below) | `"unsupported"` | `"unsupported"` if halted, else computed |
| `identities` | the reports (below) | `null` | `null` if halted, else the reports |
| `key_basis` | the entries (below) | `null` | `null` if halted, else the entries |
| `key_freshness` | the entries (below) | `null` | `null` if halted, else the entries |
| `key_snapshots` | the list (below) | `null` | `null` if halted, else the list |
| `delegation_revocation` | computed (below) | `null` | `null` if halted, else computed |
| `authority` | the entries (below) | `null` | `null` if halted, else the entries |
| `dependency_check` | `"unsupported"` | `"unsupported"` | `"unsupported"` |
| `supersession` | `"unchecked"` | `"unchecked"` | `"unchecked"` |

`lineage`, when set, is `lineage_ids` (A7.5): the `version_id`s of versions
1 to n − 1 in ascending version order, `[]` for a version 1. `depends_on`,
when set, is the agreement's `depends_on` array exactly as in its bytes
(each object with its `agreement` and, if present, `version`), or `[]` if
the member is absent; a relying party therefore cannot read a result
without seeing that the agreement is conditional. `dependency_check` and
`supersession` are constants that state what this algorithm does not
evaluate (§9.2).

`key_revocation`, when computed, considers the actors the result relies on
(RFC-0002 §9.4): the participants whose consent was **counted** (the set
`valid_consents`, self-signed or delegated), not their delegates:

- `"fresh"` if there is at least one and every one of them is a witnessed
  `did:warded` (RFC-0002 §6.4). Each was fresh at `at`, since C9b and C15
  count no consent of a witnessed participant that is not;
- `"unchecked"` if there is at least one, every one of them is a
  `did:warded`, and at least one is not witnessed;
- `"unsupported"` otherwise, in particular whenever a counted participant
  is a `did:key`.

A consent of a `did:warded` participant signed by its delegate therefore
counts as a `did:warded` here; the delegate's key is covered by
`delegation_revocation`.

`identities`, when set, holds one identity report (RFC-0002 §7.5) for each
`did:warded` actor on which KeyState was called during the run (at D9, S8
or C9a), sorted by identifier, `[]` if none. `key_basis`, when set, holds
the entries of RFC-0002 §7.5 for the run (the ok(superseded) and ok(sealed)
judgements), `[]` if none. `key_freshness`, when set, holds one entry for
each **witnessed** identity that has a report in `identities`, in the order
of `identities`, `[]` if none. An entry has exactly the keys `identity`,
`freshness` and `witnessed_at`: the value of KeyFresh for that identity at
`at` (RFC-0002 §7.5, §7.6), with `witnessed_at` a `timestamp` when
`freshness` is `"fresh"` and `null` otherwise. A witnessed identity has an
entry whether or not a statement by it was counted; an identity without
witnesses has none. `key_snapshots`, when set, holds the `snapshot_id`
(RFC-0002 §5.12) of each supplied key snapshot whose `identity` has a
report in `identities`, in byte order, `[]` if none, in particular whenever
no key snapshot was supplied. It says that the result rests on a trust
input of the verifier. For a bundle in which every actor is a `did:key`,
the four lists are `[]`.

`delegation_revocation`, when computed, considers only the delegated consents
that were **counted** (the entries of `authority_entries`):

- `"none"` if there are none;
- `"unchecked"` if at least one link of at least one of their chains has
  `revocation.check == "none"`;
- `"fresh"` otherwise (every link of every such chain has
  `revocation.check == "status"` and was fresh at `at`).

`authority`, when set, is the list of `authority_entries` (RFC-0003 §10.3),
`[]` if none, **ordered by the position of `participant` in
`agreement.participants`** (not by consent order), so that the result does
not depend on how the bundle was assembled. Each entry has exactly the keys
`participant`, `signer`, `chain` and `status_times`; `chain` lists
`delegation_id` values from root to leaf, and `status_times` has the same
length as `chain`, each element a `timestamp` or `null`. Self-signed consents
have no entry. Delegated consents that were not counted have no entry, and
their participant is in `missing_consents`. The reason a given consent was
not counted may appear among the notes, but `error` is always the **first
note of the run** (§8.9), which may come from another object (an earlier
consent, A8, K1, K4, CP5, D6, S5 or S8) or from R3 (`E_CONSENT_MISSING`); a
consent that VerifyChain returned as `uncounted` adds no note of its own.

`state = ACCEPTED` in an INDETERMINATE result means only that every required
consent was counted; something else in the bundle could not be evaluated
(for example a status with an unsupported `alg`, which might have revoked a
counted link). As with every non-VALID result, consumers MUST treat it as
not established (§9.1).

An implementation MAY add a non-normative human-readable `detail` string.
Conformance compares the parsed result with exactly the key set above (plus
the optional `detail`, which is ignored) and every other field exactly.

## 10. Independence, provenance, amendments, dependencies and resolutions

### 10.1 Independence and provenance (AN-001, NEG-004, NEG-006)

- An agreement inherits **nothing** from the agreements listed in `origin`:
  no participants, permissions, obligations or constraints. `origin` is a
  provenance declaration. Its entries MAY be `agreement_id`s or
  `version_id`s. Verifiers do not resolve it and its presence never
  changes the verdict. It is an unverified claim: listing an agreement in
  `origin` proves no relationship with it.
- `origin`, `base`/`lineage`, `depends_on` and `resolves` are four distinct
  relations and never substitute for one another: `origin` is unverified
  provenance; `base` and `lineage` make a version part of an existing
  agreement (§10.2), checked by hash; `depends_on` declares a functional
  dependency (§10.3); `resolves` declares the conflict this agreement is
  meant to resolve (§10.4). Apart from the syntax of all four (A1), only
  `base` and `lineage` (A7), the self-reference rule of `depends_on`
  (A7.5) and the scope rule for delegated consent to an agreement with
  `base` or `resolves` (C13) affect the verdict.
- The creator of an agreement version is not authenticated as such. What is
  authenticated is each participant's consent to the whole version.
- An agreement version is immutable. Any change produces a new `version_id`;
  consents to the old version do not apply to it (C2). Creating a new
  agreement never modifies an existing one: it is a separate object with its
  own identifier, participants, consents and lifecycle.
- A delegation is not an agreement and is not part of one. It grants
  authority to consent; it creates no obligation and is never inherited
  through `origin`.

### 10.2 Amendments (AN-004, AN-006, NEG-006)

A version n ≥ 2 is a new, immutable agreement version: it has its own
`version_id`, nonce, participants, commitments, validity and consents. What
it shares with versions 1 to n − 1 is the `agreement_id`, proved by the
hash-linked lineage (A7). The rules are:

- **Consent to version n is consent by the version's own participants**
  (R2, unchanged), and the participants of version n include every actor of
  every earlier version (A7.4). Unanimous consent to version n is therefore
  consent by every actor of every earlier version, in the role version n
  gives it. Participants can be added by an amendment, never removed.
- **The earlier versions need not be shown accepted.** The lineage carries
  agreement objects without consents, and no step checks that a `base`
  was ever accepted. Since every earlier actor must consent to version n
  anyway, an intermediate version that was never accepted gives no one any
  power over version n. In particular, no revocation, expiry or
  INDETERMINATE result of an earlier version's bundle affects version n.
- **Earlier versions are never modified.** Their bytes, identifiers,
  consents and standalone results are unchanged by the existence of later
  versions (AN-006, NEG-006). Verifying the bundle of version n − 1 alone
  gives the same result before and after version n exists.
- **VALID does not mean current** (§9.2). This algorithm sees one version
  and its predecessors; it cannot see later versions or concurrent
  versions on the same `base`. Two VALID versions on one `base` (a fork)
  are both reported VALID; `supersession` is `"unchecked"`. Deciding which
  version is in force is lifecycle work (EPIC 5).
- **Removal and exit** of a participant through an amendment do not exist
  in `warded/0.8`. A new, independent agreement among the remaining actors,
  listing the old one in `origin`, is the available workaround (§10.1).
  Replacing a participant's identifier, for example a `did:key` by a
  `did:warded` of the same holder, is a removal and is equally impossible
  (A7.4): an identity created in `warded/0.8` does not take over the
  agreements of an existing `did:key` (RFC-0002 §10).

**Amendments across protocol versions (informative).** A version n made
under an earlier value of the continuity set (§4.1) is continued under the
current version by an ordinary amendment, a **carry-forward**:

1. Start from version n, labelled with a value of `CONTINUITY`, and its
   lineage, using their original bytes.
2. Build version n + 1 with `spec` the current value (`"warded/0.8"`),
   `version` n + 1, `base` = `vid(version n)`, a new `nonce` and a new
   `created_at`. Keep the participants; actors may be added, never removed
   (A7.4). Keep or change the commitments, `validity`, `title`, `intent`
   and `origin`. Restate `depends_on` or `resolves` only if they must take
   effect under the current rules: those members of earlier versions have
   no effect.
3. Set `lineage` = the lineage of version n followed by version n itself,
   byte for byte.
4. Every participant consents under the current rules: self-signed, or
   delegated under a chain whose root `agreements` caveat names the new
   `version_id` (RFC-0003 §7.3). Consents, delegations and statuses of an
   earlier version are never carried forward: a `warded/0.7` statement is
   `E_SCHEMA` at C1, D1 or S1. Key events and witness checkpoints carry no
   `spec` and are used unchanged; a witnessed participant needs
   checkpoints that are fresh at `at`, as for any agreement (C9b, C15).
5. Verify with the current verifier. The result is VALID with the
   `agreement_id` recorded under the earlier version.
6. Re-issue the references to an exact `version_id` that should follow the
   agreement: `agreements` caveats of delegations, `origin` entries naming
   a version, `depends_on.version`, `resolves.versions` and
   `resolves.instruments`.

Nothing in verification distinguishes a carry-forward from any other
amendment: any amendment of a `warded/0.7` version made under
`warded/0.8` is a carry-forward. Its guarantees are those of every
amendment: the `agreement_id` is kept, and no earlier actor can be dropped,
since every one of them consents again under the current rules. Its
limits: it uses one version of the 32; any participant can block it, and
the earlier version then stays what it was; its `version_id` is new, so
exact-version references do not follow it (step 6); and the earlier
version's own bundle halts at B1 for a `warded/0.8` verifier
(`E_UNSUPPORTED_SPEC`): it is verified with the verifier of its own
version (§14).

### 10.3 Dependencies (AN-002)

`depends_on` declares that this agreement functionally depends on other
agreements. Each entry names a target `agreement_id` and, optionally, pins
one `version_id` of it.

- A dependency is a **declaration consented by every participant**: it is
  part of the version's bytes, so each consent covers it (NEG-009). It is
  never inherited, neither from `origin` nor from an earlier version of the
  same agreement: each version declares its own `depends_on`.
- A pinned `version` means that the parties relied on those exact bytes. An
  entry without `version` means the cooperation identified by
  `agreement_id`, whatever its versions.
- Verifiers never resolve or evaluate a dependency. A dependency never
  changes the verdict, state, window or result of the dependent agreement
  or of any other agreement (NEG-008). The only check is syntactic (A1) and
  against self-reference (A7.5, `E_DEPENDENCY`). Every result echoes
  `depends_on` and carries `"dependency_check": "unsupported"`.
- A consumer that needs "this agreement only while that one holds" MUST
  verify the target agreement's own bundle itself, at its own `at`, and
  decide.
- The verifier does not check that a pinned `version` belongs to the
  `agreement` of the same entry: an entry `{agreement: X, version: W}`
  where `W` is a version of another agreement is echoed as it is. Before
  relying on a pin, a consumer MUST verify the bundle of `W` and check that
  the `agreement_id` it derives equals `X`. (The self-reference rule of
  A7.5 rejects an entry whose `agreement` is the agreement's own
  `agreement_id`, or whose `version` is one of its `lineage_ids`, whatever
  the other member of the entry says; a mismatched pair that points
  elsewhere is not detected.)
- What happens to a dependent agreement when a target fails, ends or is
  superseded (handoff Q8) is lifecycle semantics. It is reserved for EPIC 5
  and is not defined by `warded/0.8`.
- A target made under an earlier value of the continuity set stays a
  meaningful target: its `agreement_id` survives every later version
  (§4.1, S3), and a carry-forward of it keeps that `agreement_id`
  (§10.2). An entry pinning `version` names those exact bytes, which a
  `warded/0.8` verifier no longer verifies on their own bundle (B1): a
  consumer that relies on the pin verifies the target's bundle with the
  verifier of the target's own version (§14), or pins the carry-forward.

### 10.4 Resolution declarations (AN-005)

`resolves` declares that this agreement is meant to resolve a conflict
between the agreement versions listed in `resolves.versions`, with the
declared `outcome` and, optionally, through the listed `instruments`.

- This algorithm checks only its syntax (A1) and applies the scope rule for
  delegated consent (C13). It never decides whether the conflict exists or
  is resolved. RFC-0005 §10.4 defines when a declared conflict counts as
  resolved inside a negotiation: among other conditions, every actor of the
  conflicting versions must be a participant of the resolving agreement and
  must have consented to it.
- `resolves` changes nothing in the agreements it names: their bytes,
  consents and results are unchanged (NEG-006, NEG-008). The outcomes
  `"suspension"` and `"termination"` are consented labels; nothing in
  `warded/0.8` enforces them.

## 11. Error codes

| Code | Class | Step |
|---|---|---|
| `E_SIZE` | INVALID | P1 |
| `E_UTF8` | INVALID | P1 |
| `E_JSON` | INVALID | P1 |
| `E_STRING` | INVALID | P1 |
| `E_NUMBER` | INVALID | P1 |
| `E_DUPLICATE_KEY` | INVALID | P1 |
| `E_DEPTH` | INVALID | P1 |
| `E_SCHEMA` | INVALID | B1, B2, A1, A7.2, K1, CP1, D1, S1, C1 |
| `E_DUPLICATE_PARTICIPANT` | INVALID | A2, A7.2 |
| `E_KEY` | INVALID | A3, A7.2, K2, CP2, D2, D5, S2, S4, C6 |
| `E_UNKNOWN_PARTICIPANT` | INVALID | A4, A7.2 |
| `E_VALIDITY` | INVALID | A5, A7.2, D3 |
| `E_LINEAGE` | INVALID | A7.1, A7.2, A7.3 |
| `E_PARTICIPANT_DROPPED` | INVALID | A7.4 |
| `E_DEPENDENCY` | INVALID | A7.5 |
| `E_DUPLICATE_KEY_EVENT` | INVALID | K3 |
| `E_KEL` | INVALID | K7, K9 |
| `E_KEL_AUTHORITY` | INVALID | K7, K9 |
| `E_DUPLICATE_CHECKPOINT` | INVALID | CP3 |
| `E_DUPLICATE_DELEGATION` | INVALID | D4 |
| `E_DUPLICATE_REVOCATION` | INVALID | S3 |
| `E_WRONG_AGREEMENT` | INVALID | C2 |
| `E_NOT_PARTICIPANT` | INVALID | C3 |
| `E_ROLE_MISMATCH` | INVALID | C4 |
| `E_DUPLICATE_CONSENT` | INVALID | C5 |
| `E_SIGNER_MISMATCH` | INVALID | CP4; D5, S4, C6 (`did:key` actors only) |
| `E_SIGNATURE_ENCODING` | INVALID | K5, CP6, D7, S6, C8 |
| `E_SIGNATURE` | INVALID | K6, CP7, D8, S7, C9 |
| `E_AUTHORITY_CHAIN` | INVALID | C10, C11 |
| `E_AMPLIFICATION` | INVALID | C12 |
| `E_SCOPE` | INVALID | C13 |
| `E_REVOKED` | INVALID | C14 |
| `E_UNSUPPORTED_SPEC` | INDETERMINATE (halt) | B1 |
| `E_LINEAGE_MISSING` | INDETERMINATE (halt) | A7.1 |
| `E_UNSUPPORTED_CONSENT_RULE` | INDETERMINATE | A8 |
| `E_UNSUPPORTED_KEY_EVENT` | INDETERMINATE | K1 |
| `E_UNSUPPORTED_ALG` | INDETERMINATE | K4, CP5, D6, S5, C7 |
| `E_KEL_MISSING` | INDETERMINATE | S8, C9a, C10 (recorded at D9) |
| `E_KEY_UNKNOWN` | INDETERMINATE | S8, C9a, C10 (recorded at D9) |
| `E_KEY_COMPROMISED` | INDETERMINATE | C9a, C10 (recorded at D9) |
| `E_KEL_DUPLICITY` | INDETERMINATE | C9a, C10 (recorded at D9) |
| `E_KEY_SNAPSHOT_CONFLICT` | INDETERMINATE | S8, C9a, C10 (recorded at D9) |
| `E_KEY_STATE_STALE` | INDETERMINATE | C9b, C15 |
| `E_KEY_STATE_CONFLICT` | INDETERMINATE | C9b, C15 |
| `E_AUTHORITY_MISSING` | INDETERMINATE | C10 |
| `E_PARTY_KEY` | INDETERMINATE | C14a |
| `E_AUTHORITY_NOT_YET_VALID` | INDETERMINATE | C15 |
| `E_AUTHORITY_EXPIRED` | INDETERMINATE | C15 |
| `E_REVOCATION_STALE` | INDETERMINATE | C15 |
| `E_CONSENT_MISSING` | INDETERMINATE | R3 |

Since `warded/0.8`, A7.2 reports `E_SCHEMA` for a lineage element whose
`spec` is not a value of the continuity set (A1 in continuity mode, §4.1),
and `E_LINEAGE` when the ranks of the `spec` values decrease along the
lineage or from its last element to the agreement. Both are INVALID and
permanent: no `warded/0.8` verifier accepts that lineage, and by S2 no
later verifier rejects one that `warded/0.8` accepts.

A statement signed for a `did:warded` actor by a key that does not count
for it is never `E_SIGNER_MISMATCH`: it is INDETERMINATE, with the code
KeyState returns (RFC-0002 §7.1, §9.5). D9 records the code with the
delegation and C10 notes it when a chain reaches that delegation; S8 notes
only `E_KEL_MISSING`, `E_KEY_UNKNOWN` or `E_KEY_SNAPSHOT_CONFLICT`, for a
status whose key is outside its issuer's presented chain (§8.5, §8.6). The
five KeyState codes (`E_KEL_MISSING`, `E_KEY_UNKNOWN`, `E_KEY_COMPROMISED`,
`E_KEL_DUPLICITY` and `E_KEY_SNAPSHOT_CONFLICT`) are also reported by
RFC-0005 (step V9), and `E_KEL_MISSING`, `E_KEL_DUPLICITY`,
`E_UNSUPPORTED_KEY_EVENT` and `E_UNSUPPORTED_ALG` by VerifyKeyEvents
(RFC-0002 §8).

`E_KEY_SNAPSHOT_CONFLICT` (since `warded/0.8`) needs a supplied key
snapshot. The entry points that make and check key snapshots report it too,
with two codes of their own, `E_KEY_SNAPSHOT` and `E_KEY_SNAPSHOT_LIMIT`
(RFC-0002 §8.1, §8.2), which this algorithm never produces. A supplied key
history that fails H1–H6 has no code: it is a usage error (§8.1).

The two freshness codes, `E_KEY_STATE_STALE` and `E_KEY_STATE_CONFLICT`
(RFC-0002 §7.6), concern an identity, not a signature: the key counts, but
the key state of its witnessed identity is not fresh at `at`. They are
notes only, are never reported by RFC-0005 for an event, since the outer
record of a negotiation reads no `at` (RFC-0005 §9.1), and never by
VerifyKeyEvents.

`E_UNSUPPORTED_VERSION` (halt at A6 in `warded/0.1` to `warded/0.4`) is
**retired**: since `warded/0.5` a `version` outside 1–32 is `E_SCHEMA` at A1,
and a version from 2 to 32 is verified, so each input has exactly one code.
A later change of the version range needs a new `spec` value, on which B1
halts first. The code name MUST NOT be reused with another meaning.

RFC-0007 (resource requests) reuses the codes of this section that its
steps share with this algorithm, with the same meaning, and defines five
codes of its own: `E_REQUEST_ARGS` and `E_AGREEMENT` (INVALID), and
`E_AGREEMENT_UNCONFIRMED`, `E_REQUEST_NOT_YET_VALID` and
`E_REQUEST_EXPIRED` (INDETERMINATE) (RFC-0007 §10). This algorithm never
produces them.

## 12. Invariants covered

| Invariant | How it is enforced | Steps |
|---|---|---|
| AN-001 independence | New agreement = new object; `origin` is provenance only; nothing is inherited from `origin` or from earlier versions | §10.1, §10.3 |
| AN-002 explicit dependencies | Functional dependencies are declared in `depends_on`, consented by every participant, echoed in every result; never implicit, never evaluated (`dependency_check: "unsupported"`) | A1, A7.5, §9.3, §10.3 |
| AN-003 new participants consent | Every participant must consent | R2 |
| AN-004 affected actors consent (approximation) | Every participant must consent; exactly the participants are treated as the affected actors. An amendment keeps every actor of every earlier version as a participant, so all of them must consent to it. Effects on actors of other agreements are handled by declared conflicts (RFC-0005 §10.4) | R2, A7.4 |
| AN-005 conflicts need explicit resolution | A resolution is an agreement declaring `resolves`, consented by its participants like any agreement; whether it resolves a declared conflict is decided by RFC-0005 §10.4, never inferred here | A1, §10.4 |
| AN-006 immutable versions | Content-derived `version_id`; consents bound to it; an amendment is a new version linked by hash, and earlier versions and their results are untouched | A6, A7, C2, §10.2 |
| AN-007 declarations vs facts | Timestamps are declarations; the result says so; `status_times` reports declared `issued_at` values | §9.2, RFC-0003 §9 |
| AN-008 privacy (guidance) | Narrow delegations and statuses; rotation-key commitments salted per key event | RFC-0003 §13, RFC-0002 §10 |
| NEG-002 participation ≠ consent | Being listed is not consenting; missing consent → not VALID | R3 |
| NEG-003 no commitment without authority | A consent counts only if signed by the participant's own key (for a `did:warded` participant, a key judged ok against the presented key events, RFC-0002 §7), or by a delegate through a verified, in-scope, unrevoked, fresh chain rooted in the participant; a participant cannot also act as a delegate in the agreement (`E_SCOPE`), and a delegate that is an op key of a `did:warded` participant leaves the consent not established (`E_PARTY_KEY`). Self-dealing through keys that are not parties (one delegate for several principals, or a counterparty key the delegate controls) is limited only by the principal's caveats (RFC-0003 §7.7, §12) | C6, C9, C9a, C10–C15, C14a |
| NEG-004 own lifecycle | Agreement identity independent of origin; `agreement_id` derived from the version's own lineage | §10.1, A7.5 |
| NEG-005 delegation cannot amplify | Every caveat, the depth and the window attenuate between parent and child | C12 |
| NEG-006 no silent modification | Any change → new version → old consents do not apply; an amendment cannot drop an actor and needs every actor's consent; delegated consent to an amendment or a resolution needs authority scoped to its exact `version_id` | C2, A7.4, C13 |
| NEG-009 signatures bound to exact version | Payload binds `version_id` and the derived `agreement_id`; signature over canonical bytes; an `agreements` caveat names exact versions | C2, C9, C13 |
| NEG-010 explicit revocation freshness | `key_revocation` in every result: `"unsupported"` when a counted participant is a `did:key`, `"unchecked"` when every one is a `did:warded` and at least one is not witnessed (declarations that neither the bundle nor the supplied key history holds are not seen), `"fresh"` when every one is witnessed (withholding is bounded by the maximum age that the identity chose, RFC-0002 §9.3); a witnessed participant that is stale or in conflict is not counted; `identities` reports the key state each judgement used, `key_freshness` the freshness of each witnessed identity, `key_snapshots` the key snapshots it rests on; `delegation_revocation` and per-link `status_times`; stale links are not counted | §9.3, C9b, C15, RFC-0002 §7.6, §9.4 |
| Principle 3.4 revocability | Only a link's issuer can revoke it; revocation is verifiable offline; revocation, staleness, expiration and withdrawal are distinct | C14, C15, RFC-0003 §11.3 |

## 13. Security considerations

- **Replay.** A consent names one `version_id`, which commits to the
  agreement's random `nonce`; it cannot be replayed onto another agreement or
  another version. A whole bundle can be copied, which is harmless: it is a
  public proof. Applications that need freshness of the consent itself must
  bind it themselves.
- **Signature is not authority to act.** VALID shows that each participant
  consented, directly or through verified delegation. It does not show that
  a resource server must comply.
- **Delegated authority.** See RFC-0003 §12 for amplification, self-dealing,
  status withholding and replay, equivocation and time supplied by the
  caller.
- **Key compromise.** For a `did:key` actor, undetectable: a `did:key`
  cannot rotate or declare a compromise (`key_revocation: "unsupported"`),
  and a compromised principal key can mint delegations and statuses. For a
  `did:warded` actor, the identity's rotation keys can declare an op key
  compromised in a hard rotation (RFC-0002 §5.3); the consents that key
  signed, and the delegations it signed that a consent's chain reaches,
  then stop counting unless sealed or re-signed (C9a; D9 and C10), and its
  statuses stop giving freshness (S8), but only in runs that have the
  declaration, from the bundle or from the supplied key history. Without
  witnesses, a bundle that omits the declaration can be presented for ever
  (`key_revocation: "unchecked"`) to a verifier that does not hold it; for
  a witnessed participant, omitting it stops helping the maximum age after
  enough witnesses accepted it (C9b, C15; RFC-0002 §9.3). The `revoked`
  lists of its statuses keep counting for the delegations that key signed
  (RFC-0002 §7.4), so a thief of the key can still revoke those after the
  declaration, but no delegation signed by another key; genuine statuses of
  that key that revoke other keys' delegations must be sealed or re-signed
  to keep revoking them (RFC-0002 §10). Until a declaration is presented, a
  stolen op key signs statements that count. Do not use agreements to gate
  high-value resources without the resource server's own controls; a
  relying party making a current decision SHOULD obtain the actors' latest
  key events itself and supply them as key history (§8.1, RFC-0002 §9.3).
- **Key event withholding and addition.** An assembler can omit an
  identity's later rotations, compromise declarations or fork branches. No
  omission makes a key event or a signature defective: an omitted event in
  the middle of a chain is `E_KEL_MISSING`, an omitted state that
  introduces a key is `E_KEY_UNKNOWN`, and an omitted declaration lets
  statements by a stolen key count. An omission, or the addition of an
  authentic key event, can still change what a revocation status revokes,
  and so flip a result between VALID (or INDETERMINATE) and INVALID
  `E_REVOKED`, in both directions: once the declaration, fork branch or
  dangling rotation that kept the status's key from being judged ok is
  omitted, or once a rotation that seals the status or introduces its key
  is added, its `revoked` list counts for every delegation of its issuer;
  the reverse narrows it again (RFC-0002 §7.4, §9.3, §10). A presenter can
  thus obtain VALID for a delegation that the complete key events revoke,
  or `E_REVOKED` for one they do not. This is accepted by design (ADR-0009,
  confirmation 12). `identities` reports the tip each judgement used, so
  that a holder of newer key events can see that the result is out of date
  (RFC-0002 §9.3); a relying party making a current decision verifies again
  with the latest key events it obtains itself, supplied as key history:
  what the verifier supplies cannot be withheld from it. For a witnessed
  participant, the time for which a withheld key event keeps a consent
  counting is bounded, and a checkpoint that names the withheld event shows
  it at once (`E_KEY_STATE_CONFLICT`); the effect of withholding on what a
  status revokes is not bounded, since `RevokedSet` never reads checkpoints
  (RFC-0002 §7.4).
- **Witnesses.** Freshness rests on the witnesses that the participant
  itself designated, on their honesty and on their clocks (RFC-0002 §9.2,
  §10). A relying party that needs more reads the `witnesses` of the
  presented key events and `witnessed_at`, and applies its own policy.
  Nothing requires a participant to be witnessed, and a bundle that stops
  its chain at a state without witnesses, or adds a fork from one, reports
  `"unchecked"`, never `"fresh"` (RFC-0002 §9.3): a relying party that needs
  the bound requires `key_revocation: "fresh"`. Freshness is a property of
  one `at`: a bundle that is VALID becomes INDETERMINATE at a later `at`
  unless newer checkpoints are added, and stays VALID at the earlier one.
- **Trusted key snapshots.** A key snapshot is as good as whoever made it:
  a false one can make a forged consent count for the verifier that
  supplies it (RFC-0002 §10). A verifier supplies only those that it made
  itself, or that come from a source it trusts for everything about the
  identity (RFC-0002 §5.12), and never one that came with the bundle.
  Supplied logs need no such trust.
- **Repudiation.** The rotation keys of a `did:warded` participant can
  declare its genuine op key compromised, so that its unsealed consents
  stop counting. The declaration is visible in `identities[].compromised`
  but cannot be prevented: nothing establishes when a consent was signed
  (RFC-0002 §9.2). A thief of m rotation keys of any of its states can do
  the same, and a seal of the consent in a rotation the counterparty holds
  is the only protection (RFC-0002 §10). A `did:key` participant cannot
  repudiate this way.
- **Privacy (AN-008).** The whole agreement, every earlier version in its
  lineage, every delegation, every status, every key event and every
  witness checkpoint are visible to anyone holding the bundle; key events
  reveal each identity's op key history, declared compromises, seals and
  witnesses, and checkpoints when it was last witnessed (RFC-0002 §10). Do
  not put private content in them; reference private documents by hash in
  `text`/`intent` instead. Selective disclosure is future work.
- **Human display.** `title`, `intent` and commitment `text` are signed
  verbatim with no normalization. Applications that ask a human to consent
  SHOULD show invisible, bidirectional and confusable characters explicitly.
- **Denial of service.** Size, depth and array limits bound verifier work
  (at most 32 consents, 32 delegations, 32 statuses, 256 key events of at
  most 9 signatures each, 256 witness checkpoints of one signature each,
  chains of 8 links, 31 lineage elements, each checked once and hashed
  once, all within the 1 MiB input; at most 2560 signature verifications
  for key events and witness checkpoints (2304 and 256), and 37 239
  `nextdigest` computations for key events, RFC-0002 §6.4, §6.5, §10). A
  supplied key history adds, once per call (H4, H6), at most 6912 signature
  verifications and 1 094 784 `nextdigest` computations, and raises the
  `nextdigest` bound of a run to 1 590 784, of which the rotations of the
  bundle cost at most 496 000 (RFC-0002 §6.4). A lineage does not change
  the nesting depth, but `key_events` does: a schema-conforming bundle has
  depth at most 6 (bundle → `key_events` → envelope → `payload` → `next` →
  `digests`, or `witnesses` → `keys`), and at most 5 without key events
  (bundle → `lineage` → agreement → `participants` → participant); witness
  checkpoints reach depth 4. Continuity mode adds one membership test and
  one rank comparison per lineage element, and no signature verification. A
  key event of a reserved type is bounded only by the depth limit of P1
  (RFC-0002 §10).
- **Unsupported features fail safe.** Nothing a verifier does not
  understand ever yields VALID. A different bundle `spec` (B1), a consent
  `rule` other than `unanimous` (A8) and an `alg` other than `Ed25519` on
  a key event (K4), a witness checkpoint (CP5), a delegation (D6), a
  status (S5) or a consent (C7) yield INDETERMINATE when the object
  otherwise fits the schema, and so does a key event of a reserved type
  (`warded.key-event.*`, K1), whatever its content. Any other unknown
  member, shape or key type is `E_SCHEMA` (INVALID), including a key event
  whose `type` is neither defined (`"warded.key-event"` and
  `"warded.key-event.witnessed"`) nor reserved. Forward compatibility
  relies on the bundle `spec`, and for key events on the reserved types
  (RFC-0002 §5.8).
- **Bundle poisoning.** Anyone who can add an element to what an assembler
  collects can make the bundle INVALID (for example an unsigned copy of a
  real participant's consent triggers `E_DUPLICATE_CONSENT` at C5; a copy
  of a status triggers `E_DUPLICATE_REVOCATION` at S3; a copy of a key
  event triggers `E_DUPLICATE_KEY_EVENT` at K3, and one of a witness
  checkpoint `E_DUPLICATE_CHECKPOINT` at CP3; an authentic rotation chained
  to a real key event without its parent's authority triggers
  `E_KEL_AUTHORITY` at K9). Key events can also make a bundle
  INDETERMINATE: one with an unsupported `alg` (K4) or of a reserved type
  (K1), or a rotation whose parent is absent and that names an identity the
  bundle judges (`E_KEL_MISSING`); so can a checkpoint with an unsupported
  `alg` (CP5), or one by a designated witness that names a key event the
  run lacks (`E_KEY_STATE_CONFLICT`), which is evidence to act on rather
  than to drop (§7), or an unauthorized rotation chained to an event that
  only a supplied key snapshot summarizes (`E_KEY_SNAPSHOT_CONFLICT`). None
  of this produces a false VALID. Assemblers should check elements
  individually and deduplicate statuses, key events and checkpoints, and
  whoever adds key events or checkpoints MUST merge them by `event_id` or
  `checkpoint_id` (§7, RFC-0002 §5.9).
- **Amendment forks.** Any set of actors that includes every earlier actor
  can produce a version n + 1, and two such versions on one `base` are both
  VALID. The algorithm does not detect forks or decide which version is
  current (`supersession: "unchecked"`, §10.2). Relying parties that need
  one current version MUST obtain it by other means until lifecycle work
  (EPIC 5) defines currency. A fork cannot exclude anyone: each branch
  needs the consent of every earlier actor.
- **Fake intermediate versions.** Anyone can write an unaccepted version
  and use it as the `base` of a later one. This gains nothing: the later
  version must keep every actor of the fake one, which keeps every earlier
  actor (A7.4), and all of them must consent to the later version (R2).
- **Delegated consent to amendments and resolutions.** A delegate scoped
  by `counterparties` only, or by `agreements` naming an earlier version,
  could otherwise consent to an amendment that rewrites the principal's
  commitments, or to a resolution that waives the principal's rights.
  Since `warded/0.5` an `agreements` caveat is matched against the exact
  `version_id`, and a delegated consent to an agreement with `base` or
  `resolves` requires the root of the chain, which the principal signs, to
  carry an `agreements` caveat, so that every link lists that `version_id`
  (C12, C13, RFC-0003 §7.3); otherwise `E_SCOPE`. A requirement on the leaf
  alone would let a delegate re-delegate from a `counterparties`-only root
  to a child listing a version the principal never saw. A delegation can
  therefore authorize consent to such an agreement only after its exact
  bytes exist, and only if the principal itself named them. A delegation covering "every future version" cannot be
  expressed in `warded/0.8`. A carry-forward (§10.2) is such an
  amendment: a delegation made for the `warded/0.7` version does not reach
  it, and a `warded/0.7` delegation is `E_SCHEMA` (D1).
- **Continuity labels.** The `spec` of a lineage element is inside its
  hashed bytes: relabelling an element changes its `vid`, which breaks the
  `base` of the next version (A7.3) or the `agreement_id`. A label has two
  effects only, membership and order, and is a declaration (§4.1): a reader
  can be misled about when or under which rules an element was made, not
  about what the participants consented to, since the consents to the
  agreement cover the exact lineage through the `base` chain. A value
  outside the set, including a near-miss such as `"warded/0.70"` or
  `"Warded/0.7"`, is `E_SCHEMA` for good; labels that decrease along a
  lineage are `E_LINEAGE` (A7.2).
- **Old versions presented as current.** A whole `warded/0.7` bundle halts
  at B1 for a `warded/0.8` verifier (INDETERMINATE), and a `warded/0.7`
  agreement object as the agreement of a `warded/0.8` bundle is
  `E_SCHEMA`. VALID never means current (§9.2): a relying party verifies
  the version it relies on with the verifier of that version's own `spec`
  value, and treats which version is in force as lifecycle work (EPIC 5).
- **Statement replay across versions.** Consents, delegations and statuses
  accept the current value only (C1, D1, S1), signatures cover `spec`, and
  a consent names its `version_id` and `agreement_id` (C2): no statement
  made under `warded/0.7` counts in a `warded/0.8` bundle. Crossing a
  version needs the consent of every participant again, under the current
  rules (§10.2).
- **Semantic drift.** An earlier-labelled object contributes only the
  frozen members of S3 (§4.1): its `consent`, `depends_on`, `resolves` and
  `origin` have no effect under the current rules. Commitment `text` is
  interpreted by humans, as for any version.
- **Future narrowing.** A later version that accepted less than this one
  in continuity mode would orphan agreement identities again. S1 and S2
  forbid it, and the fixtures of S5 test it at every bump (§4.1.1).
- **Lineage withholding.** A bundle of version n with fewer than n − 1
  lineage elements halts with `E_LINEAGE_MISSING` (INDETERMINATE, with
  `version_id` set): its `agreement_id` is not established. An assembler
  fixes it by adding the missing versions, which are fixed by hash.
- **Conditional agreements.** A VALID agreement with a non-empty
  `depends_on` may be meaningless if its targets do not hold. The result
  echoes `depends_on` so that a consumer cannot miss it, and consumers
  MUST evaluate the targets themselves (§10.3).
- **Nonce quality.** Verifiers cannot check that `nonce` was random. A
  predictable nonce lets others precompute identifiers; a reused nonce with
  identical content yields the same identifier (the same agreement, or the
  same delegation).

## 14. Version history

### 14.1 Changes from `warded/0.7` to `warded/0.8`

`warded/0.7` (milestone M5) is superseded: a `warded/0.8` verifier halts on
a `warded/0.7` bundle, as on a bundle of any earlier version, with
`E_UNSUPPORTED_SPEC` (B1), so such a bundle is INDETERMINATE. Unlike the
earlier versions, `warded/0.7` agreement objects are not orphaned: they may
be lineage elements, so a `warded/0.8` amendment of a `warded/0.7` version
(a carry-forward) keeps its `agreement_id` (§4.1, §10.2). The change
records the maintainer decisions of 2026-12-10 on ADR-0011 (agreement
continuity), ADR-0012 (witness checkpoints, M2b.1) and ADR-0013 (key
snapshots and supplied key history), taken with milestone M6.

- `spec` is `"warded/0.8"` in the bundle, the agreement and every consent,
  delegation and revocation status. Because `spec` is hashed, every
  identifier differs from its `warded/0.7` counterpart and every signature
  must be made again. Statements made under `warded/0.7` (consents,
  delegations, statuses, and the negotiation events and requests of
  RFC-0005 and RFC-0007) are re-issued under `warded/0.8`, never
  re-minted: no `warded/0.7` signature or seal counts under `warded/0.8`
  (ADR-0011). Key events carry no `spec` member (RFC-0002 §5.8):
  inceptions, hence `did:warded` identifiers, do not change, but a
  rotation that seals a statement re-issued under `warded/0.8` lists the
  new seal, so it is a different key event, with another `event_id`, and
  so is every later rotation chained to it by `prev`.
- New §4.1: the **continuity set** `["warded/0.7", "warded/0.8"]`, the two
  modes of A1 (current mode for the agreement of a bundle, continuity mode
  for lineage elements and RFC-0005 `Structure`), the `spec` of a lineage
  element as a declaration, and the rule that an earlier-labelled object
  contributes structure only. New §4.1.1: the stability rule S1–S5, binding
  on every later version. This discharges ADR-0008 decision D4 for
  agreements.
- A1 states its two modes. A7.2 checks each lineage element with A1 in
  continuity mode and adds the order rule: the ranks of the `spec` values
  never decrease along the lineage, nor from its last element to the
  agreement (`E_LINEAGE`). The closing paragraph of A7 adds that the `spec`
  of a lineage element is a declaration. A7.5 reads `depends_on` only from
  an agreement labelled `"warded/0.8"`, which changes nothing for a bundle
  and keeps the `depends_on` of an earlier-labelled agreement without
  effect in RFC-0005 `Structure`. The `spec` rows of §4 and §7, §3,
  §9.2, §10.2 (amendments across protocol versions), §10.3, §11 and §13
  are amended accordingly.
- Continuity adds no bundle member, no result key and no code;
  `E_SCHEMA` and `E_LINEAGE` at A7.2 gain the reasons stated in §11.
- Bundle (§7): new optional member `witness_checkpoints`, 0–256 witness
  checkpoint envelopes (RFC-0002 §5.11), absent being equivalent to `[]`
  (B2). `key_events` may hold key events of the new type
  `"warded.key-event.witnessed"` (RFC-0002 §5.10), by which an identity
  designates witnesses; every other reserved type stays noted (K1).
- Steps: new CP1–CP7 (§8.4a), which validate every checkpoint after K9 and
  before D1. New C9b: a self-signed consent of a witnessed participant
  whose key state is not fresh at `at` is noted `E_KEY_STATE_STALE` or
  `E_KEY_STATE_CONFLICT` and not counted; RFC-0003 step C15.2 does the same
  for a delegated consent whose root issuer is witnessed. C9b joins C15 and
  R4 among the steps that read `at` (§8.1). KeyState, D9, S8, C9a and
  `RevokedSet` are unchanged: a revocation never depends on freshness.
- Result object (§9.3): `key_revocation` may now be `"fresh"`, when every
  counted participant is witnessed; new key `key_freshness`, after
  `key_basis`: the freshness of each witnessed identity of `identities`.
  The identity report keeps its six keys.
- New optional input: the **supplied key history** (§8.1, RFC-0002 §6.6),
  key event logs and key snapshots that the verifier holds. Its checks
  H1–H6 run after the `at` check and before P1, and a failure is a usage
  error. The key steps K1–K9 then run on the key events of the bundle and
  of the logs, with K8a and KC for the records of the key snapshots (§8.4).
  A log acts as if its events were in the bundle; a defect found only
  against a key snapshot is noted `E_KEY_SNAPSHOT_CONFLICT` (KS0, at S8,
  C9a and C10). INVALID now depends on the bundle bytes and the supplied
  key history (§8.1, §9.1). New key `key_snapshots` in the result, after
  `key_freshness`.
- New codes: `E_DUPLICATE_CHECKPOINT` (INVALID), `E_KEY_STATE_STALE`,
  `E_KEY_STATE_CONFLICT` and `E_KEY_SNAPSHOT_CONFLICT` (INDETERMINATE).
- Changed outcomes for existing inputs, with no supplied key history: none,
  apart from `spec`, the identifiers derived from it (including the
  `event_id` of a rotation that seals a re-issued statement, and the
  `identities[].tip` that names it), the order of arrays sorted by such
  identifiers, and the new keys `key_freshness` and `key_snapshots`, which
  are `[]` (or `null` where `identities` is `null`) for every bundle
  without a witnessed key event and every call without a key snapshot. A
  lineage element labelled with the previous value, `E_SCHEMA` under every
  earlier version, is accepted when that value is `"warded/0.7"`; lineage
  elements labelled `"warded/0.6"` or below keep `E_SCHEMA`. A key event of
  type `"warded.key-event.witnessed"`, noted `E_UNSUPPORTED_KEY_EVENT` by
  earlier versions, is now decided.
- **Archival verification.** A `warded/0.8` verifier never verifies an
  earlier bundle (B1). A result under an earlier version is obtained with
  that version's verifier: each version of the Go reference implementation
  is tagged in the repository as `protocol/vX.Y.Z` (Go module version
  `vX.Y.Z`); the last `warded/0.7` version is `protocol/v0.7.0`. Tools that
  re-check records SHOULD report a bundle of another `spec` value as such,
  not as a different result (RFC-0007 §11.8).
- Section numbers: §4.1, §4.1.1 and §8.4a are new; §14.1 is new; the former
  §14.1–§14.6 are now §14.2–§14.7.
- Every `agreement/` test vector is re-minted under `warded/0.8`, and its
  expected result is unchanged apart from the identifiers, the order of
  arrays sorted by them and the new keys `key_freshness` and
  `key_snapshots`; `testvectors/README.md` lists the intended differences,
  including the vectors whose rotations carry seals. Vectors that used
  `warded/0.8` as an unsupported `spec` value now use `warded/0.9`; vectors
  whose lineage elements carry a value below the continuity set keep their
  values and outcomes. New vectors carry forward frozen `warded/0.7`
  agreement objects (`testvectors/continuity/`, S5) and cover the
  continuity set, the order rule and what continuity does not cover, and
  new vectors cover witnessed key events, witness checkpoints and
  freshness, and the supplied key history (`testvectors/README.md`).

### 14.2 Changes from `warded/0.6` to `warded/0.7`

`warded/0.6` (milestone M2b) was superseded, without compatibility: a
`warded/0.7` verifier halted on a `warded/0.6`, `warded/0.5`, `warded/0.4`,
`warded/0.3`, `warded/0.2` or `warded/0.1` bundle with
`E_UNSUPPORTED_SPEC` (B1); for the current rule, see §14.1. The change
recorded the maintainer decisions of 2026-12-09 on ADR-0010, taken with
milestone M5 (resource delegations and requests), which also added
RFC-0007.

- `spec` is `"warded/0.7"` in the bundle, the agreement, every lineage
  element and every consent, delegation and revocation status. Because
  `spec` is hashed, every identifier differs from its `warded/0.6`
  counterpart and every signature must be made again; a `warded/0.6`
  agreement must be re-minted under `warded/0.7` to be amended or named in
  a lineage (ADR-0008, decision D4). Key events carry no `spec` member
  (RFC-0002 §5.8): their format is the same in both versions, and
  inceptions, hence `did:warded` identifiers, do not change. A seal,
  however, covers one version's payload, `spec` included (RFC-0002 §5.5,
  §5.8): a rotation that seals a statement re-minted under `warded/0.7`
  lists the new seal, so it is a different key event, with another
  `event_id`, and so is every later rotation chained to it by `prev`.
- Delegations (RFC-0003 §4.1, §7.8): new optional members `servers` and
  `resources`, which make a delegation a **resource delegation**; `roles`
  is required on consent delegations only; the kind rule and the root rule
  of each kind are checked at D1 (`E_SCHEMA`). C12 gains a kind clause (a
  child has `servers` if and only if its parent has) and subset clauses
  for `servers` and `resources` (`E_AMPLIFICATION`); C13 gains the clause
  "the leaf has no `servers`" (`E_SCOPE`). A resource delegation in a
  bundle of this document passes D1–D9 like any delegation, can be revoked
  by the same statuses, and never makes a consent count.
- New hash tags `warded/v1/request-id` and `warded/v1/request-args`, and
  signature tag `warded/v1/request` (RFC-0006 §5, §6.2), used by RFC-0007
  only.
- New document RFC-0007 (resource requests): its algorithm VerifyRequest
  reuses steps K1–K9, D1–D9, S1–S8, C10, C12, C14 and C15, and calls this
  algorithm on the agreement bundle to which a resource delegation is
  bound (RFC-0007 step QA). Its five new codes are never produced by this
  algorithm (§11).
- Steps, bundle, result object and error codes of this document are
  otherwise unchanged; §1, §9.2 and §11 gain pointers to RFC-0007.
- Changed outcomes for existing inputs: none, apart from `spec`, the
  identifiers derived from it (including the `event_id` of a rotation that
  seals a re-minted statement, and the `identities[].tip` that names it)
  and the order of arrays sorted by such identifiers. A `warded/0.6`
  delegation re-minted under `warded/0.7` is a consent delegation and
  meets every new clause, so every re-minted bundle yields the same
  verdict and error code; `servers` and `resources`, which were `E_SCHEMA`
  under `warded/0.6`, are accepted where RFC-0003 §4.1 allows them.
- Section numbers: §14.1 is new; the former §14.1–§14.5 are now
  §14.2–§14.6.
- Every `agreement/` test vector is re-minted under `warded/0.7`, and its
  expected result is unchanged apart from the identifiers and the order of
  arrays sorted by them; `testvectors/README.md` lists the intended
  differences, including the vectors whose rotations carry seals. Vectors
  that used `warded/0.7` as an unsupported `spec` value now use
  `warded/0.8`; new vectors cover the kind rule and the new clauses of C12
  and C13 (`testvectors/README.md`).

### 14.3 Changes from `warded/0.5` to `warded/0.6`

`warded/0.5` (milestone M4) was superseded, without compatibility: a
`warded/0.6` verifier halted on a `warded/0.5`, `warded/0.4`, `warded/0.3`,
`warded/0.2` or `warded/0.1` bundle with `E_UNSUPPORTED_SPEC` (B1); for the
current rule, see §14.1. The change recorded the maintainer decisions
D1–D6 of 2026-12-09 on ADR-0009, taken with milestone M2b (identity
rotation and recovery).

- `spec` is `"warded/0.6"` in the bundle, the agreement, every lineage
  element and every consent, delegation and revocation status. Because
  `spec` is hashed, every identifier differs from its `warded/0.5`
  counterpart and every signature must be made again; a `warded/0.5`
  agreement must be re-minted under `warded/0.6` to be amended or named in
  a lineage (ADR-0008, decision D4). Key events carry no `spec` member and
  are unaffected by later bumps (RFC-0002 §5.8).
- Identity (RFC-0002, rewritten): new actor identifier form `did:warded`,
  a rotatable identity defined by key events. It is accepted in
  `participants[].actor`, `commitments[].by`, consent `participant`,
  delegation `issuer` and `counterparties`, and status `issuer`;
  `signature.key` and delegation `audience` remain `did:key` only
  (RFC-0002 §3.3). The `did:key` rules are unchanged.
- New hash tags `warded/v1/key-event-id`, `warded/v1/next-key` and
  `warded/v1/statement-seal`, and signature tag `warded/v1/key-event`
  (RFC-0006 §5, §6.2).
- Bundle (§7): new optional member `key_events`, 0–256 key event
  envelopes of any identities, in any order.
- Steps (§8): A1, D1, S1 and C1 accept `did:warded` where RFC-0002 §3.3
  allows it; A3, D2 and S2 check rules 5–6 only for `did:key` values; new
  steps K1–K9 (RFC-0002 §6) after A8; D5, S4 and C6 depend on the form of
  the actor (for a `did:warded` actor, rules 5–6 on `signature.key`, else
  `E_KEY`); D8 and S7 verify under `signature.key`; new steps D9, S8 and
  C9a judge the key that signed for a `did:warded` actor (RFC-0002 §7.1):
  D9 records a key-state code with the delegation, which C10 notes when a
  chain reaches it, and S8 notes only for a status whose key is outside
  its issuer's presented chain; `RevokedSet` also takes the `revoked` list
  of a status unusable at S8 whose key is in that chain, for the
  delegations signed by that key only (RFC-0002 §7.4);
  new step C14a notes `E_PARTY_KEY` when a link audience is an op key of a
  `did:warded` participant, and C13 is unchanged; K1 notes a key event of
  a reserved type (`E_UNSUPPORTED_KEY_EVENT`) instead of failing it. The
  order is P1, B1–B2, A1–A8, K1–K9, D1–D9, S1–S8, `RevokedSet`, C1–C15
  (with C9a and C14a), R1–R4.
- Result object (§9.3): `key_revocation` is computed (`"unsupported"` or
  `"unchecked"`; `"fresh"` is reserved for M2b.1); new keys `identities`
  and `key_basis`.
- Error codes (§11): new `E_DUPLICATE_KEY_EVENT`, `E_KEL` and
  `E_KEL_AUTHORITY` (INVALID) and `E_UNSUPPORTED_KEY_EVENT`,
  `E_KEL_MISSING`, `E_KEY_UNKNOWN`, `E_KEY_COMPROMISED`, `E_KEL_DUPLICITY`
  and `E_PARTY_KEY` (INDETERMINATE). Existing codes gain steps: `E_SCHEMA`
  (K1), `E_KEY` (K2, D5, S4), `E_UNSUPPORTED_ALG` (K4),
  `E_SIGNATURE_ENCODING` (K5), `E_SIGNATURE` (K6). `E_SIGNER_MISMATCH` is
  reported for `did:key` actors only.
- Changed outcomes for existing inputs: none, apart from `spec` and the
  identifiers. For a bundle whose actors are all `did:key` and that has no
  `key_events`, every step reports the same code as under `warded/0.5`,
  `key_revocation` stays `"unsupported"`, and the result gains
  `identities: []` and `key_basis: []` (`null` when INVALID or halted). A
  `did:warded` value, which was `E_SCHEMA` under `warded/0.5`, is accepted
  where RFC-0002 §3.3 allows it.
- Section numbers: §8.4 is renamed "Agreement and key events"; §14.1 is
  new; the former §14.1–§14.4 are now §14.2–§14.5.
- Every `agreement/` test vector is re-minted under `warded/0.6`, and its
  expected result gains the new keys. Vectors that used `warded/0.6` as an
  unsupported `spec` value now use `warded/0.7` (`testvectors/README.md`).

### 14.4 Changes from `warded/0.4` to `warded/0.5`

`warded/0.4` (milestone M3) was superseded, without compatibility: a
`warded/0.5` verifier halted on a `warded/0.4`, `warded/0.3`, `warded/0.2`
or `warded/0.1` bundle with `E_UNSUPPORTED_SPEC` (B1); for the current
rule, see §14.1. The change recorded the maintainer decisions D1–D6 of
2026-12-08 on ADR-0008, taken with milestone M4 (amendments, dependencies,
conflicts).

- `spec` is `"warded/0.5"` in the bundle, the agreement, every lineage
  element and every consent, delegation and revocation status. A
  `warded/0.4` agreement cannot be amended or named in a lineage: it must be
  re-minted under `warded/0.5`, which gives it new identifiers (ADR-0008,
  decision D4). Domain tags keep their `v1` names; no tag is added.
- Agreement object (§4): `version` is an integer from 1 to 32, checked at
  A1 (a value above 32 is `E_SCHEMA`); new members `base` (required if and
  only if `version` ≥ 2), `depends_on` and `resolves`; `origin` entries may
  be `version_id`s.
- Bundle (§7): new optional member `lineage`, 0–31 agreement objects of
  versions 1 to n − 1, in ascending version order, without consents.
- Identifiers (§5): for a version n ≥ 2, `agreement_id` is the `version_id`
  of version 1, derived from the lineage. Consents to such a version carry
  that `agreement_id` (C2).
- Steps (§8): B2 checks `lineage`; A1 checks the new members; A6 computes
  `version_id` (the old A6 halt is removed and the old A7 moves up); A7 is
  new (lineage count, elements, hash links, no removal of an actor,
  `agreement_id`, self-dependency). The order is P1, B1–B2, A1–A8, D1–D8,
  S1–S7, `RevokedSet`, C1–C15, R1–R4.
- Scope of delegated consent (C13, RFC-0003 §7.3, ADR-0008 decision D2): a
  leaf `agreements` caveat is matched against `version_id` instead of
  `agreement_id`, and a delegated consent to an agreement with `base` or
  `resolves` requires an `agreements` caveat on the root of its chain,
  hence on every link, containing its `version_id`. For a version 1 without `resolves` the two identifiers are
  equal, so every existing M2 and M3 scope vector keeps its code.
- Changed outcomes for existing inputs: a `version: 2` agreement without
  `base` is now `E_SCHEMA` (A1), and one with `base` but no lineage halts
  with `E_LINEAGE_MISSING` (A7.1), instead of halting with
  `E_UNSUPPORTED_VERSION` (old A6). A `version: 2` agreement with `base`
  and inverted validity is `E_VALIDITY` (A5 precedes A7); without `base`
  it is `E_SCHEMA` (A1).
- Result object (§9.3): new keys `lineage`, `depends_on`,
  `dependency_check` (always `"unsupported"`) and `supersession` (always
  `"unchecked"`). A run is halted if it stops at B1 or at A7.1; on
  `E_LINEAGE_MISSING`, `version_id` is set and `agreement_id` is `null`.
- Error codes (§11): new `E_LINEAGE`, `E_PARTICIPANT_DROPPED`,
  `E_DEPENDENCY` (INVALID) and `E_LINEAGE_MISSING` (INDETERMINATE, halt);
  `E_UNSUPPORTED_VERSION` is retired. `E_SCHEMA`, `E_DUPLICATE_PARTICIPANT`,
  `E_KEY`, `E_UNKNOWN_PARTICIPANT` and `E_VALIDITY` are also reported for
  lineage elements (A7.2).
- Section numbers: §10 is split into §10.1 (independence and provenance,
  the former §10) and the new §10.2 (amendments), §10.3 (dependencies) and
  §10.4 (resolution declarations). §14.1 is new; the former §14.1–§14.3
  are now §14.2–§14.4.
- Every `agreement/` test vector is re-minted under `warded/0.5`, and its
  expected result gains the new keys with their constant or empty values.

### 14.5 Changes from `warded/0.3` to `warded/0.4`

`warded/0.3` (milestone M2 as amended) was superseded, without
compatibility: a `warded/0.4` verifier halted on a `warded/0.3`,
`warded/0.2` or `warded/0.1` bundle with `E_UNSUPPORTED_SPEC` (B1); for the
current rule, see §14.1. The change recorded the maintainer decisions of
2026-12-08 on ADR-0007 (decision D3), taken with milestone M3.

- `spec` is `"warded/0.4"` in the bundle, the agreement and every consent,
  delegation and revocation status. Apart from that value, **every schema is
  unchanged**: no member, step, error code or result field is added,
  removed or changed. Domain tags keep their `v1` names.
- Because `spec` is part of the hashed content, every `version_id`,
  `agreement_id`, `delegation_id` and `status_id` differs from its
  `warded/0.3` counterpart, and every signature must be made again. All
  `agreement/` test vectors are re-minted under `warded/0.4`.
- RFC-0005 (negotiation, M3) embeds bundles of this document and verifies
  each one with this algorithm on its canonical form (RFC-0005 §9.8). A
  bundle verified inside a negotiation and the same bundle verified alone
  give identical results.
- RFC-0006 §5 and §6.2 register three new tags for RFC-0005; this document
  does not use them.

### 14.6 Changes from `warded/0.2` to `warded/0.3`

`warded/0.2` (milestone M2) was superseded, without compatibility: a
`warded/0.3` verifier halted on a `warded/0.2` or `warded/0.1` bundle with
`E_UNSUPPORTED_SPEC` (B1); for the current rule, see §14.1. The change
recorded the maintainer decisions of 2026-12-08 on ADR-0005.

- `spec` is `"warded/0.3"` in the bundle, the agreement and every consent,
  delegation and revocation status. Domain tags keep their `v1` names.
- Root caveat rule (checked at step D1): a root delegation (no `parent`)
  must carry `agreements` or `counterparties`, or both (RFC-0003 §4.1);
  otherwise `E_SCHEMA`. A bundle
  that was VALID under `warded/0.2` with an open root has no `warded/0.3`
  equivalent: the principal must issue a restricted root.
- Unchanged: every other step, member, error code and result field. The
  participant-audience rule (RFC-0003 §7.7), retroactive revocation
  (RFC-0003 §11.3) and the 24-hour `check=none` cap (step D3) are confirmed, not
  changed.

### 14.7 Changes from `warded/0.1` to `warded/0.2`

`warded/0.1` (milestone M1) was superseded by `warded/0.2`. The protocol is
pre-release: no compatibility with `warded/0.1` bundles is kept, and its
text remains available only in version control history. A `warded/0.2` verifier halted on
a `warded/0.1` bundle with `E_UNSUPPORTED_SPEC` (B1); for the current rule,
see §14.1.

- `spec` is `"warded/0.2"` in the bundle, the agreement and every consent,
  delegation and revocation status. Domain tags keep their `v1` names.
- New bundle members `delegations` and `revocations` (§7), validated in new
  steps D1–D8 (§8.5) and S1–S7 (§8.6), which run after A8 and before the
  consents.
- New optional consent member `authority` (§6.1). C6 now has a delegated
  form; C9 continues to C10–C15 (VerifyChain, RFC-0003 §10) for delegated
  consents.
- Result object: `revocation` (always `"none"`) is replaced by
  `key_revocation` (always `"unsupported"`) and `delegation_revocation`; new
  member `authority` (§9.3).
- New error codes: `E_DUPLICATE_DELEGATION`, `E_DUPLICATE_REVOCATION`,
  `E_AUTHORITY_CHAIN`, `E_AMPLIFICATION`, `E_SCOPE`, `E_REVOKED`,
  `E_AUTHORITY_MISSING`, `E_AUTHORITY_NOT_YET_VALID`,
  `E_AUTHORITY_EXPIRED`, `E_REVOCATION_STALE`. Existing codes gain steps:
  `E_SCHEMA` (D1, S1), `E_KEY` (D2, S2, C6), `E_VALIDITY` (D3),
  `E_SIGNER_MISMATCH` (D5, S4), `E_UNSUPPORTED_ALG` (D6, S5),
  `E_SIGNATURE_ENCODING` (D7, S6), `E_SIGNATURE` (D8, S7).
- New hash tags `warded/v1/delegation-id` and
  `warded/v1/revocation-status-id`, signature tags `warded/v1/delegation`
  and `warded/v1/revocation-status`, and integer time arithmetic `secs()`
  (RFC-0006 §4.2, §5, §6.2).
- Section numbers: §8.5 Delegations and §8.6 Revocation statuses are new;
  Consents, Acceptance and Result moved to §8.7, §8.8 and §8.9. §14 is new.
- R4 computes `window` only when no reason has been noted. Under
  `warded/0.1` every note that let R3 run also left a consent missing, so an
  INDETERMINATE result with R3 run always had `state = PROPOSED`; under
  `warded/0.2` it may have `state = ACCEPTED` and `missing_consents = []`
  (a note from D6 or S5), and the §9.3 table says so explicitly.
- Unchanged: the canonical JSON profile, identifier syntax, the agreement
  object apart from `spec`, steps P1, A1–A8, C1–C5, C7–C9 and R1–R3 apart
  from the `spec` value and the delegated branch, and the meaning of every
  `warded/0.1` error code.
