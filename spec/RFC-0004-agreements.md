# RFC-0004 — Agreements, Consent and Verification (M1)

| | |
|---|---|
| Status | Draft (normative for milestone M1) |
| Protocol version | `warded/0.1` |
| License | CC-BY-4.0 (see `spec/LICENSE`) |
| Related | RFC-0002 (identity), RFC-0006 (canonical JSON, signatures), `testvectors/README.md` |

Key words as in RFC 2119 / RFC 8174.

## 1. Scope

M1 defines the smallest unit of verifiable cooperation: **one version of an
agreement between two or more actors, and the independent consents of those
actors to that exact version**. It defines how any party, with no server and
no network, decides whether such an agreement is accepted.

In scope: the agreement version object, the consent statement, the
verification bundle, identifier derivation, the validation algorithm, the
verification result (`VALID` / `INVALID` / `INDETERMINATE`) and error codes.

Out of scope for M1 (later milestones): amendments and version chains,
delegation (an agent consenting on behalf of another actor), revocation, key
rotation, negotiation events, invitations and admission policies,
dependencies, conflicts, evidence, suspension and termination.

## 2. Concepts

- **Actor**: identified by an M1 actor identifier (RFC-0002).
- **Agreement version**: an immutable JSON object (§4). Its identifier is
  derived from its content (§5). Changing any byte of its canonical form
  produces a different version.
- **Consent**: a statement signed by one participant, accepting one exact
  agreement version in one exact role (§6).
- **Bundle**: an agreement version plus zero or more consents, the unit given
  to a verifier (§7).
- **Accepted**: every consent required by the version's consent rule is
  present and valid.

Agreements are **created by their participants' signatures**, not by any
service. An agreement version becomes accepted the moment the last required
consent exists; any verifier holding the bundle computes the same identifier
and the same result.

## 3. General rules for protocol objects

- Every object is a JSON object parsed under `warded-json-v1` (RFC-0006 §2).
- Objects are **closed**: a member not listed in this document is an error
  (`E_SCHEMA`). There is no extension mechanism in M1. Any new member, any
  consent rule that needs parameters, and any signature algorithm whose key
  or signature does not fit the §6.2 syntax MUST be introduced under a new
  bundle `spec` value, on which an M1 verifier halts at step B1
  (`E_UNSUPPORTED_SPEC`). Within `warded/0.1`, steps A6, A8 and C7 apply only
  to values that otherwise fit the M1 schema exactly.
- Patterns follow RFC-0006 §4.0 (full-string match, ASCII classes).
- "Required" members MUST be present; "optional" members MAY be absent but,
  when present, MUST satisfy their rule. `null` is never a valid value in M1
  objects.
- Lengths of strings marked "bytes" are counted in UTF-8 bytes after escape
  decoding.
- "Unique" for an array means no two elements are equal (strings compared
  exactly).

## 4. Agreement version object

```json
{
  "type": "warded.agreement",
  "spec": "warded/0.1",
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
| `spec` | yes | exactly `"warded/0.1"` |
| `version` | yes | integer ≥ 1 (checked in step A1). Only `1` is supported in M1 (step A6). |
| `nonce` | yes | `b64url` decoding to 16–64 bytes. Chosen at random (≥ 128 bits of entropy) by the creator, so that two agreements with otherwise identical content get distinct identifiers. |
| `created_at` | yes | `timestamp`. A **declaration** by the creator, not a verified fact. |
| `title` | yes | string, 1–256 bytes |
| `intent` | no | string, 1–4096 bytes. Human-readable purpose. |
| `participants` | yes | array of 2–32 participant objects |
| `participants[].actor` | yes | M1 actor identifier (RFC-0002) |
| `participants[].role` | yes | string matching `^[a-z][a-z0-9-]{0,62}$` |
| `commitments` | yes | array of 0–64 commitment objects (may be empty) |
| `commitments[].id` | yes | string matching `^[a-z0-9][a-z0-9-]{0,62}$`; unique within the array |
| `commitments[].by` | yes | M1 actor identifier; MUST be a participant (step A4) |
| `commitments[].text` | yes | string, 1–4096 bytes. Human-readable obligation; M1 does not interpret it. |
| `consent` | yes | object with exactly one member `rule`: string matching `^[a-z][a-z0-9-]{0,62}$`. Only `"unanimous"` is supported in M1. The pattern is checked in step A1, the supported value in step A8. |
| `validity` | no | object with members `not_before` and/or `not_after` (at least one), each a `timestamp`. `not_before` is inclusive, `not_after` exclusive. |
| `origin` | no | array of 1–16 unique `hashref`. Agreement identifiers this agreement was derived from, **for provenance only** (§10). |

The order of `participants` is significant only for reporting
(`missing_consents` is listed in this order). It is part of the signed
content.

## 5. Identifiers

```
version_id   = hashref("warded/v1/agreement-version", agreement)    (RFC-0006 §5)
agreement_id = version_id    when version = 1
```

`agreement` here is the parsed agreement version object, canonicalized with
`warded-jcs-v1`. The identifier of an agreement is the identifier of its first
version. M1 only handles first versions, so both identifiers are equal; they
are kept as two fields so that amendments (later milestones) can reference
the stable `agreement_id` while consenting to a specific `version_id`.

## 6. Consent statement

### 6.1 Payload

```json
{
  "type": "warded.consent",
  "spec": "warded/0.1",
  "agreement_id": "sha256:…",
  "version_id": "sha256:…",
  "participant": "did:key:z6Mk...bob",
  "role": "counterparty",
  "decision": "accept",
  "signed_at": "2026-12-08T10:05:00Z"
}
```

| Member | Req. | Rule |
|---|---|---|
| `type` | yes | exactly `"warded.consent"` |
| `spec` | yes | exactly `"warded/0.1"` |
| `agreement_id` | yes | `hashref` |
| `version_id` | yes | `hashref` |
| `participant` | yes | M1 actor identifier |
| `role` | yes | role syntax (§4). Repeating the role makes the consent explicit about *what position* the signer accepts (handoff Decision B, item 3). |
| `decision` | yes | exactly `"accept"`. Refusals belong to negotiation (M3). |
| `signed_at` | yes | `timestamp`. A declaration by the signer, not verified. |

### 6.2 Signed envelope

```json
{
  "payload": { …consent payload… },
  "signature": {
    "alg": "Ed25519",
    "key": "did:key:z6Mk...bob",
    "value": "<86 b64url characters>"
  }
}
```

| Member | Req. | Rule |
|---|---|---|
| `payload` | yes | consent payload (§6.1) |
| `signature` | yes | object with exactly `alg`, `key`, `value` |
| `signature.alg` | yes | string matching `^[A-Za-z0-9-]{1,32}$`. Only `"Ed25519"` is supported. |
| `signature.key` | yes | M1 actor identifier of the signer |
| `signature.value` | yes | string matching `^[A-Za-z0-9_-]{1,128}$`; its decoding is checked in step C8 |

The signature is computed over `M("warded/v1/consent", payload)` (RFC-0006
§6.2). In M1 the signer MUST be the participant itself (`signature.key` equal
to `payload.participant`): **no actor can consent for another**. Delegated
consent is M2 and will add an explicit delegation proof; it will never be
inferred.

## 7. Bundle

```json
{
  "type": "warded.bundle",
  "spec": "warded/0.1",
  "agreement": { …agreement version… },
  "consents": [ …signed envelopes… ]
}
```

| Member | Req. | Rule |
|---|---|---|
| `type` | yes | exactly `"warded.bundle"` |
| `spec` | yes | string; see step B1 |
| `agreement` | yes | object (validated in steps A1–A6) |
| `consents` | yes | array of 0–32 values (each validated in steps C1–C9) |

A bundle is a transport container. It is **not** signed and has no
identifier; its formatting is irrelevant because every hash and signature is
computed over the canonical form of the agreement and of each payload.

Bundle assembly is outside the validation algorithm, but assemblers SHOULD
include at most one consent per participant and SHOULD include only consents
they have checked individually against the agreement (steps C1–C9 with its
`agreement_id` and `version_id`). Because validation stops at the first
error, one defective or extra element makes the whole bundle INVALID, even
when the other elements alone would yield VALID (§13, bundle poisoning).

## 8. Validation algorithm

### 8.1 Inputs and outputs

Inputs: the bundle as raw bytes, and a verification time `at`, a string.
Before P1 the verifier MUST check that `at` is a valid `timestamp`
(RFC-0006 §4.1). If it is not, the verifier MUST NOT run the algorithm and
MUST NOT produce a result object; it reports a usage error to its caller.
This check does not depend on the bundle. A verifier MUST NOT read a clock, a network or any state other
than these inputs: identical inputs MUST produce identical results.

The algorithm maintains:

- `invalid`: the first INVALID error code (once set, the algorithm stops);
- `indeterminate`: the list of INDETERMINATE reason codes, in order;
- `valid_consents`: the set of participants with a fully verified consent.

The steps below run in order. "**Fail X**" means: set `invalid = X` and stop.
"**Note X**" means: append `X` to `indeterminate` and continue. "**Halt X**"
means: append `X` to `indeterminate` and stop.

### 8.2 Parsing

- **P1.** Apply the `warded-json-v1` checks (RFC-0006 §2.1). On failure,
  fail with the reported code (`E_SIZE`, `E_UTF8`, `E_JSON`, `E_STRING`,
  `E_NUMBER`, `E_DUPLICATE_KEY` or `E_DEPTH`).

### 8.3 Bundle

- **B1.** The value is an object with a member `spec` whose value is a
  string; otherwise fail `E_SCHEMA`. If `spec` is not `"warded/0.1"`, halt
  `E_UNSUPPORTED_SPEC`.
- **B2.** The bundle satisfies §7 (members, `type`, `agreement` is an object,
  `consents` is an array of at most 32 elements); otherwise fail `E_SCHEMA`.

### 8.4 Agreement

- **A1.** The agreement satisfies every rule of §4 except the ones checked in
  later steps (participant uniqueness, A2; key validity, A3; commitment
  authors, A4; validity order, A5; `version` equal to 1, A6; `consent.rule`
  equal to `"unanimous"`, A8). `version` being an integer ≥ 1 and
  `consent.rule` matching its pattern are checked here. Identifier rules 1–4 of
  RFC-0002 §3 apply here. Otherwise fail `E_SCHEMA`.
- **A2.** The `participants[].actor` values are unique; otherwise fail
  `E_DUPLICATE_PARTICIPANT`.
- **A3.** For each participant in array order, its actor key satisfies
  RFC-0002 §3 rules 5–6; otherwise fail `E_KEY`.
- **A4.** For each commitment in array order, `by` is a participant actor;
  otherwise fail `E_UNKNOWN_PARTICIPANT`.
- **A5.** If both `validity.not_before` and `validity.not_after` are present,
  `not_before < not_after`; otherwise fail `E_VALIDITY`.
- **A6.** If `version` is not `1`, halt `E_UNSUPPORTED_VERSION`.
- **A7.** Compute `version_id` and `agreement_id` (§5).
- **A8.** If `consent.rule` is not `"unanimous"`, note
  `E_UNSUPPORTED_CONSENT_RULE`.

### 8.5 Consents

For each element `e` of `consents`, in array order:

- **C1.** `e` satisfies §6.2 and its `payload` satisfies §6.1 (members,
  types, syntax; identifier rules 1–4 of RFC-0002 §3); otherwise fail
  `E_SCHEMA`.
- **C2.** `payload.agreement_id` equals `agreement_id` and
  `payload.version_id` equals `version_id`; otherwise fail
  `E_WRONG_AGREEMENT`.
- **C3.** `payload.participant` is a participant actor; otherwise fail
  `E_NOT_PARTICIPANT`.
- **C4.** `payload.role` equals that participant's role; otherwise fail
  `E_ROLE_MISMATCH`.
- **C5.** No earlier element of `consents` has the same
  `payload.participant`; otherwise fail `E_DUPLICATE_CONSENT`.
- **C6.** `signature.key` equals `payload.participant`; otherwise fail
  `E_SIGNER_MISMATCH`.
- **C7.** If `signature.alg` is not `"Ed25519"`, note `E_UNSUPPORTED_ALG` and
  continue with the next element (this consent is not counted).
- **C8.** `signature.value` passes RFC-0006 §6.4 steps 1–4; otherwise fail
  `E_SIGNATURE_ENCODING`.
- **C9.** The signature verifies (the key was validated in A3, since C3 and C6 make it a participant key) (RFC-0006 §6.4 step 5) under the key of
  `signature.key` over `M("warded/v1/consent", payload)`; otherwise fail
  `E_SIGNATURE`. On success, add `payload.participant` to `valid_consents`.

### 8.6 Acceptance

- **R1.** If `E_UNSUPPORTED_CONSENT_RULE` was noted, `state` is unknown;
  skip R2–R3.
- **R2.** Rule `unanimous`: the required set is every participant.
  `missing_consents` = participants (in `participants` order) not in
  `valid_consents`.
- **R3.** If `missing_consents` is empty, `state = ACCEPTED`; otherwise
  `state = PROPOSED` and note `E_CONSENT_MISSING`.
- **R4.** If `state = ACCEPTED`, compute `window` from `at` and `validity`:
  `BEFORE_VALIDITY` if `not_before` is present and `at < not_before`;
  `AFTER_VALIDITY` if `not_after` is present and `at ≥ not_after`;
  otherwise `WITHIN_VALIDITY`.

### 8.7 Result

- If `invalid` is set: verdict **INVALID**.
- Else if `indeterminate` is non-empty: verdict **INDETERMINATE**.
- Else: verdict **VALID** (this implies `state = ACCEPTED`).

## 9. Verification result

### 9.1 Definitions

**VALID** — the bundle is well-formed; every required participant has signed,
with a key matching their identifier, a consent that accepts this exact
agreement version in their declared role; every check of §8 passed; nothing
in the bundle was unsupported. *VALID establishes, from the bundle alone,
that the agreement version is accepted by all its participants.*

**INVALID** — the bundle contains something that is wrong: malformed or
non-canonicalizable input, a schema violation, an inconsistent agreement, a
consent bound to another version, signed by someone else, duplicated, or
carrying a bad signature. INVALID is **permanent under `warded/0.1`**: no additional
evidence can make this bundle valid for a `warded/0.1` verifier; adding or
fixing data yields a different bundle. Because objects are closed (§3), an
object written for a later specification is INVALID here unless its bundle
`spec` differs (B1). An INVALID result is a judgement on the bundle, not on
the agreement version: a bundle rebuilt from correctly verified consents may
be VALID (§13).

**INDETERMINATE** — no defect was found in what could be checked, but the
verifier cannot conclude that the agreement is accepted: required consents
are missing, or the bundle declares a protocol version (`spec`) the verifier
does not support, or uses, in an object that otherwise fits the M1 schema, an
agreement version, consent rule or signature algorithm the verifier does not
support (§3). Another
verifier, or the same verifier with more consents, may reach VALID.
INDETERMINATE does **not** assert the absence of defects (a halt stops
checking early).

Consumers MUST treat anything other than VALID as "not established".

### 9.2 What VALID does not mean

- It does **not** mean the agreement is active, in force, legally binding or
  fulfilled. `window` reports only the declared validity period relative to
  `at`; suspension, termination and expiry events do not exist in M1.
- It does **not** grant authority. A resource server MUST still apply its own
  access control (handoff §10); an agreement is an input to that decision,
  never a replacement for it.
- It does **not** mean no key was compromised or revoked. M1 has no
  revocation mechanism; every result carries `"revocation": "none"` to say so
  explicitly (NEG-010).
- Timestamps (`created_at`, `signed_at`) are declarations by their authors
  and are not verified (AN-007).

### 9.3 Result object

A verifier reports:

```json
{
  "verdict": "VALID | INVALID | INDETERMINATE",
  "error": "E_… or null",
  "agreement_id": "sha256:… or null",
  "version_id": "sha256:… or null",
  "state": "ACCEPTED | PROPOSED | null",
  "missing_consents": ["did:key:…"] ,
  "window": "BEFORE_VALIDITY | WITHIN_VALIDITY | AFTER_VALIDITY | null",
  "revocation": "none"
}
```

| Field | VALID | INVALID | INDETERMINATE |
|---|---|---|---|
| `error` | `null` | the failing code | the **first** noted reason |
| `agreement_id`, `version_id` | set | `null` | set if step A7 was reached, else `null` |
| `state` | `ACCEPTED` | `null` | `PROPOSED` if R3 ran, else `null` |
| `missing_consents` | `[]` | `null` | the list if R2 ran, else `null` |
| `window` | set | `null` | `null` |
| `revocation` | `"none"` | `"none"` | `"none"` |

An implementation MAY add a non-normative human-readable `detail` string.
Conformance compares every other field exactly.

## 10. Independence and provenance (AN-001, NEG-004, NEG-006)

- An agreement inherits **nothing** from the agreements listed in `origin`:
  no participants, permissions, obligations or constraints. `origin` is a
  provenance declaration. M1 verifiers do not resolve it and its presence
  never changes the verdict. It is an unverified claim: listing an agreement
  in `origin` proves no relationship with it.
- The creator of an agreement version is not authenticated as such. What is
  authenticated is each participant's consent to the whole version.
- An agreement version is immutable. Any change produces a new `version_id`;
  consents to the old version do not apply to it (C2). Creating a new
  agreement never modifies an existing one: it is a separate object with its
  own identifier, participants, consents and lifecycle.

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
| `E_SCHEMA` | INVALID | B1, B2, A1, C1 |
| `E_DUPLICATE_PARTICIPANT` | INVALID | A2 |
| `E_KEY` | INVALID | A3 |
| `E_UNKNOWN_PARTICIPANT` | INVALID | A4 |
| `E_VALIDITY` | INVALID | A5 |
| `E_WRONG_AGREEMENT` | INVALID | C2 |
| `E_NOT_PARTICIPANT` | INVALID | C3 |
| `E_ROLE_MISMATCH` | INVALID | C4 |
| `E_DUPLICATE_CONSENT` | INVALID | C5 |
| `E_SIGNER_MISMATCH` | INVALID | C6 |
| `E_SIGNATURE_ENCODING` | INVALID | C8 |
| `E_SIGNATURE` | INVALID | C9 |
| `E_UNSUPPORTED_SPEC` | INDETERMINATE (halt) | B1 |
| `E_UNSUPPORTED_VERSION` | INDETERMINATE (halt) | A6 |
| `E_UNSUPPORTED_CONSENT_RULE` | INDETERMINATE | A8 |
| `E_UNSUPPORTED_ALG` | INDETERMINATE | C7 |
| `E_CONSENT_MISSING` | INDETERMINATE | R3 |

## 12. Invariants covered by M1

| Invariant | How M1 enforces it | Steps |
|---|---|---|
| AN-001 independence | New agreement = new object; `origin` is provenance only | §10 |
| AN-003 new participants consent | Every participant must sign | R2 |
| AN-004 affected actors consent (M1 approximation) | Every participant must consent; M1 treats exactly the participants as the affected actors. Effects on actors outside the agreement are out of scope until M4 | R2 |
| AN-006 immutable versions | Content-derived `version_id`; consents bound to it | A7, C2 |
| AN-007 declarations vs facts | Timestamps are declarations; result says so | §9.2 |
| NEG-002 participation ≠ consent | Being listed is not consenting; missing consent → not VALID | R3 |
| NEG-003 no commitment without authority (partial) | Only the participant's own key can consent; authority of a key to commit a person or organization is M2 | C6 |
| NEG-004 own lifecycle | Agreement identity independent of origin | §10 |
| NEG-006 no silent modification | Any change → new version → old consents do not apply | C2 |
| NEG-009 signatures bound to exact version | Payload binds `version_id`; signature over canonical bytes | C2, C9 |
| NEG-010 explicit revocation freshness | `"revocation": "none"` in every result | §9.3 |

## 13. Security considerations

- **Replay.** A consent names one `version_id`, which commits to the
  agreement's random `nonce`; it cannot be replayed onto another agreement or
  another version. A whole bundle can be copied, which is harmless: it is a
  public proof. Applications that need freshness must bind it themselves.
- **Signature is not authority.** VALID shows that each participant's key
  signed. It does not show that the key holder may commit a person or an
  organization (M2 delegation), nor that a resource server must comply.
- **Key compromise.** Undetectable in M1 (no rotation, no revocation). Do not
  use M1 agreements to gate high-value resources without the resource
  server's own controls.
- **Privacy (AN-008).** The whole agreement is visible to anyone holding the
  bundle. Do not put private content in it; reference private documents by
  hash in `text`/`intent` instead. Selective disclosure is future work.
- **Human display.** `title`, `intent` and commitment `text` are signed
  verbatim with no normalization. Applications that ask a human to consent
  SHOULD show invisible, bidirectional and confusable characters explicitly.
- **Denial of service.** Size, depth and array limits bound verifier work.
- **Unsupported features fail safe.** Nothing a verifier does not understand
  ever yields VALID. A different bundle `spec` (B1), an agreement `version`
  other than 1 (A6), a consent `rule` other than `unanimous` (A8) and an
  `alg` other than `Ed25519` (C7) yield INDETERMINATE when the object
  otherwise fits §4 and §6. Any other unknown member, shape or key type is
  `E_SCHEMA` (INVALID). Forward compatibility relies on the bundle `spec`.
- **Bundle poisoning.** Anyone who can add an element to the consents an
  assembler collects can make the bundle INVALID (for example an unsigned
  copy of a real participant's consent triggers `E_DUPLICATE_CONSENT` at C5).
  This never produces a false VALID. Assemblers should check consents
  individually (§7).
- **Nonce quality.** Verifiers cannot check that `nonce` was random. A
  predictable nonce lets others precompute identifiers; a reused nonce with
  identical content yields the same identifier (the same agreement).
