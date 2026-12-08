# Warded conformance test vectors (M1, M2, M3, M4)

License: CC0-1.0 (see `LICENSE`). Normative references: RFC-0006 (canonical
JSON, time arithmetic, signatures), RFC-0002 (identity), RFC-0003
(delegation, revocation), RFC-0004 (agreements, verification), RFC-0005
(negotiation). Protocol version: `warded/0.5`.

Under `warded/0.5` every `agreement/` and every `negotiation/` vector is
**re-minted**: every `spec` value becomes `"warded/0.5"`, so every
identifier and signature changes, while the rule each vector exercises and
its expected verdict and error code stay the same, except where the
coverage lists below state a changed outcome (RFC-0004 §14.1, RFC-0005
§21.1). Every expected result gains the `warded/0.5` keys: in RFC-0004
results `lineage`, `depends_on`, `dependency_check` and `supersession`; in
RFC-0005 results `conflicts` (and `conflict_check: "declared"`), and in
each candidate `version` and `amends_origin`. When the vectors are
re-minted, the re-minted expected results MUST be diffed against the
`warded/0.4` ones rule by rule (a one-time check against the `warded/0.4`
vectors that the re-minted ones replace): the only intended differences
are:

- the `spec` value and the identifiers and signatures derived from it;
- the new keys with their constant values or their values for an M3
  input: `dependency_check: "unsupported"`, `supersession: "unchecked"`
  and `conflict_check: "declared"` always; `lineage` and `depends_on`
  `[]` wherever `agreement_id` is set and `null` on INVALID or halted
  RFC-0004 runs (RFC-0004 §9.3); `conflicts` `[]` on VALID and non-halted
  INDETERMINATE RFC-0005 runs and `null` on INVALID or halted ones
  (RFC-0005 §11.3); candidate `version` (`1`, or `null` when the
  agreement fails RFC-0004 A1–A5) and `amends_origin` (`false`);
- the candidate `agreement_id` of every M3 vector whose inner result is
  INVALID or halted at B1 while its agreement passes RFC-0004 A1–A5 and
  A7: `null` under `warded/0.4`, now `Structure(V).agreement_id` (here
  `V`, a version 1), because it is read from the agreement bytes instead
  of the inner result (RFC-0005 §10.1, §21.1). Among the M3 vectors below
  this is the circumvention vector (inner `E_SCOPE`), the retroactive
  revocation vector (inner `E_REVOKED`) and the REJECTED vector with a
  duplicated consent (inner `E_DUPLICATE_CONSENT`); the same applies to
  their permutation twins and to any other M3 vector that meets the
  condition (for example a candidate bundle whose `spec` is
  `"warded/0.6"`, inner halt at B1); a candidate whose agreement fails A1
  (the proposed `warded/0.4` agreement) keeps `null`;
- the changed outcomes listed below.

The M4 vectors are listed in "Required coverage for M4".

Every conforming implementation MUST reproduce every expected result below
**exactly**. CI runs the Go and TypeScript implementations over all vectors
and fails on any difference.

## Layout

```
testvectors/
├── index.json                 list of every vector (generated)
├── keys.json                  public test identities (generated)
├── canonical/<id>/            canonicalization vectors
│   ├── input.json             raw input bytes (may be deliberately invalid)
│   ├── output.json            expected canonical bytes (only when no error)
│   └── vector.json            descriptor
├── agreement/<id>/            verification vectors
│   ├── bundle.json            raw bundle bytes (may be deliberately invalid)
│   └── vector.json            descriptor
└── negotiation/<id>/          negotiation vectors (M3)
    ├── negotiation.json       raw negotiation bundle bytes (may be deliberately invalid)
    └── vector.json            descriptor
```

M2 adds **no new category and no new file**. Delegated consents,
delegations and revocation statuses are members of the bundle (RFC-0004
§7), so every M2 vector is an `agreement/` vector; only the `expected`
result object changes (below). There is no `authority/` category in M2
(standalone authority checks are deferred, ADR-0005; resource capabilities
are outside Warded, ADR-0006).

M3 adds the `negotiation/` category: a negotiation bundle (RFC-0005 §7) is
verified by its own entry point, `VerifyNegotiation`, and has its own
result object (RFC-0005 §11.3). The RFC-0004 bundles it embeds are verified
by the unchanged RFC-0004 algorithm.

`<id>` is `NNN-short-name`. Inputs are stored as raw files, byte for byte;
tools MUST read them as bytes, never as text with newline or encoding
conversion. (`.gitattributes` marks the directory `-text`.)

## `index.json`

```json
{
  "spec": "warded/0.5",
  "canonical": ["canonical/001-key-order", "..."],
  "agreement": ["agreement/001-valid-two-party", "..."],
  "negotiation": ["negotiation/001-mvp-resolved-self-signed", "..."]
}
```

## Canonical vector descriptor

```json
{
  "id": "007-duplicate-key",
  "description": "Duplicate member names are rejected.",
  "category": "invalid",
  "expected_error": "E_DUPLICATE_KEY"
}
```

- `category`: `valid` | `invalid` | `adversarial`.
- `expected_error`: `null` when the input is valid; then `output.json` holds
  the exact expected canonical bytes. Otherwise the RFC-0006 error code.

A runner canonicalizes `input.json` and compares either the output bytes or
the error code.

## Agreement vector descriptor

```json
{
  "id": "004-consent-for-other-version",
  "description": "Bob's consent names the version_id of a different agreement.",
  "category": "adversarial",
  "invariants": ["NEG-009", "AN-006"],
  "verification_time": "2026-12-08T12:00:00Z",
  "expected": {
    "verdict": "INVALID",
    "error": "E_WRONG_AGREEMENT",
    "agreement_id": null,
    "version_id": null,
    "lineage": null,
    "depends_on": null,
    "state": null,
    "missing_consents": null,
    "window": null,
    "key_revocation": "unsupported",
    "delegation_revocation": null,
    "authority": null,
    "dependency_check": "unsupported",
    "supersession": "unchecked"
  }
}
```

- `category`: `valid` | `invalid` | `indeterminate` | `adversarial`.
- `invariants`: handoff invariant IDs the vector exercises (may be empty).
- `verification_time`: REQUIRED, a valid `timestamp`. A runner MUST treat a
  descriptor with an invalid `verification_time` as a malformed vector, not
  as a verification result.
- `expected`: the exact result object of RFC-0004 §9.3, without `detail`:
  exactly the keys `verdict`, `error`, `agreement_id`, `version_id`,
  `lineage`, `depends_on`, `state`, `missing_consents`, `window`,
  `key_revocation`, `delegation_revocation`, `authority`,
  `dependency_check` and `supersession`. The `warded/0.1` key
  `revocation` no longer exists.

A runner verifies `bundle.json` at `verification_time` and compares every
field of `expected` exactly (parsed JSON; arrays in order, including the
order of `authority` entries, `chain` and `status_times`). A result with a
missing or extra key (other than `detail`) is a failure.

Example `expected` for a VALID bundle where Alice consented through a
one-link chain to Agent A and Bob signed himself:

```json
{
  "verdict": "VALID",
  "error": null,
  "agreement_id": "sha256:…",
  "version_id": "sha256:…",
  "lineage": [],
  "depends_on": [],
  "state": "ACCEPTED",
  "missing_consents": [],
  "window": "WITHIN_VALIDITY",
  "key_revocation": "unsupported",
  "delegation_revocation": "fresh",
  "authority": [
    { "participant": "did:key:…alice", "signer": "did:key:…agent-a",
      "chain": ["sha256:…"], "status_times": ["2026-12-08T09:00:00Z"] }
  ],
  "dependency_check": "unsupported",
  "supersession": "unchecked"
}
```

## Required coverage (normative)

The vector set MUST contain at least the following. Unless stated
otherwise, each agreement vector is an otherwise valid bundle with one
change.

Canonicalization (`canonical/`):

- valid: key ordering by UTF-16 code units, including a supplementary-plane
  name versus a U+E000–U+FFFF name; nested objects and arrays; every escape
  form of §3 (`\b \t \n \f \r`, `\u00XX` lowercase, `\"`, `\\`); U+007F,
  U+2028, U+2029 and `/` left raw; escaped input (`é`, `\/`) re-emitted
  raw; no normalization (U+00E9 versus U+0065 U+0301 as distinct keys);
  safe-integer bounds; whitespace stripped; idempotence on canonical input.
- invalid, one per rule of RFC-0006 §2: `E_SIZE` (1,048,577 bytes);
  `E_UTF8` (overlong, encoded surrogate, truncated sequence, > U+10FFFF);
  `E_JSON` (BOM, trailing content, raw control character, bad escape,
  missing comma); `E_STRING` (lone high and lone low surrogate escapes,
  escaped and raw noncharacters U+FFFE and U+FDD0, U+1FFFF); `E_NUMBER` and
  `E_JSON` for every example of RFC-0006 §2.2; `E_DUPLICATE_KEY` (including
  a duplicate revealed only after escape decoding); `E_DEPTH` (depth 33,
  and depth 32 accepted).
- detection order: every example of RFC-0006 §2.1 "Detection points".

Agreement (`agreement/`):

- valid: 2 participants; the 4-actor MVP cast; consents in a different order
  than participants; with and without `intent`, `validity`, `origin`,
  `commitments`; each `window` value.
- one vector per error code of RFC-0004 §11, and for `E_SCHEMA` at least:
  unknown member, missing member, wrong `type`, `spec` `"warded/0.1"`
  inside the agreement or a consent of a `warded/0.5` bundle, `null` value,
  `version: 0`, `version: 33`, `version: 2` without `base`, `version: 1`
  with `base`, `consent.rule` `"Unanimous"`, empty `validity`, duplicate commitment id, nonce decoding
  to 15 and to 65 bytes, invalid timestamp (`2026-02-29`, `24:00:00`,
  offset), trailing `\n` in a role, an alg, a timestamp, a hashref, a commitment
  id; a did:key of 55, 57 and 100,000 characters; a did:key with a
  non-Ed25519 multicodec; a non-canonical base58 did:key; a consents array of
  33 elements; a non-object consent element.
- indeterminate: bundle `spec` `"warded/0.6"` with arbitrary content; a
  well-formed `warded/0.1` bundle (an M1 bundle, including its `warded/0.1`
  agreement and consents) → halt `E_UNSUPPORTED_SPEC`;
  `version: 2` with a valid `base` and validity but no `lineage` → halt
  `E_LINEAGE_MISSING` (`version_id` set, `agreement_id: null`; this
  replaces the `warded/0.4` `E_UNSUPPORTED_VERSION` vector); `version: 2`
  with `base`, no `lineage` and `not_before ≥ not_after` (→ INVALID
  `E_VALIDITY`, A5 precedes A7); `consent.rule` `"majority"`; one consent with `alg: "X"` (and the same participant then
  missing); a missing consent; zero consents.
- adversarial: consent for another agreement; consent for another version
  (one byte changed in `title`); valid consent replayed from another
  agreement; consent signed by Mallory naming Bob (`E_SIGNER_MISMATCH`);
  Mallory not a participant; role mismatch; duplicate consent (an unsigned
  copy after a valid one); a payload modified after signing; signature over
  non-canonical bytes of the payload; signature with the wrong domain tag;
  an `E_UNSUPPORTED_ALG` consent followed by an INVALID one (→ INVALID).

Signature edge cases (`agreement/`, each an otherwise valid bundle with
one consent signature or participant key replaced):

- `S = L`, and `S = S_valid + L` → `E_SIGNATURE_ENCODING`;
- `R` with y ≥ p (y = p, y = p + 1 with sign bit, y = 2^255 − 1) →
  `E_SIGNATURE_ENCODING`;
- `R` equal to each of the 10 encodings of RFC-0006 §6.5 →
  `E_SIGNATURE_ENCODING`;
- participant key equal to each of the 10 encodings of RFC-0006 §6.5, and a
  non-canonical key (y ≥ p) → `E_KEY`;
- participant key canonical but not a curve point → `E_SIGNATURE`;
- signature value with 85 and 87 characters, with padding `=`, with
  non-zero unused trailing bits → `E_SCHEMA` or `E_SIGNATURE_ENCODING` as
  RFC-0004 C1/C8 assign;
- a mixed-order participant key `A = [a]B + T8`, with a signature whose
  `k ≡ 0 (mod 8)` → VALID (both equations accept);
- the same key with `k ≢ 0 (mod 8)` → `E_SIGNATURE` (cofactored verifiers
  accept it, cofactorless reject it);
- `R' = [r]B + T8` with `S = r + k'·a` recomputed for `k' = H(R'||A||M)`,
  `k' ≢ 0 (mod 8)` → `E_SIGNATURE` (cofactored verifiers accept it,
  cofactorless reject it); and, separately, `R' = R + T8` with `S` left
  unchanged → `E_SIGNATURE` (rejected by both equations; a malleability
  check, not a discriminator).

Each descriptor's `description` names the spec rule it exercises.

## Required coverage for M2 (normative)

Every M1 vector above is regenerated under the current value `warded/0.5`
(all `spec` values `"warded/0.5"`, result objects with the M2 and M4
keys). In
addition, the vector
set MUST contain at least the following agreement vectors. Unless stated
otherwise, each is an otherwise valid bundle whose consent for `alice` is
delegated to `agent-a` by a one-link chain (`check=status`, with a fresh
status; since `warded/0.3` every link of a principal's chain carries
`counterparties` listing the other participant, `bob` for `alice` and `alice`
for `bob`, unless a vector states otherwise), with one change; `agent-a` and `agent-b` are never participants
except where stated. Each item is one vector unless it lists several.

Valid baselines:

- one-link chain, `check=status`, fresh → VALID,
  `delegation_revocation: "fresh"`, one `authority` entry;
- one-link chain, `check=none` → VALID, `"unchecked"`, `status_times`
  `[null]`;
- two-link chain `alice → agent-a → agent-b` with `agent-b` signing,
  mixed `check=status` root and `check=none` leaf → VALID, `"unchecked"`;
- two delegated consents (two participants) placed in the bundle in the
  reverse of `participants` order → `authority` ordered by `participants`;
- unused but valid delegation and unused valid status alongside only
  self-signed consents → VALID, `delegation_revocation: "none"`,
  `authority: []`;
- `delegations` and `revocations` present as `[]`, and both absent →
  **two vectors** whose bundles differ in bytes (members `[]` versus members
  absent, only self-signed consents) and whose `expected` objects are
  identical: VALID, `delegation_revocation: "none"`, `authority: []`;
- status with several fresh statuses for one link → `status_times` is
  the greatest `issued_at`;
- **fixed delegation id**: a vector whose description quotes the
  complete delegation payload and its `delegation_id`, and whose
  `expected.authority[0].chain[0]` is that id. Any change to
  `warded/v1/delegation-id` hashing or canonicalization breaks it.

Integer time arithmetic (RFC-0006 §4.2, RFC-0003 §9):

- status `issued_at == at - max_age` → fresh (VALID);
- status `issued_at` one second earlier → `E_REVOCATION_STALE`;
- status `issued_at == at` → fresh (VALID);
- status `issued_at == at + 1s` → not fresh, `E_REVOCATION_STALE`;
- year 0001: `at` and windows near `0001-01-01T00:00:00Z` such that
  `secs(at) - max_age` is negative → fresh (VALID);
- year 9999: `at`, windows and `issued_at` in year 9999 → VALID;
- `max_age` 60 and `max_age` 31536000, each at its exact boundary;
- `max_age` 59 and 31536001 → `E_SCHEMA`;
- `check=none` windows spanning 2028-02-29 (leap day) and spanning
  2100-02-28/03-01 (2100 is not a leap year), each of exactly 86400 s →
  VALID and of 86401 s → `E_VALIDITY`.

Validity bounds (C15, D3):

- `at == leaf.not_before` → VALID; one second earlier →
  `E_AUTHORITY_NOT_YET_VALID`;
- `at == leaf.not_after` → `E_AUTHORITY_EXPIRED`;
- `check=none` with a window of exactly 86400 s → VALID; 86401 s →
  `E_VALIDITY`;
- delegation `not_before == not_after` → `E_VALIDITY`.

Chain length (C10):

- 8 links, all present → VALID;
- 9 links, all present → `E_AUTHORITY_CHAIN`;
- 9 links with the top (root) one missing from the bundle →
  `E_AUTHORITY_CHAIN` (not `E_AUTHORITY_MISSING`).

Ordering conflicts (first code is deterministic):

- missing link plus a bad consent signature → `E_SIGNATURE`;
- a leaf that amplifies its parent (both present) while the parent's
  own parent is missing from the bundle → `E_AUTHORITY_MISSING` (C10 stops
  before C12);
- revoked link that is also expired at `at` → `E_REVOKED`;
- stale link plus a revoked link → `E_REVOKED`;
- two consents failing differently (one `E_SCOPE`, one
  `E_AMPLIFICATION`), in both array orders → the code of the first in
  array order;
- same INVALID bundle verified at two different `verification_time`
  values → identical results (INVALID never depends on `at`).

Revocation and freshness (RFC-0003 §8–§9):

- root link revoked by its issuer → `E_REVOKED`; and the same with the
  revoking status listed before or after an older status that lists the
  link as active (order-independent);
- intermediate link revoked by its own issuer → `E_REVOKED`;
- link id listed in `revoked` by a status from **another** issuer →
  no effect (VALID);
- the R1 attack: a later status from the issuer omits a revoked id from
  both lists, and no status listing it as revoked is in the bundle; the link
  is not in any fresh `active` list → `E_REVOCATION_STALE`;
- the same id in `active` and `revoked` of one status → `E_SCHEMA`;
- two statuses with the same payload (one with members in another
  order) → `E_DUPLICATE_REVOCATION`;
- two delegations with the same payload → `E_DUPLICATE_DELEGATION`;
- an unused status with `alg: "X"` (alongside the baseline's fresh
  status, so the consent counts) → exactly:
  `{"verdict":"INDETERMINATE","error":"E_UNSUPPORTED_ALG","agreement_id":<set>,"version_id":<set>,"lineage":[],"depends_on":[],"state":"ACCEPTED","missing_consents":[],"window":null,"key_revocation":"unsupported","delegation_revocation":"fresh","authority":[<the baseline entry>],"dependency_check":"unsupported","supersession":"unchecked"}`
  with `agreement_id` and `version_id` set to the baseline's identifiers
  (RFC-0004 §8.8, §9.3);
- a delegation with `alg: "X"` used by the consent → INDETERMINATE
  `E_UNSUPPORTED_ALG`, `state: "PROPOSED"`, `missing_consents: [alice]`,
  `window: null`, `delegation_revocation: "none"`, `authority: []`, and no
  other note from that consent (the first note is still
  `E_UNSUPPORTED_ALG`, from D6);
- a status with `alg: "X"` from the link's issuer that lists the link in
  `revoked` (alongside the baseline's fresh status) → it is ignored; the
  consent still counts; exactly the same `expected` object as the unused
  status with `alg: "X"` above (INDETERMINATE `E_UNSUPPORTED_ALG`, not
  `E_REVOKED`; `state: "ACCEPTED"`, `missing_consents: []`,
  `window: null`, `delegation_revocation: "fresh"`, one `authority` entry);
- a usable status from `alice` whose `active` has exactly 256 unique
  ids including the link id, and whose `revoked` has exactly 256 unique ids
  disjoint from `active` and containing no id of the chain → VALID (one
  vector); the same status with 257 `active` ids → `E_SCHEMA`; with 257
  `revoked` ids → `E_SCHEMA` (two vectors);
- **issuer match for `active`** (§9 condition 1): the baseline's
  `alice` status is replaced by a usable status from `agent-a` (the
  delegate) listing the root link in `active`, with `issued_at == at` →
  `E_REVOCATION_STALE`; the same with the status issued by `charlie` (a
  third party) → `E_REVOCATION_STALE`;
- **issuer match for a non-root link**: chain `alice → agent-a →
  agent-b`, both links `check=status`; one usable status from `alice`
  listing **both** link ids in `active`, and no status from `agent-a` →
  `E_REVOCATION_STALE` (the leaf is issued by `agent-a`, so `alice`'s status
  does not make it fresh);
- **freshness of every link, not only the leaf** (C15.2):
  (a) chain `alice → agent-a → agent-b`, root `check=status` whose only
  `alice` status is older than `max_age`, leaf `check=none` inside its
  window → `E_REVOCATION_STALE`; (b) the same with a `check=status` leaf
  that has a fresh `agent-a` status → `E_REVOCATION_STALE`; (c) a 3-link
  chain `alice → agent-a → agent-b → agent-a` with every link
  `check=status`, root and leaf fresh, and the intermediate link
  (issued by `agent-a`) stale → `E_REVOCATION_STALE` (three vectors);
- **revoked `check=none` links** (C14 applies whatever `check`): a
  one-link chain whose root has `check=none` and a usable `alice` status
  lists it in `revoked` → `E_REVOKED`; chain `alice → agent-a → agent-b`
  with a `check=status` fresh root and a `check=none` leaf that a usable
  `agent-a` status lists in `revoked` → `E_REVOKED` (two vectors).

Signers and keys:

- consent with `authority` signed under a small-order key (one of the
  RFC-0006 §6.5 encodings) and no delegation naming that key in the bundle
  → `E_KEY` at C6, before any signature operation or chain resolution (a
  delegation naming it as audience would fail earlier, at D2);
- `authority` present with `signature.key == participant` →
  `E_SIGNER_MISMATCH`;
- delegation with `issuer == audience` → `E_SCHEMA`;
- delegation issuer key and audience key each in the rejected-encodings
  list → `E_KEY` (D2); status issuer likewise → `E_KEY` (S2);
- delegation and status with `signature.key != issuer` →
  `E_SIGNER_MISMATCH` (D5, S4);
- delegation and status signature encoding and verification failures,
  including a signature with the wrong domain tag (for example a
  delegation signed with `warded/v1/consent`) → `E_SIGNATURE_ENCODING` /
  `E_SIGNATURE` (D7, D8, S6, S7).

Shape and attenuation (C11, C12):

- root issuer is not the participant → `E_AUTHORITY_CHAIN`;
- a link whose issuer is not its parent's audience →
  `E_AUTHORITY_CHAIN`;
- leaf audience is not the consent signer → `E_AUTHORITY_CHAIN`;
- one vector per attenuation rule → `E_AMPLIFICATION`: child action not
  in parent; child role not in parent; child without `agreements` under a
  parent with it; child `agreements` not a subset; same two for
  `counterparties`; child without `commitments: "none"` under a parent
  with it; parent `delegate: 0` with a child; child `delegate` not smaller;
  child `not_before` earlier; child `not_after` later.

Caveats and scope (C13):

- `agreement.consent` missing from the leaf `actions` (for example
  only `agreement`) → `E_SCOPE`;
- consent role not in leaf `roles` → `E_SCOPE`;
- the agreement's `version_id` (equal to its `agreement_id` for a
  version 1) not in leaf `agreements` → `E_SCOPE`;
- a `counterparties` violation (a participant other than the principal
  is not listed) → `E_SCOPE`;
- a `commitments: "none"` violation (a commitment `by` the principal) →
  `E_SCOPE`;
- self-dealing agent: the leaf audience is a participant → `E_SCOPE`;
  and an intermediate audience is a participant → `E_SCOPE`;
- dual agency, documenting that the participant-audience rule compares
  keys only (RFC-0003 §7.7, §12): `alice` and `bob` each delegate to
  `agent-a` (not a participant), and `agent-a` signs both delegated
  consents → VALID with two `authority` entries, both with signer
  `agent-a`, ordered as `participants`;
- empty `roles` (and empty `actions`, `agreements`, `counterparties`)
  → `E_SCHEMA`;
- an action with a trailing `\n`, an uppercase letter, and `agreement.*`
  → `E_SCHEMA`.

Schema (D1, S1, B2, C1):

- delegation with `issued_at`, with an unknown member, without
  `not_before`, with `revocation` `{"check":"none","max_age":60}`, with
  `{"check":"status"}`, with `check` `"crl"`, with `delegate` 8, with
  `commitments` `"all"` → `E_SCHEMA`;
- status with an unknown member, a non-hashref id → `E_SCHEMA`;
- `delegations` and `revocations` with 33 elements, not an array, or
  `null` → `E_SCHEMA`; a non-object element → `E_SCHEMA`;
- consent `authority` not a hashref → `E_SCHEMA`.

Root caveat rule (checked at step D1; ADR-0005, `warded/0.3`, RFC-0003 §4.1):

- a root delegation with neither `agreements` nor `counterparties` →
  `E_SCHEMA`, also when no consent uses it;
- a root with `agreements` only, and a root with `counterparties` only →
  VALID (the second has the same bytes as the baseline, kept as a named
  vector for the rule);
- a non-root link with neither (its parent restricted) → not `E_SCHEMA`
  but `E_AMPLIFICATION` (C12).

Spec and identifiers:

- a `warded/0.1` bundle, a well-formed `warded/0.2` bundle (an M2 bundle
  with a delegated consent), a well-formed `warded/0.3` bundle (the same
  with a restricted root) and a well-formed `warded/0.4` bundle (the same
  under `warded/0.4`) → halt `E_UNSUPPORTED_SPEC`,
  `delegation_revocation: null`, `authority: null`, `lineage: null`,
  `depends_on: null` (RFC-0004 §14.1);
- a delegation or status with `spec` `"warded/0.1"`, `"warded/0.2"`,
  `"warded/0.3"` or `"warded/0.4"` → `E_SCHEMA`;
- the fixed `delegation_id` vector (see "Valid baselines").

## Negotiation vector descriptor (M3)

```json
{
  "id": "064-inert-not-member-outsider-propose",
  "description": "Mallory, not a member, proposes; the event is inert.",
  "category": "adversarial",
  "invariants": ["NEG-001", "NEG-008"],
  "verification_time": "2026-12-08T12:00:00Z",
  "expected": {
    "verdict": "VALID",
    "error": null,
    "negotiation_id": "sha256:…",
    "state": "UNDER_DISCUSSION",
    "members": ["did:key:…", "did:key:…"],
    "heads": ["sha256:…"],
    "inert": [ { "event": "sha256:…", "code": "E_NOT_MEMBER" } ],
    "ignored_agreements": [],
    "candidates": [ { "version_id": "sha256:…", "…": "…" } ],
    "conflicts": [],
    "key_revocation": "unsupported",
    "conflict_check": "declared",
    "time": "declared"
  }
}
```

- `category`, `invariants`, `verification_time`: as for agreement vectors.
- `expected`: the exact result object of RFC-0005 §11.3, without `detail`
  (at the top level and inside each candidate `result`), with exactly its
  keys; each candidate has exactly the keys of RFC-0005 §10.1 (never
  `detail`), each candidate `result` exactly the keys of RFC-0004 §9.3,
  and each conflict, subject and resolution object exactly the keys of
  RFC-0005 §10.4.2 and §10.4.3.
  Runners ignore `detail` where RFC-0005 §11.3 allows it, including on both
  sides of the standalone versus embedded comparison below.

A runner verifies `negotiation.json` at `verification_time` with
`VerifyNegotiation` and compares every field of `expected` exactly (parsed
JSON, arrays in order). In addition, each implementation's test suite MUST
check, for every negotiation vector whose result has candidates, that
verifying each embedded bundle alone (its canonical bytes, with the
RFC-0004 entry point, at the same `verification_time`) gives exactly the
`result` of the candidate with that `version_id` (standalone versus
embedded equivalence, RFC-0005 §9.8).

## Required coverage for M3 (normative)

The vector set MUST contain at least the following `negotiation/` vectors,
all produced by the generator and reproduced by both implementations. Unless stated otherwise, each vector is built from the
MVP scenario of RFC-0005 §19 with one change: genesis `founders: [alice,
bob]`, `origin: [AGR-001]`, policy `member-invite`; events `e1 =
join(alice)`, `e2 = join(bob)`, `e3 = propose(bob, V2)`, `e4 =
invite(alice, charlie, e3)`, `e5 = join(charlie, e4)`; AGR-002 (`V2`) with
participants `alice`, `bob`, `charlie`. `agent-a` is never a participant of
AGR-002. Every embedded bundle and every event uses `warded/0.5`. Each item
is one vector unless it lists several.

MVP and snapshots (RFC-0005 §19 steps 2–7):

- the full sequence with all three consents to `V2` self-signed →
  VALID, state RESOLVED, `V2` ACCEPTED, `unadmitted: []`;
- the same with `alice`'s consent delegated to `agent-a` by a one-link
  chain scoped `agreements: [V2]`, `actions: ["agreement.consent"]`,
  `roles: [alice's role]`, with a fresh status → VALID, RESOLVED, `V2`
  ACCEPTED, the inner `authority` entry present;
- snapshots of the same scenario, each closed under `prev` and verified on
  its own: after `e2` → OPEN, `candidates: []`; after `e3` with the draft
  (`consents: []`) → UNDER_DISCUSSION, `V2` PENDING (inner INDETERMINATE
  `E_CONSENT_MISSING`, `unadmitted: [charlie]`); after `e5` without consents
  → `V2` PENDING, `unadmitted: []`.

AGR-001 unchanged (RFC-0005 §12.4, §19 step 9):

- an agreement vector holding the scenario's AGR-001 (`alice`, `agent-a`,
  `bob`, all self-signed) → VALID. The generator builds AGR-001 once and
  uses its `agreement_id` in the MVP genesis `origin`, so this vector's
  expected result is the standalone result of the very agreement the
  negotiation starts from, and no negotiation vector can change it;
- adversarial relabel: a member's `propose(agreement=V1)` with AGR-001's
  bundle embedded → VALID, that event inert `E_ORIGIN_PROPOSED`, `V1` not
  among the candidates (the embedded bundle passes O3, is not run, and `V1`
  is listed in `ignored_agreements`);
- AGR-001's bundle embedded with no `propose` naming it → INVALID
  `E_UNREFERENCED_AGREEMENT`;
- circumvention: `alice`'s consent to `V2` delegated under a delegation
  scoped `agreements: [V1]` → outer VALID, `V2` PENDING, inner INVALID
  `E_SCOPE`.

Retroactive revocation (§19 step 12): the delegated MVP variant plus a
second candidate `V3` (an agreement among `alice` and `bob`, proposed by
`alice`, self-signed), then `alice`'s status revoking `agent-a`'s
delegation added to the `V2` bundle → outer VALID, `V2` PENDING with inner
INVALID `E_REVOKED` (`participants` still `[alice, bob, charlie]`, read from
the agreement bytes), `V3` ACCEPTED, state PARTIALLY_RESOLVED (NEG-008).

Verdict codes (RFC-0005 §15), one vector each unless stated:

- `E_WRONG_NEGOTIATION` (an event of another negotiation);
  `E_DUPLICATE_EVENT` (the same payload twice, with identical and with
  different signature bytes, and with a first copy noted at V6 because of
  `alg: "X"`); a first copy with a forged signature before the valid copy
  → `E_SIGNATURE` (V8 fails before V4 reaches the later copy);
  `E_DUPLICATE_AGREEMENT`;
  `E_UNREFERENCED_AGREEMENT`, including two smuggling variants: a
  `warded/0.4` bundle and a `version: 2` bundle without `lineage`, each
  embedded with no `propose` or `declare-conflict` naming its `vid`;
- O3 counts every well-formed `propose`: an embedded bundle named only by
  an unusable `propose` (`alg: "X"`) → INDETERMINATE `E_UNSUPPORTED_ALG`,
  and one named only by an unresolved `propose` (a dangling `prev`) →
  INDETERMINATE `E_EVENT_MISSING`, each with its `vid` in
  `ignored_agreements`, never `E_UNREFERENCED_AGREEMENT`;
- `E_EVENT_MISSING` (a dangling `prev`, INDETERMINATE, every field
  computed); `E_PROPOSAL_CONTENT_MISSING` (an admitted proposal whose bundle
  is absent, candidate `result: null`);
- halts: `E_UNSUPPORTED_SPEC` for negotiation bundles with `spec`
  `"warded/0.4"` and `"warded/0.6"` (`negotiation_id: null`);
  `E_UNSUPPORTED_ADMISSION_POLICY` for policy `"unanimous-invite"`
  (`negotiation_id` set, everything else null);
- `E_UNSUPPORTED_ALG` on an event (`alg: "X"`);
- the reused codes: `E_SCHEMA`, `E_KEY` (a founder key and an invitee key
  in the RFC-0006 §6.5 list), `E_SIGNER_MISMATCH`, `E_SIGNATURE_ENCODING`,
  `E_SIGNATURE` (including an event signed with the `warded/v1/consent`
  tag), `E_DUPLICATE_PARTICIPANT` (a duplicate founder);
- a proposed `warded/0.4` bundle whose agreement is also `warded/0.4` (an
  admitted `propose` names its `vid`) → outer VALID, candidate PENDING,
  inner INDETERMINATE `E_UNSUPPORTED_SPEC` (`participants: null`,
  `version: null`, `agreement_id: null`, because the agreement fails
  RFC-0004 A1);
- a proposed `version: 2` agreement with a valid `base` and no `lineage`
  (otherwise valid under `warded/0.5`) → outer VALID, inner INDETERMINATE
  `E_LINEAGE_MISSING` (inner `version_id` set, `agreement_id: null`),
  candidate `participants` set (A1–A5 pass), `version: 2`, `agreement_id:
  null`, `amends_origin: false` (this replaces the `warded/0.4`
  `E_UNSUPPORTED_VERSION` vector);
- an embedded `warded/0.6` element of depth 31 (its `vid` named by an
  admitted `propose`, although P1 rejects the bundle before any naming is
  looked at) → INVALID `E_DEPTH` (RFC-0005 §7.3), although the same element
  verified alone is INDETERMINATE `E_UNSUPPORTED_SPEC`;
- the other P1 codes on a negotiation bundle: `E_SIZE`, `E_UTF8`, `E_JSON`,
  `E_STRING`, `E_NUMBER` and `E_DUPLICATE_KEY`.

Schema (`E_SCHEMA`): unsorted `prev`; a duplicate entry in `prev`; an
unknown kind; the reserved kind `resolve`; a member of another kind (for example `proposal` in a
`propose`); a `role` member in an `invite`; an `authority` member on an
event; a founder list of 0 elements; `admission` with an extra member; an
event `spec` `"warded/0.4"` inside a `warded/0.5` negotiation bundle; a
founder and an invitee that fail RFC-0002 §3 rules 1–4 (`E_SCHEMA` at N1
and V1, not `E_KEY`); a negotiation bundle `spec` that is not a string
(`E_SCHEMA` at B1, not a halt).

Inert codes (each with an outer VALID; RFC-0005 §9.7):

- `E_NOT_INVITED`: a non-founder joins without an invite; a founder's join
  carries an invite; a join cites an invite addressed to someone else; a
  join cites a valid invite that is not in its causal past (three or four
  vectors);
- `E_NOT_MEMBER`: an outsider (`mallory`) proposes; an outsider whose
  join is inert proposes on top of that join (`Member` needs an admitted
  join);
- `E_CAUSALITY`: an invite on a concurrent branch whose proposal is not an
  ancestor; a reject whose `proposal` names an admitted event of another
  kind (an invite); a `propose` whose `counters` is not an ancestor;
- `E_SELF_INVITE`: a member invites itself;
- `E_NOT_PROPOSER`: `bob` withdraws `alice`'s proposal;
- `E_ORIGIN_PROPOSED` (above);
- check order (the first failing check gives the code): an outsider
  proposing an agreement listed in `origin` → `E_NOT_MEMBER`; an outsider's
  reject whose proposal is not an ancestor → `E_NOT_MEMBER`; a self-invite
  whose proposal is not an ancestor → `E_CAUSALITY`.

Graph shapes:

- a diamond DAG (two concurrent events joined by a later event citing both);
- a join listed in `events` before the invite it cites, referencing it
  correctly → admitted (order independence);
- a dangling `prev` → INDETERMINATE `E_EVENT_MISSING` (above);
- an ancestor unusable because of `alg: "X"` → its descendants unresolved,
  one `E_UNSUPPORTED_ALG` note and no `E_EVENT_MISSING`;
- an honest descendant of an inert event (citing it only in `prev`) stays
  admitted;
- `charlie`'s `propose` whose only `prev` is an inert `mallory` event that
  itself cites `charlie`'s admitted `join` → admitted (`Anc` is computed
  through inert events, RFC-0005 §8, §9.7);
- a body reference to an inert proposal makes the referencing event inert
  (`E_CAUSALITY`).

Concurrency and status precedence (RFC-0005 §10.2, §13):

- the same `V` proposed concurrently by two members → one candidate, two
  `proposals`, two `proposers`;
- a withdraw concurrent with the final consent → ACCEPTED;
- a reject and a consent by the same participant → ACCEPTED;
- a reject by a member who is not a participant → recorded in
  `rejected_by`, candidate PENDING;
- a reject by a participant → REJECTED;
- only one of two proposals of the same `V` withdrawn → `withdrawn: false`,
  not WITHDRAWN; both withdrawn by their proposers → WITHDRAWN;
- a VALID bundle with a participant who never joined → UNATTRIBUTED;
- status precedence: a participant's reject and the proposer's withdraw of
  the same draft → WITHDRAWN (rule 3 before rule 4); a VALID bundle with a
  participant who never joined, plus the proposer's withdraw, or plus a
  participant's reject → UNATTRIBUTED (rule 2 before rules 3 and 4);
- a reject by a participant (`charlie`), with the candidate's bundle
  holding `alice`'s consent and a copy of it with different signature bytes
  (inner INVALID `E_DUPLICATE_CONSENT`, RFC-0004 §13) → still REJECTED,
  `participants` set (RFC-0005 §10.1);
- an outsider's inert `propose` naming an embedded bundle that no admitted
  `propose` names → outer VALID, the bundle not run, its `vid` in
  `ignored_agreements`, not among the candidates.

Negotiation states (RFC-0005 §10.3): OPEN; UNDER_DISCUSSION;
PARTIALLY_RESOLVED (`V2` ACCEPTED and a `V3` among a subset PENDING);
RESOLVED with a recorded rejection of another candidate; NO_AGREEMENT
(every candidate REJECTED or WITHDRAWN).

Permutation twins: at least 6 of the vectors above repeated with `events`
and `agreements` shuffled. The expected result is identical (RFC-0005 §13:
only the `error` of an INVALID bundle with several defects depends on array
order, and twins are not built from such bundles). A twin has the category
of its original. At least one twin pair with two notes (for example
`E_UNSUPPORTED_ALG` and `E_EVENT_MISSING`) pins the order of notes (V6, then
G1, then O4).

Limits, all within 1 MiB: 256 events → accepted, 257 → `E_SCHEMA`; 16
embedded bundles → accepted, 17 → `E_SCHEMA`; 16 `prev` entries →
accepted, 17 → `E_SCHEMA`; 32 founders → accepted, 33 → `E_SCHEMA`; 16
`origin` entries → accepted, 17 → `E_SCHEMA`; a genesis `nonce` of 64
bytes → accepted, 65 → `E_SCHEMA`; a genesis `title` of 256 bytes →
accepted, 257 → `E_SCHEMA`; a genesis `intent` of 4096 bytes → accepted,
4097 → `E_SCHEMA`; and
the deepest legal `warded/0.5` RFC-0004 bundle (depth 5) embedded (depth 7)
→ its candidate `result` equals its standalone result.

## Required coverage for M4 (normative)

M4 adds **no new category and no new file**: amendments, dependencies and
resolution declarations are members of RFC-0004 agreements and bundles
(`agreement/` vectors), and conflict declarations are RFC-0005 events
(`negotiation/` vectors). The vector set MUST contain at least the
following. Unless stated otherwise, agreement vectors use `alice` and
`bob` with self-signed consents; `V1` is a version 1, `V1b` its version 2
(`base: V1`, `lineage: [V1]`), and every lineage element is a `warded/0.5`
agreement object without consents. Negotiation vectors extend the M3
scenario (RFC-0005 §19 steps 1–9); `V1` there is AGR-001 (`alice`,
`agent-a`, `bob`). Each item is one vector unless it lists several.

Amendments (`agreement/`, RFC-0004 §10.2, A7):

- a version 2 → VALID, `agreement_id` = `V1`, `lineage: [V1]`; a version 3
  (`lineage: [V1, V1b]`) → VALID, `lineage` of two ids; a version 2 whose
  roles and commitments changed → VALID; a version 2 that adds a
  participant → VALID;
- a consent to a version 2 carrying `agreement_id` equal to its
  `version_id` → `E_WRONG_AGREEMENT`; a consent to `V1` placed in the
  bundle of `V1b` → `E_WRONG_AGREEMENT`;
- the standalone result of `V1`'s own bundle is byte-identical whether or
  not `V1b` exists (the generator builds `V1` once and uses it in both).

Lineage errors (`agreement/`, A1, A7):

- a lineage on a version 1 → `E_LINEAGE`; one element too many →
  `E_LINEAGE`; one element missing → halt `E_LINEAGE_MISSING`
  (INDETERMINATE, `version_id` set, `agreement_id`, `lineage`,
  `depends_on`, `delegation_revocation` and `authority` all `null`);
- a wrong `base` (the `version_id` of another version 1) → `E_LINEAGE`;
  lineage elements in the wrong order, or a lineage element with the
  wrong `version` → `E_LINEAGE`; a broken link inside a version-3 lineage
  (`L[1].base` not `vid(L[0])`) → `E_LINEAGE`;
- a lineage element failing A1 (unknown member, and `spec` `"warded/0.4"`)
  → `E_SCHEMA`; failing A3 (a participant key in the RFC-0006 §6.5 list) →
  `E_KEY`; failing A2, A4 and A5 → their codes;
- a participant of `V1` absent from `V1b` → `E_PARTICIPANT_DROPPED`; the
  same between two lineage elements of a version 3 →
  `E_PARTICIPANT_DROPPED`;
- `base` on a version 1, a version 2 without `base`, `version: 33`, a
  `lineage` of 32 elements, and a `lineage` that is not an array →
  `E_SCHEMA`; a `base` that is not a `hashref` (`vid(V1)` in uppercase
  hex, which A7.3 would report as `E_LINEAGE`) → `E_SCHEMA`;
- ordering: a version 2 with inverted validity and a bad lineage →
  `E_VALIDITY` (A5 before A7); a lineage element failing A1 and a wrong
  `base` → `E_SCHEMA` (A7.2 before A7.3); a dropped participant and a
  self-dependency → `E_PARTICIPANT_DROPPED` (A7.4 before A7.5); a version
  3 with lineage `[V1b, V1 plus an unknown member]` → `E_LINEAGE` (`L[0]`,
  of the wrong version, is checked completely before `L[1]`, A7.2); a
  version 3 with lineage `[V1 plus an unknown member]` only → halt
  `E_LINEAGE_MISSING` (A7.1 before the elements are inspected); a version
  2 with a wrong `base` that also drops a participant of `V1` →
  `E_LINEAGE` (A7.3 before A7.4);
- lineage elements are checked by A1–A5 only, each → VALID: an element
  whose `consent.rule` is `"majority"` (A8 applies to the agreement being
  verified only), a version 2 element whose `depends_on` names its own
  `agreement_id` in the lineage of a version 3 (self-dependency is checked
  for the agreement being verified only), and an element carrying
  `resolves` (syntax only).

New members (`agreement/`, A1, A7.5, RFC-0004 §10.3, §10.4):

- `depends_on` with one unpinned entry and with one pinned entry → VALID,
  `depends_on` echoed exactly; with 16 entries → VALID, with 17 →
  `E_SCHEMA`;
- `depends_on` unsorted, with a duplicate `agreement`, with an unknown
  member in an entry, empty, and with a `version` that is not a `hashref`
  → `E_SCHEMA`;
- a `depends_on` entry whose `agreement` is the agreement's own
  `agreement_id` (on a version 2, `V1`) → `E_DEPENDENCY`; one whose
  `version` pins a version of its own lineage → `E_DEPENDENCY`;
- `resolves` valid with and without `instruments` → VALID; with 16
  `versions`, and with 16 `instruments` → VALID; an `outcome` outside the
  five values, unsorted `versions`, duplicate `versions`, a single
  version, 17 versions, unsorted `instruments`, duplicate `instruments`,
  empty `instruments`, 17 `instruments`, and an unknown member →
  `E_SCHEMA`;
- each of the five `outcome` values once → VALID;
- `origin` listing a `version_id` → VALID (provenance only);
- the longest legal lineage: a version 32 with 31 lineage elements, within
  1 MiB → VALID; the deepest legal bundle with a lineage (depth 5) →
  VALID.

Delegated consent (`agreement/`, C13, RFC-0003 §7.3, ADR-0008 D2), each
with `alice`'s consent delegated to `agent-a`:

- to `V1b` under a leaf scoped `agreements: [V1]` → `E_SCOPE`; scoped
  `agreements: [V1b]` → VALID (counted);
- to a version 2 under a `counterparties`-only leaf → `E_SCOPE`;
- to a version 1 carrying `resolves` under a `counterparties`-only leaf →
  `E_SCOPE`; scoped `agreements: [Vres]` → VALID (counted);
- re-delegation (RFC-0003 §7.3, the root rule): a two-link chain whose
  root, issued by `alice` to `agent-a`, has `counterparties` only and
  `delegate: 1`, and whose child, issued by `agent-a` to `agent-b`, adds
  `agreements: [V1b]` (`agent-b` signs) → `E_SCOPE`; the same with the
  child listing `agreements: [Vres]` for a version 1 carrying `resolves`
  → `E_SCOPE`; a root scoped `agreements: [Vres]` with `delegate: 1` and
  a child scoped `agreements: [Vres]` → VALID (counted, a two-link
  `chain` in `authority`);
- every M2 and M3 scope vector keeps its code (version 1 agreements, where
  `version_id` equals `agreement_id`).

Conflicts, MVP (`negotiation/`, RFC-0005 §19 steps 10–11):

- step 10 snapshot: `e6 = declare-conflict(bob, [V1, V2])` with AGR-001's
  bundle embedded → VALID, one conflict UNRESOLVED with `affected` the
  four actors, `V2` still ACCEPTED, state RESOLVED; the standalone results
  of `V1` and `V2` equal those of the M3 vectors;
- step 11 approval: `Vres` (`alice`, `agent-a`, `bob`, `charlie`,
  `resolves: {versions: [V1, V2], outcome: "exception"}`), proposed,
  `agent-a` invited and joined, all four self-signed consents → `Vres`
  ACCEPTED, `effective: true`, conflict RESOLVED; the same with
  `charlie`'s consent delegated to `agent-c` (a party to nothing) by a
  one-link chain scoped `agreements: [Vres]` → RESOLVED;
- step 11 rejection: `agent-a` rejects `Vres` and does not consent →
  `Vres` REJECTED, `effective: false`, UNRESOLVED;
- `agent-a` rejects and also consents → `Vres` ACCEPTED, RESOLVED;
- `dave`, invited by `alice` (on the proposal of `Vres`) and joined, so a
  member but not a participant of `Vres`, rejects it → `dave` in
  `rejected_by`, no effect on the status of `Vres` or on the conflict;
- unilateral `Vab` (`alice`, `bob` only, fully consented) → `Vab`
  ACCEPTED, `missing_affected` lists `agent-a` and `charlie`,
  `effective: false`, UNRESOLVED;
- `Vres` fully consented but `agent-a` never joined → `Vres`
  UNATTRIBUTED, `effective: true`, RESOLVED (no join needed);
- `charlie`'s consent to `Vres` delegated to `agent-c` under a
  `counterparties`-only one-link chain → inner `E_SCOPE`, `effective:
  false`, UNRESOLVED.

Conflicts, edge cases (`negotiation/`):

- an outsider's `declare-conflict` → inert `E_NOT_MEMBER`, `conflicts:
  []`, the subject bundle in `ignored_agreements`;
- a declaration naming a version whose bundle is absent, together with a
  fully consented, in-force resolution `R` of that key whose participants
  include every actor of the absent version → VALID (`error: null`, no
  note), the subject's `agreement_id: null`, `affected: null`, `R`'s
  `missing_affected: null` and `effective: false`, the conflict
  UNRESOLVED (never RESOLVED: RFC-0005 O5, ADR-0008);
- a subject whose agreement fails RFC-0004 A1–A5 → the same: VALID, the
  subject's `agreement_id: null`, `affected: null`, UNRESOLVED;
- a subject whose agreement passes A1–A5 but is a version 2 embedded
  without its `lineage` → the subject's `agreement_id: null`, but
  `affected` is computed from its participants, and a fully consented,
  in-force resolution of the key makes the conflict RESOLVED (RFC-0005
  O5);
- an embedded bundle named only by an inert declaration →
  `ignored_agreements`; one named by no event at all → INVALID
  `E_UNREFERENCED_AGREEMENT`;
- `declare-conflict` with one version, 17 versions, unsorted `versions`, a
  `reason` of 1025 bytes, and a body member of another kind (`proposal`)
  → `E_SCHEMA`; a 1024-byte `reason` → accepted; a key of 16 versions
  whose 16 subject bundles are embedded (the whole budget of
  `agreements`; `V2`, a candidate and a subject, counts once) → VALID,
  the conflict UNRESOLVED with `resolutions: []` (RFC-0005 §17, large
  keys);
- the M3 step-9 vectors unchanged apart from re-minting and the intended
  differences listed at the top of this file (the circumvention vector's
  candidate `agreement_id`).

Conflicts, semantics (`negotiation/`, RFC-0005 §10.4):

- a second member declares the same key with another `reason` → one
  conflict, two `declarations`, two `declared_by`;
- the same member declares the same key twice (different `reason`) → one
  conflict, two `declarations`, one `declared_by` (sorted means without
  duplicates);
- overlapping keys `[V1, V2]` and `[V1, V2, V3]`, where `V3` is a version
  1 among `alice` and `bob` whose nonce the generator chooses so that `V3`
  sorts after both `V1` and `V2` (the shorter key is then a proper prefix
  of the longer one, which must sort first; comparing the canonical JSON
  of the keys would put it second) → two conflicts, the shorter key
  first, each matching only the resolution with exactly its key; a second
  vector, with the same `V3`, declaring the version sets {`V1`, `V2`,
  `V3`} and {`V2`, `V3`} (each sorted; since `V3` sorts last, the shorter
  key is not a prefix of the longer one and sorts after it) → the longer
  key first;
- a resolution whose `validity` has ended at `at` → inner VALID with
  `window: "AFTER_VALIDITY"`, `effective: false`;
- `outcome: "amendment"` with `instruments: [V1b]`: `V1b` absent from the
  candidates → listed in `missing_instruments`; `V1b` a candidate but not
  VALID (missing a consent) → listed; an instrument that is VALID but
  whose lineage does not contain a key version → listed; `V1b` VALID and
  within its window → `missing_instruments: []`, `effective: true`;
- `outcome: "amendment"` with no `instruments`, consented by every
  affected actor → `missing_instruments: []`, `effective: true`, RESOLVED
  (the outcome is a consented label, RFC-0005 §10.4.3);
- a stale key: `V1c` (a version 2 of `V1` adding `dave`, who neither
  joins nor consents to anything else) is a candidate, and a conflict on
  `[V1, V2]` is resolved by the four original actors → RESOLVED (`dave`
  is not in `affected`), and the subject `V1` shows `later_versions:
  [V1c]` (RFC-0005 §10.4.4: RESOLVED covers the exact versions only);
- a subject with two later versions: `V1b` and its version 3 `V1d`
  (lineage `[V1, V1b]`), both candidates, `V1d`'s nonce chosen by the
  generator so that its `version_id` sorts before `V1b`'s → the subject
  `V1` shows `later_versions: [V1d, V1b]` (sorted by `version_id`, not by
  version).

Amendment candidates (`negotiation/`, RFC-0005 §10.1, §12.4):

- `V1b` proposed in the MVP negotiation (`origin: [V1]`) → admitted;
  candidate `version: 2`, `agreement_id` = `V1`, `amends_origin: true`;
  ACCEPTED only with the consents of `alice`, `agent-a` and `bob` and the
  join of `agent-a`;
- `propose(V1)` → still inert `E_ORIGIN_PROPOSED`;
- a genesis whose `origin` also lists `V1b`'s `version_id` → `propose(V1b)`
  inert `E_ORIGIN_PROPOSED`;
- a genesis whose `origin` lists only `V1b`'s `version_id` (not `V1`) →
  `propose(V1)` admitted, candidate `V1` with `version: 1`, `agreement_id`
  = `V1` and `amends_origin: false` (the limit of RFC-0005 §12.4 item 4);
- a `V1b` whose `depends_on` names its own `agreement_id` (`V1`),
  proposed with its full lineage → candidate `version: 2`, `agreement_id:
  null`, `amends_origin: false`, inner INVALID `E_DEPENDENCY`;
- a `V1b` candidate whose bundle lacks its lineage → PENDING (inner halt
  `E_LINEAGE_MISSING`), `version: 2`, `agreement_id: null`,
  `amends_origin: false`;
- a `V1b` bundle poisoned with a junk consent (inner INVALID) → candidate
  `agreement_id` and `amends_origin` unchanged (read from the bytes);
- a `V1b` bundle whose `lineage` has one element too many (`[V1, V1]`, a
  member that `vid(V1b)` does not cover) → candidate `version: 2`,
  `agreement_id: null`, `amends_origin: false`, inner INVALID `E_LINEAGE`,
  PENDING (RFC-0005 §17, lineage poisoning); a version 1 (`V2`) whose
  bundle carries a `lineage` → candidate `version: 1`, `agreement_id:
  null`, inner INVALID `E_LINEAGE`, PENDING;
- the deepest legal `warded/0.5` RFC-0004 bundle with a `lineage` (depth
  5) embedded as a candidate (depth 7) → its candidate `result` equals its
  standalone result (RFC-0005 §7.3, §20).

Permutation twins: at least six M4 vectors repeated with `events`,
`agreements` and the order of independent elements shuffled (never the
order of a `lineage`, which is fixed), including the missing-subject
vector, the redeclaration vector and the overlapping-keys vector, with
identical expected results. They pin the order of `conflicts` (element-wise by key),
`affected`, `declared_by`, `declarations` and `resolutions`.

Cross-checks: the Go and the clean-room TypeScript verifiers produce
byte-identical parsed results on every vector, and every embedded
candidate result equals its standalone RFC-0004 result (including for
amendments, whose embedded bundle carries its `lineage`).

## Test identities

Test keys are derived deterministically by the generator:
`seed = SHA-256("warded test vector key: " || name)`, used as the Ed25519
private key seed. Names: `alice`, `agent-a`, `agent-b`, `agent-c`, `bob`,
`charlie`, `dave`, `mallory`.
M3 vectors use the same names (`charlie` is the invited newcomer, `mallory`
the outsider). M4 vectors add `dave` (a member who is not a party to
`Vres`, and the actor a stale-key amendment adds) and `agent-c`
(`charlie`'s delegate, a party to nothing). (`agent-b` is added for M2 chains; keys of the other names are unchanged
because each key depends only on its own name.) A chain longer than two
links alternates audiences between `agent-a` and `agent-b`, which RFC-0003
§6 allows. The founder-limit vectors (`limit-32-founders`,
`limit-33-founders`) add founders whose keys are derived by the same rule
from the names `founder-00`, `founder-01`, …; they sign nothing and are not listed in
`keys.json`.
**These private keys are public knowledge. Never use them for anything but
tests.** `keys.json` lists the corresponding `did:key` identifiers.

## Regenerating

Vectors are produced by `protocol/internal/vectorgen` and are deterministic
(Ed25519 signatures are deterministic; nonces and times are fixed). CI
regenerates them and fails if the committed files differ.

```sh
cd protocol && go run ./internal/vectorgen -out ../testvectors
```

Hand-crafted adversarial inputs (malleated signatures, invalid UTF-8, ...)
are produced by the same generator, so every byte in this directory can be
reproduced.

The generator MAY contain a minimal Edwards25519 point-arithmetic helper
(`math/big`), used **only** to build adversarial inputs such as mixed-order
keys and `R + T8`. This helper MUST NOT be imported by any verifier code. The
rule against custom curve arithmetic (RFC-0006 §6.1) applies to signing and
verification, not to building invalid test inputs.

`keys.json` has the form `{ "<name>": "<did:key>" }`.
