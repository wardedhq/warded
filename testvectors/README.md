# Warded conformance test vectors (M1, M2)

License: CC0-1.0 (see `LICENSE`). Normative references: RFC-0006 (canonical
JSON, time arithmetic, signatures), RFC-0002 (identity), RFC-0003
(delegation, revocation), RFC-0004 (agreements, verification). Protocol
version: `warded/0.3`.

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
└── agreement/<id>/            verification vectors
    ├── bundle.json            raw bundle bytes (may be deliberately invalid)
    └── vector.json            descriptor
```

M2 adds **no new category and no new file**. Delegated consents,
delegations and revocation statuses are members of the bundle (RFC-0004
§7), so every M2 vector is an `agreement/` vector; only the `expected`
result object changes (below). There is no `authority/` category in M2
(standalone authority checks are deferred, ADR-0005; resource capabilities
are outside Warded, ADR-0006).

`<id>` is `NNN-short-name`. Inputs are stored as raw files, byte for byte;
tools MUST read them as bytes, never as text with newline or encoding
conversion. (`.gitattributes` marks the directory `-text`.)

## `index.json`

```json
{
  "spec": "warded/0.3",
  "canonical": ["canonical/001-key-order", "..."],
  "agreement": ["agreement/001-valid-two-party", "..."]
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
    "state": null,
    "missing_consents": null,
    "window": null,
    "key_revocation": "unsupported",
    "delegation_revocation": null,
    "authority": null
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
  `state`, `missing_consents`, `window`, `key_revocation`,
  `delegation_revocation` and `authority`. The `warded/0.1` key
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
  "state": "ACCEPTED",
  "missing_consents": [],
  "window": "WITHIN_VALIDITY",
  "key_revocation": "unsupported",
  "delegation_revocation": "fresh",
  "authority": [
    { "participant": "did:key:…alice", "signer": "did:key:…agent-a",
      "chain": ["sha256:…"], "status_times": ["2026-12-08T09:00:00Z"] }
  ]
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
  inside the agreement or a consent of a `warded/0.3` bundle, `null` value,
  `version: 0`, `consent.rule` `"Unanimous"`, empty `validity`, duplicate commitment id, nonce decoding
  to 15 and to 65 bytes, invalid timestamp (`2026-02-29`, `24:00:00`,
  offset), trailing `\n` in a role, an alg, a timestamp, a hashref, a commitment
  id; a did:key of 55, 57 and 100,000 characters; a did:key with a
  non-Ed25519 multicodec; a non-canonical base58 did:key; a consents array of
  33 elements; a non-object consent element.
- indeterminate: bundle `spec` `"warded/0.4"` with arbitrary content; a
  well-formed `warded/0.1` bundle (an M1 bundle, including its `warded/0.1`
  agreement and consents) → halt `E_UNSUPPORTED_SPEC`;
  `version: 2` with valid validity; `version: 2` with `not_before ≥
  not_after` (→ INVALID `E_VALIDITY`, A5 precedes A6); `consent.rule`
  `"majority"`; one consent with `alg: "X"` (and the same participant then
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

Every M1 vector above is regenerated under `warded/0.3` (all `spec` values
`"warded/0.3"`, result objects with the M2 keys). In addition, the vector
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
  `{"verdict":"INDETERMINATE","error":"E_UNSUPPORTED_ALG","state":"ACCEPTED","missing_consents":[],"window":null,"key_revocation":"unsupported","delegation_revocation":"fresh","authority":[<the baseline entry>]}`
  with `agreement_id` and `version_id` set (RFC-0004 §8.8, §9.3);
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
- `agreement_id` not in leaf `agreements` → `E_SCOPE`;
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

Root caveat rule (D1, `warded/0.3`, RFC-0003 §4.1):

- a root delegation with neither `agreements` nor `counterparties` →
  `E_SCHEMA`, also when no consent uses it;
- a root with `agreements` only, and a root with `counterparties` only →
  VALID (the second has the same bytes as the baseline, kept as a named
  vector for the rule);
- a non-root link with neither (its parent restricted) → not `E_SCHEMA`
  but `E_AMPLIFICATION` (C12).

Spec and identifiers:

- a `warded/0.1` bundle and a well-formed `warded/0.2` bundle (an M2
  bundle with a delegated consent) → halt `E_UNSUPPORTED_SPEC`,
  `delegation_revocation: null`, `authority: null`;
- a delegation or status with `spec` `"warded/0.1"` or `"warded/0.2"` →
  `E_SCHEMA`;
- the fixed `delegation_id` vector (see "Valid baselines").

## Test identities

Test keys are derived deterministically by the generator:
`seed = SHA-256("warded test vector key: " || name)`, used as the Ed25519
private key seed. Names: `alice`, `agent-a`, `agent-b`, `bob`, `charlie`, `mallory`.
(`agent-b` is added for M2 chains; keys of the other names are unchanged
because each key depends only on its own name.) A chain longer than two
links alternates audiences between `agent-a` and `agent-b`, which RFC-0003
§6 allows.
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
