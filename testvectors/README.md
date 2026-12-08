# Warded conformance test vectors (M1)

License: CC0-1.0 (see `LICENSE`). Normative references: RFC-0006 (canonical
JSON, signatures), RFC-0002 (identity), RFC-0004 (agreements, verification).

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

`<id>` is `NNN-short-name`. Inputs are stored as raw files, byte for byte;
tools MUST read them as bytes, never as text with newline or encoding
conversion. (`.gitattributes` marks the directory `-text`.)

## `index.json`

```json
{
  "spec": "warded/0.1",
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
    "revocation": "none"
  }
}
```

- `category`: `valid` | `invalid` | `indeterminate` | `adversarial`.
- `invariants`: handoff invariant IDs the vector exercises (may be empty).
- `verification_time`: REQUIRED, a valid `timestamp`. A runner MUST treat a
  descriptor with an invalid `verification_time` as a malformed vector, not
  as a verification result.
- `expected`: the exact result object of RFC-0004 §9.3, without `detail`.

A runner verifies `bundle.json` at `verification_time` and compares every
field of `expected` exactly.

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
  unknown member, missing member, wrong `type`, wrong `spec` inside the
  agreement or a consent, `null` value, `version: 0`, `consent.rule`
  `"Unanimous"`, empty `validity`, duplicate commitment id, nonce decoding
  to 15 and to 65 bytes, invalid timestamp (`2026-02-29`, `24:00:00`,
  offset), trailing `\n` in a role, an alg, a timestamp, a hashref, a commitment
  id; a did:key of 55, 57 and 100,000 characters; a did:key with a
  non-Ed25519 multicodec; a non-canonical base58 did:key; a consents array of
  33 elements; a non-object consent element.
- indeterminate: bundle `spec` `"warded/0.2"` with arbitrary content;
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

## Test identities

Test keys are derived deterministically by the generator:
`seed = SHA-256("warded test vector key: " || name)`, used as the Ed25519
private key seed. Names: `alice`, `agent-a`, `bob`, `charlie`, `mallory`.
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
