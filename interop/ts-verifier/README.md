# Warded TypeScript verifier (clean-room second implementation)

An independent implementation of the Warded verifier for protocol version
`warded/0.3` (milestones M1 and M2: signed agreements, delegated consent and
verifiable revocation), written only from the specification documents:

- `spec/RFC-0006-canonical-json-and-signatures.md` (warded-json-v1 parser,
  warded-jcs-v1 canonical serialization, encodings, integer time arithmetic
  `secs()`, hashing, strict Ed25519)
- `spec/RFC-0002-identity.md` (did:key Ed25519 identifiers)
- `spec/RFC-0003-delegation-and-revocation.md` (delegations, revocation
  statuses, caveats and attenuation, revocation and freshness semantics,
  VerifyChain)
- `spec/RFC-0004-agreements.md` (bundle validation algorithm P1, B, A, D, S,
  C, R and the result object)
- `spec/adr/`
- `testvectors/README.md` (vector format)

It was written without reading the Go implementation in `protocol/`. Its
purpose is to check that the specification is precise enough for two
independent implementations to produce identical canonical bytes,
identifiers and verification results on the shared vectors in
`testvectors/` (ADR-0003).

## Requirements

Node.js 24 or later (runs `.ts` files directly through built-in type
stripping). No npm dependencies; cryptography uses `node:crypto` (OpenSSL).

## Usage

```sh
# Verify a bundle at a given time. Prints one line of JSON (RFC-0004 §9.3):
# verdict, error, agreement_id, version_id, state, missing_consents, window,
# key_revocation, delegation_revocation, authority.
# Exit status: 0 VALID, 1 INVALID, 2 INDETERMINATE, 64 usage error.
node src/cli.ts verify --at 2026-12-08T12:00:00Z bundle.json

# Canonicalize a document. Writes the exact canonical bytes to stdout
# (exit 0), or {"error":"E_..."} (exit 1). "-" reads stdin.
node src/cli.ts canonicalize - < input.json
```

## Layout

| File | Content |
|---|---|
| `src/canonical.ts` | byte-level parser, canonical serializer, hash helpers |
| `src/identity.ts` | base58btc, did:key, b64url, timestamps, `secs()` (integer arithmetic, no `Date`), strict Ed25519 verification |
| `src/schema.ts` | shared closed-schema helpers and the signed-envelope shape |
| `src/authority.ts` | RFC-0003: delegation (D1) and status (S1) schemas, D3 window rules, `RevokedSet`, freshness, VerifyChain (C10–C15) |
| `src/verify.ts` | RFC-0004 §8 algorithm in step order, §9.3 result |
| `src/cli.ts` | command-line interface |
| `test/unit.test.ts` | M1 unit tests derived from the RFC examples (under `warded/0.3`) |
| `test/m2.test.ts` | M2 unit tests: bundles with delegations and statuses signed with `node:crypto` Ed25519 keys |
| `test/helpers.ts` | test identities and builders for agreements, consents, delegations, chains and statuses |
| `test/vectors.ts` | runner for `testvectors/index.json` |
| `types/node-shim.d.ts` | minimal declarations of the Node built-ins used |

## Implementation notes (M2)

- Only steps C15 and R4 read `at`; every INVALID code depends on the bundle
  bytes alone.
- D1 (`warded/0.3`): a root delegation (no `parent`) without `agreements`
  and without `counterparties` is `E_SCHEMA`, whether or not a consent uses
  it. A non-root link is not subject to this rule; dropping a restricted
  parent's caveat is `E_AMPLIFICATION` at C12.
- Every delegation and status is fully validated in array order whether or
  not a consent uses it. A delegation or status with `alg` other than
  `Ed25519` is noted (`E_UNSUPPORTED_ALG`) and unusable.
- `RevokedSet` is built once per bundle from usable statuses. A link is
  revoked only by a status from its own issuer (union semantics, any
  `issued_at`, any `at`).
- Freshness compares `secs(at) - max_age <= secs(issued_at)` as signed
  integers, and `issued_at <= at` as strings; both bounds are inclusive.
- `authority` entries are ordered by the participant's position in
  `agreement.participants`. `delegation_revocation` is `"unchecked"` when
  any counted chain has a `check=none` link (a `null` in `status_times`),
  `"fresh"` otherwise, `"none"` without counted delegated consents, and
  `null` when the verdict is INVALID or the run halted (B1, A6).

## Tests

```sh
npm test            # unit tests (node:test)
npm run typecheck   # tsc --noEmit (strict)
npm run vectors     # shared conformance vectors, if testvectors/index.json exists
```

`npm run vectors` accepts an optional path: `node test/vectors.ts <dir>`.

## License

Apache-2.0, see `LICENSE`. The specification is CC-BY-4.0 and the test
vectors are CC0-1.0.
