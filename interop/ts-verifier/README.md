# Warded TypeScript verifier (clean-room second implementation)

An independent implementation of the Warded verifier for protocol version
`warded/0.5` (milestones M1 to M4: signed agreements, delegated consent,
verifiable revocation, negotiation, and amendments, dependencies and
declared conflicts), written only from the specification documents:

- `spec/RFC-0006-canonical-json-and-signatures.md` (warded-json-v1 parser,
  warded-jcs-v1 canonical serialization, encodings, integer time arithmetic
  `secs()`, hashing, strict Ed25519)
- `spec/RFC-0002-identity.md` (did:key Ed25519 identifiers)
- `spec/RFC-0003-delegation-and-revocation.md` (delegations, revocation
  statuses, caveats and attenuation, revocation and freshness semantics,
  VerifyChain)
- `spec/RFC-0004-agreements.md` (bundle validation algorithm P1, B, A, D, S,
  C, R and the result object; lineage, dependencies and resolution
  declarations, §10; §14.1 for the move to `warded/0.5`)
- `spec/RFC-0005-negotiation.md` (negotiation genesis, signed events, the
  validation algorithm VerifyNegotiation P1, B, N, V, G, O, Z, candidates,
  state, declared conflicts and the result object)
- `spec/adr/`
- `testvectors/README.md` (vector format)

It was written without reading the Go implementation in `protocol/` (the
negotiation module and the M4 changes included: only the Go CLI binary was
run, through `interop/conformance.mjs`). Its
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
# verdict, error, agreement_id, version_id, lineage, depends_on, state,
# missing_consents, window, key_revocation, delegation_revocation, authority,
# dependency_check, supersession.
# Exit status: 0 VALID, 1 INVALID, 2 INDETERMINATE, 64 usage error.
node src/cli.ts verify --at 2026-12-08T12:00:00Z bundle.json

# Verify a negotiation bundle (RFC-0005). Same arguments and exit status;
# prints one line of JSON (RFC-0005 §11.3): verdict, error, negotiation_id,
# state, members, heads, inert, ignored_agreements, candidates, conflicts,
# key_revocation, conflict_check, time.
node src/cli.ts verify-negotiation --at 2026-12-08T12:00:00Z negotiation.json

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
| `src/verify.ts` | RFC-0004 §8 algorithm in step order, §9.3 result; `checkAgreement` (A1–A5 on an agreement alone) and `checkLineage` (A7.1–A7.5) |
| `src/negotiation.ts` | RFC-0005 §9 VerifyNegotiation in step order, `Structure` (§9.8.1), candidates, state and conflicts (§10), §11.3 result |
| `src/cli.ts` | command-line interface |
| `test/unit.test.ts` | M1 unit tests derived from the RFC examples (under `warded/0.5`) |
| `test/m2.test.ts` | M2 unit tests: bundles with delegations and statuses signed with `node:crypto` Ed25519 keys |
| `test/helpers.ts` | test identities and builders for agreements, consents, delegations, chains and statuses |
| `test/negotiation.test.ts` | M3 unit tests: negotiation bundles signed with `node:crypto`; permutation and `at` invariance over the shared negotiation vectors |
| `test/m4.test.ts` | M4 unit tests: amendments and lineage (A7), `depends_on` and `resolves`, the version-scoped `agreements` caveat (C13), `declare-conflict`, amendment candidates and conflicts |
| `test/vector-runner.ts` | checks one shared vector (canonical, agreement or negotiation, with the standalone versus embedded check of RFC-0005 §9.8) |
| `test/vectors.test.ts` | every vector of `testvectors/index.json` as a `node:test` test |
| `test/vectors.ts` | command-line runner for `testvectors/index.json` |
| `types/node-shim.d.ts` | minimal declarations of the Node built-ins used |

## Implementation notes (M2)

- Only steps C15 and R4 read `at`; every INVALID code depends on the bundle
  bytes alone.
- D1 (since `warded/0.3`): a root delegation (no `parent`) without `agreements`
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
  `null` when the verdict is INVALID or the run halted (B1, A7.1).

## Implementation notes (M3)

- `warded/0.4` (RFC-0004 §14.2): every object carried `spec: "warded/0.4"`;
  bundles, delegations and statuses of any other `spec` are handled as
  before (halt at B1, or `E_SCHEMA` at D1/S1). No other rule changed.
- VerifyNegotiation runs P1, B1–B2, N1–N5, V1–V8 per event in array order,
  G1, G2, O1–O3 per element in array order, O4, Z1–Z4. Notes are appended
  in step order, so the first note (`error`) of a non-INVALID result is
  `E_UNSUPPORTED_ALG` if any event is unusable, else `E_EVENT_MISSING`,
  else `E_PROPOSAL_CONTENT_MISSING`, whatever the array order.
- G1 is a least fixpoint over usable events; G2 visits resolved events
  parents first, with memoized `Anc(e)` sets computed through inert events.
- Each candidate's embedded bundle is verified by `verifyBundle` on its
  canonical bytes (`serialize`); `participants` comes from
  `checkAgreement` (RFC-0004 A1–A5) on `a.agreement` alone, whatever the
  inner verdict (RFC-0005 §10.1).
- "Sorted" lists drop duplicates (RFC-0005 §4): two rejects by one actor
  give one `rejected_by` entry; `participants` and `unadmitted` keep
  agreement order.

## Implementation notes (M4)

- `warded/0.5` (RFC-0004 §14.1): `E_UNSUPPORTED_VERSION` is retired; A1
  accepts `version` 1–32, with `base` present if and only if `version` ≥ 2,
  and checks the closed schemas of `depends_on` and `resolves` (lengths,
  outcome values, strict ascending order).
- A7 runs in sub-steps: A7.1 counts the `lineage` (too many → `E_LINEAGE`;
  too few → halt `E_LINEAGE_MISSING`, so only `version_id` is set); A7.2
  checks each element completely, in order, with `checkAgreement` (A1–A5,
  same codes) and then its `version`; A7.3 the `base` links; A7.4 that no
  actor is dropped (`E_PARTICIPANT_DROPPED`); A7.5 derives `agreement_id`
  and `lineage` and rejects a self-dependency (`E_DEPENDENCY`). A8 and the
  self-dependency check apply to the verified agreement only, never to
  lineage elements.
- C13 matches a leaf `agreements` caveat against `version_id`, and, for an
  agreement with `base` or `resolves`, requires `agreements` on the root
  (RFC-0003 §7.3). `depends_on` alone does not trigger the root rule.
- `Structure` (RFC-0005 §9.8.1) is computed once per element and memoized;
  it reads `a.agreement` and `a.lineage` only. Candidate `version`,
  `agreement_id` and `amends_origin`, subjects, `later_versions`,
  `affected`, `missing_affected` and the amendment-instrument check all use
  it, never an inner `result`. Subjects are never run through RFC-0004.
- G2 checks only membership for `declare-conflict`; O3 accepts an element
  named by the `versions` of any well-formed declaration. Conflict keys
  are merged by equality and sorted element-wise, a proper prefix first.
  `InForce(V)` reads only this negotiation's candidate results at `at`, so
  `missing_instruments`, `effective` and the conflict `status` are the only
  conflict members that depend on `at`.

## Tests

```sh
npm test            # unit tests and every shared vector (node:test)
npm run typecheck   # tsc --noEmit (strict)
npm run vectors     # shared conformance vectors only, with a per-category summary
```

`npm run vectors` accepts an optional path: `node test/vectors.ts <dir>`.

## License

Apache-2.0, see `LICENSE`. The specification is CC-BY-4.0 and the test
vectors are CC0-1.0.
