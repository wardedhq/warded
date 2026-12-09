# Warded TypeScript verifier (clean-room second implementation)

An independent implementation of the Warded verifier for protocol version
`warded/0.6` (milestones M1 to M4 and M2b: signed agreements, delegated
consent, verifiable revocation, negotiation, amendments, dependencies and
declared conflicts, and rotatable `did:warded` identities with key
rotation, recovery and declared key compromise), written only from the
specification documents:

- `spec/RFC-0006-canonical-json-and-signatures.md` (warded-json-v1 parser,
  warded-jcs-v1 canonical serialization, encodings, integer time arithmetic
  `secs()`, hashing, strict Ed25519, hash and signature tags)
- `spec/RFC-0002-identity.md` (`did:key` Ed25519 identifiers; `did:warded`
  identifiers, key events, steps K1–K9, derived state, KeyState, InChain,
  identity reports and `key_basis`, VerifyKeyEvents)
- `spec/RFC-0003-delegation-and-revocation.md` (delegations, revocation
  statuses, caveats and attenuation, revocation and freshness semantics,
  the `RevokedSet` polarity, VerifyChain)
- `spec/RFC-0004-agreements.md` (bundle validation algorithm P1, B, A, K,
  D, S, C, R and the result object; lineage, dependencies and resolution
  declarations, §10; §14.1 for the move to `warded/0.6`, §14.2 for
  `warded/0.5`)
- `spec/RFC-0005-negotiation.md` (negotiation genesis, signed events, the
  validation algorithm VerifyNegotiation P1, B, N, K, V, G, O, Z,
  candidates, state, declared conflicts and the result object; §21.1 for
  the move to `warded/0.6`)
- `spec/adr/` (ADR-0009 for M2b)
- `testvectors/README.md` (vector format)

It was written without reading the Go implementation in `protocol/` (the
negotiation module, the M4 changes and the M2b changes included: only the
Go CLI binary was run, through `interop/conformance.mjs` and for its usage
text). Its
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
# missing_consents, window, key_revocation, identities, key_basis,
# delegation_revocation, authority, dependency_check, supersession.
# Exit status: 0 VALID, 1 INVALID, 2 INDETERMINATE, 64 usage error.
node src/cli.ts verify --at 2026-12-08T12:00:00Z bundle.json

# Verify a negotiation bundle (RFC-0005). Same arguments and exit status;
# prints one line of JSON (RFC-0005 §11.3): verdict, error, negotiation_id,
# state, members, heads, inert, ignored_agreements, candidates, conflicts,
# key_revocation, identities, key_basis, conflict_check, time.
node src/cli.ts verify-negotiation --at 2026-12-08T12:00:00Z negotiation.json

# Verify a key event log (RFC-0002 §8). Takes exactly one input and no
# option (no verification time); same exit status. Prints one line of
# JSON: verdict, error, identities.
node src/cli.ts keys key-event-log.json

# Canonicalize a document. Writes the exact canonical bytes to stdout
# (exit 0), or {"error":"E_..."} (exit 1). "-" reads stdin.
node src/cli.ts canonicalize - < input.json
```

There is no `keys merge` here. `warded-verify keys merge` is assembler
tooling of the Go CLI only, not a verification command (see
`protocol/README.md`): it merges key events by `event_id` into a bundle
and, for a negotiation bundle, merges the resulting outer key events,
those of its first input included, into each embedded bundle that judges
their identity, as RFC-0002 §5.9 asks of whoever adds key events; it
verifies nothing. In this CLI, `keys merge` is a usage error (exit 64)
whatever follows, so that `merge` is never read as a file name: a log
file named `merge` is given as `./merge`, as for the Go CLI.
`interop/conformance.mjs` never runs `keys merge` on this CLI: it merges
with the Go CLI and verifies the merged bundle with both CLIs, and
`test/cli.test.ts` checks the usage error.

## Layout

| File | Content |
|---|---|
| `src/canonical.ts` | byte-level parser, canonical serializer, hash helpers |
| `src/identity.ts` | base58btc, did:key, the `did:warded` syntax (W1), b64url, timestamps, `secs()` (integer arithmetic, no `Date`), strict Ed25519 verification |
| `src/schema.ts` | shared closed-schema helpers, actor identifiers of either form, and the signed-envelope shape |
| `src/keylog.ts` | RFC-0002 §5–§8: `event_id`, `nextdigest` and `seal`, K1–K9, the derived state (§6.4), KeyState, InChain, identity reports and `key_basis` (§7.5), VerifyKeyEvents (§8) |
| `src/authority.ts` | RFC-0003: delegation (D1) and status (S1) schemas, D3 window rules, `RevokedSet` (with the own-key polarity), freshness, VerifyChain (C10–C15, C14a) |
| `src/verify.ts` | RFC-0004 §8 algorithm in step order, §9.3 result; `checkAgreement` (A1–A5 on an agreement alone) and `checkLineage` (A7.1–A7.5) |
| `src/negotiation.ts` | RFC-0005 §9 VerifyNegotiation in step order, `Structure` (§9.8.1), candidates, state and conflicts (§10), §11.3 result |
| `src/cli.ts` | command-line interface (no `keys merge`: Go-only assembler tooling) |
| `test/unit.test.ts` | M1 unit tests derived from the RFC examples (under `warded/0.6`) |
| `test/m2.test.ts` | M2 unit tests: bundles with delegations and statuses signed with `node:crypto` Ed25519 keys |
| `test/m2b.test.ts` | M2b unit tests: key event logs built and signed with `node:crypto` (checked against constants of the `keys/` vectors), K1–K9 (no promotion included), KeyState, and `did:warded` actors in RFC-0003, RFC-0004 and RFC-0005 bundles |
| `test/cli.test.ts` | the `keys merge` command line, a usage error here, which `interop/conformance.mjs` never runs on this CLI |
| `test/helpers.ts` | test identities and builders for agreements, consents, delegations, chains, statuses and key events |
| `test/negotiation.test.ts` | M3 unit tests: negotiation bundles signed with `node:crypto`; permutation (`events`, `key_events`, `agreements`) and `at` invariance over the shared negotiation vectors |
| `test/m4.test.ts` | M4 unit tests: amendments and lineage (A7), `depends_on` and `resolves`, the version-scoped `agreements` caveat (C13), `declare-conflict`, amendment candidates and conflicts |
| `test/vector-runner.ts` | checks one shared vector (canonical, agreement, negotiation, with the standalone versus embedded check of RFC-0005 §9.8, or keys) |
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

- `warded/0.4` (RFC-0004 §14.3): every object carried `spec: "warded/0.4"`;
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

- `warded/0.5` (RFC-0004 §14.2): `E_UNSUPPORTED_VERSION` is retired; A1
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

## Implementation notes (M2b)

- `warded/0.6` (RFC-0004 §14.1, RFC-0005 §21.1): every bundle, agreement,
  consent, delegation, status, genesis and event carries
  `spec: "warded/0.6"`; key events carry no `spec`. `signature.key`,
  delegation `audience`, key event `key` and `compromised` entries stay
  `did:key` only; actors, founders, invitees, commitment authors and
  issuers accept either form (RFC-0002 §3.3), and a `did:warded` value
  that violates W1 is `E_SCHEMA`.
- K1–K7 run per element in array order; every K1 note
  (`E_UNSUPPORTED_KEY_EVENT`, an element of a reserved type, which gets no
  `event_id` and takes no part in K3) is appended before every K4 note
  (`E_UNSUPPORTED_ALG`). K5 checks every signature encoding of an element
  before K6 verifies any of them. K8 resolves from the inceptions through
  `prev`; K9 checks its three clauses for each resolved rotation, in array
  order.
- K9 clause 3 includes no promotion (RFC-0002 §5.7; ADR-0009,
  confirmation 11): a rotation `R` with a `key` fails `E_KEL` if
  `nextdigest(R.key, A) ∈ A.next.digests` for an event `A` of `Anc(R)`,
  the inception included, whether or not a rotation revealed that key. A
  key that the parent committed has already failed rule 2 of clause 2
  (`E_KEL_AUTHORITY`), since the new op key signs `R`. An ancestor without
  `next`, a terminal rotation whose child K9 examines later in array
  order, is skipped. `Anc(R)` is walked through `prev` for each rotation,
  so the work is quadratic in the length of a chain, within the bound of
  RFC-0002 §6.4 (35 191 `nextdigest` computations per run). Commitments
  made on another branch of a fork are not checked.
- `Fork(X)` is the `sequence` of the sibling events; `Prefix`, `Tip`,
  `Current`, `OpKeys`, `Compromised`, `Seals` (prefix only) and `Gap`
  follow RFC-0002 §6.4. KeyState computes the seal only at KS5. Each call
  records the actor (for `identities`) and an ok(superseded) or ok(sealed)
  triple (for `key_basis`).
- RFC-0004: K1–K9 run after A8; their notes come after A8's. D9 and S8 run
  only after D8 and S7 verified the signature; D9 keeps the KeyState code
  with the delegation, and C10 notes it when a chain reaches that
  delegation. S8 notes only when `InChain` fails; otherwise the status is
  unusable for freshness and its `revoked` list counts only for the
  delegations whose `signature.key` is the status's key (`RevokedSet`,
  RFC-0003 §8). `RevokedSet` therefore follows the key events presented:
  withholding or adding authentic key events can flip a result between
  VALID (or INDETERMINATE) and INVALID `E_REVOKED`, by design (RFC-0002
  §9.3; ADR-0009, confirmation 12). C9a judges a self-signed consent of a
  `did:warded` participant; C14a notes `E_PARTY_KEY` after C14.
  `key_revocation` is `"unchecked"` only if the set of counted
  participants is non-empty and all of them are `did:warded`;
  `identities`, `key_basis` and `delegation_revocation` are `null` on
  INVALID and halted runs.
- RFC-0005: K1–K9 run after N5. V9 judges every usable `did:warded` event
  in `event_id` order, so the first V9 note does not depend on the array
  order; an event noted there is not established: G2 neither admits it nor
  makes it inert, and O3 still counts its `propose`. Notes are ordered K1,
  K4, V6, V9, G1, O4. `key_revocation` is computed over the established
  events. The outer `key_events` are never applied to embedded bundles.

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
