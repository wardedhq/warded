# Warded TypeScript verifier (clean-room second implementation)

An independent implementation of the Warded verifier for protocol version
`warded/0.8` (milestones M1 to M6 and M2b: signed agreements, delegated
consent, verifiable revocation, negotiation, amendments, dependencies and
declared conflicts, rotatable `did:warded` identities with key rotation,
recovery and declared key compromise, resource delegations with signed
resource requests, the continuity of agreements across protocol versions,
witness checkpoints, which bound how long key events can be withheld, and
key snapshots with the key history that a verifier supplies beside a
bundle), written only from the specification documents:

- `spec/RFC-0006-canonical-json-and-signatures.md` (warded-json-v1 parser,
  warded-jcs-v1 canonical serialization, encodings, integer time arithmetic
  `secs()`, hashing, strict Ed25519, hash and signature tags)
- `spec/RFC-0002-identity.md` (`did:key` Ed25519 identifiers; `did:warded`
  identifiers, key events, the witnessed ones of §5.10 included, steps
  K1–K9 with K8a and KC, §6.1–§6.3, witness checkpoints, §5.11, steps
  CP1–CP7, §6.5, key snapshots, §5.12, the supplied key history and its
  checks H1–H6, §6.6, derived state, KeyState, InChain, KeyFresh, §7.6,
  identity reports, `key_basis`, `key_freshness` and `key_snapshots`,
  §7.5, `key_revocation`, §9.4, VerifyKeyEvents, §8, CheckKeySnapshot and
  SnapshotKeyEvents, §8.1–§8.2)
- `spec/RFC-0003-delegation-and-revocation.md` (delegations of both kinds,
  consent and resource, §4.1 and §7.8; revocation statuses, caveats and
  attenuation, revocation and freshness semantics, the `RevokedSet`
  polarity, VerifyChain with the key-state freshness of C15)
- `spec/RFC-0004-agreements.md` (bundle validation algorithm P1, B, A, K,
  CP, D, S, C, R and the result object; the continuity set and the two modes
  of A1, §4.1; lineage, dependencies and resolution declarations, §10;
  §14.1 for the move to `warded/0.8`, §14.2 for `warded/0.7`, §14.3 for
  `warded/0.6`, §14.4 for `warded/0.5`)
- `spec/RFC-0005-negotiation.md` (negotiation genesis, signed events, the
  validation algorithm VerifyNegotiation P1, B, N, K, V, G, O, Z,
  candidates, state, declared conflicts and the result object; §21.1 for
  the move to `warded/0.8`, §21.2 for `warded/0.7`, §21.3 for
  `warded/0.6`)
- `spec/RFC-0007-resource-requests.md` (requests and request bundles,
  `request_id` and the arguments digest, the validation algorithm
  VerifyRequest P1, QB, Q, K, CP, D, S, C10, C11, C12, QS, C14, QA, QT,
  and the result object; §16 for the move to `warded/0.8`)
- `spec/adr/` (ADR-0009 for M2b, ADR-0010 for M5, ADR-0011, ADR-0012 and
  ADR-0013 for M6)
- `testvectors/README.md` (vector format, the continuity fixtures, and the
  command lines for a supplied key history and for key snapshots)

It was written without reading the Go implementation in `protocol/` (the
negotiation module and the M4, M2b, M5 and M6 changes included: only the
Go CLI binary was run, through `interop/conformance.mjs`, for its usage
text and its `verify-request` labels on stderr, and by differential
fuzzing and probes kept outside the repository). Its purpose is to check that the
specification is precise enough for two independent implementations to
produce identical canonical bytes, identifiers and verification results
on the shared vectors in `testvectors/` (ADR-0003).

## Requirements

Node.js 24 or later (runs `.ts` files directly through built-in type
stripping). No npm dependencies; cryptography uses `node:crypto` (OpenSSL).

## Usage

```sh
# Verify a bundle at a given time. Prints one line of JSON (RFC-0004 §9.3):
# verdict, error, agreement_id, version_id, lineage, depends_on, state,
# missing_consents, window, key_revocation, identities, key_basis,
# key_freshness, key_snapshots, delegation_revocation, authority,
# dependency_check, supersession.
# Exit status: 0 VALID, 1 INVALID, 2 INDETERMINATE, 64 usage error.
node src/cli.ts verify --at 2026-12-08T12:00:00Z bundle.json

# The same with key history that you hold (RFC-0002 §6.6): any number of
# key event logs, which prove themselves, and of key snapshots, which you
# vouch for. verify-negotiation and verify-request take the same options.
node src/cli.ts verify --at 2026-12-08T12:00:00Z \
  --key-snapshot alice-until-rotation-500.json --key-events alice-tail.json \
  bundle.json

# Verify a negotiation bundle (RFC-0005). Same arguments and exit status;
# prints one line of JSON (RFC-0005 §11.3): verdict, error, negotiation_id,
# state, members, heads, inert, ignored_agreements, candidates, conflicts,
# key_revocation, identities, key_basis, key_snapshots, conflict_check,
# time.
node src/cli.ts verify-negotiation --at 2026-12-08T12:00:00Z negotiation.json

# Verify a request bundle (RFC-0007). Same exit status; prints one line of
# JSON (RFC-0007 §9.2): verdict, error, request_id, owner, agent, server,
# action, resource, resources, args, authority, delegation_revocation,
# key_revocation, identities, key_basis, key_freshness, key_snapshots,
# agreement. With --owner and --server (each optional, either form of actor
# identifier), it compares the result's owner and server with the expected
# ones and reports on stderr, for each, whether it matches or was not
# compared (RFC-0007 §11.9); it exits 3 when the result is VALID but names
# another owner or server. The comparison never changes the result printed.
node src/cli.ts verify-request --at 2026-12-10T09:03:00Z \
  --owner did:key:z6Mk... --server did:key:z6Mk... request-bundle.json

# Verify a key event log (RFC-0002 §8). Takes exactly one input and no
# option (no verification time); same exit status. Prints one line of
# JSON: verdict, error, identities.
node src/cli.ts keys key-event-log.json

# Make the key snapshot of an identity from a key event log (RFC-0002 §8.2),
# up to --anchor (an event_id; the tip by default), extending the earlier
# one given with --base. Prints one line of JSON: error, snapshot_id,
# sequence. Exit status 0, or 1 when error is not null. --out receives the
# bytes, only when the command exits 0. --check compares the snapshot_id
# with that of a key snapshot to audit, and exits 1 if they differ.
node src/cli.ts keys snapshot --identity did:warded:... \
  --base alice-until-rotation-500.json --out alice-until-rotation-700.json \
  alice-tail.json

# Check the format of a key snapshot (RFC-0002 §8.1), not its claims. Prints
# one line of JSON: verdict, error, snapshot_id. Exit status 0 or 1.
node src/cli.ts keys check-snapshot alice-until-rotation-700.json

# Canonicalize a document. Writes the exact canonical bytes to stdout
# (exit 0), or {"error":"E_..."} (exit 1). "-" reads stdin.
node src/cli.ts canonicalize - < input.json
```

There is no command or option for witness checkpoints: they are members of
the bundles that `verify` and `verify-request` read
(`witness_checkpoints`), and `--at` is the time their age is measured
from. A negotiation bundle carries them in its embedded bundles only, and
a key event log carries none, like a supplied key history.

`--key-events` and `--key-snapshot` are written like every other option
(`--name <file>` or `--name=<file>`, in any position) and may be repeated.
A history that fails one of H1–H6 (RFC-0002 §6.6) is a usage error, like an
unreadable file or a bad `--at`: exit 64 and nothing on stdout, whatever the
bundle, with the reason on stderr. The file name `-` reads standard input, at
most once over all the files of a command. A key snapshot is trusted as it
is: supply only one that you made yourself (`keys snapshot`) or audited
(`--check`), and never one that came with a bundle.

`keys snapshot --out` replaces its file as a whole or not at all, through a
temporary file of the same directory, so `--base` and `--out` may name the
same file. A log in a file named `snapshot` or `check-snapshot` is given to
`keys` as `./snapshot`, and so on.

There is no `keys merge` here. `warded-verify keys merge` is assembler
tooling of the Go CLI only, not a verification command (see
`protocol/README.md`): it merges key events by `event_id`, and witness
checkpoints by `checkpoint_id`, into a bundle and, for a negotiation
bundle or a request bundle, into each embedded bundle that judges their
identity (the key events and checkpoints of the first input included), as
RFC-0002 §5.9 asks of whoever adds them; it verifies nothing. In this
CLI, `keys merge` is a usage error (exit 64)
whatever follows, so that `merge` is never read as a file name: a log
file named `merge` is given as `./merge`, as for the Go CLI.
`interop/conformance.mjs` never runs `keys merge` on this CLI: it merges
with the Go CLI and verifies the merged bundle with both CLIs, and
`test/cli.test.ts` checks the usage error.

`verify-request` prints its two labels on stderr as `cli.ts: owner: ...`
and `cli.ts: server: ...`, with the same text after the program name as
`warded-verify verify-request`: `not compared with any expected owner (no
--owner)`, `matches the expected owner`, `MISMATCH: the result names <X>,
expected <Y>`, or `not compared (the result names no owner)`, and the
same for the server. `--owner` and `--server` accept a `did:key` that
satisfies RFC-0002 §3.1 rules 1–4 or a `did:warded` that satisfies W1;
anything else is a usage error (exit 64), as are a repeated option, a
missing value and the options on any other command.
`interop/conformance.mjs` compares the labels and exit codes of both
CLIs.

## Layout

| File | Content |
|---|---|
| `src/canonical.ts` | byte-level parser, canonical serializer, hash helpers |
| `src/identity.ts` | base58btc, did:key, the `did:warded` syntax (W1), b64url, timestamps, `secs()` (integer arithmetic, no `Date`), strict Ed25519 verification |
| `src/schema.ts` | the `spec` value, the continuity set and its ranks (RFC-0004 §4.1), shared closed-schema helpers, actor identifiers of either form, action and resource patterns, the `agreement` action namespace, and the signed-envelope shape |
| `src/keylog.ts` | RFC-0002 §5–§8: `event_id`, `nextdigest` and `seal`, K1–K9 for plain and witnessed key events (§5.10), the records of key snapshots as nodes (K8a) and their checks (KC, K9; §6.2, §6.3), the derived state (§6.4, `Conflict(X)` and `Witnesses(X)` included), KeyState, InChain, identity reports, `key_basis` and `key_snapshots` (§7.5), VerifyKeyEvents (§8) |
| `src/snapshot.ts` | RFC-0002, ADR-0013: key snapshots and `snapshot_id` (§5.12), CheckKeySnapshot (§8.1), SnapshotKeyEvents (§8.2) |
| `src/history.ts` | RFC-0002 §6.6, ADR-0013: the supplied key history and its checks H1–H6 |
| `src/usage.ts` | `UsageError`, raised for an invalid `at`, a key history that fails H1–H6, and a malformed `identity` or `anchor` |
| `src/witness.ts` | RFC-0002, ADR-0012: witness checkpoints and `checkpoint_id` (§5.11), CP1–CP7 (§6.5), KeyFresh (§7.6), the `key_freshness` entries (§7.5), and the `key_revocation` of RFC-0004 and RFC-0007 results (§9.4) |
| `src/authority.ts` | RFC-0003: delegation (D1, with the kind rule) and status (S1) schemas, D3 window rules, `RevokedSet` (with the own-key polarity), freshness, VerifyChain (C10–C15, C14a, the key-state freshness of C15.2 included), with C10, C12, C14 and C15 exported for VerifyRequest |
| `src/verify.ts` | RFC-0004 §8 algorithm in step order, §9.3 result; `checkAgreement` (A1–A5 on an agreement alone, A1 in current or continuity mode), `checkLineage` (A7.1–A7.5, with the order rule of A7.2), and `checkDelegationsAndStatuses` (D1–D9, S1–S8, `RevokedSet`), shared with VerifyRequest; `checkInputs` (`at`, then H1–H6), shared by the three entry points, and `runBundle`, the algorithm from P1 on, which the embedded runs call with the history already checked |
| `src/negotiation.ts` | RFC-0005 §9 VerifyNegotiation in step order, `Structure` (§9.8.1, A1 in continuity mode), candidates, state and conflicts (§10), §11.3 result |
| `src/request.ts` | RFC-0007 §8 VerifyRequest in step order, `request_id` and the arguments digest (§6), §9.2 result |
| `src/cli.ts` | command-line interface, `verify-request` with `--owner` and `--server`, `--key-events` and `--key-snapshot`, `keys check-snapshot` and `keys snapshot` included (no `keys merge`: Go-only assembler tooling) |
| `test/unit.test.ts` | M1 unit tests derived from the RFC examples (under `warded/0.8`) |
| `test/m2.test.ts` | M2 unit tests: bundles with delegations and statuses signed with `node:crypto` Ed25519 keys |
| `test/m2b.test.ts` | M2b unit tests: key event logs built and signed with `node:crypto` (checked against constants of the `keys/` vectors), K1–K9 (no promotion included), KeyState, and `did:warded` actors in RFC-0003, RFC-0004 and RFC-0005 bundles |
| `test/cli.test.ts` | the `keys merge` command line, a usage error here, which `interop/conformance.mjs` never runs on this CLI; the `verify-request` labels, exit 3 and the usage errors of `--owner` and `--server`; the options of a supplied key history, `keys check-snapshot`, and `keys snapshot` with the files that `--out` writes and the comparison of `--check` |
| `test/helpers.ts` | test identities and builders for agreements, consents, delegations, chains, statuses, key events, witness checkpoints and key snapshots, and the seeded generator of the random tests |
| `test/negotiation.test.ts` | M3 unit tests: negotiation bundles signed with `node:crypto`; permutation (`events`, `key_events`, `agreements`) and `at` invariance over the shared negotiation vectors |
| `test/m4.test.ts` | M4 unit tests: amendments and lineage (A7), `depends_on` and `resolves`, the version-scoped `agreements` caveat (C13), `declare-conflict`, amendment candidates and conflicts |
| `test/request.test.ts` | M5 unit tests: the kinds of delegation (D1), C12 and C13 across kinds, and VerifyRequest step by step (QB, Q1–Q5, C10–C14, QS, QA, QT, result population), with requests, delegations, statuses and agreement bundles signed with `node:crypto` |
| `test/m6.test.ts` | M6 unit tests: the continuity set and ranks, the two modes of A1, carry-forwards and the order rule of A7.2, statements labelled `warded/0.7`, `Structure` over `warded/0.7` candidates and subjects, and RFC-0007 QA over a carry-forward |
| `test/witness.test.ts` | M6 unit tests of ADR-0012: witnessed key events (K1, K2, K7, K9 clause 4), `Witnesses(X)`, CP1–CP7, KeyFresh (compared with a restatement of KF1–KF4 on random checkpoints, and against the bound of RFC-0002 §9.3), C9b, C15.2, QT, `key_freshness` and `key_revocation`; and, over the shared vectors, the permutations of `witness_checkpoints` that `testvectors/README.md` requires and the independence of INVALID from `at` |
| `test/snapshot.test.ts` | M6 unit tests of ADR-0013: the format of key snapshots and `snapshot_id`, CheckKeySnapshot (P1, S1–S4) and SnapshotKeyEvents (N0–N6), rolling and the exact limits of 1024 records and 1 MiB included |
| `test/history.test.ts` | M6 unit tests of ADR-0013: H1–H6, the merge at K3, records as nodes (K8a), KC and K9 against records, conflicts (KS0), seals on demand, `key_snapshots`, and one history for every run of a call; and the properties E1, E2 and F of RFC-0002 §5.12 on bundles and histories drawn from a pool of key events |
| `test/integration.test.ts` | tests of the three parts of M6 together: the list "Required coverage for M6 integration" of `testvectors/README.md`, item by item (inputs, times, results and what differs between them); the first note of each entry point for every combination of causes; and the bounds of RFC-0002 §6.4, with K9 compared with a word-for-word restatement on random key events and key snapshots |
| `test/key-history.ts` | the properties that `testvectors/README.md` requires over the shared vectors: supplied logs equal inlined ones (E1), key snapshots equal the events they summarize (E2), rolling gives the same key snapshot, and the order of a supplied history changes no verdict |
| `test/vector-runner.ts` | checks one shared vector (canonical, agreement, negotiation, with the standalone versus embedded check of RFC-0005 §9.8, keys, request, with the standalone versus embedded check of the `agreement` summary, RFC-0007 §8.7, or snapshots, exact bytes included), with the key history that its descriptor supplies, usage errors included, and the continuity fixtures listed under `continuity` in `index.json` (testvectors/README.md, "Continuity fixtures") |
| `test/vectors.test.ts` | every vector of `testvectors/index.json` as a `node:test` test, the continuity fixture checks and the properties of `test/key-history.ts` |
| `test/vectors.ts` | command-line runner for the same vectors and checks |
| `types/node-shim.d.ts` | minimal declarations of the Node built-ins used |

## Implementation notes (M2)

- Only steps C15 and R4 (and C9b since `warded/0.8`) read `at`; every
  INVALID code depends on the bundle bytes alone (and, since `warded/0.8`,
  on the key history that the verifier supplies).
- D1 (since `warded/0.3`): a consent root delegation (no `parent`) without
  `agreements` and without `counterparties` is `E_SCHEMA`, whether or not
  a consent uses it. A non-root link is not subject to this rule; dropping
  a restricted parent's caveat is `E_AMPLIFICATION` at C12. Since
  `warded/0.7` the rule applies to consent delegations only (M5 below).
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

- `warded/0.4` (RFC-0004 §14.5): every object carried `spec: "warded/0.4"`;
  bundles, delegations and statuses of any other `spec` are handled as
  before (halt at B1, or `E_SCHEMA` at D1/S1). No other rule changed.
- VerifyNegotiation runs P1, B1–B2, N1–N5, V1–V8 per event in array order,
  G1, G2, O1–O3 per element in array order, O4, Z1–Z4. Notes are appended
  in step order, so the first note (`error`) of a non-INVALID result is
  `E_UNSUPPORTED_ALG` if any event is unusable, else `E_EVENT_MISSING`,
  else `E_PROPOSAL_CONTENT_MISSING`, whatever the array order.
- G1 is a least fixpoint over usable events; G2 visits resolved events
  parents first, with memoized `Anc(e)` sets computed through inert events.
- Each candidate's embedded bundle is verified by RFC-0004 (`runBundle`) on
  its canonical bytes (`serialize`); `participants` comes from
  `checkAgreement` (RFC-0004 A1–A5) on `a.agreement` alone, whatever the
  inner verdict (RFC-0005 §10.1).
- "Sorted" lists drop duplicates (RFC-0005 §4): two rejects by one actor
  give one `rejected_by` entry; `participants` and `unadmitted` keep
  agreement order.

## Implementation notes (M4)

- `warded/0.5` (RFC-0004 §14.4): `E_UNSUPPORTED_VERSION` is retired; A1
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

- `warded/0.6` (RFC-0004 §14.3, RFC-0005 §21.3): every bundle, agreement,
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
  `prev`; K9 checks its three clauses (four since `warded/0.8`) for each
  resolved rotation, in array order.
- K9 clause 3 includes no promotion (RFC-0002 §5.7; ADR-0009,
  confirmation 11): a rotation `R` with a `key` fails `E_KEL` if
  `nextdigest(R.key, A) ∈ A.next.digests` for an event `A` of `Anc(R)`,
  the inception included, whether or not a rotation revealed that key. A
  key that the parent committed has already failed rule 2 of clause 2
  (`E_KEL_AUTHORITY`), since the new op key signs `R`. An ancestor without
  `next`, a terminal rotation whose child K9 examines later in array
  order, is skipped. `Anc(R)` is walked through `prev` for each rotation,
  so the work is quadratic in the length of a chain, within the bounds of
  RFC-0002 §6.4 (since `warded/0.8`, 37 239 `nextdigest` computations per
  run without a supplied key history). Commitments made on another branch
  of a fork are not checked.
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
  participants is non-empty and all of them are `did:warded` (and
  `"fresh"` instead, since `warded/0.8`, if all of them are witnessed);
  `identities`, `key_basis` and `delegation_revocation` are `null` on
  INVALID and halted runs.
- RFC-0005: K1–K9 run after N5. V9 judges every usable `did:warded` event
  in `event_id` order, so the first V9 note does not depend on the array
  order; an event noted there is not established: G2 neither admits it nor
  makes it inert, and O3 still counts its `propose`. Notes are ordered K1,
  K4, V6, V9, G1, O4. `key_revocation` is computed over the established
  events. The outer `key_events` are never applied to embedded bundles.

## Implementation notes (M5)

- `warded/0.7` (RFC-0004 §14.2, RFC-0005 §21.2): every bundle, agreement,
  consent, delegation, status, genesis, event, request and request bundle
  carries `spec: "warded/0.7"`; every other value halts at B1 (or QB1), or
  is `E_SCHEMA` inside a bundle. Key events are unchanged.
- D1 (RFC-0003 §4.1): `servers` (1–8 unique actor identifiers of either
  form, syntax only: no key validity rule) and `resources` (1–64 unique
  strings matching `^[a-z][a-z0-9-]{0,15}:[!-~]{1,256}$`) are both present
  (a resource delegation) or both absent (a consent delegation, which must
  have `roles`). A resource delegation has no `roles`, no `commitments`,
  no action whose first segment (before the first `.`, or the whole
  action) is `agreement`, and `agreements` and `counterparties` both or
  neither, with exactly one counterparty. The root rule (`agreements` or
  `counterparties` on a root) applies to consent roots only. D2–D9 are
  unchanged for both kinds.
- C12 compares kinds first (a child has `servers` if and only if its
  parent has), then subsets of `actions`, and of `roles`, `servers`,
  `resources`, `agreements` and `counterparties` whenever the parent has
  them. C13 fails `E_SCOPE` first if the leaf has `servers`: a resource
  delegation never makes a consent count.
- VerifyRequest runs P1, QB1–QB2, Q1–Q5, K1–K9, CP1–CP7 (since
  `warded/0.8`), D1–D9, S1–S8, `RevokedSet`, C10, C11, C12, QS, C14, QA,
  QT. K, CP, D and S are the code of RFC-0002 and RFC-0004
  (`runKeyEvents`, `runCheckpoints`, `checkDelegationsAndStatuses`), and
  C10, C12, C14 and C15 the functions VerifyChain uses, so a delegation or
  status gets the same code in both algorithms. C11 has no
  participant clause: the root's issuer is reported as `owner`. Q3 notes
  `E_UNSUPPORTED_ALG` and skips Q4 only; every later step runs. A chain
  that C10 leaves unresolved (a note, or a link unusable at D6) skips
  C11 to QT.
- QA verifies `bundle.agreement` with `runBundle` on its canonical bytes
  (`serialize`) at the same `at`; the request bundle's key events,
  delegations and statuses take no part in it. The participants of step 5
  are read from `bundle.agreement.agreement`. INVALID (step 3) and a
  version or participant mismatch (step 5) fail `E_AGREEMENT`; a missing
  bundle, a run halted at B1, an INDETERMINATE run or a window other than
  `WITHIN_VALIDITY` note `E_AGREEMENT_UNCONFIRMED`.
- QT runs both parts when the chain was resolved: the request lifetime
  (`secs(issued_at) - 60 <= secs(at) < secs(expires_at)`, one code at
  most) and C15 on the chain, which counts it.
- Result population (RFC-0007 §9.2): INVALID and halted results are `null`
  everywhere but `verdict`, `error` and `key_revocation`
  (`"unsupported"`); otherwise the request fields, `args`, `identities`
  and `key_basis` are set, `owner` and `resources` only if the chain was
  resolved, `authority` and `delegation_revocation` only if it was
  counted, and `key_revocation` is `"unchecked"` only if the chain was
  counted and the owner is a `did:warded` (and `"fresh"` instead, since
  `warded/0.8`, if it is witnessed). `identities` and `key_basis` come
  from the KeyState calls of D9 and S8 of this run only. The
  `agreement` summary is set whenever QA ran, with five `null` values if
  it ended at its step 1. Since `warded/0.8` it also carries the
  `key_snapshots` of the embedded run; the list of the request is that of
  its own run, and neither is merged with the other (RFC-0007 §9.2).

## Implementation notes (M6)

- `warded/0.8` (RFC-0004 §14.1, RFC-0005 §21.1, RFC-0007 §16): every
  bundle, the agreement of every bundle, and every consent, delegation,
  status, genesis, event, request and request bundle carries
  `spec: "warded/0.8"`; every other value, `"warded/0.7"` included, halts
  at B1 (or QB1), or is `E_SCHEMA` inside a bundle. Statements are
  re-issued under each version, never carried forward. Key events and
  witness checkpoints carry no `spec`. The change adds the witnessed key
  event type, the `witness_checkpoints` member of RFC-0004 and RFC-0007
  bundles, the result key `key_freshness` and the value `"fresh"` of
  `key_revocation` in their results, three error codes
  (`E_DUPLICATE_CHECKPOINT`, `E_KEY_STATE_STALE`, `E_KEY_STATE_CONFLICT`)
  and two tags, all of them for witnesses (ADR-0012, below); continuity
  (ADR-0011) adds none. Key snapshots (ADR-0013, below) change nothing in a
  bundle: they add an input of the three entry points, the result key
  `key_snapshots`, the error code `E_KEY_SNAPSHOT_CONFLICT`, two entry
  points with two codes of their own (`E_KEY_SNAPSHOT`,
  `E_KEY_SNAPSHOT_LIMIT`), one tag, and the only new commands and options.
- The continuity set (RFC-0004 §4.1) is `["warded/0.7", "warded/0.8"]`;
  membership is exact string equality and `rank` is the 0-based index
  (`continuityRank` returns -1 for a non-member). `checkAgreement` takes
  the mode of A1: current mode (`spec` exactly `"warded/0.8"`) for the
  agreement of a bundle, hence for the embedded bundle of RFC-0007 QA,
  which `runBundle` checks; continuity mode (a member of the set) for
  lineage elements (A7.2) and for RFC-0005 `Structure`. Every other rule
  of A1, and A2–A5, are the same in both modes.
- A7.2 checks each element completely before the next: A1–A5 in
  continuity mode (same codes), then `version` = k + 1, then, for k ≥ 1,
  a rank not below the previous element's (`E_LINEAGE`). After the loop,
  the last element's rank must not exceed the agreement's (`E_LINEAGE`),
  which can fail only in `Structure`. A7.3–A7.5 are unchanged.
- `Structure` reads its agreement in continuity mode, so a candidate or
  subject labelled `"warded/0.7"` reports `participants`, `version`,
  `lineage` and `agreement_id`, while its inner run halts at B1 (its own
  bundle) or fails A1 (a `warded/0.8` bundle). An earlier-labelled
  agreement contributes structure only (RFC-0004 §4.1): `Structure` keeps
  its `resolves` only when its `spec` is `"warded/0.8"`, so it is never
  listed in `resolutions` (RFC-0005 §10.4.2), and the self-dependency
  check of A7.5 does not read its `depends_on` either (RFC-0004 §4.1 and
  A7.5, RFC-0005 §9.8.1 and §10.1; ADR-0011, clarification 1), which
  `negotiation/260` and `261` pin.
- `test/vector-runner.ts` ignores the `fixture` member of descriptors and
  the `continuity` member of `index.json` when it verifies vectors, as
  `testvectors/README.md` requires, and then checks the continuity
  fixtures in-process: the manifest, each fixture's SHA-256, `version_id`,
  `spec`, `version` and `agreement_id`, that `canonicalize` reproduces its
  bytes, F3's key events, the vectors that name a fixture, and that every
  VALID `agreement/NNN-cont-*` vector with a lineage names one. It also
  checks that each fixture passes A1–A5 in continuity mode and fails A1
  in current mode.

Witness checkpoints (ADR-0012):

- A key event of type `"warded.key-event.witnessed"` has one more required
  member, `witnesses` (`threshold`, `keys`, `max_age`). K1 tests that type
  before the reserved family, whose pattern it matches, so a malformed
  witnessed event is `E_SCHEMA` and never a note. K2 judges the witness
  keys after `compromised` and before the signature keys. Role separation
  is `E_KEL` at the end of K7 for an inception, and clause 4 of K9 for a
  rotation: no witness is the event's op key, an ancestor's op key, or a
  rotation key the event itself commits. No clause compares the types of a
  rotation and of its parent, and a configuration is never inherited:
  `Witnesses(X)` is that of `Tip(X)`, which under a fork is the last event
  before it.
- CP1–CP7 run after K9 (and before D1) for each element in array order,
  every step for one element before the next, and their notes follow those
  of K1 and K4. CP3 compares `checkpoint_id` with every earlier element,
  those unusable at CP5 included. No step reads `at` or the key state, so
  whether a run is INVALID still depends on the bytes alone.
- KeyFresh is a function of the derived key state, the usable checkpoints
  and `at`, memoized per identity. A checkpoint by a key that the tip does
  not designate, or dated after `at`, is ignored for freshness and for
  conflict alike. A conflict has no lower time bound and beats any quorum.
  Both bounds of the window are inclusive, and its lower bound is a signed
  integer. `witnessed_at` is the `threshold`-th greatest of the latest
  times of the witnesses, equal values counted separately.
- C9b runs only for a consent that C9a accepted, and C15.2 only for the
  issuer of a chain's root, after the leaf window and before the statuses,
  whatever `revocation.check` the links have. Each notes
  `E_KEY_STATE_STALE` or `E_KEY_STATE_CONFLICT` instead of counting the
  consent or the chain. QT part 2 is the same C15 with the checkpoints of
  the request bundle; the embedded agreement run reads its own.
- `key_freshness` has one entry per witnessed element of `identities`, in
  that order, whether or not a step needed its freshness, and is `null`
  when `identities` is. `key_revocation` is `"fresh"` if there is a
  relied-on actor and each one is a witnessed `did:warded`. The outer
  result of a negotiation has no `key_freshness` and is never `"fresh"`:
  its record reads no verification time, and `witness_checkpoints` there
  is `E_SCHEMA`.

Key snapshots and supplied key history (ADR-0013):

- `verifyBundle`, `verifyNegotiation` and `verifyRequest` take an optional
  third argument, `{ logs, snapshots }`, the raw bytes of key event logs and
  of key snapshots. H1–H6 run once per call, after the check of `at` and
  before P1, and a failure throws `UsageError`: no result, whatever the
  bundle. The checked history (`KeyHistory`) then goes to the outer run and
  to every embedded RFC-0004 run, while the key events of an outer and of an
  embedded bundle stay apart as before. An absent history is an empty one,
  and gives the results of a verifier that knows none, with
  `key_snapshots` as `[]` (`null` on INVALID and halted runs).
- H4 compares two copies of one `event_id` by their canonical bytes, so the
  white space and the member order of a log do not matter, and signatures
  do. H5 is checked while H4 keeps elements, which bounds the signatures
  verified; a usage error has no code, so nobody can tell which came first.
- A run judges the bundle's elements, then the supplied ones (`U`). A second
  copy in the bundle fails K3; a supplied copy of an event that the bundle
  holds is dropped without a note, whether or not the bundle's copy is
  usable. So the copy that the bundle holds decides K4 and K9, and a sound
  copy in the history never repairs it. Every K1 note, own or supplied,
  still precedes every K4 note.
- A record of a key snapshot is read as a `KeyNode`, the same shape as a key
  event without its signatures (and without seals, which a key snapshot does
  not hold). K9, the derived state, KeyState and KeyFresh read nodes, and do
  not ask which kind they have. A usable element with the `event_id` of a
  record is the node instead of it, resolved or not, and KC compares the
  two; an unusable one covers nothing.
- `R0`, the events that the elements resolve without any record, comes
  first. A rotation of `R0` that fails K9 fails the run as before. Another
  resolved rotation that fails K9, and an element that contradicts the
  record it covers (KC), only mark identities (`conflicts`), and K9 goes
  on, since a later rotation of `R0` may still fail the run. A conflict is
  noted where the identity is judged (KS0, before KS1), never on its own.
- An element that contradicts a false key snapshot can close a loop of
  `prev` links, so the walk of `Anc(R)` stops at a node it has met. There is
  always a conflict in that case.
- `nextDigest` writes its canonical text directly and is computed for every
  ancestor of every rotation that K9 examines, up to 1 590 784 times in a
  run (RFC-0002 §6.4), which takes about a second. A supplied rotation that
  passed K9 at H6 is not examined again, unless KC marked a conflict in the
  run. Nor is a rotation outside `R0` once its identity and its parent's are
  both in conflict: it could mark nothing else. Where KC marked a conflict,
  the marks of K9 clause 1, which cost no digest, therefore come before
  every other clause. None of this changes an outcome, and it is what holds
  a run to that bound when key snapshots are false: elements that
  contradict them can join the records of all 16 into one chain, whereas the
  bound counts the records of one.
- `snapshotKeyEvents` runs K1–K9 on the log with the base as the only
  supplied key history, so rolling needs no rule of its own. N2 precedes N3:
  if a conflict leaves the identity without any resolved event, the error is
  `E_KEL_MISSING`. The bytes returned are the `warded-jcs-v1` form, which is
  what makes two key snapshots of the same events identical.
- The properties of RFC-0002 §5.12 are tested over the shared vectors and
  over random bundles and histories: supplied logs give the result of a
  bundle that holds their events (E1); a key snapshot gives the result of
  the events it summarizes, but for `key_snapshots`, the failures of
  rotations chained to a record, and the seals of summarized rotations
  (E2); and a history that passes H1–H6 causes no failure and no conflict
  without a key event of the bundle (F).

Continuity, witnesses and key snapshots together:

- They add no rule where they meet, and `error` is the first note in the
  order of the steps. RFC-0004: A8, K1, K4, CP5, D6, S5 and S8, the note of
  each consent (C7, C9a, C9b, or C10 to C15), R3. RFC-0007: Q3, K1, K4, CP5,
  D6, S5 and S8, C10, QA, then QT. RFC-0005: K1, K4, V6, V9, G1, O4. K1 and
  K4 note a supplied element as one of the bundle.
- An identity in conflict with a key snapshot has no `Witnesses(X)`. Its
  checkpoints are validated like any other (CP1–CP7), but only KS0 judges its
  key state, and it has no `key_freshness` entry, whatever they say.
- The runs of a call share the supplied key history, not the checkpoints. So
  the outer record of a negotiation can note a conflict with a key snapshot
  while a candidate notes one with a checkpoint, and each result lists the
  key snapshots of the identities that its own run judged.

## Tests

```sh
npm test            # unit tests and every shared vector (node:test)
npm run typecheck   # tsc --noEmit (strict)
npm run vectors     # shared conformance vectors, continuity fixtures and key history properties, with a summary
```

`npm run vectors` accepts an optional path: `node test/vectors.ts <dir>`.

## License

Apache-2.0, see `LICENSE`. The specification is CC-BY-4.0 and the test
vectors are CC0-1.0.
