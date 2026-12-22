# Warded protocol — Go reference implementation (M1 to M5, M2b, M6 continuity)

This directory is the independent Go module
`github.com/wardedhq/warded/protocol`. It implements protocol version
`warded/0.8`: milestone M1 (signed multi-party agreements that any party can
verify offline, with identical results across implementations), milestone
M2 (consent given by a delegate through a verifiable, attenuating
delegation chain, and verifiable revocation with explicit freshness),
milestone M3 (a verifiable negotiation: a signed event graph of joins,
proposals, invitations, rejections and withdrawals, whose candidate
agreements are verified with the M1/M2 algorithm, RFC-0005), milestone
M4 (amendments: agreement versions 2 to 32 that carry a hash-linked
`lineage` and keep every earlier actor; `depends_on`, declared and
reported but never evaluated; conflicts declared by a member with
`declare-conflict` and reported RESOLVED only through an agreement in
force that every affected actor consented to), milestone M2b
(rotatable `did:warded` identities defined by self-certifying key event
logs that travel with the evidence: rotation by m-of-n pre-committed
rotation keys, declared compromise with sealed survivors, and
`VerifyKeyEvents` for a key event log on its own, RFC-0002) and milestone
M5 (resource delegations, which grant an agent actions on named resources
at named resource servers, and requests: one operation asked by an agent
of one server under such a delegation, signed by the agent and verified
with its chain, its revocation statuses, the owner's key events and, if
the delegation is bound to one, an agreement, by `VerifyRequest`,
RFC-0007) and the first part of milestone M6 (agreement continuity: a
lineage may hold agreement objects labelled with any value of the
continuity set `["warded/0.7", "warded/0.8"]`, so an agreement made
under `warded/0.7` keeps its `agreement_id` through a carry-forward,
RFC-0004 §4.1).
`interop/ts-verifier/` is an independent TypeScript implementation,
written from the specification and the vectors alone;
`interop/conformance.mjs` checks that the two agree on every vector. The
M3, M4, M2b, M5 and M6 designs are
`spec/adr/ADR-0007-negotiation-event-graph.md`,
`spec/adr/ADR-0008-amendments-dependencies-conflicts.md`,
`spec/adr/ADR-0009-identity-rotation-and-recovery.md`,
`spec/adr/ADR-0010-m5-resource-requests.md` and
`spec/adr/ADR-0011-agreement-continuity.md`. `warded/0.8` supersedes
`warded/0.7` (RFC-0004 §14.1, RFC-0005 §21.1, RFC-0007 §16): step A1 runs
in current mode on the agreement of a bundle and in continuity mode on
lineage elements and in RFC-0005 `Structure`; A7.2 adds the order rule
(`E_LINEAGE`); RFC-0005 reads `resolves` only from agreements labelled
`warded/0.8`, and A7.5 reads `depends_on` only from them; nothing else
changes for existing inputs apart from `spec` and the identifiers. Statements (consents, delegations, statuses,
negotiation events, requests) carry exactly `warded/0.8`; key events carry
no `spec` and are unchanged. A verifier halts with `E_UNSUPPORTED_SPEC` on
any other bundle `spec` value, including `warded/0.7` (RFC-0004 §14.2 to
§14.7 record the earlier changes). Results under an earlier version come
from that version of this module: releases are tagged `protocol/vX.Y.Z`
(Go module version `vX.Y.Z`), the last `warded/0.7` one being
`protocol/v0.7.0` (RFC-0004 §14.1).

Normative documents: `spec/RFC-0006-canonical-json-and-signatures.md`,
`spec/RFC-0002-identity.md`, `spec/RFC-0003-delegation-and-revocation.md`,
`spec/RFC-0004-agreements.md`, `spec/RFC-0005-negotiation.md`,
`spec/RFC-0007-resource-requests.md` and `testvectors/README.md`. The module uses
the Go standard library only
(ADR-0001). The WhatsApp gateway, Warded's first resource server, lives in
its own repository, [wardedhq/warded-mcp](https://github.com/wardedhq/warded-mcp).

## Packages

| Package | Content |
|---|---|
| `canonical/` | `warded-json-v1` strict parser (RFC-0006 §2), `warded-jcs-v1` canonical serializer (§3), timestamp and hashref formats (§4.1), integer time arithmetic `Secs` (§4.2), domain-separated hash `H` / `HashRef` (§5) |
| `identity/` | `did:key` Ed25519 identifiers and the `did:warded` syntax W1 (RFC-0002 §2–§3), the positions that accept either form, base58btc, strict b64url, strict Ed25519 verification profile (RFC-0006 §6.4–§6.5) using `crypto/ed25519` |
| `keylog/` | Key events (RFC-0002 §5–§9): inception, rotation and terminal rotation builders and signing, `event_id`, `nextdigest` commitments, statement seals; steps K1–K9 with the signer rules; the derived state (fork, prefix, tip, op keys, compromised keys, seals, gaps), `KeyState` KS1–KS6 and `InChain`; identity reports and `key_basis`; `VerifyKeyEvents(log)` and its §8 result; `Merge` by `event_id` (§5.9) |
| `agreement/` | `Spec`, the continuity set (`Continuity`, `ContinuityRank`, RFC-0004 §4.1); builders for agreement versions (with `base`, `depends_on` and `resolves`), consent payloads (self-signed or delegated), signed envelopes and bundles (with `lineage`); `version_id` / `agreement_id` (derived from the lineage for a version n ≥ 2); signing input `M(tag, payload)` (RFC-0004 §4–§7) |
| `authority/` | Builders for delegations of both kinds (consent and resource, with `servers` and `resources`) and revocation statuses; `delegation_id` / `status_id`; their signatures (RFC-0003 §4–§6) |
| `request/` | Builders for requests and request bundles; `request_id`, the arguments digest and the request signature (RFC-0007 §4–§6) |
| `negotiation/` | Builders for negotiation geneses, signed negotiation events (including `declare-conflict`) and negotiation bundles; `negotiation_id` / `event_id` (RFC-0005 §5–§7) |
| `verifier/` | `Verify(bundle, at)`: the RFC-0004 §8 algorithm (P, B, A, K, D, S, C, R steps, including A1 in current and continuity modes, the lineage checks of A7 with the continuity and order rules of A7.2, the key judgements of D9, S8 and C9a, `RevokedSet`, and VerifyChain C10–C15 of RFC-0003 §10 with C14a) and the §9.3 result; `VerifyNegotiation(bundle, at)`: the RFC-0005 §9 algorithm (P, B, N, K, V, G, O, Z steps, including V9 and unestablished events, `Structure` in continuity mode, the conflict subjects of O5 and the conflicts of Z5) and the §11.3 result; `VerifyRequest(bundle, at)`: the RFC-0007 §8 algorithm (P1, QB, Q, K, D, S, C10–C12, QS, C14, QA, QT) and the §9.2 result; `CheckLink(link, statuses, keyEvents, at)`: an experimental diagnostic for one delegation link of either kind (ADR-0010 MD2), not part of any specification |
| `cmd/warded-verify/` | Command-line verifier (bundles, negotiation bundles, request bundles), key event log verifier, key event merger and canonicalizer |
| `internal/vectorgen/` | Deterministic generator of `testvectors/` |

## Command line

```sh
go run ./cmd/warded-verify verify --at 2026-12-08T12:00:00Z bundle.json
go run ./cmd/warded-verify verify-negotiation --at 2026-12-08T12:00:00Z negotiation.json
go run ./cmd/warded-verify verify-request --at 2026-12-10T09:03:00Z --owner did:key:z6Mk… --server did:key:z6Mk… request-bundle.json
go run ./cmd/warded-verify keys key-event-log.json
go run ./cmd/warded-verify keys merge bundle.json key-event-log.json
go run ./cmd/warded-verify canonicalize input.json
```

`verify` prints the RFC-0004 §9.3 result object, `verify-negotiation`
the RFC-0005 §11.3 result object and `verify-request` the RFC-0007 §9.2
result object, each as one line of JSON; all three take the same
arguments and exit 0 (VALID), 1 (INVALID) or 2 (INDETERMINATE).
`verify-request` also takes `--owner <actor>` and `--server <actor>`, each
at most once, in any position (`--owner <id>` or `--owner=<id>`): a VALID
result names the owner whose authority it establishes, whoever that actor
is, so a relying party compares `owner` and `server` with those it
expects (RFC-0007 §11.2, §11.9). The comparison is outside VerifyRequest
and never changes the printed result: one line on standard error per
field says whether it matches, mismatches or was not compared (no
expected value given, or no value in the result), and the command exits
3 when the result is VALID but names another owner or server. An
`--owner` or `--server` that is not an actor identifier is a usage error.
`keys` verifies a key event log (`{"type": "warded.key-event-log",
"key_events": [...]}`) with `VerifyKeyEvents`, which takes no
verification time (so `keys` takes no `--at`), prints the RFC-0002 §8
result object as one line of JSON and exits like `verify`; a log file
named `merge` is given as `./merge`. `keys merge` merges the key events
of two or more JSON objects (key event logs or bundles; an object without
`key_events` contributes none) by `event_id` in argument order, keeping
one copy of each event (RFC-0002 §5.9), and writes the first object with
its `key_events` set to the merged list, in canonical form: the way for a
relying party to add an actor's latest key events to a bundle. When the
first object is a negotiation bundle, the merged outer key events, those
the first object already held included, also go into each embedded
bundle (`agreements`) that names their identity, as a participant or as
the issuer of a delegation or status, because outer key events never
apply to embedded bundles (RFC-0002 §5.9, RFC-0005 §7.2): a compromise
declaration in the merged outer list thereby reaches every candidate that
judges its identity, and the other embedded bundles are left unchanged.
When the first object is a request bundle, the merged key events likewise
go into its embedded agreement bundle if that bundle names their
identity, because the key events of a request bundle never apply to its
agreement (RFC-0007 §5.1).
`keys merge` is assembler tooling of the Go command only, not a
verification entry point: it does not verify its output, and rejects
input that does not parse, an input that is not an object or whose
`key_events` is not an array, a negotiation bundle
whose `agreements` is not an array or an embedded bundle it changes
(negotiation or request bundle) whose `key_events` is not an array, and a merged list of more than 256 events
(in any bundle), with `{"error":"E_..."}` and exit 1. The TypeScript CLI
has no `keys merge` (it rejects it as a usage error), and the
cross-implementation conformance check runs it on the Go command alone.
`canonicalize` writes the canonical bytes and exits 0, or prints
`{"error":"E_..."}` and exits 1. Usage errors, including an invalid
`--at` and unreadable input, exit 64. A file argument of `-` reads
standard input (at most once).

## Tests and vectors

```sh
gofmt -l .                     # must print nothing
go vet ./...
go test -race ./...            # unit tests, all vectors, regeneration check
go test -fuzz='^FuzzCanonicalize$' -fuzztime=30s ./canonical
go test -fuzz='^FuzzVerify$' -fuzztime=30s ./verifier
go test -fuzz='^FuzzVerifyNegotiation$' -fuzztime=30s ./verifier
go test -fuzz='^FuzzVerifyRequest$' -fuzztime=30s ./verifier
go test -fuzz='^FuzzCheckLink$' -fuzztime=30s ./verifier
go test -fuzz='^FuzzVerifyKeyEvents$' -fuzztime=30s ./keylog
go run ./internal/vectorgen -out ../testvectors   # regenerate the vectors
```

The vector tests run the verifiers and the canonicalizer over every vector
in `../testvectors` (117 canonical, 563 agreement, 261 negotiation,
117 keys, 235 request) and require an exact match, the agreement,
negotiation, keys and request vectors also through the command line; for
every negotiation candidate
they also check
that the embedded bundle verified alone, from its original bytes and from
its canonical bytes, gives exactly the candidate's hand-written expected
result (RFC-0005 §9.8), and they check that shuffling `events` and
`agreements` of a negotiation bundle, or `key_events` of a key event log,
changes no result that is not INVALID. For request bundles they check
that every INVALID result and code is the same at other verification
times, that every `agreement` summary equals the standalone RFC-0004
result of the embedded bundle, that reordering `delegations`,
`revocations` and `key_events` changes no VALID result, and that removing
a disclosed arguments object changes only `args`, to `"undisclosed"`; a
differential test compares `CheckLink` on the one link of each request
and agreement vector with the result of `VerifyRequest` or `Verify`.
Another test regenerates all
vectors into a temporary directory and requires byte-identical output.
The frozen `warded/0.7` fixtures of `../testvectors/continuity/warded-0.7/`
are inputs of the generator, never its output: it reads them (from
`<out>/continuity/warded-0.7`, or the directory given with
`-continuity`), checks them against their `manifest.json` and builds the
continuity vectors on their exact bytes; a coverage test checks that
every VALID carry-forward names its fixture in its `fixture` member and
carries the `agreement_id` recorded for it under `warded/0.7`.
Expected results in the generator are written by hand from the
specification, never computed by the verifier; the generator runs the
verifiers over every agreement, negotiation, keys and request vector and
refuses to write anything if a result differs from its expectation.

## License

Apache License 2.0, see `LICENSE`. The specifications are CC-BY-4.0 and the
test vectors CC0-1.0 (see `LICENSING.md` at the repository root).
