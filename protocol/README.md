# Warded protocol — Go reference implementation (M1 to M6, M2b)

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
RFC-0007) and milestone M6 in its three parts: agreement continuity (a
lineage may hold agreement objects labelled with any value of the
continuity set `["warded/0.7", "warded/0.8"]`, so an agreement made
under `warded/0.7` keeps its `agreement_id` through a carry-forward,
RFC-0004 §4.1), witness checkpoints (a `did:warded` identity may
designate witnesses and a maximum age in its key events; its consents and
the delegation chains it roots then count only if enough of those
witnesses have signed recent checkpoints of key events that the bundle
holds, RFC-0002 §5.10, §5.11 and §7.6) and key snapshots with a supplied
key history (a relying party gives, beside the bundle, the key event logs
of `did:warded` identities that it holds, or a key snapshot that it made
itself of their older part, so a history need not fit in a bundle nor be
repeated in every embedded one, RFC-0002 §5.12, §6.6, §8.1 and §8.2).
`interop/ts-verifier/` is an independent TypeScript implementation,
written from the specification and the vectors alone;
`interop/conformance.mjs` checks that the two agree on every vector. The
M3, M4, M2b, M5 and M6 designs are
`spec/adr/ADR-0007-negotiation-event-graph.md`,
`spec/adr/ADR-0008-amendments-dependencies-conflicts.md`,
`spec/adr/ADR-0009-identity-rotation-and-recovery.md`,
`spec/adr/ADR-0010-m5-resource-requests.md`,
`spec/adr/ADR-0011-agreement-continuity.md`,
`spec/adr/ADR-0012-witness-checkpoints.md` and
`spec/adr/ADR-0013-key-snapshots-and-supplied-key-history.md`.
`warded/0.8` supersedes
`warded/0.7` (RFC-0004 §14.1, RFC-0005 §21.1, RFC-0007 §16): step A1 runs
in current mode on the agreement of a bundle and in continuity mode on
lineage elements and in RFC-0005 `Structure`; A7.2 adds the order rule
(`E_LINEAGE`); RFC-0005 reads `resolves` only from agreements labelled
`warded/0.8`, and A7.5 reads `depends_on` only from them; bundles may
carry `witness_checkpoints`, judged by CP1–CP7 after the key events;
every agreement, candidate and request result has a `key_freshness`
member, and each of them, like the negotiation result, a `key_snapshots`
member, as does the `agreement` summary of a request result, for its
embedded run. Nothing else changes for existing inputs, without a supplied key
history, apart from `spec` and the identifiers. Statements (consents,
delegations, statuses, negotiation events, requests) carry exactly
`warded/0.8`; key events, witness checkpoints and key snapshots carry no
`spec`, and the existing key event type is unchanged. A verifier halts
with `E_UNSUPPORTED_SPEC` on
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
| `keylog/` | Key events (RFC-0002 §5–§9): inception, rotation and terminal rotation builders and signing, `event_id`, `nextdigest` commitments, statement seals; steps K1–K9 with the signer rules; the derived state (fork, prefix, tip, op keys, compromised keys, seals, gaps), `KeyState` KS0–KS6 and `InChain`; identity reports, `key_basis` and `key_snapshots`; `VerifyKeyEvents(log)` and its §8 result; `Merge` by `event_id` (§5.9). Key snapshots (§5.12): `CheckKeySnapshot` (§8.1) and `SnapshotKeyEvents` (§8.2), which makes one from a key event log and may extend an earlier one. Supplied key history (`History`, §6.6): `CheckHistory` checks it on its own (H1–H6), `CheckWithHistory` runs K1–K9 on the key events of a bundle together with it (K3, K8a, KC). Witnesses: `witnesses` in inceptions and rotations (§5.10); witness checkpoint builders and signing, `checkpoint_id` (§5.11); steps CP1–CP7 (`CheckCheckpoints`, §6.5), KeyFresh (§7.6) and `key_freshness` (§7.5); `MergeCheckpoints` by `checkpoint_id` |
| `agreement/` | `Spec`, the continuity set (`Continuity`, `ContinuityRank`, RFC-0004 §4.1); builders for agreement versions (with `base`, `depends_on` and `resolves`), consent payloads (self-signed or delegated), signed envelopes and bundles (with `lineage`, `key_events` and `witness_checkpoints`); `version_id` / `agreement_id` (derived from the lineage for a version n ≥ 2); signing input `M(tag, payload)` (RFC-0004 §4–§7) |
| `authority/` | Builders for delegations of both kinds (consent and resource, with `servers` and `resources`) and revocation statuses; `delegation_id` / `status_id`; their signatures (RFC-0003 §4–§6) |
| `request/` | Builders for requests and request bundles; `request_id`, the arguments digest and the request signature (RFC-0007 §4–§6) |
| `negotiation/` | Builders for negotiation geneses, signed negotiation events (including `declare-conflict`) and negotiation bundles; `negotiation_id` / `event_id` (RFC-0005 §5–§7) |
| `verifier/` | `Verify(bundle, at)`: the RFC-0004 §8 algorithm (P, B, A, K, CP, D, S, C, R steps, including A1 in current and continuity modes, the lineage checks of A7 with the continuity and order rules of A7.2, the key judgements of D9, S8 and C9a, the freshness of witnessed identities at C9b, `RevokedSet`, and VerifyChain C10–C15 of RFC-0003 §10 with C14a and C15.2) and the §9.3 result; `VerifyNegotiation(bundle, at)`: the RFC-0005 §9 algorithm (P, B, N, K, V, G, O, Z steps, including V9 and unestablished events, `Structure` in continuity mode, the conflict subjects of O5 and the conflicts of Z5) and the §11.3 result; `VerifyRequest(bundle, at)`: the RFC-0007 §8 algorithm (P1, QB, Q, K, CP, D, S, C10–C12, QS, C14, QA, QT) and the §9.2 result; `VerifyWithHistory`, `VerifyNegotiationWithHistory` and `VerifyRequestWithHistory`, the same three with a supplied key history (RFC-0002 §6.6), which return `ErrInvalidHistory` and no result when it fails H1–H6; `CheckLink(link, statuses, keyEvents, at)`: an experimental diagnostic for one delegation link of either kind (ADR-0010 MD2), not part of any specification, and `CheckLinkWith`, the same with witness checkpoints and a supplied key history in a `LinkInputs` |
| `cmd/warded-verify/` | Command-line verifier (bundles, negotiation bundles, request bundles, with a supplied key history), key event log verifier, key snapshot maker and checker, key event and witness checkpoint merger, canonicalizer |
| `cmd/warded-witness/` | Minimal offline witness: signs witness checkpoints of the key event logs that it is given (RFC-0002 §5.11) |
| `internal/vectorgen/` | Deterministic generator of `testvectors/` |

## Command line

```sh
go run ./cmd/warded-verify verify --at 2026-12-08T12:00:00Z bundle.json
go run ./cmd/warded-verify verify-negotiation --at 2026-12-08T12:00:00Z negotiation.json
go run ./cmd/warded-verify verify-request --at 2026-12-10T09:03:00Z --owner did:key:z6Mk… --server did:key:z6Mk… request-bundle.json
go run ./cmd/warded-verify verify --at 2026-12-08T12:00:00Z --key-snapshot key-snapshot.json --key-events key-event-log.json bundle.json
go run ./cmd/warded-verify keys key-event-log.json
go run ./cmd/warded-verify keys snapshot --identity did:warded:… --out key-snapshot.json key-event-log.json
go run ./cmd/warded-verify keys check-snapshot key-snapshot.json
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

The same three commands take the key history that the relying party holds
itself about `did:warded` identities (RFC-0002 §6.6): `--key-events <file>`
for a key event log and `--key-snapshot <file>` for a key snapshot, each
any number of times and in any position. They serve the bundle and every
bundle embedded in it, and nothing in a bundle can name or replace them. A
log proves itself, whoever delivers it: supplying one gives the result that
the bundle would give if it held the key events of the log. A key snapshot
is a summary without signatures, and the verifier takes its word: supply
one that you made with `keys snapshot`, or that comes from a source you
trust for everything about the identity, never one that arrives with a
bundle (RFC-0002 §5.12). The result names the snapshots of the identities
that it judged in `key_snapshots`, and the `agreement` summary of a request
result those that the embedded agreement run judged. A history that fails
its own checks (H1–H6) is a usage error, whatever the bundle.

`keys` verifies a key event log (`{"type": "warded.key-event-log",
"key_events": [...]}`) with `VerifyKeyEvents`, which takes no
verification time (so `keys` takes no `--at`), prints the RFC-0002 §8
result object as one line of JSON and exits like `verify`; a log file
named `merge`, `snapshot` or `check-snapshot` is given as `./merge`, and
so on.

`keys snapshot` makes the key snapshot of the identity given with
`--identity` from a key event log (`SnapshotKeyEvents`, RFC-0002 §8.2): up
to the tip, or to the key event whose `event_id` is given with `--anchor`,
and on top of the key snapshot given with `--base`, so that a history of
any number of logs is summarized log by log, up to 1024 key events. It
prints `{"error": …, "snapshot_id": …, "sequence": …}` as one line of JSON
and writes the snapshot, in canonical form, to the file given with
`--out`. That file may be the one given with `--base`: it is replaced as a
whole, and left alone unless the command exits 0. `--check <file>`
compares the snapshot with another one, by `snapshot_id`: the audit of a
key snapshot by whoever holds the logs. The command exits 0, or 1 on an
error or a difference. `keys check-snapshot` checks the format of a key
snapshot (`CheckKeySnapshot`, RFC-0002 §8.1), prints its result object and
exits 0 or 1; it cannot say that the snapshot is true.

`keys merge` merges the key events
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
agreement (RFC-0007 §5.1). It merges the `witness_checkpoints` of its
inputs the same way, by `checkpoint_id`, and puts the merged list where
the format has the member: in the first object if that is an agreement or
request bundle, and in each embedded bundle that names the identity of
the checkpoint. A key event log and the outer record of a negotiation
have no such member, so a log given first drops them.
`keys merge` is assembler tooling of the Go command only, not a
verification entry point: it does not verify its output, and rejects
input that does not parse, an input that is not an object or whose
`key_events` or `witness_checkpoints` is not an array, a negotiation
bundle whose `agreements` is not an array or an embedded bundle it changes
(negotiation or request bundle) in which either list is not an array, and
a merged list of more than 256 events or 256 checkpoints (in any bundle),
with `{"error":"E_..."}` and exit 1. The TypeScript CLI
has no `keys merge` (it rejects it as a usage error), and the
cross-implementation conformance check runs it on the Go command alone.
`canonicalize` writes the canonical bytes and exits 0, or prints
`{"error":"E_..."}` and exits 1. Usage errors, including an invalid
`--at`, a supplied key history that fails its checks and unreadable input,
exit 64 and print nothing on standard output. A file argument of `-`,
options included, reads standard input (at most once per command).

```sh
go run ./cmd/warded-witness init --dir ~/warded-witness
go run ./cmd/warded-witness sign --dir ~/warded-witness key-event-log.json
go run ./cmd/warded-witness show --dir ~/warded-witness
```

`warded-witness` is a minimal witness (RFC-0002 §5.11, ADR-0012). It is a
signer, not a verification entry point: it works on files, without a
network or a daemon, reads the system clock, and has no TypeScript
counterpart. `init` creates a key in the directory (mode 0600) and prints
its `did:key`, which an identity lists in the `witnesses` of its key
events. `sign` reads one or more key event logs and adds, by identity, the
key events that the directory lacks. If they extend the one chain that the
witness accepted, and its latest key event, or the parent of that event,
designates the witness, it records what it attests on disk and then signs
a checkpoint at the current time (WO-1 to WO-6). It keeps its own key
snapshot of each chain, so it follows an identity up to 1024 key events: a
history of more than 256 is given as several logs, in the order of the
chain, in one run. It prints its checkpoints as a JSON array, elements
for the `witness_checkpoints` of a bundle, and exits 1 if it refused an
identity or all the logs, with the reason on standard error. Run it again
at least every `max_age / 2` seconds (WO-7). After a fork it never signs
for that identity again. After a restore of the directory from a backup,
give it the full history of the holder first (WO-5): it cannot tell that
its state is old. `show` prints, per identity, the last checkpoint that it
signed.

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
go test -fuzz='^FuzzCheckLinkWith$' -fuzztime=30s ./verifier
go test -fuzz='^FuzzVerifyWithHistory$' -fuzztime=30s ./verifier
go test -fuzz='^FuzzVerifyNegotiationWithHistory$' -fuzztime=30s ./verifier
go test -fuzz='^FuzzVerifyRequestWithHistory$' -fuzztime=30s ./verifier
go test -fuzz='^FuzzVerifyKeyEvents$' -fuzztime=30s ./keylog
go test -fuzz='^FuzzCheckpoints$' -fuzztime=30s ./keylog
go test -fuzz='^FuzzCheckKeySnapshot$' -fuzztime=30s ./keylog
go test -fuzz='^FuzzSnapshotKeyEvents$' -fuzztime=30s ./keylog
go run ./internal/vectorgen -out ../testvectors   # regenerate the vectors
```

The vector tests run the verifiers and the canonicalizer over every vector
in `../testvectors` (117 canonical, 772 agreement, 278 negotiation,
154 keys, 275 request, 80 snapshots) and require an exact match, all but
the canonical ones also through the command line; for
every negotiation candidate
they also check
that the embedded bundle verified alone, from its original bytes and from
its canonical bytes, with the same supplied key history, gives exactly the
candidate's hand-written expected
result (RFC-0005 §9.8), and they check that shuffling `events` and
`agreements` of a negotiation bundle, or `key_events` of a key event log,
changes no result that is not INVALID. For request bundles they check
that every INVALID result and code is the same at other verification
times, that every `agreement` summary equals the standalone RFC-0004
result of the embedded bundle, that reordering `delegations`,
`revocations`, `key_events` and `witness_checkpoints` changes no VALID
result, and that removing a disclosed arguments object changes only
`args`, to `"undisclosed"`; a differential test compares `CheckLinkWith`
on the one link of each request and agreement vector, with the bundle's
checkpoints, with the result of `VerifyRequest` or `Verify`. The
generator's tests also check that reordering the `witness_checkpoints` of
any agreement or request vector changes at most the `error` of its result.
For the supplied key history the tests check, on every agreement,
negotiation and request vector that they apply to, that the key events of
the bundles, supplied as logs instead, give the same result (RFC-0002
§5.12, E1); that a key snapshot of any part of a chain, with the rest
supplied as a log, gives the same result but for `key_snapshots` (E2); and
that a history that fails H1–H6 is a usage error at every verification
time and with every bundle (F). A key snapshot extended log by log has the
bytes of the one made at once. The three fuzz targets of a supplied key
history check, for any input, that the bundle never decides a usage error,
that INVALID does not depend on the verification time, and that the
embedded agreements of a negotiation or a request get the result that they
have alone with the same history.
Two tests read the specification itself: each code in the table of
RFC-0007 §10 has a `request/` vector at each step that the table names, and
the RFCs state the bounds on signature verifications and `nextdigest`
computations (RFC-0002 §6.4) that follow from the limits in the code.
Another verifies an agreement whose participant has 2048 key events in one
chain, the most that one run can judge (RFC-0002 §9.7): 1024 in a key
snapshot, 768 in supplied logs and 256 in the bundle.
The tests of `keylog/` compare step K9 with a restatement that skips
nothing, on random key events with genuine and false key snapshots, and
check that a run reads no more ancestors than the bound of RFC-0002 §6.4
counts, in any order of the key events.
Another test regenerates all vectors into a temporary directory and
requires byte-identical output.
The frozen `warded/0.7` fixtures of `../testvectors/continuity/warded-0.7/`
are inputs of the generator, never its output: it reads them (from
`<out>/continuity/warded-0.7`, or the directory given with
`-continuity`), checks them against their `manifest.json` and builds the
continuity vectors on their exact bytes; a coverage test checks that
every VALID carry-forward names its fixture in its `fixture` member and
carries the `agreement_id` recorded for it under `warded/0.7`.
Expected results in the generator are written by hand from the
specification, never computed by the verifier; the generator runs the
verifiers over every agreement, negotiation, keys, request and snapshots
vector and refuses to write anything if a result differs from its
expectation.

## License

Apache License 2.0, see `LICENSE`. The specifications are CC-BY-4.0 and the
test vectors CC0-1.0 (see `LICENSING.md` at the repository root).
