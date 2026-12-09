# Warded protocol — Go reference implementation (M1 to M4)

This directory is the independent Go module
`github.com/wardedhq/warded/protocol`. It implements protocol version
`warded/0.5`: milestone M1 (signed multi-party agreements that any party can
verify offline, with identical results across implementations), milestone
M2 (consent given by a delegate through a verifiable, attenuating
delegation chain, and verifiable revocation with explicit freshness),
milestone M3 (a verifiable negotiation: a signed event graph of joins,
proposals, invitations, rejections and withdrawals, whose candidate
agreements are verified with the M1/M2 algorithm, RFC-0005) and milestone
M4 (amendments: agreement versions 2 to 32 that carry a hash-linked
`lineage` and keep every earlier actor; `depends_on`, declared and
reported but never evaluated; conflicts declared by a member with
`declare-conflict` and reported RESOLVED only through an agreement in
force that every affected actor consented to).
M1 to M4 are also implemented, independently, in
`interop/ts-verifier/`; the two agree on every `canonical/`, `agreement/`
and `negotiation/` vector of `warded/0.5`. The M3 and M4
designs are `spec/adr/ADR-0007-negotiation-event-graph.md` and
`spec/adr/ADR-0008-amendments-dependencies-conflicts.md`. `warded/0.5`
supersedes `warded/0.4` (RFC-0004 §14.1, RFC-0005 §21.1): new agreement
members `base`, `depends_on` and `resolves`, a bundle `lineage`, steps A7,
O5 and Z5, new result keys and error codes, the `declare-conflict` event
kind, and delegated consent scoped to exact versions. A verifier halts
with `E_UNSUPPORTED_SPEC` on any other bundle `spec` value, including
`warded/0.4` (RFC-0004 §14.2 to §14.4 record the earlier changes).

Normative documents: `spec/RFC-0006-canonical-json-and-signatures.md`,
`spec/RFC-0002-identity.md`, `spec/RFC-0003-delegation-and-revocation.md`,
`spec/RFC-0004-agreements.md`, `spec/RFC-0005-negotiation.md` and
`testvectors/README.md`. The module uses
the Go standard library only
(ADR-0001). The WhatsApp gateway, Warded's first resource server, lives in
its own repository, [wardedhq/warded-mcp](https://github.com/wardedhq/warded-mcp).

## Packages

| Package | Content |
|---|---|
| `canonical/` | `warded-json-v1` strict parser (RFC-0006 §2), `warded-jcs-v1` canonical serializer (§3), timestamp and hashref formats (§4.1), integer time arithmetic `Secs` (§4.2), domain-separated hash `H` / `HashRef` (§5) |
| `identity/` | `did:key` Ed25519 identifiers (RFC-0002), base58btc, strict b64url, strict Ed25519 verification profile (RFC-0006 §6.4–§6.5) using `crypto/ed25519` |
| `agreement/` | Builders for agreement versions (with `base`, `depends_on` and `resolves`), consent payloads (self-signed or delegated), signed envelopes and bundles (with `lineage`); `version_id` / `agreement_id` (derived from the lineage for a version n ≥ 2); signing input `M(tag, payload)` (RFC-0004 §4–§7) |
| `authority/` | Builders for delegations and revocation statuses; `delegation_id` / `status_id`; their signatures (RFC-0003 §4–§6) |
| `negotiation/` | Builders for negotiation geneses, signed negotiation events (including `declare-conflict`) and negotiation bundles; `negotiation_id` / `event_id` (RFC-0005 §5–§7) |
| `verifier/` | `Verify(bundle, at)`: the RFC-0004 §8 algorithm (P, B, A, D, S, C, R steps, including the lineage checks of A7 and VerifyChain C10–C15 of RFC-0003 §10) and the §9.3 result; `VerifyNegotiation(bundle, at)`: the RFC-0005 §9 algorithm (P, B, N, V, G, O, Z steps, including `Structure`, the conflict subjects of O5 and the conflicts of Z5) and the §11.3 result |
| `cmd/warded-verify/` | Command-line verifier and canonicalizer |
| `internal/vectorgen/` | Deterministic generator of `testvectors/` |

## Command line

```sh
go run ./cmd/warded-verify verify --at 2026-12-08T12:00:00Z bundle.json
go run ./cmd/warded-verify verify-negotiation --at 2026-12-08T12:00:00Z negotiation.json
go run ./cmd/warded-verify canonicalize input.json
```

`verify` prints the RFC-0004 §9.3 result object and `verify-negotiation`
the RFC-0005 §11.3 result object, each as one line of JSON; both take the
same arguments and exit 0 (VALID), 1 (INVALID) or 2 (INDETERMINATE). `canonicalize` writes the canonical bytes
and exits 0, or prints `{"error":"E_..."}` and exits 1. Usage errors,
including an invalid `--at` and unreadable input, exit 64. A file argument
of `-` reads standard input.

## Tests and vectors

```sh
gofmt -l .                     # must print nothing
go vet ./...
go test -race ./...            # unit tests, all vectors, regeneration check
go test -fuzz=FuzzCanonicalize -fuzztime=30s ./canonical
go test -fuzz='^FuzzVerify$' -fuzztime=30s ./verifier
go test -fuzz=FuzzVerifyNegotiation -fuzztime=30s ./verifier
go run ./internal/vectorgen -out ../testvectors   # regenerate the vectors
```

The vector tests run the verifier and the canonicalizer over every vector in
`../testvectors` (117 canonical, 386 agreement, 198 negotiation) and
require an exact match; for every negotiation candidate they also check
that the embedded bundle verified alone, from its original bytes and from
its canonical bytes, gives exactly the candidate's hand-written expected
result (RFC-0005 §9.8). Another test regenerates all
vectors into a temporary directory and requires byte-identical output.
Expected results in the generator are written by hand from the
specification, never computed by the verifier; the generator runs the
verifier over every agreement and negotiation vector and refuses to write
anything if a result differs from its expectation.

## License

Apache License 2.0, see `LICENSE`. The specifications are CC-BY-4.0 and the
test vectors CC0-1.0 (see `LICENSING.md` at the repository root).
