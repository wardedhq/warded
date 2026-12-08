# Warded protocol — Go reference implementation (M1, M2)

This directory is the independent Go module
`github.com/wardedhq/warded/protocol`. It implements protocol version
`warded/0.3`: milestone M1 (signed multi-party agreements that any party can
verify offline, with identical results across implementations) and
milestone M2 (consent given by a delegate through a verifiable, attenuating
delegation chain, and verifiable revocation with explicit freshness).
Both milestones are implemented here and, independently, in
`interop/ts-verifier/`; the two agree on every vector in `testvectors/`.
The M2 design (`spec/adr/ADR-0005-delegation-and-revocation.md`) is
*Accepted* (maintainer decisions of 2026-12-08). `warded/0.3` supersedes
`warded/0.2` (RFC-0004 §14.1): every root delegation carries `agreements`
or `counterparties`; a verifier halts on any other bundle `spec` value.

Normative documents: `spec/RFC-0006-canonical-json-and-signatures.md`,
`spec/RFC-0002-identity.md`, `spec/RFC-0003-delegation-and-revocation.md`,
`spec/RFC-0004-agreements.md` and `testvectors/README.md`. The module uses
the Go standard library only
(ADR-0001) and does not depend on the WhatsApp gateway at the repository
root.

## Packages

| Package | Content |
|---|---|
| `canonical/` | `warded-json-v1` strict parser (RFC-0006 §2), `warded-jcs-v1` canonical serializer (§3), timestamp and hashref formats (§4.1), integer time arithmetic `Secs` (§4.2), domain-separated hash `H` / `HashRef` (§5) |
| `identity/` | `did:key` Ed25519 identifiers (RFC-0002), base58btc, strict b64url, strict Ed25519 verification profile (RFC-0006 §6.4–§6.5) using `crypto/ed25519` |
| `agreement/` | Builders for agreement versions, consent payloads (self-signed or delegated), signed envelopes and bundles; `version_id` / `agreement_id`; signing input `M(tag, payload)` (RFC-0004 §4–§7) |
| `authority/` | Builders for delegations and revocation statuses; `delegation_id` / `status_id`; their signatures (RFC-0003 §4–§6) |
| `verifier/` | `Verify(bundle, at)`: the RFC-0004 §8 algorithm (P, B, A, D, S, C, R steps, with VerifyChain C10–C15 of RFC-0003 §10) and the §9.3 result |
| `cmd/warded-verify/` | Command-line verifier and canonicalizer |
| `internal/vectorgen/` | Deterministic generator of `testvectors/` |

## Command line

```sh
go run ./cmd/warded-verify verify --at 2026-12-08T12:00:00Z bundle.json
go run ./cmd/warded-verify canonicalize input.json
```

`verify` prints the result object as one line of JSON and exits 0 (VALID),
1 (INVALID) or 2 (INDETERMINATE). `canonicalize` writes the canonical bytes
and exits 0, or prints `{"error":"E_..."}` and exits 1. Usage errors,
including an invalid `--at` and unreadable input, exit 64. A file argument
of `-` reads standard input.

## Tests and vectors

```sh
gofmt -l .                     # must print nothing
go vet ./...
go test -race ./...            # unit tests, all vectors, regeneration check
go test -fuzz=FuzzCanonicalize -fuzztime=30s ./canonical
go test -fuzz=FuzzVerify -fuzztime=30s ./verifier
go run ./internal/vectorgen -out ../testvectors   # regenerate the vectors
```

The vector tests run the verifier and the canonicalizer over every vector in
`../testvectors` and require an exact match. Another test regenerates all
vectors into a temporary directory and requires byte-identical output.
Expected results in the generator are written by hand from the
specification, never computed by the verifier.

## License

Apache License 2.0, see `LICENSE`. The specifications are CC-BY-4.0 and the
test vectors CC0-1.0 (see `LICENSING.md` at the repository root).
