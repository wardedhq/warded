# ADR-0002 — Independent protocol module and repository layout

- Status: Accepted (2026-12-08, maintainer decision D2)
- License of this document: CC-BY-4.0

## Decision

```
warded/
├── cmd/, internal/      existing WhatsApp gateway (module github.com/wardedhq/warded), unchanged
├── protocol/            independent module github.com/wardedhq/warded/protocol
│   ├── go.mod           no dependencies outside the Go standard library
│   ├── canonical/       warded-json-v1 parser and warded-jcs-v1 serializer (RFC-0006)
│   ├── identity/        did:key Ed25519 identifiers, key validity (RFC-0002)
│   ├── agreement/       agreement and consent model, identifiers, signing helpers (RFC-0004)
│   ├── verifier/        validation algorithm and result (RFC-0004 §8–§9)
│   ├── cmd/warded-verify/  verifier CLI
│   └── internal/vectorgen/ deterministic test-vector generator
├── spec/                RFCs and ADRs (CC-BY-4.0)
├── testvectors/         shared conformance vectors (CC0-1.0)
└── interop/ts-verifier/ independent TypeScript verifier (Apache-2.0)
```

Packages for later milestones (`negotiation/`, `capability/`, `delegation/`,
`revocation/`, `evidence/`) are created when their milestone starts, not as
empty placeholders.

> Note (2026-12-08): M2 placed delegation and revocation statuses in a single
> `authority/` package, and ADR-0006 drops the planned `capability/` package:
> resource capabilities use an existing system, outside `protocol/`.
>
> Note (2026-12-09): ADR-0010 amends ADR-0006: resource authority is
> Warded-native in `warded/0.7`. The `capability/` package stays dropped:
> resource delegations extend the `authority/` package, request objects go
> in a `request/` package, and VerifyRequest in `verifier/`.

## Deviation from the maintainer's sketch

The maintainer's sketch moved the gateway under `gateway/`. M1 keeps the
gateway at the repository root: moving it changes its module path and every
import, touches every gateway file, and is not needed for the protocol to
evolve independently (a nested `go.mod` already isolates `protocol/`). The
move remains possible later as a separate, purely mechanical change; it is
listed as an open decision.

> Update (2026-12-08): the maintainer decided to move the gateway out of this
> repository instead, into [wardedhq/warded-mcp](https://github.com/wardedhq/warded-mcp)
> (module `github.com/wardedhq/warded-mcp`, history preserved, binary and data
> paths unchanged). This repository now holds only the protocol, its
> specification, test vectors, documents and website; the root `go.mod`,
> `cmd/` and `internal/` are gone, and `protocol/` stays an independent
> module.

## Consequences

- `go test ./...` at the root does not test `protocol/` (nested module); CI
  runs a separate protocol job.
- The protocol is pure: no I/O except in `cmd/` and the vector generator, no
  clock reads, no randomness except where a caller asks for a new nonce.
