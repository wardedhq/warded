# ADR-0001 — Separate licenses per component

- Status: Accepted (2026-12-08, maintainer decision D1)
- License of this document: CC-BY-4.0

## Context

The existing WhatsApp security gateway links whatsmeow and libsignal, which
force GPL-3.0 on the gateway binary. The Warded protocol must be implementable
by anyone, including proprietary resource servers and a TypeScript SDK
(constitutional principles 3.8 Interoperability and 3.9 Open Infrastructure).
A GPL protocol library would deter implementers, and relicensing becomes
impractical once outside contributions land.

## Decision

| Component | License |
|---|---|
| `protocol/` Go module | Apache-2.0 (explicit patent grant) |
| `interop/` (TypeScript verifier, conformance tooling) | Apache-2.0 |
| `spec/` | CC-BY-4.0 |
| `testvectors/` | CC0-1.0 |
| Gateway (repository root) | GPL-3.0-or-later, unchanged |

Each component directory carries its own `LICENSE`; `LICENSING.md` at the
root maps paths to licenses. Apache-2.0 is not applied to the whole
repository.

## Consequences

- `protocol/` MUST NOT import the gateway module or any GPL dependency. CI
  enforces that `protocol/go.mod` has no `require` entries beyond the Go
  standard library (to be relaxed only by a new ADR).
- The gateway may import `protocol/` (Apache-2.0 into GPL-3.0 is compatible).
- Source files in `protocol/` and `interop/` carry
  `SPDX-License-Identifier: Apache-2.0`.
- This is an engineering decision, not legal advice; a legal review is
  recommended before the first release.

> Update (2026-12-08): the gateway moved to its own repository,
> [wardedhq/warded-mcp](https://github.com/wardedhq/warded-mcp), still
> GPL-3.0-or-later. The root of this repository is no longer GPL: project
> documents (`docs/` and the root Markdown files) are CC-BY-4.0, and the
> website, CI and other root files are Apache-2.0 (maintainer decision; see
> `LICENSING.md`).
