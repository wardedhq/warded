# Licensing

This repository contains several components under **different licenses**.
The license of a file is determined by the nearest `LICENSE` file in its
directory or its closest parent directory. See ADR-0001
(`spec/adr/ADR-0001-component-licensing.md`) for the rationale.

| Component | Path | License | SPDX |
|---|---|---|---|
| Warded Protocol (Go reference implementation) | `protocol/` | Apache License 2.0 | `Apache-2.0` |
| TypeScript verifier and interoperability tooling | `interop/` | Apache License 2.0 | `Apache-2.0` |
| Protocol specifications (RFCs, ADRs) | `spec/` | Creative Commons Attribution 4.0 International | `CC-BY-4.0` |
| Conformance test vectors | `testvectors/` | CC0 1.0 Universal (public domain dedication) | `CC0-1.0` |
| WhatsApp security gateway and everything else | repository root (`cmd/`, `internal/`, ...) | GNU GPL v3.0 or later | `GPL-3.0-or-later` |

Why the gateway is GPL: it links `go.mau.fi/whatsmeow`, which depends on
`go.mau.fi/libsignal` (GPL-3.0). The combined gateway binary must be
distributed under GPL-3.0.

Why the protocol is not: `protocol/` is a separate Go module
(`github.com/wardedhq/warded/protocol`) that imports **nothing** from the
gateway, WhatsApp libraries or other GPL code. Apache-2.0 code may be used by
GPL-3.0 code (the gateway may later import the protocol module); the reverse
is not allowed, and CI checks that `protocol/` has no such dependency.

Contributions are accepted under the license of the component they modify,
with a Developer Certificate of Origin sign-off (see `CONTRIBUTING.md`).

Copyright: "The Warded Authors" means the contributors listed in the Git
history of this repository.
