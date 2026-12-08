# Licensing

This repository contains several components under **different licenses**.
The license of a file is determined by the nearest `LICENSE` file in its
directory or its closest parent directory, except for the root Markdown
documents listed below. See ADR-0001
(`spec/adr/ADR-0001-component-licensing.md`) for the rationale.

| Component | Path | License | SPDX |
|---|---|---|---|
| Warded Protocol (Go reference implementation) | `protocol/` | Apache License 2.0 | `Apache-2.0` |
| TypeScript verifier and interoperability tooling | `interop/` | Apache License 2.0 | `Apache-2.0` |
| Protocol specifications (RFCs, ADRs) | `spec/` | Creative Commons Attribution 4.0 International | `CC-BY-4.0` |
| Conformance test vectors | `testvectors/` | CC0 1.0 Universal (public domain dedication) | `CC0-1.0` |
| Project documents | `docs/`, and the root `README.md`, `CONTRIBUTING.md`, `SECURITY.md` and `LICENSING.md` | Creative Commons Attribution 4.0 International | `CC-BY-4.0` |
| Website, CI and repository configuration | `site/`, `.github/` and other root files | Apache License 2.0 (root `LICENSE`) | `Apache-2.0` |

Nothing in this repository is GPL. The WhatsApp gateway, which links
`go.mau.fi/whatsmeow` and `go.mau.fi/libsignal` (GPL-3.0) and is therefore
GPL-3.0-or-later, moved to its own repository,
[wardedhq/warded-mcp](https://github.com/wardedhq/warded-mcp), on 2026-12-08. Its
history up to that date remains in this repository's history under its
original license.

`protocol/` is a separate Go module (`github.com/wardedhq/warded/protocol`)
that depends on nothing outside the Go standard library; CI checks this.
Apache-2.0 code may be used by GPL-3.0 code, so the gateway may import the
protocol module; the reverse is not allowed.

Contributions are accepted under the license of the component they modify,
with a Developer Certificate of Origin sign-off (see `CONTRIBUTING.md`).

Copyright: "The Warded Authors" means the contributors listed in the Git
history of this repository.
