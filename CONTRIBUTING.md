# Contributing to Warded

Thanks for helping. This repository holds the **Warded protocol**: `spec/`,
`protocol/`, `interop/` and `testvectors/`, plus the project documents and
website. The WhatsApp gateway, Warded's first resource server, has its own
repository and rules: [wardedhq/warded-mcp](https://github.com/wardedhq/warded-mcp).

## Protocol changes

- The specification comes first. A behaviour change starts in `spec/`, then
  the vectors in `testvectors/` (the generator is
  `protocol/internal/vectorgen`; expected results are written from the
  specification, never computed by the verifier), then both implementations.
- `protocol/` uses the Go standard library only and never imports the
  gateway. The TypeScript verifier has no npm dependencies.
- Before opening a pull request:

```sh
cd protocol && test -z "$(gofmt -l .)" && go vet ./... && go test -race ./...
cd ../interop/ts-verifier && npm test && npm run vectors && npm run typecheck
cd ../.. && (cd protocol && go build -o /tmp/warded-verify ./cmd/warded-verify) \
  && node interop/conformance.mjs /tmp/warded-verify
```

- Foundational choices (cryptography, identity, authority, revocation) are
  recorded as ADRs in `spec/adr/`, with the alternatives considered.

## Pull requests

- Keep pull requests focused; open an issue first for larger changes.
- Protocol changes update the specification in `spec/` and the vectors in
  `testvectors/` together with both implementations.
- Security vulnerabilities: do **not** open a pull request; follow
  [SECURITY.md](SECURITY.md).

## Developer Certificate of Origin

All commits must be signed off under the
[Developer Certificate of Origin](https://developercertificate.org/):

```sh
git commit -s -m "spec: clarify the V4 duplicate rule"
```

This adds a `Signed-off-by: Your Name <you@example.com>` line certifying that
you wrote the change or have the right to submit it under the project's
license (see [LICENSING.md](LICENSING.md)).

## License

By contributing you agree that your contributions are licensed under the
license of the component you modify (see [LICENSING.md](LICENSING.md)).
