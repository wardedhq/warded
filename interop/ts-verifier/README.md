# Warded TypeScript verifier (clean-room second implementation)

An independent implementation of the Warded M1 verifier, written only from
the specification documents:

- `spec/RFC-0006-canonical-json-and-signatures.md` (warded-json-v1 parser,
  warded-jcs-v1 canonical serialization, encodings, hashing, strict Ed25519)
- `spec/RFC-0002-identity.md` (did:key Ed25519 identifiers)
- `spec/RFC-0004-agreements.md` (bundle validation algorithm and result)
- `spec/adr/`

It was written without reading the Go implementation in `protocol/`. Its
purpose is to check that the specification is precise enough for two
independent implementations to produce identical canonical bytes,
identifiers and verification results on the shared vectors in
`testvectors/` (ADR-0003).

## Requirements

Node.js 24 or later (runs `.ts` files directly through built-in type
stripping). No npm dependencies; cryptography uses `node:crypto` (OpenSSL).

## Usage

```sh
# Verify a bundle at a given time. Prints one line of JSON (RFC-0004 §9.3).
# Exit status: 0 VALID, 1 INVALID, 2 INDETERMINATE, 64 usage error.
node src/cli.ts verify --at 2026-12-08T12:00:00Z bundle.json

# Canonicalize a document. Writes the exact canonical bytes to stdout
# (exit 0), or {"error":"E_..."} (exit 1). "-" reads stdin.
node src/cli.ts canonicalize - < input.json
```

## Layout

| File | Content |
|---|---|
| `src/canonical.ts` | byte-level parser, canonical serializer, hash helpers |
| `src/identity.ts` | base58btc, did:key, b64url, timestamps, strict Ed25519 verification |
| `src/verify.ts` | RFC-0004 §8 algorithm in step order, §9.3 result |
| `src/cli.ts` | command-line interface |
| `test/unit.test.ts` | unit tests derived from the RFC examples |
| `test/vectors.ts` | runner for `testvectors/index.json` |
| `types/node-shim.d.ts` | minimal declarations of the Node built-ins used |

## Tests

```sh
npm test            # unit tests (node:test)
npm run typecheck   # tsc --noEmit (strict)
npm run vectors     # shared conformance vectors, if testvectors/index.json exists
```

`npm run vectors` accepts an optional path: `node test/vectors.ts <dir>`.

## License

Apache-2.0, see `LICENSE`. The specification is CC-BY-4.0 and the test
vectors are CC0-1.0.
