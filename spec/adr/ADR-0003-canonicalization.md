# ADR-0003 — Canonicalization: RFC 8785 (JCS) with a strict input profile

- Status: Accepted (2026-12-08, maintainer decision D3)
- License of this document: CC-BY-4.0

## Decision

Canonical bytes are RFC 8785 JCS output. Warded adds no canonicalization
algorithm of its own; it restricts the accepted input (`warded-json-v1`,
RFC-0006 §2):

1. UTF-8 only, validated before parsing.
2. Duplicate member names rejected.
3. I-JSON (RFC 7493): no lone surrogates, no noncharacters.
4. Numbers: integers in the safe range only; no fraction, no exponent, no
   `-0`. M1 objects need no floating point.
5. Dates: fixed-width UTC `YYYY-MM-DDTHH:MM:SSZ`.
6. Signatures and hashes cover the exact canonical bytes, preceded by a
   domain tag (see ADR-0004).
7. No Unicode normalization, implicit or explicit.
8. Explicit formats for identifiers (`did:key`), hashes (`sha256:<hex>`) and
   binary values (`b64url`, canonical).

## Alternatives considered

- Deterministic CBOR (RFC 8949 §4.2): compact and strict, but weaker tooling
  and harder to debug; rejected for M1.
- Signing raw transport bytes (JWS style): simplest, but makes content-derived
  identifiers and multi-party signing of one logical object fragile.

## Validation before production use

Go and TypeScript implementations must produce identical canonical bytes on
the shared vectors in `testvectors/canonical/`, enforced in CI, before any
signature produced under this profile is used outside tests.
