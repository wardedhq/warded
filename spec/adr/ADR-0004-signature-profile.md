# ADR-0004 — Signature, hash and identifier profile for M1

- Status: Proposed (finalized as part of the M1 specification; open to maintainer veto)
- License of this document: CC-BY-4.0

## Decisions

1. **Ed25519 (RFC 8032, pure)** with a maintained library: Go
   `crypto/ed25519`, Node.js `crypto` (OpenSSL). No custom curve arithmetic.
2. **Strict verification** (RFC-0006 §6.4): `S < L`, canonical `R`, `R` and
   public keys not in a fixed list of small-order / invalid encodings, then
   the library's cofactorless verification. This pins the edge cases where
   libraries are known to disagree.
3. **Domain separation**: the signing input is
   `UTF8("warded/v1/consent") || 0x00 || canonical bytes`. The canonical
   bytes are signed exactly; the tag prevents a signature over one kind of
   object (or another protocol's JSON) from being reused as another. The
   maintainer asked for "exact canonical bytes as signature input"; the tag
   is a fixed prefix and does not alter those bytes. If the maintainer
   prefers no prefix, the `type` member already provides weaker in-band
   separation.
4. **SHA-256** with the same domain-separation construction for content
   identifiers: `sha256:<lowercase hex>`.
5. **Actor identifiers: `did:key` (Ed25519 only)**, strictly canonical.
   Chosen over a custom key format for interoperability with existing
   tooling. It cannot rotate; rotation is a separate milestone, M2b (handoff open questions 1, 11).
   *Note (`warded/0.6`, M2b): ADR-0009 adds the rotatable actor form
   `did:warded`, whose op keys are established by key events (RFC-0002).
   `did:key` stays unchanged, non-transferable and valid (ADR-0009,
   decision D6), and every signature still names its key as a
   `did:key`.*
6. **Agreement identifier** = hash of the first version, which contains a
   random 16–64-byte nonce. Content-derived (anyone can recompute it), unique
   (the nonce), and created by no central party.

## Consequences

- `alg` is carried in every signature; v0.1 accepts only `Ed25519`. An
  unknown `alg` in an otherwise well-formed envelope yields INDETERMINATE,
  never VALID. A genuine signature in another algorithm (different key type
  or length) does not fit the v0.1 envelope and is `E_SCHEMA`; real
  algorithm agility needs a new bundle `spec` (later milestone).
- Conformance vectors MUST include inputs that cofactored (ZIP-215)
  verifiers accept and cofactorless verifiers reject; they make the
  cofactorless rule testable.
- Post-quantum signatures are out of scope for v0.1.
- Note (`warded/0.2` and later, M2): the `alg` rule above is unchanged and
  applies to every signed envelope: consents (RFC-0004 C7), delegations
  (D6) and revocation statuses (S5). An unknown `alg` in an envelope that
  otherwise fits the schema is INDETERMINATE (`E_UNSUPPORTED_ALG`); a
  signature or key that does not fit the envelope syntax is `E_SCHEMA`
  (RFC-0004 §3).
