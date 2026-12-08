# RFC-0002 — Identity (M1 subset: Ed25519 key identifiers)

| | |
|---|---|
| Status | Draft (normative for milestones M1, M2, M3 and M4; partial) |
| Protocol version | `warded/0.5` (unchanged since `warded/0.1`) |
| License | CC-BY-4.0 (see `spec/LICENSE`) |
| Related | RFC-0006 (encodings, signatures), RFC-0004 (agreements), RFC-0003 (delegation), RFC-0005 (negotiation) |

Key words as in RFC 2119 / RFC 8174.

## 1. Scope

M1 needs exactly one thing from identity: a self-certifying identifier from
which a verifier can obtain an Ed25519 public key **without any network or
registry**. M1 therefore uses the `did:key` method (W3C CCG `did:key`
specification) restricted to Ed25519.

Out of scope for M1, and deliberately left open (handoff §18 questions 1 and
11): key rotation, recovery, compromise handling, human-readable names,
organizational identities, and identities that are not a single key. These
are the subject of a later milestone (M2b). In M1 and M2 **an actor is its key**: losing or
leaking the key loses or leaks the identity, and nothing in M1 can detect a
compromise (RFC-0004 §9).

## 2. Syntax

```
did-key-ed25519 = "did:key:z" base58btc( 0xED 0x01 || public-key )
```

- `public-key` is the 32-byte RFC 8032 encoding of an Ed25519 public key.
- `0xED 0x01` is the unsigned-varint multicodec prefix `ed25519-pub` (0xed).
- `z` is the multibase prefix for base58btc.
- base58btc uses the Bitcoin alphabet
  `123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz`. Each leading
  zero byte of the input encodes as a leading `1`. (The prefix `0xED` is
  non-zero, so valid identifiers have no leading `1`.)

A valid identifier is exactly 56 characters long (enforced by §3 rule 1)
and starts with `did:key:z6Mk`. Every 34-byte string beginning `0xED 0x01`
encodes to exactly 47 base58btc digits (58^46 < 0xED01·2^256 and
2^272 < 58^47), so the length rule rejects no valid identifier and bounds
decoding work.

## 3. Validation

A string `s` is a **valid actor identifier** (called "valid M1 actor
identifier" under `warded/0.1`; the definition is unchanged in `warded/0.5`)
if and only if:

1. `s` matches `^did:key:z[1-9A-HJ-NP-Za-km-z]{47}$` (exactly 56
   characters). This rule, including its length, MUST be checked before any
   base58btc decoding;
2. base58btc-decoding the part after `did:key:z` yields exactly 34 bytes;
3. the first two bytes are `0xED 0x01`;
4. re-encoding the 34 bytes gives back `s` exactly (canonical form);
5. the remaining 32 bytes `A` have a canonical y-coordinate encoding (the
   little-endian integer of `A` with bit 255 cleared is strictly less than
   2^255 − 19);
6. `A` is not one of the rejected encodings of RFC-0006 §6.5.

Rules are evaluated in order and evaluation stops at the first failure.
With standard base58btc and rules 1–3, rule 4 cannot fail (base58btc is
bijective once leading `1` digits are accounted for); it is kept as a
defensive check against non-standard decoders.
Patterns follow RFC-0006 §4.0. Rules 1–4 are **syntax** rules. A violation inside a protocol object is
reported as `E_SCHEMA`. Rules 5–6 are **key validity** rules, reported as
`E_KEY` (RFC-0004 §8 fixes when each is checked).

This definition applies unchanged to every actor identifier in
`warded/0.5`: agreement participants and commitment authors (RFC-0004),
consent signers including the delegate key of a delegated consent, the
`issuer`, `audience` and `counterparties` entries of a delegation, the
`issuer` of a revocation status (RFC-0003), and negotiation founders, event
actors and signers, and invitees (RFC-0005). No other identifier form exists
in `warded/0.5`. Where a rule says "actor identifier (RFC-0002)", "syntax
rules" or "key validity rules", it refers to rules 1–4 and 5–6 above.
Which rules are checked for which member, and at which step, is fixed by
RFC-0004 §8 and RFC-0005 §9 (for example, `counterparties` entries are checked for syntax
only, RFC-0003 §4.1).

Rule 5–6 do not guarantee that `A` decodes to a curve point. A key that is
canonical but not a point makes every signature verification fail
(`E_SIGNATURE`); verifiers MUST NOT perform their own point decompression to
report it differently.

## 4. Comparison

Two identifiers denote the same actor if and only if they are equal as
strings. Because of rule 4 there is exactly one valid string per key.

## 5. Security considerations

- `did:key` is self-certifying: the identifier *is* the public key, so no
  resolver can lie about it, and no rotation is possible. M2b will introduce
  an identity layer with rotation; M1 identifiers will remain valid as
  single-key identities.
- Small-order and non-canonical keys are rejected so that no identifier can
  "verify" signatures it did not make, and so that all verifiers agree.
